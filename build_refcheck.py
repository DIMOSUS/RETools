"""build_refcheck.py - the build driver's postlink reference check (<P>L4..<P>L6): what each replacement of a solution's exe
refers to against its original. Outside the retools package (which keeps to the standard library): it needs capstone,
which RETools' venv has. the driver loads it from the path gen/<driver>.json names (rt vsproj writes it); without it the
check is skipped with a warning."""
import re
import struct
import sys
from pathlib import Path

# the solution's names (retools/core/naming.py): the codes' prefix, the driver's name in messages, the C++ section.
# The driver sets them (use_naming) after loading this module; refcheck and implcheck set them from the solution given.
DEFAULTS = ("RT", "rtbuild", ".rt")
P, DRIVER, SECTION = DEFAULTS


def use_naming(prefix=None, driver=None, section=None, sol=None):
    """the names of the messages and the section: with sol the solution's (its gen/solution.json, else the
    defaults), with neither the defaults; a name given wins"""
    global P, DRIVER, SECTION
    d = {}
    if sol is not None:
        f = Path(sol) / "gen" / "solution.json"
        if f.exists():
            import json
            d = json.loads(f.read_text(encoding="utf-8"))
    prefix = prefix or d.get("prefix") or DEFAULTS[0]
    low = prefix.lower()
    P = prefix
    DRIVER = driver or d.get("driver") or f"{low}build"
    SECTION = section or d.get("section") or f".{low[:7]}"


def sections(d):
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    n = struct.unpack_from("<H", d, pe + 6)[0]
    so = pe + 24 + struct.unpack_from("<H", d, pe + 20)[0]
    out = []
    for i in range(n):
        h = so + 40 * i
        vs, va, rs, ro = struct.unpack_from("<IIII", d, h + 8)
        out.append((bytes(d[h:h + 8]).rstrip(b"\0").decode(), h, va, vs, ro, rs))
    return pe, out


class _Image:
    """a PE file's bytes by virtual address"""

    def __init__(self, data):
        self.d = data
        pe, self.secs = sections(data)
        self.base = struct.unpack_from("<I", data, pe + 24 + 28)[0]
        iat = struct.unpack_from("<II", data, pe + 24 + 96 + 8 * 12)
        self.iat = (self.base + iat[0], self.base + iat[0] + iat[1])

    def sec(self, name):
        s = next(s for s in self.secs if s[0] == name)
        return self.base + s[2], self.base + s[2] + s[3]

    def read(self, va, n):
        for name, h, sva, vs, ro, rs in self.secs:
            off = va - self.base - sva
            if 0 <= off < vs:
                return bytes(self.d[ro + off:ro + min(off + n, rs)]).ljust(n, b"\0")
        return b""

    def dword(self, va):
        b = self.read(va, 4)
        return int.from_bytes(b, "little") if len(b) == 4 else None


_EAX_PARTS = None


def _eax_access(ins):
    """(width read, width written) of EAX's parts by an instruction, 0 for none"""
    m, ops = ins.mnemonic, ins.operands
    if m in ("xor", "sub", "sbb") and len(ops) == 2 and ops[0].type == 1 and ops[1].type == 1 and \
            ops[0].reg == ops[1].reg and ops[0].reg in _EAX_PARTS:
        return 0, _EAX_PARTS[ops[0].reg]  # zero, or sbb's CF only: no read of the value
    r, w = ins.regs_access()
    return max((_EAX_PARTS.get(x, 0) for x in r), default=0), max((_EAX_PARTS.get(x, 0) for x in w), default=0)


# Instruction classes whose absence from a replacement means something: machine state, what cannot be spelled by
# accident, x87 functions. Left out by their frequency in the original and what a compiler does with them: rep movs/
# stos, repe cmps, repne scas (inline copies, memcmp, strlen), rol/ror, shld/shrd, mul (shifts, division by a constant),
# fnstcw/fldcw (an inlined _ftol), fabs/fchs (a mask, a subtraction).
_CLASSES = {
    "fxsave": "fxsave", "fxrstor": "fxrstor", "ldmxcsr": "ldmxcsr", "stmxcsr": "stmxcsr", "fninit": "fninit",
    "fnclex": "fnclex", "fnsave": "fnsave", "frstor": "frstor", "fnstenv": "fnstenv", "fldenv": "fldenv",
    "cpuid": "cpuid", "rdtsc": "rdtsc", "smsw": "smsw", "pushfd": "pushfd", "popfd": "popfd", "std": "std",
    "sahf": "sahf", "lahf": "lahf", "bswap": "bswap", "bt": "bt", "bts": "bt", "btr": "bt", "btc": "bt",
    "bsf": "bsf", "bsr": "bsf", "xchg": "xchg", "cmpxchg": "cmpxchg", "xadd": "xadd", "rcl": "rcl", "rcr": "rcr",
    "fsqrt": "fsqrt", "fsin": "fsin", "fsincos": "fsin", "fcos": "fcos", "fptan": "fptan", "fpatan": "fpatan",
    "f2xm1": "f2xm1", "fyl2x": "fyl2x", "fscale": "fscale", "frndint": "frndint", "fprem": "fprem", "fprem1": "fprem",
    "fxam": "fxam", "ftst": "ftst"}
# What a compiler does not emit: a walk that reads one has run off a call that does not return into data
_NOT_CODE = {"iretd", "arpl", "lds", "les", "into", "bound", "aaa", "aas", "daa", "das", "aad", "aam", "salc", "in", "out",
             "insb", "insd", "outsb", "outsd", "retf", "ljmp", "lcall", "int1", "xlatb", "sti", "cli"}


_ORIG_WALK = {}


def _code_compare(O, N, entries, back, starts, tlo, thi, xlo, xhi, md):
    """Yield (address, check, key, text) of what each replacement does with a call's result and which instruction
    classes it has, against its original:
    <P>L7 - the original reads a callee's result as a word or a byte, the callee leaves the upper bits as they were on a
           return path (MOV AX,..; SETcc AL), and the replacement reads the whole EAX: a source's int for the game's
           short (a switch over garbage); or a replacement leaves the upper bits unset where the original sets them and
           a caller of the original reads them. kind "callers" (only with show_callers): the callee sets them;
    <P>L8 - an instruction class of _CLASSES in the original's own code that the replacement and its helpers lack (an
           empty stand-in for inline assembly)."""
    global _EAX_PARTS
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_AL, X86_REG_AH, X86_REG_AX, X86_REG_EAX
    _EAX_PARTS = {X86_REG_AL: 8, X86_REG_AH: 8, X86_REG_AX: 16, X86_REG_EAX: 32}
    cache = {}

    def dis(img, a):
        k = (img is N, a)
        if k not in cache:
            cache[k] = next(md.disasm(img.read(a, 16), a), None)
        return cache[k]
    canons = {}

    def canon(t):  # a call's target in the replacement -> the game's address (an adapter's call [slot]), or None
        if t in canons:
            return canons[t]
        r = None
        if tlo <= t < thi:
            r = t
        elif t in back:
            r = back[t]
        elif xlo <= t < xhi:
            for i in md.disasm(N.read(t, 90), t):
                ops = i.operands
                if i.mnemonic == "call" and ops[0].type == X86_OP_MEM and ops[0].mem.base == 0 and ops[0].mem.index == 0:
                    v = N.dword(ops[0].mem.disp & 0xFFFFFFFF) or 0
                    if tlo <= v < thi:
                        r = v
                    break
                if i.mnemonic in ("ret", "retn", "jmp"):
                    break
        canons[t] = r
        return r
    impl_of = {}
    for a, t in entries.items():
        for i in md.disasm(N.read(t, 60), t):
            if i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM:
                c = i.operands[0].imm & 0xFFFFFFFF
                if xlo <= c < xhi and c not in back:
                    impl_of[c] = a
                break
            if i.mnemonic in ("ret", "retn", "jmp"):
                break
    for c, a in impl_of.items():
        canons.setdefault(c, a)

    tables = set()  # the jump tables' bytes: data, whatever falls into them after a call that does not return

    def code_of(img, entry, owner):
        ok = (lambda x: xlo <= x < xhi) if img is N else (lambda x: tlo <= x < thi)
        inside = (lambda x: x == entry or x not in back) if img is N else (lambda x: x == entry or x not in starts)
        seen, todo = {}, [entry]
        while todo and len(seen) < 60000:
            a = todo.pop()
            while a not in seen and ok(a) and a not in tables:
                ins = dis(img, a)
                if ins is None or ins.mnemonic in _NOT_CODE:
                    break
                seen[a] = ins
                m, ops = ins.mnemonic, ins.operands
                tgt = ops[0].imm & 0xFFFFFFFF if ops and ops[0].type == X86_OP_IMM else None
                if m in ("ret", "retn", "int3", "hlt", "repz ret"):
                    break
                if m == "jmp":
                    if tgt is not None:
                        if inside(tgt):
                            todo.append(tgt)
                        break
                    op = ops[0]
                    if op.type == X86_OP_MEM and op.mem.index != 0 and op.mem.base == 0:
                        d = op.mem.disp & 0xFFFFFFFF
                        for k in range(600):
                            v = img.dword(d + 4 * k)
                            if v is None or not ok(v) or not inside(v):
                                break
                            tables.update(range(d + 4 * k, d + 4 * k + 4))
                            todo.append(v)
                    break
                if m.startswith("j") or m.startswith("loop"):
                    if tgt is not None:
                        todo.append(tgt)
                elif m == "call" and img is N and tgt is not None and xlo <= tgt < xhi and \
                        (canon(tgt) is None or impl_of.get(tgt) == owner):
                    todo.append(tgt)
                a = ins.address + ins.size
        return seen

    def result_use(img, a, limit=60):
        """how the code from a on reads EAX as a call left it: widths read, "ret" when it is returned, "?" past the limit"""
        ok = (lambda x: xlo <= x < xhi) if img is N else (lambda x: tlo <= x < thi)
        out, seen, todo, n = set(), set(), [a], 0
        while todo:
            a = todo.pop()
            while a not in seen and ok(a):
                if n >= limit:
                    out.add("?")
                    break
                seen.add(a)
                n += 1
                ins = dis(img, a)
                if ins is None:
                    break
                m, ops = ins.mnemonic, ins.operands
                if m in ("ret", "retn", "repz ret"):
                    out.add("ret")
                    break
                if m == "call":
                    if ops[0].type == X86_OP_MEM and X86_REG_EAX in (ops[0].mem.base, ops[0].mem.index):
                        out.add(32)
                    break
                rd, wr = _eax_access(ins)
                if any(op.type == X86_OP_MEM and X86_REG_EAX in (op.mem.base, op.mem.index) for op in ops):
                    rd = 32
                if rd:
                    out.add(rd)
                    break
                if wr:
                    break
                tgt = ops[0].imm & 0xFFFFFFFF if ops and ops[0].type == X86_OP_IMM else None
                if m == "jmp":
                    if tgt is None:
                        out.add("?")
                        break
                    a = tgt
                    continue
                if m.startswith("j") or m.startswith("loop"):
                    if tgt is not None:
                        todo.append(tgt)
                a = ins.address + ins.size
        return out

    def sites(img, code, resolve):
        d = {}
        for a, ins in code.items():
            if ins.mnemonic == "call" and ins.operands[0].type == X86_OP_IMM:
                c = resolve(ins.operands[0].imm & 0xFFFFFFFF)
                if c is not None:
                    d.setdefault(c, []).append(result_use(img, a + ins.size))
        return d
    writes_memo, small_memo = {}, {}

    def writes(img, entry, code, resolve):
        """the cleanest width of EAX the function's return paths share (8, 16, 32): 16 when a path ends on MOV AX,..;
        a path returning what a call left has the width of that callee of the original; None: no opinion"""
        k = (img is N, entry)
        if k in writes_memo:
            return writes_memo[k]
        writes_memo[k] = 32  # a cycle of calls: no opinion
        res, todo, seen = None, [(entry, None)], set()
        while todo and len(seen) < 20000:
            a, st = todo.pop()
            while (a, st) not in seen and a in code and a not in tables:
                seen.add((a, st))
                ins = code[a]
                m, ops = ins.mnemonic, ins.operands
                if m in ("ret", "retn", "repz ret"):
                    if st is not None:
                        v = 32 if st == "z" else st
                        res = v if res is None else min(res, v)
                    break
                if m == "call":
                    c = resolve(ops[0].imm & 0xFFFFFFFF) if ops[0].type == X86_OP_IMM else None
                    st = 32
                    if c is not None and tlo <= c < thi and c in starts and img is O:
                        st = writes(O, c, code_of(O, c, None), resolve) or 32
                else:
                    wr = _eax_access(ins)[1]
                    if wr == 32:
                        st = 32
                    elif wr:
                        st = 32 if st == "z" else wr
                    if m == "xor" and len(ops) == 2 and ops[0].type == 1 and ops[1].type == 1 and \
                            ops[0].reg == X86_REG_EAX and ops[1].reg == X86_REG_EAX:
                        st = "z"  # a following write of AL keeps the upper bits clean
                tgt = ops[0].imm & 0xFFFFFFFF if ops and ops[0].type == X86_OP_IMM else None
                if m == "jmp":
                    if tgt is None:
                        break
                    a = tgt
                    continue
                if m.startswith("j") or m.startswith("loop"):
                    if tgt is not None:
                        todo.append((tgt, st))
                a = ins.address + ins.size
        writes_memo[k] = res
        return res

    def boolean(c, code):
        """every return of the callee is MOV EAX,0/1 or XOR EAX,EAX: reading the byte or the whole is the same"""
        if c not in small_memo:
            ok = True
            for a, ins in code.items():
                if ins.mnemonic not in ("ret", "retn"):
                    continue
                prev = [x for x in code.values() if x.address + x.size == a]
                if not prev or not (prev[0].mnemonic == "xor" and prev[0].op_str == "eax, eax" or
                                    prev[0].mnemonic == "mov" and prev[0].op_str in ("eax, 0", "eax, 1")):
                    ok = False
            small_memo[c] = ok
        return small_memo[c]
    resolve_o = lambda x: x if tlo <= x < thi else None
    memo = (bytes(O.d), frozenset(starts), tlo, thi)
    if _ORIG_WALK.get("of") != memo:  # the whole original's walk: the same for every image of one program
        orig_code = {a: code_of(O, a, None) for a in sorted(starts) if tlo <= a < thi}
        readers = {}
        orig_sites = {}
        for a, code in orig_code.items():
            orig_sites[a] = s = sites(O, code, resolve_o)
            for c, uses in s.items():
                for u in uses:
                    readers.setdefault(c, set()).update(u)
        _ORIG_WALK.update(of=memo, code=orig_code, sites=orig_sites, readers=readers, tables=set(tables))
    orig_code, orig_sites, readers = _ORIG_WALK["code"], _ORIG_WALK["sites"], _ORIG_WALK["readers"]
    tables |= _ORIG_WALK["tables"]
    for a, t in entries.items():
        oc, nc = orig_code[a], code_of(N, t, a)
        so, sn = orig_sites[a], sites(N, nc, canon)
        for c, un in sorted(sn.items()):
            if c == a or c not in so:
                continue
            wo = set().union(*so[c])
            wn = set().union(*un)
            if "?" in wo or "ret" in wo:  # a site not read to its end, or passed on: nothing known of it
                wo -= {"?", "ret"}
                if not wo:
                    continue
            wo -= {"?", "ret"}
            wn -= {"?", "ret"}
            if not wo or not wn or max(wo) >= 32 or max(wn) <= max(wo):
                continue
            cc = orig_code.get(c) or code_of(O, c, None)
            cw = writes(O, c, cc, resolve_o)
            if cw is not None and cw < 32:
                yield a, f"{P}L7", c, (f"the original reads the result of 0x{c:08x} as {max(wo)} bits, it writes only "
                                     f"{cw} on a return path, the replacement reads {max(wn)}")
            elif not boolean(c, cc):
                yield a, "callers", c, (f"the original reads the result of 0x{c:08x} as {max(wo)} bits, "
                                        f"the replacement {max(wn)}")
        wo, wn = writes(O, a, oc, resolve_o), writes(N, t, nc, canon)
        if wo == 32 and wn is not None and wn < 32 and 32 in readers.get(a, ()):
            yield a, f"{P}L7", a, (f"the replacement writes only {wn} bits of its result on a return path, the original "
                                 f"32, and a caller of the original reads them")
        have = {_CLASSES.get(i.mnemonic) for at, i in nc.items() if at not in tables}
        for at, ins in sorted(oc.items()):
            k = _CLASSES.get(ins.mnemonic)
            if k and k not in have and at not in tables:
                have.add(k)
                yield a, f"{P}L8", k, f"the original has {ins.mnemonic} at 0x{at:08x}, the replacement and its helpers no {k}"


def refcheck(sol, exe, orig, new, base, rep, fn, reviewed_path=None, show_callers=False, only=None):
    """What each replacement refers to against its original (needs capstone, which RETools' venv has: without it
    the check is skipped with a warning). Errors, and <P>L7, <P>L8 of _code_compare:
    <P>L4 - an indirect call or jump through an address in the original's code: a declaration made __declspec(dllimport)
           of a .text import thunk (call [thunk] runs the thunk's bytes as an address);
    <P>L5 - game data the replacement uses that neither the original nor the original's callees touch (one level, for
           what the compiler inlines): another global than the game's (a placeholder, a wrong table);
    <P>L6 - a game function whose address the original takes (push/mov: a callback, a constructor for an array
           iterator, a comparator) and the replacement never refers to: a pointer left 0 or another function.
    The original's SEH handler stubs (mov eax, FuncInfo; jmp) are not counted: the solution has its own EH tables.
    A case checked by hand is skipped: a line of the project's refcheck_reviewed.tsv (gen/<driver>.json names it;
    else the solution's) - address, check, referenced address, why. only: the entries to check (a test's mutant of one
    function), the image's others still known as replaced; None: all, as a build does."""
    use_naming(sol=sol)  # this solution's names, whatever was checked before
    try:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_32
        from capstone.x86 import X86_OP_IMM, X86_OP_MEM
    except ImportError:
        print(f"{DRIVER}: warning {P}L0: capstone not importable: the reference check ({P}L4..{P}L6) skipped")
        return
    O, N = _Image(orig), _Image(new)
    tlo, thi = O.sec(".text")
    xlo, xhi = N.sec(SECTION) if any(s[0] == SECTION for s in N.secs) else (0, 0)
    data = [O.sec(s[0]) for s in O.secs if s[0] not in (".text", ".rsrc")]
    in_data = lambda a: any(lo <= a < hi for lo, hi in data)
    starts = set(fn)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True

    def target(img, a):  # a replaced entry's jump into the solution's section
        b = img.read(a, 6)
        if b[:1] == b"\xe9":
            t = (a + 5 + int.from_bytes(b[1:5], "little", signed=True)) & 0xFFFFFFFF
        elif b[:2] == b"\xff\x25":
            t = img.dword(int.from_bytes(b[2:6], "little")) or 0
        else:
            return None
        return t if xlo <= t < xhi else None

    def thunk(a):  # jmp [IAT] in the original's code: the import slot
        b = O.read(a, 6)
        if b[:2] == b"\xff\x25":
            s = int.from_bytes(b[2:6], "little")
            if O.iat[0] <= s < O.iat[1]:
                return s
        return None

    def eh_stub(a):  # mov eax, imm32; jmp rel32 - __ehhandler$: the C++ EH frame's handler
        b = O.read(a, 10)
        return b[:1] == b"\xb8" and b[5:6] == b"\xe9"

    entries = {a: t for a in sorted(fn) if (t := target(N, a))}  # what this exe replaces, whatever replace.inc says now
    back = {t: a for a, t in entries.items()}
    cache = {}

    def walk(img, entry, new_side, limit=40000):
        """recursive descent from entry: (calls, taken, data, indirect-through-code)"""
        key = (new_side, entry, limit)
        if key in cache:
            return cache[key]
        calls, taken, dat, ind = set(), set(), set(), set()
        cache[key] = (calls, taken, dat, ind)
        inside = (lambda t: xlo <= t < xhi and t not in back) if new_side else \
            (lambda t: tlo <= t < thi and (t == entry or t not in starts))
        seen, todo, n = set(), [entry], 0
        while todo and n < limit:
            a = todo.pop()
            mask = None  # and r, k just before: a choice of two constants (sbb r,r; and r,A-B; add r,B)
            while a not in seen and n < limit:
                seen.add(a)
                n += 1
                ins = next(md.disasm(img.read(a, 16), a), None)
                if ins is None:
                    break
                m, tgt = ins.mnemonic, None
                ops = ins.operands
                if m == "add" and mask and len(ops) == 2 and ops[1].type == X86_OP_IMM and \
                        ops[0].type == mask[0] and ops[0].reg == mask[1]:
                    v = (ops[1].imm + mask[2]) & 0xFFFFFFFF
                    if tlo <= v < thi or xlo <= v < xhi:
                        taken.add(v)
                mask = (ops[0].type, ops[0].reg, ops[1].imm) if m == "and" and len(ops) == 2 and \
                    ops[1].type == X86_OP_IMM else None
                for op in ins.operands:
                    if op.type == X86_OP_IMM:
                        v = op.imm & 0xFFFFFFFF
                        if tlo <= v < thi or xlo <= v < xhi:
                            tgt = v
                        elif in_data(v):
                            dat.add(v)
                    elif op.type == X86_OP_MEM:
                        d = op.mem.disp & 0xFFFFFFFF
                        if op.mem.base != 0 or op.mem.index != 0:  # a table or a structure at a global: its base
                            if in_data(d):
                                dat.add(d)
                            if not (m == "jmp" and op.mem.base == 0 and op.mem.scale == 4):
                                continue
                        if m in ("call", "jmp") and op.mem.index == 0 and tlo <= d < thi:
                            ind.add((ins.address, d))
                        if m == "jmp" and op.mem.index != 0 and op.mem.scale == 4:  # a jump table
                            for k in range(512):
                                e = img.dword(d + 4 * k)
                                if e is None or not inside(e):
                                    break
                                todo.append(e)
                            break
                        if in_data(d):
                            dat.add(d)
                        elif new_side and xlo <= d < xhi:  # the solution's own constants: the pointers in them
                            v = img.dword(d)
                            if v is not None and (tlo <= v < thi or xlo <= v < xhi):
                                taken.add(v)
                            elif v is not None and in_data(v):
                                dat.add(v)
                if m in ("ret", "retn", "int3", "hlt"):
                    break
                if m == "jmp":
                    if tgt is not None and inside(tgt):
                        a = tgt
                        continue
                    if tgt is not None:
                        calls.add(tgt)
                    break
                if m.startswith("j") or m.startswith("loop"):
                    if tgt is not None and inside(tgt):
                        todo.append(tgt)
                elif tgt is not None:
                    (calls if m == "call" else taken).add(tgt)
                    if new_side and xlo <= tgt < xhi and tgt not in back:  # called or passed (a ctor/dtor wrapper)
                        c2, t2, d2, i2 = walk(img, tgt, True, 2000)  # the source's own helpers and call adapters
                        calls |= c2
                        taken |= t2
                        ind |= i2
                        if m == "call":  # a passed one may be an EH handler stub: its tables are no game data
                            dat |= d2
                a = ins.address + ins.size
        for t in list(calls):  # the original's import thunks are their slots' users
            s = thunk(t) if not new_side else None
            if s:
                dat.add(s)
        return cache[key]

    reviewed = set()
    rf = Path(reviewed_path) if reviewed_path else sol / "refcheck_reviewed.tsv"
    if rf.exists():
        for ln in rf.read_text(encoding="utf-8").splitlines():
            p = ln.split("\t")
            if len(p) >= 3 and not ln.startswith("#") and p[1].startswith(f"{P}L"):
                reviewed.add((int(p[0], 16), p[1], p[2] if p[1] == f"{P}L8" else int(p[2], 16)))
    errs = []
    checked = entries if only is None else {a: t for a, t in entries.items() if a in only}
    for a, check, key, text in _code_compare(O, N, checked, back, starts, tlo, thi, xlo, xhi, md):
        if check == "callers":
            if show_callers:
                print(f"{exe}: note: 0x{a:08x} ({fn.get(a, ('?',))[0]}): {text}")
        elif (a, check, key) not in reviewed:
            errs.append(f"error {check}: 0x{a:08x} ({fn.get(a, ('?',))[0]}): {text}")
    for a, t in sorted(checked.items()):
        oc, ot, od, _ = walk(O, a, False)
        nc, nt, nd, ni = walk(N, t, True)
        for at, d in sorted(ni):
            if (a, f"{P}L4", d) not in reviewed:
                errs.append(f"error {P}L4: 0x{a:08x} ({fn.get(a, ('?',))[0]}): an indirect call through 0x{d:08x} "
                            f"in the original's code at 0x{at:08x} (a dllimport declaration of an import thunk?)")
        nrefs = {back.get(x, x) for x in nc | nt}
        for x in sorted(ot):
            if x in starts and x not in nrefs and not eh_stub(x) and (a, f"{P}L6", x) not in reviewed:
                errs.append(f"error {P}L6: 0x{a:08x} ({fn.get(a, ('?',))[0]}): the original takes the address of "
                            f"0x{x:08x} ({fn.get(x, ('?',))[0]}), the replacement never refers to it")
        allowed = set(od)
        for c in oc:
            if tlo <= c < thi:
                allowed |= walk(O, c, False, 3000)[2]
        for x in sorted(nd):
            if not any(abs(x - y) < 0x40 for y in allowed) and (a, f"{P}L5", x) not in reviewed:
                errs.append(f"error {P}L5: 0x{a:08x} ({fn.get(a, ('?',))[0]}): uses game data at 0x{x:08x} that "
                            f"neither the original nor its callees touch")
    for e in errs:
        print(f"{exe}: {e}")
    if errs:
        sys.exit(f"{exe}: {len(errs)} reference error(s); a case checked by hand goes into "
                 f"{rf.name} (address, check, referenced address, why)")
    print(f"{DRIVER}: {exe.name}: the references of {len(entries)} replacements as their originals'")


def read_map(path):
    """[(address, symbol, object, is a function)] of a link map (link /MAP): the public symbols and the static ones"""
    out = []
    for ln in Path(path).read_text(encoding="latin-1").splitlines():
        m = re.match(r"\s*[0-9a-fA-F]{4}:[0-9a-fA-F]{8}\s+(\S+)\s+([0-9a-fA-F]{8})\s+(f\s+)?(?:i\s+)?(\S.*?)\s*$", ln)
        if m:
            out.append((int(m.group(2), 16), m.group(1), m.group(4).split(":")[-1], bool(m.group(3))))
    return out


def _source_of(obj):
    """an object's source: <stem> of <stem>.obj and of <stem>.glue.obj"""
    s = obj.lower()
    s = s[:-4] if s.endswith(".obj") else s
    return s[:-5] if s.endswith(".glue") else s


def map_timestamp(path):
    """the image's time stamp a link map says it was made with ("Timestamp is 6a1b2c3d ...")"""
    m = re.search(r"Timestamp is ([0-9a-fA-F]{8})", Path(path).read_text(encoding="latin-1")[:2000])
    return int(m.group(1), 16) if m else None


def _sweep(md, data, a):
    """the instructions of data at a, decoded on past a byte capstone cannot (a jump table's, a switch's data)"""
    off = 0
    while off < len(data):
        last = off
        for ins in md.disasm(data[off:], a + off):
            yield ins
            off = ins.address - a + ins.size
        if off == last:
            off += 1


def _code_end(md, data, a, tables):
    """where the code of data at a ends: at the first of tables (the addresses of the map's $LN labels: cl's switch
    tables, after the function's code) that an instruction before it names; none named: the end of data. Only a named
    label counts: decoded table bytes must not hide the code a mere label lies in front of"""
    named = []
    for ins in _sweep(md, data, a):
        if named and ins.address >= min(named):
            break
        named += [t for t in (int(x, 16) for x in re.findall(r"0x[0-9a-f]+", ins.op_str)) if t in tables]
    return min(named) if named else a + len(data)


def implcheck(exe, new, mapfile, sol=None):
    """<P>L9 - the C++ function behind a hook (the driver renames it <name>_<addr>_impl; found by what the hooks call,
    so an object linked without the renaming counts too) reached from another source's code: a CALL, JMP or Jcc to
    it, or its address as an immediate (PUSH, MOV - a callback): the game function's convention is the hook's, that
    reference passes the C++ one's - the class of a startup crash of an Unproven build. Needs capstone
    and the link's map (/MAP, rt vsproj's <driver>.props): without the map, or with one of another link (its time
    stamp not the exe's), an error. sol: the solution, whose names to use (the driver sets them before). Returns the
    errors' count."""
    if sol is not None:
        use_naming(sol=sol)
    try:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    except ImportError:
        print(f"{DRIVER}: warning {P}L0: capstone not importable: {P}L9 skipped")
        return 0
    if not Path(mapfile).exists():
        print(f"{exe}: error {P}L9: no link map {mapfile} - the link's /MAP ({DRIVER}.props: run rt vsproj again)")
        return 1
    pe = struct.unpack_from("<I", new, 0x3C)[0]
    stamp, said = struct.unpack_from("<I", new, pe + 8)[0], map_timestamp(mapfile)
    if said != stamp:
        print(f"{exe}: error {P}L9: the link map {mapfile} is of another link (its time stamp "
              f"{'none' if said is None else f'{said:08x}'}, the exe's {stamp:08x})")
        return 1
    N = _Image(new)
    xlo, xhi = N.sec(SECTION) if any(s[0] == SECTION for s in N.secs) else (0, 0)
    syms = sorted(s for s in read_map(mapfile) if xlo <= s[0] < xhi)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    starts = [s for s in syms if s[3]]
    ends = {a: min(starts[k + 1][0] if k + 1 < len(starts) else xhi, a + 0x100000) for k, (a, *_) in enumerate(starts)}
    by_addr = {a: (name, obj) for a, name, obj, f in starts}

    def targets(a):  # the direct calls and jumps of the function at a into the solution's section
        return [int(i.op_str, 16) for i in _sweep(md, N.read(a, ends[a] - a), a)
                if i.mnemonic in ("call", "jmp") and i.op_str.startswith("0x") and xlo <= int(i.op_str, 16) < xhi]

    # the C++ behind each hook: what the hook calls (through its glue's rt_impl, an LTCG round's), and what the driver
    # named _impl - found by the hooks, not by the names: an object linked without the renaming is checked too
    impls = {a: (name, _source_of(obj)) for a, name, obj, f in starts
             if re.search(r"_[0-9a-fA-F]{8}_impl(@\d+)?$|^\?\w+_[0-9a-fA-F]{8}_impl@", name)}
    for a, name, obj, f in starts:
        if not re.search(r"_hook@@", name):
            continue
        for t in targets(a):
            if t == a or t not in by_addr:
                continue
            inner = [t]
            if re.match(r"\?rt_impl@@", by_addr[t][0]):
                inner = [u for u in targets(t) if u in by_addr and u != t]
            for u in inner:
                impls.setdefault(u, (by_addr[u][0], _source_of(obj)))
    if not impls:
        print(f"{DRIVER}: {exe.name}: no C++ behind a hook ({P}L9: nothing to check)")
        return 0
    errs, warns = [], []
    tables = {s[0] for s in syms if not s[3] and s[1].startswith("$LN")}
    for a, name, obj, _ in starts:
        src = _source_of(obj)
        code = N.read(a, ends[a] - a)
        # a switch's table is no code: its bytes decode to a Jcc at random (0x004ef000: "jl" into the next function)
        code = code[:_code_end(md, code, a, tables) - a]
        for ins in _sweep(md, code, a):
            for x in re.findall(r"0x[0-9a-f]+", ins.op_str):
                t = int(x, 16)
                if t in impls and impls[t][1] != src and _source_of(by_addr[t][1]) != src:
                    msg = (f"0x{ins.address:08x} in {name} ({obj}): {ins.mnemonic} {ins.op_str} - {impls[t][0]}, the "
                           f"C++ behind a hook, not the game's function: refer to the function by its address")
                    # a CALL/JMP/Jcc to it is a reference; an immediate may be a number that only equals its address
                    # (MOV EBX,0x7270e0: the number 7,500,000) - the exe has no base relocations to
                    # tell them apart: a warning to look at, not an error
                    (errs if ins.mnemonic == "call" or ins.mnemonic.startswith("j") else warns).append(msg)
    for e in errs:
        print(f"{exe}: error {P}L9: {e}")
    for w in warns:
        print(f"{exe}: warning {P}L9: {w} (an immediate: a callback's address, or a number equal to it?)")
    if not errs:
        print(f"{DRIVER}: {exe.name}: the C++ of {len(impls)} hooks reached by their own sources alone ({P}L9)")
    return len(errs)


if __name__ == "__main__":  # a build other than the solution's: build_refcheck.py <orig> <exe> <gen/functions.tsv> [reviewed.tsv] [--callers]
    args = [x for x in sys.argv[1:] if x != "--callers"]
    table = {int(ln.split("\t")[0], 16): (ln.split("\t")[1],) for ln in
             Path(args[2]).read_text(encoding="utf-8").splitlines()[1:]}
    refcheck(Path("."), Path(args[1]), Path(args[0]).read_bytes(), Path(args[1]).read_bytes(), 0x400000, {}, table,
             args[3] if len(args) > 3 else None, "--callers" in sys.argv)
