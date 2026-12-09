"""extent_check.py - the stack buffers a solution's C++ hands to the game's functions against the bytes those functions
reach through them in the original's code (equiv_contract.Contracts.footprint). The class of crash it finds: a
replacement passed an int m[3] to a function of the program that writes 16 bytes there - the fourth word landed on
the caller's loop counter.

    extent_check.py <solution dir> [configuration] [--project NAME] [--listings DIR] [--compile] [--json FILE] [--all]

What is read: the compiler's listings (/FAs: the C++ with its locals' frame offsets and sizes) - build/<configuration>/
obj/*.asm of a build whose project asks for them (rt vsproj's), or with --compile made here from the build's own
command lines (its CL.command tlog, /FAs added) into a folder of their own. Each function's code is walked (a data
flow over its blocks: LEA of a local - the one the listing names, of locals sharing a slot -, copies through registers
and stack slots, pushes, the bytes each call removes by its convention, an aligned frame's ESP a base of its own; at a
join the locals a value may address, each checked); at each call of a game function - by its symbol (Name_<addr>, a
C++ name's own, the CRT's aliases), by its address in a register, through the program header's <Name>_call adapters or a source's
own naked thunk (followed into: call dword ptr [<target>]) - every argument holding the address of a local is
compared with what the callee reaches through that parameter: the footprint from the original's code, or the
project's equiv_buffers.csv (bytes as the product of parameters known at the call), the local's size the listing's.
A call of a game function that never returns ends its way.

Errors (exit 1): a callee that reaches past the end of the local passed to it. Listed apart, as not known (by callee
and reason; --all each): a callee whose footprint the original's code does not give and no equiv_buffers.csv row - a
pointer to a structure the prototype names and the database sizes settles it when the local is as large, and lists a
smaller one; a local's address passed to a function that is not the game's (an own helper, a call through a pointer
or an import); an address into a local at an offset this walk lost (a loop's pointer, two locals of one name). Not
seen: a local's address stored to memory other than the frame and passed on later."""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

REG32 = {"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"}
PART = {"ax": "eax", "al": "eax", "ah": "eax", "cx": "ecx", "cl": "ecx", "ch": "ecx", "dx": "edx", "dl": "edx",
        "dh": "edx", "bx": "ebx", "bl": "ebx", "bh": "ebx", "si": "esi", "di": "edi", "bp": "ebp", "sp": "esp"}
ADDR = re.compile(r"_([0-9a-fA-F]{8})(?:_impl)?(?:@\d+)?$")
TOP = "?"  # a value this walk lost: maybe a local's address
ALIGNED = -0x10000000  # an aligned frame's ESP after AND ESP,-k: a base of its own
PRIMITIVE = {"void", "char", "uchar", "byte", "short", "ushort", "int", "uint", "long", "ulong", "float", "double",
             "bool", "undefined", "undefined1", "undefined2", "undefined4", "undefined8", "unsigned char", "signed char",
             "unsigned short", "unsigned int", "unsigned long", "wchar_t", "size_t", "DWORD", "WORD", "BYTE", "BOOL",
             "longlong", "ulonglong", "__int64", "char *", "void *"}  # an array of them likely: no size by the type


# ---------------------------------------------------------------------------------------------------- the listing
class Func:
    def __init__(self, name, file):
        self.name, self.file = name, file
        self.vars = {}  # name -> (offset from EBP, size)
        self.dups = set()  # names two locals have (an inlined function's): a use of one is not known to be which
        self.ins = []  # (mnemonic, operands, source line)
        self.labels = {}  # label -> index of the next instruction
        self.tables = {}  # label of a jump table -> [labels]


def parse_listing(path):
    """({function name: Func}, {data symbol: its DD value}) of a cl /FAs listing"""
    funcs, data, pending, cur, src, table, dups = {}, {}, {}, None, "", None, set()
    for ln in Path(path).read_text(encoding="latin-1").splitlines():
        if cur is None:
            m = re.match(r"^(\S+)\s+DD\s+([0-9a-fA-F]+)H\b", ln)
            if m:
                data[m.group(1)] = int(m.group(2), 16)
                continue
            if re.match(r"^\w+\s+SEGMENT\b", ln):
                pending, dups = {}, set()
                continue
            m = re.match(r"^(\S+)\s*=\s*(-?\d+)\s*;\s*size = (\d+)", ln)
            if m:
                v = (int(m.group(2)), int(m.group(3)))
                if m.group(1) in pending and pending[m.group(1)] != v:  # two locals of one name (an inlined
                    dups.add(m.group(1))                                  # function's): which one a use names, open
                pending[m.group(1)] = v
                continue
            m = re.match(r"^(\S+)\s+PROC\b", ln)
            if m:
                cur = Func(m.group(1), path)
                cur.vars, cur.dups, dups = pending, dups, set()
                src, table = "", None
            continue
        if re.match(r"^\S+\s+ENDP\b", ln):
            funcs[cur.name] = cur
            cur, pending = None, {}
            continue
        m = re.match(r"^; (\d+)\s*:\s?(.*)$", ln)
        if m:
            src = f"{m.group(1)}: {m.group(2).strip()}"
            continue
        m = re.match(r"^(\$?[\w@$?]+):", ln)
        if m:
            cur.labels[m.group(1)] = len(cur.ins)
            table = m.group(1)
            cur.tables[table] = []
            continue
        m = re.match(r"^\s+DD\s+(\$[\w@$]+)", ln)
        if m and table is not None:
            cur.tables[table].append(m.group(1))
            continue
        m = re.match(r"^\t([a-z][a-z0-9]*)(?:\t([^;]*?))?\s*(?:;.*)?$", ln)
        if m:
            mn, ops = m.group(1), (m.group(2) or "").strip()
            if mn in ("rep", "repe", "repne", "lock") and ops:  # a prefix: the instruction after it
                parts = ops.split(None, 1)
                mn, ops = f"{mn} {parts[0]}", parts[1] if len(parts) > 1 else ""
            cur.ins.append((mn, ops, src))
            table = None
    return funcs, data


def split_ops(ops):
    out, depth, cur = [], 0, ""
    for ch in ops:
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
            continue
        depth += {"[": 1, "]": -1}.get(ch, 0)
        cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def number(t):
    t = t.strip()
    m = re.fullmatch(r"(-?)([0-9][0-9a-fA-F]*)H", t)
    if m:
        return int(m.group(2), 16) * (-1 if m.group(1) else 1)
    m = re.fullmatch(r"-?\d+", t)
    return int(t) if m else None


# -------------------------------------------------------------------------------------------------- the data flow
class State:
    __slots__ = ("r", "m", "esp", "ebp", "pend", "recent", "fresh")

    def __init__(self):
        self.r, self.m, self.esp, self.ebp = {}, {}, 0, None  # r: reg -> value; m: stack slot offset -> value
        self.pend = 0  # the bytes pushed and not removed yet: a callee that removes its arguments removes these
        self.recent = 0  # of them, the ones pushed since the last call: its arguments, when nothing else says
        self.fresh = frozenset()  # the registers written since the last call: maybe arguments of the next

    def copy(self):
        s = State()
        s.r, s.m, s.esp, s.ebp = dict(self.r), dict(self.m), self.esp, self.ebp
        s.pend, s.recent, s.fresh = self.pend, self.recent, self.fresh
        return s

    def key(self):
        return (tuple(sorted(self.r.items())), tuple(sorted(self.m.items())), self.esp, self.ebp, self.pend, self.recent,
                tuple(sorted(self.fresh)))


def stks(v):
    """the locals' addresses a value may be: a set of ("stk", offset, name); TOP: not known"""
    if v == TOP:
        return TOP
    if isinstance(v, tuple) and v[0] == "stk":
        return {v}
    if isinstance(v, tuple) and v[0] == "any":
        return set(v[1])
    return set()


def join_val(a, b):
    """the value two ways bring: equal - that one; else the addresses of locals either may be, as ("any", {..}) -
    one of them or no local's address (each is checked at a call); more than 8: TOP"""
    if a == b:
        return a
    sa, sb = stks(a), stks(b)
    if TOP in (sa, sb):
        return TOP
    s = sa | sb
    if not s:
        return None  # two numbers
    if len(s) > 8:
        return TOP
    return ("any", frozenset(s))


def join(a, b):
    s = State()
    for k in set(a.r) | set(b.r):
        v = join_val(a.r.get(k), b.r.get(k))
        if v is not None:
            s.r[k] = v
    for k in set(a.m) | set(b.m):
        v = join_val(a.m.get(k), b.m.get(k))
        if v is not None:
            s.m[k] = v
    s.esp = a.esp if a.esp == b.esp else None
    s.ebp = a.ebp if a.ebp == b.ebp else None
    s.pend, s.recent = min(a.pend, b.pend), min(a.recent, b.recent)
    s.fresh = a.fresh | b.fresh
    return s


def mem_addr(op, st, f):
    """the stack offset (from the function's entry ESP) a memory operand names, else None (or TOP: lost)"""
    m = re.search(r"(?:(\S+?))?\[([^\]]*)\]\s*$", op.replace("DWORD PTR ", "").replace("WORD PTR ", "")
                  .replace("BYTE PTR ", "").replace("QWORD PTR ", "").replace("TBYTE PTR ", ""))
    if not m:
        return None
    sym, inner = m.group(1), m.group(2)
    base, disp = None, 0
    if sym:
        if sym in f.dups:
            return TOP
        if sym in f.vars:
            disp += f.vars[sym][0]
        else:
            n = number(sym)
            if n is None:
                return None
            disp += n
    for t in re.findall(r"[+-]?[^+-]+", inner.replace(" ", "")):
        sign = -1 if t.startswith("-") else 1
        t = t.lstrip("+-")
        if t in REG32:
            if t == "esp":  # the frame's own slots: ESP, EBP known or lost
                v = ("stk", st.esp) if st.esp is not None else TOP
            elif t == "ebp":
                v = st.ebp if st.ebp is not None else TOP
            else:
                v = st.r.get(t)
            if base is not None or "*" in t:
                return None
            if isinstance(v, tuple) and v[0] == "stk":
                base = v[1]
            elif v == TOP or (isinstance(v, tuple) and v[0] == "any"):
                return TOP
            else:
                return None
        elif "*" in t:
            return None
        else:
            n = number(t)
            if n is None:
                return None
            disp += sign * n
    if base is None:
        return None
    return base + disp


def value_of(op, st, f):
    op = op.strip()
    if op in REG32:
        if op == "esp":
            return ("stk", st.esp) if st.esp is not None else None
        return st.ebp if op == "ebp" else st.r.get(op)
    n = number(op)
    if n is not None:
        return ("const", n)
    if "[" in op or "PTR" in op:
        a = mem_addr(op, st, f)
        if a == TOP:  # a frame slot this walk lost: what it holds, maybe a local's address; through another lost
            return TOP if re.search(r"\[[^\]]*\be[bs]p\b", op) else None  # pointer: a load from memory, none
        return st.m.get(a) if a is not None else None
    return None


def set_reg(st, r, v):
    r = PART.get(r, r)
    if r == "esp":
        st.esp = v[1] if isinstance(v, tuple) and v[0] == "stk" else None
    elif r == "ebp":
        st.ebp = v if isinstance(v, tuple) and v[0] == "stk" else None
    elif v is None:
        st.r.pop(r, None)
        st.fresh = st.fresh | {r}
    else:
        st.r[r] = v
        st.fresh = st.fresh | {r}


# ------------------------------------------------------------------------------------------------------- the check
class Checker:
    def __init__(self, prog, aliases):
        self.prog, self.aliases = prog, aliases
        self.fp, self.found, self.sites, self.noret = {}, {}, set(), {}

    @property
    def calls(self):
        return len(self.sites)

    def game_target(self, sym, data):
        """the game function a call operand names: an address-named symbol, the CRT's alias, a pointer of an
        address (DD), or None"""
        m = re.fullmatch(r"DWORD PTR (\S+)", sym)
        if m:
            v = data.get(m.group(1))
            return v if v and 0x400000 <= v < 0x10000000 else None
        if sym in self.aliases:
            return self.aliases[sym]
        if sym.startswith("?"):  # a C++ name: its own name's address (?Exit_00401230@C_x00402340@@SAXH@Z)
            sym = re.match(r"\?([^@]*)", sym).group(1)
        m = ADDR.search(sym)
        return int(m.group(1), 16) if m and not sym.startswith("_rt_") and "_rt" not in sym[-12:-8] else None

    def footprint(self, ea, loc, i, st, f):
        """(bytes, why) of what the game function at ea reaches through its argument at loc; bytes None: not known"""
        key = (ea, loc)
        if key not in self.fp:
            try:
                self.fp[key] = self.prog.contracts.footprint(ea, loc)
            except Exception:
                self.fp[key] = None
        if self.fp[key] is not None:
            return self.fp[key], "the original's code"
        rows = self.prog.protos.buffers.get(ea) or {}
        try:
            p = self.prog.protos.get(ea)
        except Exception:
            return None, "no footprint, no prototype"
        name = p.arg_names[i] if p.arg_names and i is not None and i < len(p.arg_names) else None
        spec = (name, rows[name]) if name in rows else None
        if spec:
            size = 1
            for t in spec[1]:
                n = number(t)
                if n is None and t in p.arg_names:
                    v = self.arg_value(p.args[p.arg_names.index(t)][0], st)
                    n = v[1] if isinstance(v, tuple) and v[0] == "const" else None
                if n is None:
                    return None, f"equiv_buffers.csv: {'*'.join(spec[1])} not a constant here"
                size *= n
            return size, "equiv_buffers.csv"
        tys = getattr(p, "arg_types", None) or []
        ty = tys[i] if i is not None and i < len(tys) else ""
        pointee = re.sub(r"\b(const|volatile|struct|class|union)\b", " ", ty.rstrip()[:-1]).strip() \
            if ty.rstrip().endswith("*") and ty.count("*") == 1 else ""
        if pointee and pointee not in PRIMITIVE:
            try:
                n = self.prog.protos.type_size(pointee)
            except Exception:
                n = None
            if n:
                return n, f"TYPE:{pointee}"  # its prototype's type: no proof - a smaller local is listed, not an error
        return None, "the original's code reaches it at a variable offset (no equiv_buffers.csv row)"

    @staticmethod
    def arg_value(loc, st):
        if isinstance(loc, tuple):
            return st.m.get(st.esp + loc[1] - 4) if st.esp is not None else TOP
        return st.r.get(loc.lower())

    def local_of(self, f, at, named=None):
        """(name, start, size) of the local or parameter of f holding the stack offset at - the one the LEA named
        when it does (locals that share a slot: another's at another time), else the smallest there"""
        ebp = f.ebp_at
        if ebp is None:  # no frame pointer: the listing's offsets are of EBP
            return None
        if named in f.vars:
            off, size = f.vars[named]
            if ebp + off <= at < ebp + off + size or at == ebp + off + size:
                return (named, ebp + off, size)
        best = None
        for name, (off, size) in f.vars.items():
            start = ebp + off
            if start <= at < start + size and (best is None or size < best[2] or
                                               (size == best[2] and name in f.named)):
                best = (name, start, size)
        return best

    def note(self, f, arg, kind, ea, via, where, why):
        """a finding at f's current call for one argument: the last walk of a block has the joined state, its say
        stands (an earlier one is replaced; a site found fine at last drops what an earlier walk noted)"""
        key = (str(f.file), f.name, f.cur, str(arg))
        if kind is None:
            self.found.pop(key, None)
        else:
            self.found[key] = (kind, (str(f.file), f.name, where, ea, via, why))

    @property
    def errors(self):
        return [r for k, r in self.found.values() if k == "error"]

    @property
    def unknown(self):
        return [r for k, r in self.found.values() if k == "unknown"]

    def check_call(self, f, ea, st, where, via):
        self.sites.add((str(f.file), f.name, f.cur))
        try:
            p = self.prog.protos.get(ea)
        except Exception as e:
            p = None
            why = str(e)
        locs = [(i, loc) for i, (loc, size) in enumerate(p.args)] if p is not None else []
        if p is None:  # any register or the first words: where an address of a local is, a parameter may be
            locs = [(None, r.upper()) for r in ("eax", "ecx", "edx", "ebx", "esi", "edi")] + \
                   [(None, ("stk", 4 + 4 * k)) for k in range(8)]
        for i, loc in locs:
            if isinstance(loc, str) and loc not in ("EAX", "ECX", "EDX", "EBX", "ESI", "EDI", "EBP"):
                continue
            v = self.arg_value(loc, st)
            say = lambda kind, why="": self.note(f, loc, kind, ea, via, where, why)  # noqa: E731
            if v == TOP:  # (the database types a pointer as a number often: whatever the prototype says)
                say("unknown", f"argument {i} ({loc}): maybe a local's address, at an offset this walk lost")
                continue
            cands = sorted(stks(v), key=str)
            if not cands:
                say(None)
                continue
            maybe = v[0] == "any"  # one of these on some way, or no local's address on another
            if p is None:
                say("unknown", f"a local's address in {loc}: no prototype of the callee ({why})")
                continue
            n, how = self.footprint(ea, loc, i, st, f)
            found = None
            for c in cands:
                var = self.local_of(f, c[1], c[2] if len(c) > 2 else None)
                if var is None:
                    found = found or ("unknown", f"argument {i} ({loc}): a stack address no local of the listing "
                                                 f"holds (offset {c[1]})")
                    continue
                if n is None:
                    found = found or ("unknown", f"argument {i} ({loc}): {var[0]} ({var[2]} bytes) - {how}")
                    continue
                k = c[1] - var[1]
                if how.startswith("TYPE:"):  # by the prototype's type alone - the database's, no proof: listed
                    found = found or ("unknown", f"argument {i} ({loc}): {var[0]}{f'+{k}' if k else ''} ({var[2]} "
                                                 f"bytes) {'smaller than' if k + n > var[2] else 'as large as'} the "
                                                 f"prototype's {how[5:]} ({n} bytes) - only by that type: the "
                                                 f"original's code reaches it at a variable offset")
                    continue
                if k + n > var[2]:
                    what = f"{var[0]}{f'+{k}' if k else ''} - {var[2]} bytes, the callee reaches {n} bytes through it " \
                           f"({how})"
                    found = ("unknown", f"argument {i} ({loc}): on some way {what}") if maybe else \
                        ("error", f"argument {i} ({loc}): {what}")
                    if not maybe:
                        break
            say(*found) if found else say(None)
        # a local's address in a register written for this call that the prototype does not take (one it misplaces:
        # the class of an Unproven build's startup crash) - not one holding an argument's value too (LEA EAX,x;
        # PUSH EAX). (Words pushed past the prototype's are not looked at: a call inside an argument list leaves the
        # outer call's there.)
        taken = {loc for loc, size in p.args} if p is not None else set(l for _, l in locs)
        passed = {self.arg_value(loc, st) for loc in taken} | \
            ({st.m.get(st.esp + k) for k in range(0, st.recent, 4)} if st.esp is not None else set())
        extra = [r.upper() for r in sorted(st.fresh) if r in ("eax", "ecx", "edx", "ebx", "esi", "edi")]
        for loc in extra:
            if loc in taken or self.arg_value(loc, st) in passed:
                continue
            v = self.arg_value(loc, st)
            cands = stks(v) if v != TOP else set()
            for c in sorted(cands, key=str):
                var = self.local_of(f, c[1], c[2] if len(c) > 2 else None)
                if var is not None:
                    self.note(f, ("extra", loc), "unknown", ea, via, where,
                              f"{var[0]} ({var[2]} bytes) in {loc}, which the callee's prototype does not take: "
                              f"an argument it does not say, or a register left over")
                    break
            else:
                self.note(f, ("extra", loc), None, ea, via, where, "")

    def walk(self, f, funcs, data):
        """the data flow over f's instructions; checks each call"""
        if self.thunk_call(f, data) is not None:  # an adapter: its call is checked in each caller's state
            return
        f.named = {m.group(1) for mn, ops, s in f.ins if mn == "lea" for m in [re.search(r"PTR (\S+?)\[", ops)] if m}
        f.ebp_at = None
        f.prologue = prologue(f)
        labels = set(f.labels.values())
        n = len(f.ins)
        states = {0: State()}
        work = [0]
        seen = {}
        steps = 0
        while work:
            i = work.pop()
            st = states[i].copy()
            while i < n:
                steps += 1
                if steps > 400000:
                    f.cur = -1
                    self.note(f, "walk", "unknown", 0, "", "", "the walk took too long: its calls not all seen")
                    return
                mn, ops, src = f.ins[i]
                f.cur = i
                succ = self.step(f, funcs, data, st, mn, ops, src)
                if i < f.prologue:  # the frame and the registers kept: no call's arguments
                    st.pend = st.recent = 0
                fall = succ != "end" and mn != "jmp"
                targets = [] if succ == "end" else list(succ)
                if fall:
                    targets.append(i + 1)
                if fall and len(targets) == 1 and (i + 1) not in labels:
                    i += 1
                    continue
                for t in targets:
                    if t >= n:
                        continue
                    old = states.get(t)
                    new = st if old is None else join(old, st)
                    if old is None or new.key() != old.key():
                        c = seen.get(t, 0) + 1
                        seen[t] = c
                        if c > 50:
                            new = widen(old, new)
                        states[t] = new.copy()
                        work.append(t)
                break

    def step(self, f, funcs, data, st, mn, ops, src):
        """one instruction on the state; returns the indexes of jump targets, or "end" """
        o = split_ops(ops)
        if mn == "ret":
            return "end"
        if mn.startswith("j"):
            t = o[0] if o else ""
            m = re.fullmatch(r"(?:SHORT\s+)?(\$?[\w@$?]+)", t)
            if m and m.group(1) in f.labels:
                return [f.labels[m.group(1)]]
            m = re.match(r"DWORD PTR (\$[\w@$]+)\[", t)
            if m and m.group(1) in f.tables:
                return [f.labels[x] for x in f.tables[m.group(1)] if x in f.labels]
            return "end" if mn == "jmp" else []
        if mn == "call":
            return "end" if self.on_call(f, funcs, data, st, o[0] if o else "", src) else []
        if mn == "push":
            v = value_of(o[0], st, f) if o else None
            st.pend += 4
            st.recent += 4
            if st.esp is not None:
                st.esp -= 4
                st.m[st.esp] = v
                if v is None:
                    st.m.pop(st.esp, None)
            return []
        if mn == "pop":
            if st.esp is not None:
                v = st.m.pop(st.esp, None)
                st.esp += 4
            else:
                v = None
            if o and PART.get(o[0], o[0]) in REG32:
                set_reg(st, o[0], v)
            return []
        if not o:
            return []
        dst = o[0]
        dreg = PART.get(dst, dst) if dst in REG32 or dst in PART else None
        full = dst in REG32
        if mn == "lea" and dreg:
            a = mem_addr(o[1], st, f)
            sym = re.search(r"PTR (\S+?)\[", o[1])  # the local the listing names: its own, of those sharing a slot
            name = sym.group(1) if sym and sym.group(1) in f.vars else None
            set_reg(st, dreg, TOP if a == TOP else ("stk", a, name) if a is not None else None)
            return []
        if mn == "mov":
            if dreg:
                if dreg == "ebp" and o[1] == "esp":
                    st.ebp = ("stk", st.esp) if st.esp is not None else None
                    if f.ebp_at is None and st.esp is not None:
                        f.ebp_at = st.esp
                    return []
                if dreg == "esp" and o[1] == "ebp":
                    st.esp = st.ebp[1] if st.ebp else None
                    return []
                set_reg(st, dreg, value_of(o[1], st, f) if full else None)
            else:
                a = mem_addr(dst, st, f)
                if a == TOP:
                    return []
                if a is not None and dst.startswith("DWORD PTR"):
                    v = value_of(o[1], st, f)
                    if v is None:
                        st.m.pop(a, None)
                    else:
                        st.m[a] = v
                elif a is not None:
                    for k in range(a - 3, a + 4):  # a part of a word: the word not known any more
                        st.m.pop(k, None)
            return []
        if mn in ("add", "sub") and dreg:
            v, k = st.r.get(dreg) if dreg not in ("esp", "ebp") else None, value_of(o[1], st, f)
            if dreg == "esp":
                if isinstance(k, tuple) and k[0] == "const":
                    st.pend = max(0, st.pend + (k[1] if mn == "sub" else -k[1]))
                    st.recent = max(0, st.recent + (k[1] if mn == "sub" else -k[1]))
                if st.esp is not None and isinstance(k, tuple) and k[0] == "const":
                    st.esp += k[1] if mn == "add" else -k[1]
                    for s in [s for s in st.m if s < st.esp]:  # popped: gone
                        del st.m[s]
                else:
                    st.esp = None
                return []
            if isinstance(k, tuple) and k[0] == "const" and isinstance(v, tuple):
                d = k[1] if mn == "add" else -k[1]
                if v[0] == "any":
                    set_reg(st, dreg, ("any", frozenset((c[0], c[1] + d) + tuple(c[2:]) for c in v[1])))
                else:
                    set_reg(st, dreg, (v[0], v[1] + d) + tuple(v[2:]))
            elif stks(v):
                set_reg(st, dreg, TOP)
            else:
                set_reg(st, dreg, None)
            return []
        if mn in ("xor", "sub") and dreg and len(o) == 2 and o[0] == o[1]:
            set_reg(st, dreg, ("const", 0))
            return []
        if mn == "and" and dreg == "esp":  # an aligned frame (AND ESP,-16): the slots from here on counted from a
            if st.esp is not None:          # base of their own, far from the entry's (EBX keeps the entry's for the
                st.esp = ALIGNED            # parameters; EBP, set from ESP after it, the locals)
            st.m = {k: v for k, v in st.m.items() if k > ALIGNED + 0x100000}
            return []
        if mn in ("cmp", "test", "fld", "fild", "fstp", "fistp", "fst", "fcomp", "nop", "npad", "cdq", "fld1",
                  "fldz", "fchs", "fabs", "fxch", "fadd", "fmul", "fsub", "fdiv", "faddp", "fmulp", "fsubp", "fdivp"):
            if mn in ("fstp", "fistp", "fst") and "[" in dst:  # a store into a slot
                a = mem_addr(dst, st, f)
                if isinstance(a, int):
                    for k in range(a - 3, a + 8):
                        st.m.pop(k, None)
            if mn == "cdq":
                st.r.pop("edx", None)
            return []
        if dreg:
            v = st.r.get(dreg)
            set_reg(st, dreg, TOP if stks(v) else None)  # (TOP too: stks gives it back, which is true)
        elif "[" in dst:
            a = mem_addr(dst, st, f)
            if isinstance(a, int):
                for k in range(a - 3, a + 4):
                    st.m.pop(k, None)
        if mn.startswith(("rep", "movs", "stos")):
            for r in ("ecx", "esi", "edi"):
                st.r.pop(r, None)
        return []

    def on_call(self, f, funcs, data, st, op, src):
        target = re.sub(r"\s.*$", "", op) if not op.startswith("DWORD PTR") else op
        where = src
        inner = funcs.get(target)
        ea = self.game_target(target, data) if inner is None else None  # one the listing defines is the source's
        if target in REG32 and isinstance(st.r.get(target), tuple) and st.r[target][0] == "const" and \
                0x400000 <= st.r[target][1] < 0x10000000:  # MOV r,<address>; CALL r: a game function by its address
            ea = st.r[target][1]
            target = f"0x{ea:08x}"
            self.aliases.setdefault(target, ea)  # (its own RET: its prototype's purge, below)
        if inner is not None:
            g = self.thunk_call(inner, data)
            if g is not None:  # a naked adapter of the source or the program header's: its call in the caller's state
                ea2, at = g
                s2 = st.copy()
                if s2.esp is not None:
                    s2.esp -= 4  # its return address
                s2.fresh, s2.recent = frozenset(), 0  # the registers it sets are the callee's arguments
                inner.ebp_at = None
                for mn, ops, src2 in inner.ins[:at]:
                    self.step(inner, funcs, data, s2, mn, ops, src2)
                self.check_call(f, ea2, s2, where, target)
            else:  # the source's own C++ (its calls are checked in its own walk) - a local's address it gets: listed
                self.passed_on(f, st, where, target, "a function of the source's own")
        elif ea is not None:
            self.check_call(f, ea, st, where, target)
        else:  # through a pointer, an import: no footprint here
            self.passed_on(f, st, where, target, "a call through a pointer or an import")
        for r in ("eax", "ecx", "edx"):
            st.r.pop(r, None)
        st.fresh = frozenset()
        # the arguments' bytes the callee removes, by its convention: pend is what was pushed and not yet removed -
        # a __cdecl callee leaves its own to an ADD ESP after it (MSVC may take two calls' together), a callee that
        # removes its own takes the last pushed (a call inside an argument list: the outer arguments pushed before it)
        m = re.match(r"[_@]\w+@(\d+)$", target)
        game =self.aliases.get(target, ea if inner is None else None)
        proto = None
        if game is not None:
            try:
                proto = self.prog.protos.get(game)
            except Exception:
                proto = None
        if target in self.aliases:  # the CRT's names (_alldiv: RET 16): the game's function's own RET
            purge = proto.purge if proto is not None else 0
        elif m:  # _f@N, @f@N: N bytes (a __fastcall's 8 in ECX EDX at most)
            purge = int(m.group(1)) - (min(8, int(m.group(1))) if target.startswith("@") else 0)
        elif target.startswith(("_", "?")):
            purge = mangled_bytes(target) if callee_pops(target) else 0
            if purge is None:
                purge = st.recent
        else:  # through a pointer: a __cdecl one's caller adds to ESP right after it, a method or COM one does not
            purge = 0 if self.adds_esp_after(f) else st.recent
        st.pend, st.recent = max(0, st.pend - purge), 0
        if st.esp is not None and purge:
            st.esp += purge
            for s in [s for s in st.m if s < st.esp]:
                del st.m[s]
        return target in ("__CxxThrowException@8", "_exit", "_abort") or (game is not None and self.noreturn(game))

    @staticmethod
    def adds_esp_after(f):
        """an ADD ESP,n after f's current call, before anything else touches the stack or leaves the block: the
        caller removes the arguments"""
        labels = set(f.labels.values())
        for k in range(f.cur + 1, min(len(f.ins), f.cur + 8)):
            mn, ops, s = f.ins[k]
            if k in labels or mn in ("call", "push", "pop", "ret") or mn.startswith("j"):
                return False
            if mn in ("add", "sub") and split_ops(ops)[:1] == ["esp"]:
                return mn == "add"
        return False

    def noreturn(self, ea):
        """the game function never returns: its prototype says so, or no RET is reached in its code"""
        if ea not in self.noret:
            try:
                p = self.prog.protos.get(ea)
                self.noret[ea] = bool(getattr(p, "noreturn", False)) or not self.prog.contracts.returns(ea)
            except Exception:
                try:
                    self.noret[ea] = not self.prog.contracts.returns(ea)
                except Exception:
                    self.noret[ea] = False
        return self.noret[ea]

    def passed_on(self, f, st, where, target, what):
        """a local's address in the arguments' places of a call this check does not follow: listed (not known)"""
        places = [("stk", k + 4) for k in range(0, max(st.recent, 24 if st.esp is not None else 0), 4)] + \
            [r.upper() for r in sorted(st.fresh) if r in ("ecx", "edx")]  # (__thiscall, __fastcall)
        for loc in places:
            v = self.arg_value(loc, st)
            cands = [c for c in sorted(stks(v), key=str)] if v != TOP else []
            var = next((x for c in cands for x in [self.local_of(f, c[1], c[2] if len(c) > 2 else None)] if x), None)
            if var is not None:
                self.note(f, loc, "unknown", 0, target, where, f"{var[0]} ({var[2]} bytes) passed to {what}: not "
                                                                f"followed")
            else:
                self.note(f, loc, None, 0, target, where, "")

    def thunk_call(self, g, data):
        """(game address, index of the call) of a naked adapter: a short function without labels whose one call
        names a game function (by a pointer of its address, or its symbol)"""
        if hasattr(g, "_thunk"):
            return g._thunk
        g._thunk = None
        if len(g.ins) <= 40 and not g.labels:
            calls = [(k, ops) for k, (mn, ops, s) in enumerate(g.ins) if mn == "call"]
            if len(calls) == 1:
                op = calls[0][1]
                target = re.sub(r"\s.*$", "", op) if not op.startswith("DWORD PTR") else op
                ea = self.game_target(target, data)
                if ea is not None:
                    g._thunk = (ea, calls[0][0])
        return g._thunk


def callee_pops(target):
    """whether a call's callee removes its arguments: _f@N __stdcall, @f@N __fastcall, a C++ name's convention letter
    (?f@@YG / YI, a member's E or G: __thiscall, __stdcall), a call through a pointer (a method, a COM interface);
    _f, ?f@@YA, a member's A: __cdecl - the caller removes them"""
    t = target.strip()
    if t.startswith("?"):
        k = t.find("@@")
        s = t[k + 2:] if k >= 0 else ""
        c = s[1:2] if s[:1] in "YZCDKLST" else s[2:3] if s[:1] in "ABEFIJMNQRUV" else "A"
        return c in ("E", "G", "I")
    if re.match(r"[_@]\w+@\d+$", t):
        return True
    if t.startswith("_") or t.startswith("@"):
        return False
    return True  # a register, DWORD PTR [reg+k]: an interface's method


_PRIM = {"C": 1, "D": 1, "E": 1, "F": 2, "G": 2, "H": 4, "I": 4, "J": 4, "K": 4, "M": 4, "N": 8, "O": 8}
_PRIM_ = {"J": 8, "K": 8, "N": 1, "W": 2, "D": 1, "E": 1, "F": 2, "G": 2, "H": 4, "I": 4, "S": 2, "U": 4}


def _skip_name(s, j):
    """past a qualified name (fragments name@ or a digit, ending with @); -1 for a template's"""
    while j < len(s):
        if s[j] == "@":
            return j + 1
        if s[j].isdigit():
            j += 1
        elif s[j] == "?":
            return -1
        else:
            k = s.find("@", j)
            if k < 0:
                return -1
            j = k + 1
    return -1


def _mtype(s, i, refs):
    """(the bytes a parameter of the MSVC-mangled type at s[i] takes on the stack, the index past it); None: not
    known (a class by value, a template)"""
    if i >= len(s):
        return None, -1
    c = s[i]
    if c.isdigit():
        n = int(c)
        return (refs[n] if n < len(refs) else None), i + 1
    if c in _PRIM:
        return max(4, _PRIM[c]), i + 1
    if c == "X":
        return 0, i + 1
    if c == "_":
        n = _PRIM_.get(s[i + 1:i + 2])
        return (max(4, n) if n else None), i + 2
    if c in "PQRSAB":
        j = i + 1
        if s[j:j + 1] == "E":  # __ptr64
            j += 1
        if s[j:j + 1] == "6":  # a function's pointer: its convention, return and parameters
            return 4, _msig(s, j + 2, [])[1]
        j += 1  # the pointee's const/volatile
        n, k = _mtype(s, j, refs)
        return 4, k
    if c in "UVT":
        j = _skip_name(s, i + 1)
        return None, j
    if c == "W":
        j = _skip_name(s, i + 2)
        return 4, j
    return None, -1


def _msig(s, i, refs, regs=0):
    """(the parameters' stack bytes, the index past the list) from a return type at s[i]; the first regs words
    in registers (__fastcall: ECX, EDX)"""
    if s[i:i + 1] == "?":  # a class returned by value: ?A + type
        i += 2
    if s[i:i + 1] == "@":  # a constructor's or destructor's: no return type
        n, i = 0, i + 1
    else:
        n, i = _mtype(s, i, refs)
    if i < 0:
        return None, -1
    if s[i:i + 1] == "X":
        return 0, i + 2
    total = 0
    while i < len(s) and s[i] not in "@Z":
        start = i
        n, i = _mtype(s, i, refs)
        if i < 0 or n is None:
            return None, -1
        if i - start > 1:
            refs.append(n)
        if regs and n == 4:
            regs -= 1
            continue
        total += n
    return total, i + (2 if s[i:i + 1] == "@" else 1)


def mangled_bytes(name):
    """the bytes of arguments a function of an MSVC-mangled name takes on the stack (a member's this not counted:
    in ECX by __thiscall) - None when the name does not say (a class by value, a template)"""
    k = name.find("@@")
    if not name.startswith("?") or k < 0:
        return None
    s = name[k + 2:]
    if not s:
        return None
    if s[0] in "YZ":  # a function: its convention
        i = 2
    elif s[0] in "CDKLST":  # a static member: its convention
        i = 2
    elif s[0] in "ABEFIJMNQRUV":  # a member: this's const/volatile, then its convention
        i = 3
    else:
        return None
    return _msig(s, i, [], 2 if s[i - 1] == "I" else 0)[0]  # (__fastcall: its first two words in ECX, EDX)


def prologue(f):
    """how many instructions f's prologue has: PUSH EBP; MOV EBP,ESP; SUB ESP,n / AND ESP,-k; the PUSHes of EBX ESI
    EDI (before anything writes them) - pushes that are no call's arguments"""
    end, written = 0, set()
    labels = set(f.labels.values())
    for k, (mn, ops, s) in enumerate(f.ins[:40]):
        if k in labels and k or mn == "call" or mn.startswith("j") or mn == "ret":
            break
        o = split_ops(ops)
        if mn == "push" and o and o[0] in ("ebp", "ebx", "esi", "edi") and o[0] not in written:
            end = k + 1  # a register the body has not written yet: kept, not an argument
        elif (mn in ("sub", "and") and o[:1] == ["esp"]) or (mn == "mov" and o == ["ebp", "esp"]):
            end = k + 1
        if o and mn not in ("push", "cmp", "test") and PART.get(o[0], o[0]) in REG32:
            written.add(PART.get(o[0], o[0]))
    return end


def widen(old, s):
    """a block walked many times: what still changes there (a pointer stepping through a loop) is TOP"""
    t = s.copy()
    for k, v in list(t.r.items()):
        if v != old.r.get(k) and stks(v):
            t.r[k] = TOP
    for k, v in list(t.m.items()):
        if v != old.m.get(k) and stks(v):
            t.m[k] = TOP
    if t.esp != old.esp:
        t.esp = None
    return t


# --------------------------------------------------------------------------------------------------- the listings
def compile_listings(sol, config, out):
    """cl /FAs of each source the build compiled, with the build's own command line (its CL.command tlog)"""
    from retools.platform import msvc
    import shutil
    obj = sol / "build" / config / "obj"
    tl = next(obj.glob("*.tlog/CL.command.1.tlog"), None)
    if tl is None:
        sys.exit(f"extent_check: no CL.command tlog in {obj}: build the configuration {config} once")
    lines = tl.read_bytes().decode("utf-16").splitlines()  # (the BOM: the codec takes it)
    jobs, gone = [], 0
    for k in range(0, len(lines) - 1):
        if lines[k].startswith("^") and not lines[k + 1].startswith("^"):
            src = lines[k][1:]
            if not Path(src).exists():  # a source the solution has no more (the tlog keeps it)
                gone += 1
                continue
            args = re.sub(r'/Fo"[^"]*"|/Fd"[^"]*"', "", lines[k + 1]).replace(src, "").strip()
            jobs.append((src, args))
    if gone:
        print(f"extent_check: {gone} source(s) of the tlog are not in the solution any more: left out")
    e = msvc.vcvars_env(msvc.vcvars_bat())
    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob("*.asm"):  # a listing of an earlier run is not this one's
        old.unlink()
    tmp = Path(tempfile.mkdtemp(prefix="extent_obj_"))

    def one(job):
        src, args = job
        stem = Path(src).stem
        r = subprocess.run(f'"{e["cl"]}" {args} /FAs "/Fa{out / (stem + ".asm")}" "/Fo{tmp / (stem + ".obj")}" '
                           f'"{src}"', capture_output=True, text=True, errors="replace", env=e["env"], shell=True)
        return src, r.returncode, r.stdout[-400:]
    bad = []
    try:
        with ThreadPoolExecutor(max_workers=max(2, (os.cpu_count() or 4) - 1)) as ex:
            for src, rc, msg in ex.map(one, jobs):
                if rc:
                    bad.append((src, msg))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    for src, msg in bad:
        print(f"extent_check: {src} did not compile: {msg}")
    return len(jobs) - len(bad)


def stale_listings(files):
    """the listings older than their object next to them (a build's obj folder: the object compiled again since,
    without /FAs) - not this code's"""
    out = []
    for p in files:
        o = p.with_suffix(".obj")
        if o.exists() and o.stat().st_mtime > p.stat().st_mtime + 2:
            out.append(p)
    return out


def crt_aliases(sol):
    """{symbol: game address} of the link's /ALTERNATENAME options (gen/<driver>.props): the CRT names the game has"""
    from retools.core.naming import Naming
    p = sol / "gen" / Naming.of_solution(sol, default=True).driver_props
    if not p.exists():
        return {}
    return {m.group(1): int(m.group(2), 16)
            for m in re.finditer(r"/ALTERNATENAME:(\S+?)=L([0-9a-fA-F]{8})", p.read_text(encoding="utf-8"))}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("solution")
    ap.add_argument("configuration", nargs="?", default="Unproven")
    ap.add_argument("--project", default=None, help="the project (default: rt use / RT_PROJECT)")
    ap.add_argument("--listings")
    ap.add_argument("--compile", action="store_true")
    ap.add_argument("--json")
    ap.add_argument("--all", action="store_true", help="every call not known, not the summary by callee")
    a = ap.parse_args(argv)
    sol = Path(a.solution)
    from retools.core.naming import Naming
    P = Naming.of_solution(sol, default=True).prefix
    lst = Path(a.listings) if a.listings else sol / "build" / a.configuration / "obj"
    if a.compile:
        lst = Path(a.listings) if a.listings else Path(tempfile.mkdtemp(prefix="extent_"))
        n = compile_listings(sol, a.configuration, lst)
        print(f"extent_check: {n} listing(s) in {lst}")
    files = sorted(lst.glob("*.asm"))
    stale = stale_listings(files)
    for p in stale:
        print(f"extent_check: {p.name} is older than its object: not read (build with {P}Listings=true, or --compile)")
    files = [p for p in files if p not in stale]
    if not files:
        sys.exit(f"extent_check: no listings in {lst} (a build with /p:{P}Listings=true, or --compile)")
    import rt
    import equiv_static
    a.project = a.project or rt.default_project()
    cfg = rt.load_project(a.project)
    b = rt.start_bridge(cfg, quiet=True)
    prog = equiv_static.Program(cfg["binary"], rt.project_dir(a.project), b)
    ck = Checker(prog, crt_aliases(sol))
    for p in files:
        funcs, data = parse_listing(p)
        for f in funcs.values():
            ck.walk(f, funcs, data)
    for file, fn, where, ea, via, why in ck.errors:
        print(f"{Path(file).stem}: error: {fn} at {where or '?'} -> 0x{ea:08x} ({via}): {why}")
    if a.all:
        for file, fn, where, ea, via, why in ck.unknown:
            print(f"{Path(file).stem}: not known: {fn} at {where or '?'} -> 0x{ea:08x} ({via}): {why}")
    else:  # by callee and reason: where a footprint or an equiv_buffers.csv row would settle the most
        groups = {}
        for file, fn, where, ea, via, why in ck.unknown:
            reason = re.sub(r"^argument \S+ \([^)]*\)\)?:?\s*", "", why)
            reason = re.sub(r"\S+ \(\d+ bytes\)( - )?", "", reason).strip(" -")
            key = (ea if ea else via, reason)
            groups.setdefault(key, set()).add(Path(file).stem)
        for (who, reason), where in sorted(groups.items(), key=lambda kv: -len(kv[1])):
            who = f"0x{who:08x}" if isinstance(who, int) else who
            print(f"not known: {who}: {reason} - {len(where)} source(s): {', '.join(sorted(where)[:4])}"
                  f"{' ...' if len(where) > 4 else ''}")
    print(f"extent_check: {len(files)} listing(s), {ck.calls} call(s) of the game's functions, {len(ck.errors)} "
          f"error(s), {len(ck.unknown)} not known" + ("" if a.all else " (--all lists each)"))
    if a.json:
        Path(a.json).write_text(json.dumps({"errors": ck.errors, "unknown": ck.unknown}, indent=1), encoding="utf-8")
    return 1 if ck.errors else 0


if __name__ == "__main__":
    sys.exit(main())
