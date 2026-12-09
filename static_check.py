"""Whole-function x86 footprint audit; differences are review items, never equivalence proofs.

Uses Ghidra's complete original listing and MSVC dumpbin for replacement code. No game is run.
CLI: python static_check.py -p <project> --exe rebuilt.exe --partial --out report.json
Exit 0: no differences/analysis gaps; 1: review required; 2: invalid input/tool failure.
"""
import argparse
from collections import defaultdict, deque
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


class AuditError(Exception):
    pass


def hx(n):
    return ("-" if n < 0 else "") + f"0x{abs(n):x}"


class Image:
    """PE32 file bytes at preferred VAs, without binding imports or executing code."""
    def __init__(self, path):
        self.path = Path(path)
        self.file = self.path.read_bytes()
        d = self.file
        from retools.formats import pe
        try:
            lay = pe.parse(d)
            if not lay.is_pe32:
                raise AuditError("expected a PE32 image")
            self.base, self.size = lay.image_base, lay.size_of_image
            self.sections = [(s.name("ascii"), self.base + s.rva, s.extent, s.chars, s.file_bytes(d))
                             for s in lay.sections]
        except (pe.PeError, UnicodeError) as e:
            raise AuditError(f"{path}: malformed PE: {e}") from e

    def contains(self, a):
        return any(s <= a < s+n for _, s, n, _, _ in self.sections)

    def executable(self, a):
        return any(s <= a < s+n and ch & 0x20000000 for _, s, n, ch, _ in self.sections)

    def read(self, a, n):
        for _, s, size, _, raw in self.sections:
            if s <= a and a+n <= s+size:
                return raw[a-s:a-s+n].ljust(n, b"\0")
        raise AuditError(f"unmapped image read {hx(a)}+{n}")

    def u32(self, a):
        return int.from_bytes(self.read(a, 4), "little")


@dataclass(frozen=True)
class Insn:
    at: int
    raw: bytes
    text: str

    @property
    def op(self):
        return self.text.split(None, 1)[0].lower()

    @property
    def args(self):
        p = self.text.split(None, 1)
        return [x.strip().lower() for x in p[1].split(",")] if len(p) > 1 else []

    @property
    def end(self):
        return self.at + len(self.raw)

    def direct(self):
        # Decode relative transfers from bytes: dumpbin's object-file addresses may be rebased.
        b = self.raw
        if len(b) == 5 and b[0] in (0xe8, 0xe9):
            return (self.end + int.from_bytes(b[1:], "little", signed=True)) & 0xffffffff
        if len(b) == 2 and (b[0] == 0xeb or 0x70 <= b[0] <= 0x7f or 0xe0 <= b[0] <= 0xe3):
            return (self.end + int.from_bytes(b[1:], "little", signed=True)) & 0xffffffff
        if len(b) == 6 and b[0] == 0x0f and 0x80 <= b[1] <= 0x8f:
            return (self.end + int.from_bytes(b[2:], "little", signed=True)) & 0xffffffff
        return None


def ghidra_listing(text):
    result = {}
    for ln in text.splitlines():
        m = re.match(r"\s*(0x[\da-fA-F]+)\s+([\da-fA-F]+)\s+(.+)", ln)
        if m:
            i = Insn(int(m[1], 16), bytes.fromhex(m[2]), m[3].split(";")[0].strip())
            result[i.at] = i
    if not result:
        raise AuditError("Ghidra returned no instructions")
    return result


def dumpbin_listing(text, base=0):
    result, last = {}, None
    for ln in text.splitlines():
        m = re.match(r"\s*([\dA-Fa-f]{8,16}):\s+((?:[\dA-Fa-f]{2} )+)\s*(\S.*)", ln)
        if m:
            last = base + int(m[1], 16)
            result[last] = Insn(last, bytes.fromhex(m[2]), m[3].strip())
        elif last is not None and re.fullmatch(r"\s+(?:[\dA-Fa-f]{2}\s*)+", ln):
            i = result[last]
            result[last] = Insn(last, i.raw + bytes.fromhex(ln), i.text)
    if not result:
        raise AuditError("dumpbin returned no instructions")
    return result


def find_dumpbin(rt):
    exe = os.environ.get("RT_DUMPBIN")
    if exe:
        return exe
    cmd = f'call "{rt.vcvars_bat()}" x86 >nul && where dumpbin.exe'
    r = subprocess.run(f'cmd /d /s /c "{cmd}"', capture_output=True, text=True)
    paths = [p.strip() for p in r.stdout.splitlines() if Path(p.strip()).is_file()]
    if r.returncode or not paths:
        raise AuditError("dumpbin not found: set RT_DUMPBIN or install MSVC x86 tools")
    return paths[0]


def disassemble(path, dumpbin):
    r = subprocess.run([str(dumpbin), "/nologo", "/disasm", str(path)], capture_output=True,
                       text=True, errors="replace", env={**os.environ, "VSLANG": "1033"})
    if r.returncode:
        raise AuditError(f"dumpbin failed: {r.stderr or r.stdout[-1000:]}")
    return dumpbin_listing(r.stdout)


class Decoder(dict):
    """Repair linear-disassembly alignment at exact CFG targets in mixed code/data sections."""
    def __init__(self, initial, image, dumpbin):
        super().__init__(initial)
        self.image, self.dumpbin = image, dumpbin

    def get(self, at, default=None):
        if at not in self:
            import rt_match
            data = None
            for size in (4096, 512, 64, 16, 1):
                try:
                    data = self.image.read(at, size)
                    break
                except AuditError:
                    pass
            if data is None:
                return default
            with tempfile.TemporaryDirectory(prefix="rt_decode_") as tmp:
                p = Path(tmp) / "code.obj"
                p.write_bytes(rt_match.tiny_obj(data))
                decoded = disassemble(p, self.dumpbin)
            self.update({at+k: Insn(at+k, i.raw, i.text) for k,i in decoded.items()})
        return super().get(at, default)


REG = re.compile(r"\b(?:e(?:ax|bx|cx|dx|sp|bp|si|di)|[abcd][lh]|[abcd]x|[sd]i|[sb]p)\b")


def number(s):
    s = s.strip().lower()
    try:
        sign = -1 if s.startswith("-") else 1
        s = s.lstrip("+-")
        return sign * (int(s[:-1], 16) if s.endswith("h") else int(s, 16) if s.startswith("0x") else int(s))
    except ValueError:
        return None


def memory(arg):
    """(registers, displacement, segment) from either Ghidra or dumpbin syntax."""
    m = re.search(r"\[([^\]]+)\]", arg)
    if not m:
        # dumpbin prints absolute operands as 'dword ptr ds:[...]' or 'ds:0060abcdh'.
        m = re.search(r"\b(?:ds|ss|fs|gs|cs|es):([\da-f]+h?)", arg)
        if not m:
            return None
        n = number(m[1])
        return ([], n, arg.split(":")[0].split()[-1]) if n is not None else None
    expr = re.sub(r"\s+", "", m[1])
    regs = REG.findall(expr)
    disp = 0
    # Coefficients of index registers are not field displacements.
    for term in re.findall(r"[+-]?[^+-]+", expr):
        if REG.search(term):
            continue
        n = number(term)
        if n is None:
            return None
        disp += n
    seg = re.search(r"\b(fs|gs|ss|ds|cs|es):", arg)
    return regs, disp, seg[1] if seg else None


def state_value(arg, state):
    if arg in state:
        return state[arg]
    n = number(arg)
    return ("const", n & 0xffffffff) if n is not None else None


def transfer(i, state):
    """Small, deliberately conservative constant/stack tracker. Unknown writes kill values."""
    out = dict(state)
    op, args = i.op, i.args
    if op == "push":
        if out.get("esp", (None,))[0] == "stack":
            out["esp"] = ("stack", out["esp"][1]-4)
        return out
    if op == "pop":
        out.pop(args[0], None)
        if out.get("esp", (None,))[0] == "stack":
            out["esp"] = ("stack", out["esp"][1]+4)
        return out
    if op == "leave":
        out.pop("esp", None)
        out.pop("ebp", None)
        return out
    if not args or op.startswith("j") or op.startswith("ret") or op in ("cmp", "test", "nop", "pushfd", "popfd"):
        return out
    if op.startswith("call"):
        # Compiled C++ and its adapters obey the x86 callee-save contract. Original LTCG
        # functions can have additional preserved registers; do not infer those here.
        return {r: v for r, v in out.items() if r in ("esp", "ebp", "ebx", "esi", "edi")}
    dst = args[0]
    value = None
    if op == "mov" and len(args) == 2:
        value = state_value(args[1], state)
        mem = memory(args[1])
        if mem and not mem[0] and mem[2] not in ("fs", "gs"):
            value = ("slot", mem[1] & 0xffffffff)
    elif op == "lea" and len(args) == 2:
        mem = memory(args[1])
        if mem and len(mem[0]) == 1 and "*" not in args[1]:
            src = state.get(mem[0][0])
            if src and src[0] in ("const", "stack"):
                value = (src[0], src[1]+mem[1])
        elif mem and not mem[0]:
            value = ("const", mem[1] & 0xffffffff)
    elif op in ("add", "sub") and len(args) == 2:
        src, n = state.get(dst), number(args[1])
        if src and src[0] in ("const", "stack") and n is not None:
            value = (src[0], src[1] + (n if op == "add" else -n))
    elif op == "xor" and len(args) == 2 and args[0] == args[1]:
        value = ("const", 0)
    # Implicit writes that must not leave stale call targets in registers.
    if op in ("mul", "imul", "div", "idiv", "cdq", "cwd"):
        out.pop("eax", None)
        out.pop("edx", None)
    if op.startswith(("lods", "movs", "stos", "scas", "cmps")):
        for reg in ("eax", "ecx", "esi", "edi"):
            out.pop(reg, None)
    if REG.fullmatch(dst):
        parent = {"al":"eax", "ah":"eax", "ax":"eax", "bl":"ebx", "bh":"ebx", "bx":"ebx",
                  "cl":"ecx", "ch":"ecx", "cx":"ecx", "dl":"edx", "dh":"edx", "dx":"edx",
                  "si":"esi", "di":"edi", "bp":"ebp", "sp":"esp"}.get(dst, dst)
        out.pop(parent, None)
        if value is not None and parent == dst:
            out[dst] = value
    if op == "xchg" and len(args) == 2:
        out.pop(args[1], None)
    return out


class Footprint:
    def __init__(self):
        self.sites = {k: defaultdict(set) for k in ("fields", "globals", "calls")}
        self.gaps = set()
        self.instructions = set()

    def add(self, kind, value, i):
        self.sites[kind][value].add(i.at)

    def json(self):
        return {k: {hx(v): [hx(a) for a in sorted(sites)] for v, sites in sorted(vs.items())}
                for k, vs in self.sites.items()} | {"gaps": sorted(self.gaps), "instructions": len(self.instructions)}


class Analyzer:
    def __init__(self, original, candidate, instructions, functions, own=None, max_insns=100000):
        self.original, self.image, self.insns = original, candidate, instructions
        self.functions = functions
        self.own = own or [(s, s+n) for _, s, n, _, _ in candidate.sections if not original.contains(s)]
        self.max_insns = max_insns

    def is_own(self, at):
        return any(s <= at < e for s, e in self.own)

    def target(self, i, state):
        direct = i.direct()
        if direct is not None:
            return direct, None
        args = i.args
        if not args:
            return None, None
        mem = memory(args[0])
        value = state_value(args[0], state)
        slot = None
        if mem and not mem[0] and mem[2] not in ("fs", "gs"):
            slot = mem[1] & 0xffffffff
        elif value and value[0] == "slot":
            slot = value[1]
        elif value and value[0] == "const":
            return value[1], None
        if slot is not None:
            try:
                return self.image.u32(slot), slot
            except AuditError:
                pass
        return None, slot

    def operands(self, i, state, fp, scaffold=None):
        if i.op == "nop":
            return
        if i.op == "lea" and len(i.args) == 2:
            m = memory(i.args[1])
            if m and m[0] == [i.args[0]] and m[1] == 0 and "*" not in i.args[1]:
                return  # alignment LEA r,[r] neither accesses memory nor changes the pointer
        for arg in i.args:
            mem = memory(arg)
            if "[" in arg and mem is None:
                fp.gaps.add(f"unparsed memory operand at {hx(i.at)}: {arg}")
            if mem:
                regs, disp, seg = mem
                if seg in ("fs", "gs"):
                    continue  # TEB/SEH accesses are not object fields or image globals.
                if "esp" in regs or any(state.get(r, (None,))[0] == "stack" for r in regs):
                    continue
                absolute = disp & 0xffffffff
                if not regs or self.image.contains(absolute):
                    if self.image.contains(absolute) and absolute != scaffold:
                        # Header C++ references have an initialized pointer slot in the new section.
                        pointed = self.pointer_global(absolute)
                        fp.add("globals", pointed if pointed is not None else absolute, i)
                else:
                    bases = [state.get(r) for r in regs]
                    known = [v[1] for v in bases if v and v[0] == "const" and self.original.contains(v[1])]
                    if len(known) == 1:
                        fp.add("globals", (known[0]+disp) & 0xffffffff, i)
                    else:
                        fp.add("fields", disp, i)
            elif not (i.op.startswith("j") or i.op.startswith("call")):
                n = number(arg)
                if n is not None and self.original.contains(n) and n not in self.functions:
                    fp.add("globals", n, i)

    def pointer_global(self, slot):
        if not self.is_own(slot):
            return None
        try:
            value = self.image.u32(slot)
            if self.original.contains(value) and value not in self.functions:
                return value
        except AuditError:
            pass
        return None

    def switch_targets(self, i, body, visited):
        """Recognize a bounded MSVC absolute jump table, never guess its end from data bytes."""
        if i.op != "jmp" or not i.args:
            return None
        mem = memory(i.args[0])
        if not mem or len(mem[0]) != 1 or not re.search(r"\*(?:0x)?4\b", i.args[0]):
            return None
        reg, table = mem[0][0], mem[1]
        prior = [self.insns[a] for a in sorted(visited) if i.at-48 <= a < i.at]
        for k in range(len(prior)-2, -1, -1):
            c = prior[k]
            if c.op != "cmp" or len(c.args) != 2 or not REG.fullmatch(c.args[0]):
                continue
            limit = number(c.args[1])
            if limit is None or not 0 <= limit < 4096:
                continue
            # MSVC may schedule flag-preserving MOVs between CMP and JA.
            j = k+1
            while j < len(prior) and prior[j].op in ("mov", "lea", "nop", "push", "pop"):
                j += 1
            if j >= len(prior):
                continue
            branch = prior[j]
            if branch.op not in ("ja", "jnbe"):
                continue
            before = prior[k:j+1]
            if any(x.end != y.at for x,y in zip(before,before[1:])):
                continue
            # The in-range fallthrough must run linearly into the dispatch without changing its index.
            chain = prior[j+1:]
            if (chain[0].at if chain else i.at) != branch.end:
                continue
            if any(x.end != y.at for x,y in zip(chain, chain[1:]+[i])):
                continue
            targets = []
            try:
                remaps = [x for x in chain if x.op == "movzx" and len(x.args) == 2 and x.args[0] == reg
                          and x.args[1].startswith("byte ptr") and memory(x.args[1]) is not None]
                indices = list(range(limit+1))
                remap = remaps[0] if len(remaps) == 1 else None
                if remap is not None:
                    m = memory(remap.args[1])
                    if m[0] != [c.args[0]] or "*" in remap.args[1] or not self.image.contains(m[1]):
                        continue
                    indices = sorted(set(self.image.read(m[1], limit+1)))
                elif c.args[0] != reg:
                    continue
                if any(x.op.startswith(("j", "call", "ret")) or
                       x.args and x.args[0] in (reg,c.args[0]) and x != remap for x in chain):
                    continue
                for n in indices:
                    target = self.image.u32(table+4*n)
                    if not (target in body if body is not None else self.is_own(target)):
                        return None
                    targets.append(target)
            except AuditError:
                return None
            return sorted(set(targets))
        return None

    def analyze(self, entry, original_body=None):
        """Walk every conditional edge; recursively include new helpers, stop at original callees.

        original_body is the full Ghidra instruction map; seed any disconnected body fragments too.
        A merge keeps only facts true on every observed incoming edge. No branch is pruned.
        """
        fp, states, queue = Footprint(), {}, deque()
        scaffolds = set()
        def schedule(at, st):
            if at not in states:
                states[at] = dict(st)
                queue.append(at)
            else:
                merged = {r:v for r,v in states[at].items() if st.get(r) == v}
                if merged != states[at]:
                    states[at] = merged
                    queue.append(at)
        schedule(entry, {"esp": ("stack", 0)})
        seeds = set(original_body or ())
        steps = 0
        while queue or seeds - fp.instructions:
            if not queue:
                schedule(min(seeds - fp.instructions), {})
            at = queue.popleft()
            state = states[at]
            i = self.insns.get(at)
            if i is None:
                fp.gaps.add(f"no decoded instruction at {hx(at)}")
                seeds.discard(at)
                continue
            steps += 1
            if steps > self.max_insns:
                fp.gaps.add("instruction/dataflow budget exhausted")
                break
            fp.instructions.add(at)
            op = i.op
            if "???" in i.text or op in ("db", "_emit"):
                fp.gaps.add(f"invalid instruction at {hx(at)}: {i.text}")
                continue
            flow = op.startswith("call") or op.startswith("j") or op.startswith("loop")
            target, slot = self.target(i, state) if flow else (None, None)
            scaffold = slot if slot is not None and self.is_own(slot) and target is not None else None
            if scaffold is not None:
                scaffolds.add(scaffold)
            self.operands(i, state, fp, scaffold)
            out = transfer(i, state)
            for reg, value in list(out.items()):
                if value[0] == "slot":
                    pointed = self.pointer_global(value[1])
                    if pointed is not None:
                        out[reg] = ("const", pointed)
            if op.startswith("ret") or op in ("int", "int3", "ud2", "hlt"):
                continue
            if flow:
                call = op.startswith("call")
                cases = self.switch_targets(i, original_body, fp.instructions) if target is None else None
                if cases is not None:
                    for case in cases:
                        schedule(case, out)
                    continue
                internal = target in original_body and not call if original_body is not None else target is not None and self.is_own(target)
                if internal:
                    schedule(target, {"esp": ("stack", 0)} if call else out)
                elif target is not None and target in self.functions:
                    fp.add("calls", target, i)
                elif target is not None and self.original.contains(target):
                    # IAT calls are identified by slot; imported addresses in an unbound file are name RVAs.
                    if slot is not None:
                        fp.add("calls", slot, i)
                    else:
                        fp.gaps.add(f"transfer to unknown original code {hx(target)} at {hx(at)}")
                elif slot is not None and self.original.contains(slot):
                    fp.add("calls", slot, i)
                else:
                    fp.gaps.add(f"unresolved {'call' if call else 'jump'} at {hx(at)}: {i.text}")
                if op == "jmp":
                    continue
            if original_body is not None and i.end not in original_body:
                fp.gaps.add(f"fallthrough leaves Ghidra body at {hx(i.end)}")
            else:
                schedule(i.end, out)
        for slot in scaffolds:
            fp.sites["globals"].pop(slot, None)
        return fp


def compare(entry, name, a, b):
    diff = {}
    for kind in a.sites:
        left, right = set(a.sites[kind]), set(b.sites[kind])
        diff[kind] = {"original_only": [hx(x) for x in sorted(left-right)],
                      "replacement_only": [hx(x) for x in sorted(right-left)]}
    changed = any(d["original_only"] or d["replacement_only"] for d in diff.values())
    gaps = bool(a.gaps or b.gaps)
    return {"addr": f"0x{entry:08x}", "name": name, "status": "incomplete" if gaps else "review" if changed else "clean",
            "differences": diff, "original": a.json(), "replacement": b.json()}


def review_fingerprint(result, binding):
    """Bind a reasoned review to exact source/header/binary/tool hashes and audit diagnostics."""
    blob = json.dumps({"audit": result, "binding": binding}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


# what an audit's differences record says (compare: per kind its original_only and replacement_only addresses) - an
# approval by review_key_v2 holds while this is the one now. Raised only when that meaning changes (how an address is
# normalised, a new kind of difference), not at every edit of this file; tests/static_check_test.py pins it
DIFF_FORMAT = 1


def review_key_v2(result, binding2):
    """the key a reasoned approval holds by (v2): what was judged - the function, its source and the original binary
    (binding2: addr, source_sha256, binary_sha256) - and the judgement's subject, the audit's status and its
    differences (canonical), under DIFF_FORMAT. Not the headers, the tools, the compiler or the whole footprints (the
    code's layout, inlines): the audit is made again on the code linked now by the static_check of now, so a change
    that shows changes the differences, and the same differences are the same judgement. None unless the status is
    review (an incomplete audit is never approved)"""
    if result.get("status") != "review":
        return None
    diff = {kind: {side: sorted(d.get(side) or []) for side in ("original_only", "replacement_only")}
            for kind, d in sorted((result.get("differences") or {}).items())}
    blob = json.dumps({"v": 2, "addr": binding2["addr"], "source_sha256": binding2["source_sha256"],
                       "binary_sha256": binding2["binary_sha256"], "status": result["status"], "differences": diff,
                       "diff_format": DIFF_FORMAT}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def acceptance(result, binding, reviews=(), binding2=None):
    """(accepted, fingerprint): clean, or review with a reasoned approval - by the fingerprint (v1: the audit whole and
    binding's hashes) or, with binding2, by review_key_v2 (its "key2")"""
    fingerprint = review_fingerprint(result, binding)
    if result["status"] == "clean":
        return True, fingerprint
    key2 = review_key_v2(result, binding2) if binding2 is not None else None
    approved = result["status"] == "review" and any(
        (r.get("fingerprint") == fingerprint or key2 is not None and r.get("key2") == key2) and
        r.get("decision") == "approve" and isinstance(r.get("reason"), str) and r["reason"].strip() for r in reviews)
    return approved, fingerprint


def audit_function(bridge, original, candidate, insns, functions, entry, own=None):
    body = ghidra_listing(bridge.call("dis", at=hx(entry))["text"])
    a = Analyzer(original, original, body, functions, own=[]).analyze(entry, original_body=body)
    # Resolve the entry patch without following another function's patched entry recursively.
    patch = candidate.read(entry, 6)
    if patch[:2] == b"\xff\x25":
        target = candidate.u32(int.from_bytes(patch[2:6], "little"))
    elif patch[:1] == b"\xe9":
        target = (entry + 5 + int.from_bytes(patch[1:5], "little", signed=True)) & 0xffffffff
    else:
        raise AuditError(f"{hx(entry)}: no supported replacement entry jump")
    analyzer = Analyzer(original, candidate, insns, functions, own=own)
    if not analyzer.is_own(target):
        raise AuditError(f"{hx(entry)}: entry target {hx(target)} is not in replacement code")
    b = analyzer.analyze(target)
    result = compare(entry, functions.get(entry, "?"), a, b)
    result["replacement_entry"] = hx(target)
    return result


def audit_source(bridge, original, functions, entry, code, own, dumpbin):
    """The exact freshly linked source image used by verify_equiv, including all helpers/adapters."""
    import rt_match
    class Overlay:
        sections = []
        def contains(self, at):
            return any(s <= at < s+len(d) for s,d in code.items()) or original.contains(at)
        def read(self, at, n):
            for s,d in code.items():
                if s <= at and at+n <= s+len(d):
                    return d[at-s:at-s+n]
            return original.read(at, n)
        def u32(self, at):
            return int.from_bytes(self.read(at, 4), "little")
    lo, hi = own
    data = bytearray(hi-lo)
    for at, raw in code.items():
        if lo <= at < hi:
            data[at-lo:at-lo+len(raw)] = raw
    with tempfile.TemporaryDirectory(prefix="rt_static_") as tmp:
        path = Path(tmp) / "candidate.obj"
        path.write_bytes(rt_match.tiny_obj(bytes(data)))
        insns = disassemble(path, dumpbin)
    insns = {lo+a: Insn(lo+a, i.raw, i.text) for a,i in insns.items()}
    overlay = Overlay()
    return audit_function(bridge, original, overlay, Decoder(insns, overlay, dumpbin), functions, entry, own=[own])


def report_markdown(report):
    counts = report["counts"]
    lines = ["# Static footprint audit", "", f"Functions: {len(report['functions'])}. " +
             ", ".join(f"{k}: {v}" for k,v in sorted(counts.items())), "",
             "A clean footprint is not proof of equivalence. Review differences; incomplete analyses never pass.", "",
             "| Function | Coverage | Status | Fields − / + | Globals − / + | Calls − / + | Gaps |",
             "|---|---|---|---|---|---|---|"]
    for r in report["functions"]:
        cells = []
        for k in ("fields", "globals", "calls"):
            d = r.get("differences", {}).get(k, {})
            cells.append(", ".join(d.get("original_only", [])) + " / " + ", ".join(d.get("replacement_only", [])))
        gaps = len(r.get("original", {}).get("gaps", [])) + len(r.get("replacement", {}).get("gaps", []))
        lines.append(f"| {r['addr']} {r.get('name', '?')} | {r.get('coverage', '')} | {r['status']} | " +
                     " | ".join(cells) + f" | {gaps} |")
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("addresses", nargs="*")
    ap.add_argument("-p", "--project")
    ap.add_argument("--exe", required=True)
    ap.add_argument("--partial", action="store_true", help="latest partial equivalences in project/match")
    ap.add_argument("--targets", help="one hex address per line; # comments allowed")
    ap.add_argument("--out", required=True, help="JSON report; also writes adjacent .md")
    ap.add_argument("--dumpbin", help="optional explicit dumpbin.exe path")
    a = ap.parse_args()
    import rt
    import rt_vs
    cfg = rt.load_project(rt.default_project(a.project))
    entries = {int(x, 16) for x in a.addresses}
    coverage = rt_vs.partial_equivalences(rt.project_dir(cfg["name"]) / "match")
    skipped = []
    if a.partial:
        sol = Path(cfg.get("solution") or Path(cfg["binary"]).parent.parent / (cfg["name"] + "_vs"))
        table = sol / "gen" / "functions.tsv"
        if table.exists():
            for ln in table.read_text(encoding="utf-8").splitlines()[1:]:
                parts = ln.split("\t")
                if len(parts) >= 3 and int(parts[0], 16) in coverage and parts[2] == "0":
                    ea = int(parts[0], 16)
                    coverage.pop(ea)
                    skipped.append({"addr": hx(ea), "reason": parts[3] if len(parts) > 3 else "unpatchable entry"})
        entries.update(coverage)
    if a.targets:
        entries.update(int(s.split()[0], 16) for ln in Path(a.targets).read_text(encoding="utf-8-sig").splitlines()
                       if (s := ln.split("#")[0].strip()))
    if not entries:
        raise AuditError("select addresses, --targets, or --partial")
    original, candidate = Image(cfg["binary"]), Image(a.exe)
    if original.base != candidate.base:
        raise AuditError("original and replacement image bases differ")
    dumpbin = a.dumpbin or find_dumpbin(rt)
    print("Disassembling replacement image...", flush=True)
    insns = Decoder(disassemble(a.exe, dumpbin), candidate, dumpbin)
    bridge = rt.start_bridge(cfg, quiet=True)
    try:
        functions = {int(r[0], 16): r[3] for r in bridge.call("funclist")}
        rows = []
        for index, entry in enumerate(sorted(entries), 1):
            try:
                row = audit_function(bridge, original, candidate, insns, functions, entry)
            except (AuditError, rt.RtError) as e:
                row = {"addr": f"0x{entry:08x}", "name": functions.get(entry), "status": "error", "error": str(e)}
            row["coverage"] = coverage.get(entry)
            rows.append(row)
            print(f"[{index}/{len(entries)}] {row['addr']} {row['name']}: {row['status']}", flush=True)
    finally:
        bridge.close()
    def order(r):
        d = r.get("differences", {})
        return (not any(d.get(k, {}).get(side) for k in ("fields", "globals")
                        for side in ("original_only", "replacement_only")), r["addr"])
    rows.sort(key=order)
    counts = {k: sum(r["status"] == k for r in rows) for k in ("clean", "review", "incomplete", "error")}
    report = {"schema": 1, "tool_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              "original": str(original.path), "original_sha256": hashlib.sha256(original.file).hexdigest(),
              "replacement": str(candidate.path), "replacement_sha256": hashlib.sha256(candidate.file).hexdigest(),
              "limits": ["Footprints are heuristics, not equivalence proofs; no object identity or access ordering is compared.",
                         "Register-indirect resolution uses the x86 C++/adapter callee-save contract (EBX/ESI/EDI/EBP).",
                         "New-section pointer slots are normalized using their initialized PE values at the preferred base.",
                         "Unsupported indirect transfers and unbounded switch tables require further analysis."],
              "skipped_unpatchable": skipped, "counts": counts, "functions": rows}
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    out.with_suffix(".md").write_text(report_markdown(report), encoding="utf-8")
    print(json.dumps(counts))
    return 2 if counts["error"] else 1 if counts["review"] or counts["incomplete"] else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (AuditError, OSError, ValueError) as e:
        print(f"static_check: {e}")
        raise SystemExit(2)
