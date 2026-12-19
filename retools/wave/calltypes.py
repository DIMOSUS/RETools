"""Prototypes for the program's indirect calls, from the solution's own types (callsigs): an indirect call without one
puts its function out of the checker's scope. The object a call goes through is followed (rt icalls' origin: a chain
of loads from this or a global) through the classes of the headers (Model), to a COM interface of the SDK
(retools.wave.directx) or to a class whose method table a header declares as a struct of function pointers (vtables).

What the headers must say: a field with its offset comment (`Texture *texture; // +0x14`), a global's binding
(`Type *name_<address>;`), a table (`struct ThingVtable { void (__thiscall *run)(Thing *self); ... };`) and the class's
first member pointing to it (`const ThingVtable *vtable;`)."""
import json
import re
from collections import Counter
from pathlib import Path

from retools.wave import directx, sources
from retools.wave.config import WaveError, rows
from retools.wave.image import Image, disassembler

OPEN = re.compile(r"^\s*(?:struct|class)\s+(?:alignas\(\d+\)\s+)?(\w+)\s*(?::\s*(?:public\s+)?([\w:]+))?[^;]*$")
FIELD = re.compile(r"^\s*(?:const\s+)?([\w:]+)\s*(\*?)\s*(?:const\s+)?\w+\s*(?:\[\s*(\w+)\s*\])?\s*;\s*//\s*\+0x([0-9a-fA-F]+)")
GLOBAL = re.compile(r"\b([\w:]+)\s*\*\s*(?:const\s+)?\w+_([0-9a-f]{8})\s*;")
TOKEN = re.compile(r"->\[\+0x([0-9a-f]+)\]")
START = re.compile(r"^(this|param_1|ECX at function entry|ECX \(incoming values not proved\)|"
                   r"(?:DAT|PTR)_\w*?([0-9a-f]{8}) \(0x[0-9a-f]+\))")


class Model:
    """the classes of the headers as types: their fields by offset, first base and the globals bound to a pointer,
    and the class each replaced function is a method of"""

    def __init__(self, includes, srcs, naming):
        self.fields, self.base, self.globals, self.cls = {}, {}, {}, {}
        seen = set()
        for d in includes:
            for h in sources.headers_under(d, naming):
                rel = h.relative_to(d).as_posix()
                if rel not in seen:  # a wave's copy of a header hides the solution's
                    seen.add(rel)
                    self._header(sources.read(h))
        for ea, q in sources.replaced_names(naming, *srcs).items():
            parts = re.sub(r"<.*>", "", q).removeprefix(naming.namespace + "::").split("::")
            if len(parts) >= 2:
                self.cls[ea] = parts[-2]

    def _header(self, text):
        stack, depth = [], 0
        for ln in text.splitlines():
            m = OPEN.match(ln)
            if m and "(" not in ln:
                stack.append((m.group(1), depth))
                if m.group(2):
                    self.base.setdefault(m.group(1), m.group(2).split("::")[-1])
            depth += ln.count("{") - ln.count("}")
            while stack and depth <= stack[-1][1] and "}" in ln:
                stack.pop()
            f = FIELD.match(ln)
            if f and stack and depth == stack[-1][1] + 1:
                typ, ptr, n, off = f.groups()
                fields = self.fields.setdefault(stack[-1][0], {})
                count = int(n) if ptr and n and n.isdigit() else 1
                for i in range(min(count, 64)):
                    fields.setdefault(int(off, 16) + 4 * i, (typ.split("::")[-1], bool(ptr)))
            for g in GLOBAL.finditer(ln):
                self.globals.setdefault(int(g.group(2), 16), g.group(1).split("::")[-1])

    def field(self, cls, off, depth=0):
        """(type, is a pointer) of the word at an offset of a class: its own field, an embedded struct's, its base's"""
        if depth > 8 or cls is None:
            return None
        fs = self.fields.get(cls, {})
        if off in fs:
            return fs[off]
        for o, (t, ptr) in sorted(fs.items(), reverse=True):  # an embedded struct around off
            if not ptr and o < off and t in self.fields:
                r = self.field(t, off - o, depth + 1)
                if r is not None:
                    return r
                break
        return self.field(self.base.get(cls), off, depth + 1)

    def resolve(self, origin, entry, db_class=None):
        """the type the load chain of an object's origin ends at (a pointer to it), None when a link is unknown:
        "this->[+0x58]->[+0x14]", "DAT_00512345 (0x00512345)->[+0x88]" """
        m = START.match(origin or "")
        if m is None:
            return None
        cur = self.globals.get(int(m.group(2), 16)) if m.group(2) else self.cls.get(entry) or db_class
        rest = origin[m.end():]
        offs = TOKEN.findall(rest)
        if "".join(f"->[+0x{o}]" for o in offs) != rest:
            return None
        for o in offs:
            f = self.field(cur, int(o, 16))
            if f is None or not f[1]:
                return None
            cur = f[0]
        return cur


# ---------------------------------------------------------------- method tables the headers declare
VTABLE = re.compile(r"^\s*struct\s+(\w+Vtable)\b[^;]*$")
VTFIELD = re.compile(r"^\s*(?:const\s+)?(\w+Vtable)\s*\*\s*vtable\s*;")
CLASS = re.compile(r"^\s*(?:struct|class)\s+(\w+)\b[^;]*$")
SLOT = re.compile(r"^(?P<ret>[\w\s\*]+?)\s*\(\s*(?P<conv>__\w+)\s*\*\s*(?P<name>\w+)\s*\)\s*\((?P<params>.*)\)\s*;$")
FILLER = re.compile(r"^(?:const\s+)?(\w+)\s*(\*?)\s*\w+\s*(?:\[\s*(0x[0-9a-fA-F]+|\d+)\s*\])?\s*;$")
SCALAR = {
    "bool": ("bool", 1), "char": ("char", 1), "int8_t": ("char", 1), "uint8_t": ("uchar", 1),
    "int16_t": ("short", 1), "uint16_t": ("ushort", 1), "short": ("short", 1),
    "int": ("int", 1), "int32_t": ("int", 1), "uint32_t": ("uint", 1), "unsigned": ("uint", 1), "long": ("int", 1),
    "float": ("float", 1), "double": ("double", 2), "void": ("void", 0),
}


def db_type(t):
    """(the database's spelling, stack words) of a C++ type; None for one passed by value that is no scalar"""
    t = re.sub(r"\b(const|volatile|struct|class|enum)\b", " ", t).strip()
    if "*" in t or "&" in t:
        return "void *", 1
    t = re.sub(r"\s+", " ", t)
    return SCALAR.get(t) or (("uint", 1) if t.startswith("unsigned ") else None)


def slot(decl):
    """{"name", "prototype", "words", "convention"} of a table's function pointer, None when a parameter is a
    structure by value; words: the stack words of its arguments (this of __thiscall is in ECX)"""
    m = SLOT.match(re.sub(r"\s+", " ", decl.strip()))
    ret = db_type(m["ret"]) if m else None
    if ret is None:
        return None
    params, conv = [p.strip() for p in m["params"].split(",") if p.strip()], m["conv"]
    if conv == "__thiscall":
        if not params:
            return None
        params = params[1:]
    out, words = [], 0
    for k, p in enumerate(params, 1):
        p = re.sub(r"\s*\b\w+\s*$", "", p) if re.search(r"[\w*&]\s+\w+$|[*&]\w+$", p) else p  # the name
        t = db_type(p)
        if t is None or t[1] == 0:
            return None
        out.append(f"{t[0]} a{k}")
        words += t[1]
    this = ["void * this"] if conv == "__thiscall" else []
    return {"name": m["name"], "prototype": f"{ret[0]} {conv} callsite({', '.join(this + out)})", "words": words,
            "convention": conv}


def _statements(lines):
    """a struct body's member declarations, joined across lines, comments dropped"""
    buf = ""
    for ln in lines:
        buf += " " + ln.split("//", 1)[0].strip().lstrip("{").strip()
        if buf.rstrip().endswith(";"):
            yield buf.strip()
            buf = ""


def _bodies(dirs, naming):
    """({table: its member declarations}, {class: the table its first member points to})"""
    bodies, owners, seen = {}, {}, set()
    for d in dirs:
        for h in sources.headers_under(d, naming):
            rel = h.relative_to(d)
            if rel in seen:
                continue
            seen.add(rel)
            lines = sources.read(h).splitlines()
            for k, ln in enumerate(lines):
                m = VTABLE.match(ln)
                if m and m.group(1) not in bodies:
                    depth, j = 0, k
                    while j < len(lines):
                        depth += lines[j].count("{") - lines[j].count("}")
                        if depth <= 0 and "}" in lines[j]:
                            break
                        j += 1
                    bodies[m.group(1)] = list(_statements(lines[k + 1:j]))
                vm = VTFIELD.match(ln)
                cm = next((c for j in range(k - 1, max(k - 12, -1), -1) if (c := CLASS.match(lines[j]))), None) if vm else None
                if cm:
                    owners.setdefault(cm.group(1), vm.group(1))
    return bodies, owners


def _layout(name, bodies, memo):
    """(size, {"+0x..": slot}) of a table (fillers and embedded base tables by their size); None when a member's size
    is not known"""
    if name in memo:
        return memo[name]
    memo[name] = None  # (a cycle: not known)
    off, slots = 0, {}
    for st in bodies.get(name, ()):
        if "(" in st:
            s = slot(st)
            if s is not None:
                slots[f"+0x{off:x}"] = s
            off += 4
            continue
        m = FILLER.match(st)
        if m is None:
            return None
        typ, n = m.group(1), int(m.group(3), 0) if m.group(3) else 1
        if m.group(2):
            off += 4 * n
        elif typ in ("uint8_t", "int8_t", "char"):
            off += n
        else:
            sub = _layout(typ, bodies, memo) if typ in bodies else None
            if sub is None:
                return None
            slots |= {f"+0x{off + int(k[1:], 16):x}": v for k, v in sub[1].items()}
            off += sub[0] * n
    memo[name] = (off, slots)
    return memo[name]


def vtables(dirs, naming, skip=()):
    """{class: {"+0x<slot offset>": slot}} of the method tables the headers declare (skip: the SDK's interfaces)"""
    bodies, owners = _bodies(dirs, naming)
    memo, out = {}, {}
    for cls, vt in owners.items():
        lay = _layout(vt, bodies, memo) if cls not in skip else None
        if lay and lay[1]:
            out[cls] = lay[1]
    return out


def ecx_is_object(img, entry, size, at):
    """whether ECX at the call at `at` holds the object whose table it reads. Within the straight-line code before
    the call (no jump target, call or jump in it) the call's base register was loaded from [R], and ECX is R unwritten
    since (MOV EAX,[ECX]), or a copy of R made before the load (MOV ECX,ESI; MOV EAX,[ESI]) or after it (MOV
    EAX,[ESI]; MOV ECX,ESI), R unwritten in between. A __thiscall method takes its object in ECX, not on the stack:
    without this a prototype could name another object"""
    import capstone
    from capstone import x86
    ecx = x86.X86_REG_ECX

    def mov_reg(ins):
        ops = ins.operands
        return ops[1].reg if ins.mnemonic == "mov" and len(ops) == 2 and ops[0].type == x86.X86_OP_REG \
            and ops[1].type == x86.X86_OP_REG else None

    def load_base(ins, reg):  # R of MOV reg, dword ptr [R]
        ops = ins.operands
        if ins.mnemonic == "mov" and len(ops) == 2 and ops[0].type == x86.X86_OP_REG and ops[0].reg == reg \
                and ops[1].type == x86.X86_OP_MEM and ops[1].mem.disp == 0 and ops[1].mem.index == 0 \
                and ops[1].mem.base not in (0, x86.X86_REG_ESP, x86.X86_REG_EBP) and ops[1].size == 4:
            return ops[1].mem.base
        return None

    insns = list(disassembler(True).disasm(img.read(entry, size), entry))
    idx = next((i for i, ins in enumerate(insns) if ins.address == at), None)
    op = insns[idx].operands[0] if idx is not None and insns[idx].operands else None
    if op is None or op.type != x86.X86_OP_MEM or op.mem.base == 0 or op.mem.index != 0:
        return False
    targets = {ins.operands[0].imm for ins in insns
               if ins.group(capstone.CS_GRP_JUMP) and ins.operands and ins.operands[0].type == x86.X86_OP_IMM}
    if at in targets:
        return False
    vreg, obj, copy_after = op.mem.base, None, None  # copy_after: ECX's source, a copy made after the load
    for ins in reversed(insns[:idx]):
        if ins.mnemonic in ("call", "ret") or ins.group(capstone.CS_GRP_JUMP):
            return False
        written = set(ins.regs_access()[1])
        if obj is None:  # between the load and the call
            base = load_base(ins, vreg)
            if base is not None:
                obj = base
                if copy_after is not None:
                    return copy_after == obj
                if obj == ecx:
                    return True
            elif vreg in written:
                return False
            elif ecx in written:
                src = mov_reg(ins)
                if src is None or copy_after is not None:
                    return False
                copy_after = src
            elif copy_after is not None and copy_after in written:
                return False
        else:  # before the load: the copy of the object into ECX
            if ecx in written:
                return mov_reg(ins) == obj
            if obj in written:
                return False
        if ins.address in targets:
            return False
    return False


# ---------------------------------------------------------------- the call sites
THIS = re.compile(r"^(?:this|param_1|ECX at function entry|ECX \(incoming values not proved\))->\[\+0x([0-9a-f]+)\]$")


def _tsv(path, cols):
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    return [ln.split("\t")[:cols] for ln in lines if ln.strip() and not ln.startswith("#")]


def all_icalls(b):
    """every indirect call of the program (rt icalls --all), page by page"""
    out, start = [], None
    while True:
        page = b.call("icalls", start=start, limit=200)
        out += page["items"]
        if not page["truncated"]:
            return out
        start = page["next"]


def callsigs(cfg, wave=None, apply=False, icalls=None, sites=(), verbose=False):
    """set the prototypes of the indirect calls whose object's class is known; a site with an override is left as it
    is. The class comes from, in this order: an explicit list (--sites, evidence/com_sites.tsv: address, interface; a
    wave's reports' "com_sites"), the database's type, the headers' types, evidence/com_holders.tsv (class, offset,
    interface). An SDK method is set when the object is the word pushed last and enough words are pushed; a class's own
    only when every stack path pushes exactly its words and, for __thiscall, ECX holds the object - a wrong prototype
    would hide a difference of arguments. icalls: a saved `rt icalls --all` (else it is asked: minutes)"""
    b = cfg.bridge()
    items = json.loads(Path(icalls).read_text(encoding="utf-8"))["items"] if icalls else all_icalls(b)
    com = directx.table(cfg)
    if not com:
        print("no gen/com_interfaces.json: calls of COM objects stay without prototypes (rt wave com interfaces)")
    wrap = directx.wrappers(com, cfg.com.get("wrappers"))
    w = cfg.have_wave(wave) if wave else None
    inc, src = ([w / "include"] if w else []) + [cfg.include], ([w / "src"] if w else []) + [cfg.src]
    model, own = Model(inc, src, cfg.naming), vtables(inc, cfg.naming, wrap)
    holders = {(c, int(off, 16)): i for c, off, i in _tsv(cfg.evidence / "com_holders.tsv", 3)}
    explicit = {int(at, 16): i for f in [cfg.evidence / "com_sites.tsv", *map(Path, sites)] for at, i in _tsv(f, 2)}
    for rep in sorted(w.glob("report_*.jsonl")) if w else []:
        explicit |= {int(at, 16): i for r in rows(rep) for at, i in r.get("com_sites") or []}
    img = sizes = None
    todo, why, by = [], Counter(), Counter()
    for it in items:
        at, entry, o = int(it["address"], 16), int(it["entry"], 16), it.get("object") or {}
        fn, origin = it.get("function") or "", str(o.get("object_origin") or "")
        cls = fn.rsplit("::", 1)[0] if "::" in fn else None
        typ, m = model.resolve(origin, entry, cls), THIS.match(origin)
        if at in explicit:
            iface, how = explicit[at], "site list"
        elif (o.get("object_type") or "").removesuffix(" *") in com:
            iface, how = o["object_type"].removesuffix(" *"), "type"
        elif typ in wrap:
            iface, how = wrap[typ], f"types: {origin}"
        elif cls and m and (cls, int(m.group(1), 16)) in holders:
            iface, how = holders[(cls, int(m.group(1), 16))], f"{cls}+0x{m.group(1)}"
        else:
            seen = set()
            while typ is not None and typ not in own and typ not in seen:  # the class or a base of it
                seen.add(typ)
                typ = model.base.get(typ)
            if typ is None or typ not in own:
                continue
            iface, how = typ, f"own types: {origin}"
        if it.get("override_count"):
            why["has an override already"] += 1
            continue
        off = o.get("vtable_offset")
        if off is None:
            mi = re.search(r"\[E[A-Z]{2}(?: \+ 0x([0-9a-f]+))?\]$", it.get("instruction") or "")
            off = int(mi.group(1) or "0", 16) if mi else None
        s = (own.get(iface) or com.get(iface) or {}).get(f"+0x{off:x}") if off is not None else None
        if s is None:
            why[f"no slot +0x{off or 0:x} in {iface}"] += 1
            continue
        paths = it.get("stack_paths") or {}
        verify = False
        if iface in own:
            counts = set(paths.get("word_counts") or [])
            if paths.get("complete") and counts != {s["words"]} or counts - {s["words"]}:
                why["own method: the words pushed are not exactly its arguments on every path"] += 1
                continue
            # (arguments stored below ESP, not pushed, leave the count unknown: set, if the decompiler agrees)
            verify = not paths.get("complete") or counts != {s["words"]}
            if s["convention"] == "__thiscall":
                if img is None:
                    img, sizes = Image(cfg.binary), {int(e[0], 16): int(e[1]) for e in b.call("funclist")}
                if not ecx_is_object(img, entry, sizes.get(entry, 0), at):
                    why["own method: ECX not shown to hold the object"] += 1
                    continue
        elif not o.get("this_matches"):
            why["the object is not the word pushed last"] += 1
            continue
        elif it.get("argument_words") is not None and it["argument_words"] < s["words"] and paths.get("complete"):
            why[f"fewer words pushed than {iface}::{s['name']} takes"] += 1
            continue
        todo.append((at, fn, iface, s, how, verify))
        by[f"{iface}::{s['name']}"] += 1
    print(f"{len(todo)} call site(s) to set")
    for k, v in by.most_common():
        print(f"  {v:4} {k}")
    for k, v in why.most_common():
        print(f"  refused {v:4}: {k}")
    if verbose:
        for at, fn, iface, s, how, verify in todo:
            print(f"0x{at:08x} {fn}: {iface}::{s['name']} ({how})" + (" - if the decompiler agrees" if verify else ""))
    if not apply:
        return
    bad, declined = 0, 0
    for at, _, _, s, _, verify in todo:
        try:
            b.call("callsig", at=f"0x{at:08x}", prototype=s["prototype"], clear=None, replace=None,
                   verify=True if verify else None, timeout=60 if verify else None)
        except cfg.rt.RtError as e:
            if verify:  # the decompiler read the call worse with it: left as it was
                declined += 1
                continue
            bad += 1
            print(f"failed 0x{at:08x}: {str(e)[:160]}")
    print(f"{len(todo) - bad - declined} set, {declined} declined by the decompiler, {bad} failed")
    if bad:
        raise WaveError(f"{bad} call-site prototype(s) were refused")
