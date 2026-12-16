"""What a landing repairs in the solution's link: the C++ names of functions whose sources still wait in a wave
(pending), the reference check's reports on data the original reaches through deeper callees (deep_references), and the
CRT aliases of gen/ made again without a full rt vsproj (crt_aliases)."""
import bisect
import json
import re

from retools.wave import sources
from retools.wave.config import WaveError, rows
from retools.wave.image import Image, disassembler

UNRESOLVED = re.compile(r'"([^"]*?)" \((\?[^)\s]+)\)')
ALIAS = re.compile(r"/ALTERNATENAME:(\S+?)=L([0-9a-f]{8})")
DEEP = 8  # calls between a replacement and the data it may share with a callee: more as more callees are C++ too
TYPE_INFO = "??_7type_info@@6B@"
PUBLIC = re.compile(r"^PUBLIC (L[0-9a-f]{8})\s*$", re.M)


def public_labels(cfg):
    return set(PUBLIC.findall((cfg.gen / "asm" / "public.inc").read_text(encoding="utf-8")))


BOUND = re.compile(r"\b[A-Za-z]\w*_([0-9a-f]{8})\b")


def unlabelled(cfg, folder):
    """{(name, entry of the label to bind instead, offset from it): file} of the names bound by address under a folder for
    which the exported program has no label - a string from its second byte, a field of a table: the project's link
    refuses them, the checker does not see it. {} without an export"""
    if not (cfg.gen / "asm" / "public.inc").exists():
        return {}
    at = sorted(int(x[1:], 16) for x in public_labels(cfg) if re.fullmatch(r"L[0-9a-f]{8}", x))
    out, have = {}, set(at)
    for p in sources.headers_under(folder, cfg.naming) + list(sources.sources_under(folder)):
        for m in BOUND.finditer(re.sub(r"//[^\n]*", "", sources.read(p))):
            ea = int(m.group(1), 16)
            k = bisect.bisect(at, ea)
            if ea not in have and 0 < k < len(at):  # (inside the program: between two labels)
                out.setdefault((m.group(0), at[k - 1], ea - at[k - 1]), cfg.rel(p))
    return out


def show_unlabelled(cfg, folder):
    """print them; True when there are any"""
    bad = unlabelled(cfg, folder)
    for (name, label, off), p in sorted(bad.items()):
        print(f"no label for {name} ({p}): the link refuses it - bind 0x{label:08x}, the start of its item, and add {off}")
    return bool(bad)


def pending(cfg, logs=(), check=False):
    """link the C++ names of functions still waiting in a wave to their native bodies. An admitted header declares its
    wave's functions as plain members, and the solution's sources call them so; one whose own source is not admitted
    has no definition. Its decorated name, unresolved in a build log (default build/Release.log), becomes an alias of
    the program's label L<address> (/ALTERNATENAME, as the CRT's), kept in gen/<prefix>_pending.props - the call then
    reaches the original body. An alias whose function was admitted since is dropped. False: a name was not resolved"""
    nm = cfg.naming
    props = cfg.gen / f"{nm.prefix.lower()}_pending.props"
    options = re.search(r"<(\w*LinkOptions)>", (cfg.gen / nm.driver_props).read_text(encoding="utf-8"))
    if options is None:
        raise WaveError(f"gen/{nm.driver_props} has no link options to add to")
    labels = public_labels(cfg)
    admitted = set(sources.replaced(nm, cfg.src))
    waiting = {sources.canonical(cfg.full(name)): ea for p in sources.sources_under(*cfg.wave_sources())
               for ea, name in sources.replacements(sources.read(p), nm) if name}  # (two waves may name one entry)
    for report in sorted(cfg.waves.glob("*/report_*.jsonl")):  # declared, but never written
        for r in rows(report):
            if (r.get("name") or "").startswith(cfg.ns) and r.get("addr"):
                waiting.setdefault(sources.canonical(r["name"]), int(r["addr"], 16))
    old = ALIAS.findall(props.read_text(encoding="utf-8")) if props.exists() else []
    aliases = {m: int(ea, 16) for m, ea in old if int(ea, 16) not in admitted}
    missing = set()
    name = re.compile(r"\b(" + re.escape(cfg.ns) + r"[\w:<>, *]+?)\(")
    for log in logs or [cfg.sol / "build" / "Release.log"]:
        for ln in sources.read(log).splitlines():
            # the first quoted name is the symbol; a second one the function that refers to it
            m = UNRESOLVED.search(ln) if "LNK2019" in ln or "LNK2001" in ln else None
            if m is None or m.group(2) in aliases:
                continue
            decl, mangled = m.groups()
            q = name.search(decl)
            ea = waiting.get(sources.canonical(q.group(1))) if q else None
            if ea is None or ea in admitted or f"L{ea:08x}" not in labels:
                missing.add(decl)
                continue
            aliases[mangled] = ea
            print(f"0x{ea:08x} {q.group(1)}: {mangled}")
    for decl in sorted(missing):
        print(f"not resolved: {decl}")
    if check:
        return not missing
    opts = " ".join(f"/ALTERNATENAME:{m}=L{ea:08x}" for m, ea in sorted(aliases.items(), key=lambda x: x[1]))
    props.write_text('<?xml version="1.0" encoding="utf-8"?>\n'
                     "<!-- rt wave pending: functions declared by admitted headers whose own source still waits in a "
                     "wave, linked to their native bodies -->\n"
                     '<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003">\n'
                     "  <PropertyGroup>\n"
                     f"    <{options.group(1)}>$({options.group(1)}) {opts}</{options.group(1)}>\n"
                     "  </PropertyGroup>\n"
                     "</Project>\n", encoding="utf-8")
    print(f"{len(aliases)} alias(es) in {cfg.rel(props)}; {len(missing)} not resolved")
    if aliases and not any(props.name in sources.read(p) for p in cfg.sol.glob("*.vcxproj")):
        raise WaveError(f"the project does not import {cfg.rel(props)}: add, after gen\\{nm.driver_props}, <Import "
                        f"Project=\"gen\\{props.name}\" Condition=\"Exists('gen\\{props.name}')\" />")
    return not missing


class CallTree:
    """the original's functions by what they call and the data they touch"""

    def __init__(self, img, starts):
        self.img, self.starts, self.memo = img, starts, {}
        self.code = img.code()
        secs = img.layout.sections
        self.data = [(img.base + s.rva, img.base + s.rva + s.extent) for s in secs
                     if not s.chars & 0x20000000 and s.name() != ".rsrc"]
        self.md = disassembler(True)

    def walk(self, entry, limit=6000):
        """(callees, data addresses) of the function at entry"""
        if entry in self.memo:
            return self.memo[entry]
        from capstone import x86
        within = lambda a, where: any(lo <= a < hi for lo, hi in where)
        calls, data, seen, todo = set(), set(), set(), [entry]
        self.memo[entry] = (calls, data)
        while todo and len(seen) < limit:
            a = todo.pop()
            while a not in seen and len(seen) < limit:
                seen.add(a)
                ins = next(self.md.disasm(self.img.read(a, 16), a), None)
                if ins is None:
                    break
                target = None
                for op in ins.operands:
                    if op.type == x86.X86_OP_IMM:
                        v = op.imm & 0xFFFFFFFF
                        if within(v, self.code):
                            target = v
                        elif within(v, self.data):
                            data.add(v)
                    elif op.type == x86.X86_OP_MEM and within(op.mem.disp & 0xFFFFFFFF, self.data):
                        data.add(op.mem.disp & 0xFFFFFFFF)
                m = ins.mnemonic
                if m in ("ret", "int3", "hlt"):
                    break
                if m == "jmp":
                    if target is not None and (target == entry or target not in self.starts):
                        a = target
                        continue
                    if target is not None:
                        calls.add(target)
                    o = ins.operands[0]
                    if o.type == x86.X86_OP_MEM and o.mem.index and o.mem.scale == 4 and not o.mem.base:  # a switch
                        table = o.mem.disp & 0xFFFFFFFF
                        for k in range(256):
                            to = self.img.dword(table + 4 * k)
                            if not within(to, self.code) or to in self.starts:
                                break
                            todo.append(to)
                    break
                if m.startswith("j") or m.startswith("loop"):
                    if target is not None and target not in self.starts:
                        todo.append(target)
                elif target is not None:
                    calls.add(target)
                a = ins.address + ins.size
        return calls, data

    def depth(self, entry, x, limit=4, near=0x40):
        """the depth at which the call tree from entry touches data within `near` of x, None when it does not"""
        frontier, seen = [entry], {entry}
        for d in range(limit + 1):
            nxt = []
            for f in frontier:
                calls, data = self.walk(f)
                if any(abs(x - y) < near for y in data):
                    return d
                nxt += calls - seen
                seen |= calls
            frontier = nxt
        return None


def deep_references(cfg):
    """sort build/Release.log's <P>L5 reports (a replacement uses the program's data that neither the original nor its
    direct callees touch). That check looks one call deep, and a source that calls or inlines a deeper callee's C++
    trips it: a report whose data the original reaches within DEEP calls becomes a row of refcheck_reviewed.tsv saying so.
    The rest is printed, to be read by hand. True: nothing was left"""
    code = cfg.naming.code + "L5"
    made = cfg.gen / cfg.naming.driver_json
    other = json.loads(made.read_text(encoding="utf-8")).get("refcheck_reviewed") if made.exists() else None
    reviewed = cfg.sol / (other or "refcheck_reviewed.tsv")
    from retools.wave.select import inventory
    # the exported functions the database still has: one merged into another since the export is part of that one
    now = {int(e[0], 16) for e in cfg.bridge().call("funclist")}
    tree = CallTree(Image(cfg.binary), set(inventory(cfg)) & now)
    reports = sorted({(int(a, 16), int(x, 16)) for a, x in re.findall(
        rf"error {code}: (0x[0-9a-f]+) \(.*?\): uses game data at (0x[0-9a-f]+)",
        sources.read(cfg.sol / "build" / "Release.log"))})
    found, rest = [], []
    for a, x in reports:
        d = tree.depth(a, x, limit=DEEP)
        if d is None:
            rest.append((a, x))
        else:
            found.append(f"{a:08x}\t{code}\t{x:08x}\tThe original reaches it through its callees at depth {d}; the source "
                         f"calls or inlines that callee's work directly (the wave's check or review accepted the function).")
    print(f"{len(reports)} reports; {len(found)} reached deeper; {len(rest)} not reached")
    have = {ln.rpartition("\t")[0] for ln in sources.read(reviewed).splitlines()} if reviewed.exists() else set()
    found = [r for r in found if r.rpartition("\t")[0] not in have]
    if found:
        with open(reviewed, "a", encoding="utf-8", newline="\n") as f:
            f.write("".join(r + "\n" for r in found))
    for a, x in rest:
        print(f"  0x{a:08x} 0x{x:08x}")
    return not rest


def crt_aliases(cfg, check=False):
    """the CRT link aliases of gen/<driver>.props and .json again, from the same table as rt vsproj (the project's
    rt.json "crt_aliases") and gen/functions.tsv's names - and nothing else: a full rt vsproj would export the program
    again and rewrite the file lists of a solution edited by hand. True: they were as they should be"""
    from retools.core.crt import crt_alias_table
    from retools.wave.select import inventory
    nm, by_name = cfg.naming, {}
    for ea, r in inventory(cfg).items():
        by_name.setdefault(r["name"], ea)
    public, made = public_labels(cfg), cfg.gen / nm.driver_json
    cur = json.loads(made.read_text(encoding="utf-8"))
    old, aliases, missing = cur.get("aliases", {}), {}, []
    for sym, names in crt_alias_table(cfg.cfg.get("crt_aliases")).items():
        ea = next((by_name[n] for n in names if n in by_name), None)
        if ea is None:
            missing.append(sym)
        elif f"L{ea:08x}" not in public:
            raise WaveError(f"{sym}: L{ea:08x} is not a public label of gen/asm (export it again first)")
        else:
            aliases[sym] = f"L{ea:08x}"
    if TYPE_INFO in old:  # (found by its bytes, not its name)
        aliases[TYPE_INFO] = old[TYPE_INFO]
    elif TYPE_INFO in cur.get("missing_aliases", []):
        missing.append(TYPE_INFO)
    for k in sorted(set(aliases) | set(old)):
        a, b = old.get(k), aliases.get(k)
        if a != b:
            print(f"+ {k} = {b}" if a is None else f"- {k} (was {a})" if b is None else f"~ {k} = {b} (was {a})")
    if aliases == old:
        print("the aliases are as rt vsproj would make them")
        return True
    if check:
        return False
    props = cfg.gen / nm.driver_props
    text = props.read_bytes().decode("utf-8")
    line = next((ln for ln in text.splitlines() if "/ALTERNATENAME:" in ln), None)
    if line is None:
        raise WaveError(f"gen/{nm.driver_props} has no /ALTERNATENAME option to replace")
    head = re.sub(r"\s*/ALTERNATENAME:\S+?(?=\s|<|$)", "", line)
    opts = " " + " ".join(f"/ALTERNATENAME:{k}={v}" for k, v in sorted(aliases.items()))
    new = head.replace("</", opts + "</", 1) if "</" in head else head + opts
    props.write_bytes(text.replace(line, new, 1).encode("utf-8"))
    cur["aliases"], cur["missing_aliases"] = aliases, missing
    made.write_text(json.dumps(cur, indent=1), encoding="utf-8")
    print(f"{len(aliases)} aliases written to gen/{nm.driver_props} and gen/{nm.driver_json}")
    return True
