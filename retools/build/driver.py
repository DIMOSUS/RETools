"""tools/<driver>.py - the build steps of a solution made by rt vsproj (Python 3, no other module).

    <driver>.py prebuild <solution dir> <configuration> [intdir]   <P>_REPLACE lines of src/ and src/matched/
                                                         -> gen/asm/replace.inc (and an empty intdir/<p>alias.obj)
    <driver>.py coffren <solution dir> <rsp> <obj>...    C++ objects' sections out of the program's; the link aliases
                                                         of their address-named symbols -> an object of linker directives
    <driver>.py postlink <solution dir> <exe> [game dir] loader fields and section names; checked against the original
    <driver>.py build <solution dir> [configuration...]  Release and Unproven (or those named) built at once

The names (<P> the macros' prefix, <p> it in lower case, <driver> this script's name, the C++ section, the program
header) are the solution's: gen/solution.json, written by rt vsproj (retools/core/naming.py). Without it: RT, rt.
"""
import hashlib
import json
import os
import re
import shutil
import struct
import sys
from pathlib import Path


def naming(sol=None):
    """(prefix, driver, section, program header, types header) of a solution: its gen/solution.json (rt vsproj), else
    the defaults - RT, this script's name, .rt"""
    sol = Path(sol) if sol else Path(__file__).resolve().parent.parent
    p = sol / "gen" / "solution.json"
    d = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
    prefix = d.get("prefix") or "RT"
    low = prefix.lower()
    return (prefix, d.get("driver") or (Path(__file__).stem if not p.exists() else f"{low}build"),
            d.get("section") or f".{low[:7]}", d.get("header") or "program.h", d.get("types_header") or f"{low}types.h")


def use_naming(sol=None):
    """the module's names set from the solution's (main: from the solution folder of the command)"""
    global P, LOW, DRIVER, SECTION, HEADER, TYPES_HEADER, REPLACE, REPLACE_IMPL, KEEP_GOING, DEFERRED, ALIAS_OBJ
    P, DRIVER, SECTION, HEADER, TYPES_HEADER = naming(sol)
    LOW = P.lower()
    REPLACE = re.compile(r"^\s*" + P + r"_REPLACE\s*\(\s*0x([0-9A-Fa-f]{1,8})\s*,", re.M)
    REPLACE_IMPL = re.compile(r"^\s*" + P + r"_REPLACE\s*\(\s*0x([0-9A-Fa-f]{1,8})\s*,\s*([A-Za-z_]\w*)\s*\)", re.M)
    # <DRIVER>_KEEP_GOING=1 (a wave of agents sets it): a check's errors do not stop the build at once - prebuild goes
    # on to the compile, coffren runs every check - so one round reports every error; the round still fails, at the
    # end of the coffren step (prebuild leaves DEFERRED in the intermediate folder). Without it: the first check's
    # errors exit.
    KEEP_GOING = os.environ.get(f"{DRIVER.upper()}_KEEP_GOING") == "1"
    DEFERRED = f"{DRIVER}.deferred"
    ALIAS_OBJ = f"{LOW}alias.obj"


use_naming()
_FAILED = []


def fail(msg=None):
    """a check failed (its errors printed): exit with msg, or with KEEP_GOING note it and go on"""
    if not KEEP_GOING:
        sys.exit(msg if msg is not None else 1)
    if msg:
        print(msg)
    _FAILED.append(msg or "error")


def functions(sol):
    out = {}
    for ln in (sol / "gen" / "functions.tsv").read_text(encoding="utf-8").splitlines()[1:]:
        ea, name, patch, why = (ln.split("\t") + ["", "", "", ""])[:4]
        out[int(ea, 16)] = (name, int(patch), why)
    return out


def replacements(sol, config="Release"):
    """{entry: (the address as written, file)} of every <P>_REPLACE line in src/ (src/unproven only in the
    configuration Unproven)"""
    found = {}
    for f in sorted((sol / "src").rglob("*")):
        if f.suffix.lower() not in (".cpp", ".cc", ".cxx", ".h", ".hpp"):
            continue
        if config != "Unproven" and f.relative_to(sol / "src").parts[:1] == ("unproven",):
            continue
        if f.relative_to(sol / "src").parts[:1] == ("user_kept",):  # edited out of the tool's folders: not built
            continue
        text = f.read_text(encoding="utf-8", errors="replace")
        text = re.sub(r"//[^\n]*", "", text)  # a commented-out line replaces nothing
        text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
        for m in REPLACE.finditer(text):
            ea = int(m.group(1), 16)
            if ea in found:
                fail(f"{f}: error {P}R4: 0x{ea:08x} replaced twice (also by {found[ea][1]})")
                continue
            found[ea] = (m.group(1), f)
    return found


def compiled(sol, config="Release"):
    """the C++ sources under src/ a configuration compiles (src/unproven only in Unproven, never src/user_kept)"""
    out = []
    for f in sorted((sol / "src").rglob("*")):
        if f.suffix.lower() not in (".cpp", ".cc", ".cxx"):
            continue
        top = f.relative_to(sol / "src").parts[:1]
        if top == ("user_kept",) or (top == ("unproven",) and config != "Unproven"):
            continue
        out.append(f)
    return out


def matched(sol):
    """{entry: file} of src/matched/**/<addr>[_name].cpp - functions whose source compiles to the game's bytes"""
    out = {}
    for f in sorted((sol / "src" / "matched").rglob("*.cpp")) if (sol / "src" / "matched").is_dir() else []:
        m = re.match(r"([0-9a-fA-F]{8})(_|$)", f.stem)
        if m:
            ea = int(m.group(1), 16)
            if ea in out:
                sys.exit(f"{DRIVER}: 0x{ea:08x} in src/matched twice: {out[ea]} and {f}")
            out[ea] = f
    return out


def prebuild(sol, config, intdir=None):
    sol = Path(sol)
    if intdir:
        (Path(intdir) / DEFERRED).unlink(missing_ok=True)
    fn = functions(sol)
    rep = {} if config == "Asm" else replacements(sol, config)
    mat = {} if config == "Asm" else matched(sol)
    lines = [f"; written by tools/{DRIVER}.py prebuild from the {P}_REPLACE lines and src/matched - do not edit"]
    bad = 0
    for ea in sorted(set(rep) | set(mat)):
        f = rep[ea][1] if ea in rep else mat[ea]
        if ea in rep and ea in mat:
            print(f"{f}: error {P}R3: 0x{ea:08x} replaced by {P}_REPLACE and by src/matched/{ea:08x}.cpp")
            bad += 1
            continue
        if ea not in fn:
            print(f"{f}: error {P}R1: 0x{ea:08x} is not a function's entry (gen/functions.tsv)")
            bad += 1
            continue
        name, patch, why = fn[ea]
        if not patch:
            print(f"{f}: error {P}R2: {name} (0x{ea:08x}) cannot be replaced: {why}")
            bad += 1
            continue
        if ea in rep:
            written = rep[ea][0]
            lines += [f"RT_R_{ea:08x} EQU 1", f"EXTERN _rt_r_0x{written}:DWORD",
                      f"RT_T_{ea:08x} TEXTEQU <_rt_r_0x{written}>"]
        else:  # JMP straight to the function: _rt_m_<addr> is linked to its symbol (the alias object, coffren)
            lines += [f"RT_R_{ea:08x} EQU 1", f"EXTERN _rt_m_{ea:08x}:NEAR", f"RT_J_{ea:08x} TEXTEQU <_rt_m_{ea:08x}>"]
    if bad:
        fail()
    layoutcheck(sol, sorted({f for _, f in rep.values()}))
    formatcheck(sol, sorted({f for _, f in rep.values()}))
    if config != "Asm":
        abicheck(sol, compiled(sol, config))
    if intdir:  # the link's alias object exists in every configuration; coffren fills it after compiling
        Path(intdir).mkdir(parents=True, exist_ok=True)
        if not (Path(intdir) / ALIAS_OBJ).exists():  # kept while there: rewritten, it would link every build again
            directives(Path(intdir) / ALIAS_OBJ, [])
    rep = {**rep, **{ea: (f"{ea:08x}", f) for ea, f in mat.items()}}
    text = "\n".join(lines) + "\n"
    if intdir:  # the configuration's own: the other's build neither rebuilds nor reads it
        inc = Path(intdir) / "replace.inc"
        (sol / "gen" / "asm" / "replace.inc").unlink(missing_ok=True)  # an older solution's: not to be found first
        if not inc.exists() or inc.read_text(encoding="utf-8") != text:
            inc.write_text(text, encoding="utf-8", newline="\n")
            (Path(intdir) / "program.obj").unlink(missing_ok=True)  # MSBuild does not follow INCLUDE: assemble again
        obj = Path(intdir) / "program.obj"
        if obj.exists() and any(p.stat().st_mtime_ns > obj.stat().st_mtime_ns
                                for p in (sol / "gen" / "asm").glob("*.inc")):  # the export's parts: the same
            obj.unlink()
    else:
        inc = sol / "gen" / "asm" / "replace.inc"
        if not inc.exists() or inc.read_text(encoding="utf-8") != text:
            inc.write_text(text, encoding="utf-8", newline="\n")
            os.utime(sol / "gen" / "asm" / "program.asm")
    print(f"{DRIVER}: {len(rep)} replaced function(s)" + "".join(f"\n  0x{ea:08x} {fn[ea][0]}" for ea in sorted(rep)))


_SIZES = {"char": 1, "bool": 1, "unsigned char": 1, "signed char": 1, "uchar": 1, "byte": 1, "BYTE": 1,
          "undefined": 1, "undefined1": 1, "uint8_t": 1, "int8_t": 1,
          "short": 2, "unsigned short": 2, "ushort": 2, "wchar_t": 2, "WORD": 2, "undefined2": 2, "uint16_t": 2,
          "int16_t": 2,
          "int": 4, "unsigned": 4, "unsigned int": 4, "uint": 4, "long": 4, "unsigned long": 4, "ulong": 4,
          "float": 4, "DWORD": 4, "size_t": 4, "undefined4": 4, "uintptr_t": 4, "int32_t": 4, "uint32_t": 4,
          "HRESULT": 4, "HWND": 4, "HANDLE": 4, "BOOL": 4, "LONG": 4, "UINT": 4,
          "double": 8, "__int64": 8, "longlong": 8, "ulonglong": 8, "undefined8": 8, "RECT": 16, "POINT": 8}


def _blocks(text):
    """(kind, name, start, body) of every struct/union/class definition"""
    for m in re.finditer(r"\b(struct|union|class)\s+(\w+)(?:\s|//[^\n]*)*(?::[^{;()]*)?\{", text):
        i, depth = m.end(), 1
        while depth and i < len(text):
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        yield m.group(1), m.group(2), m.start(), text[m.end():i - 1]


def _layout(body, sizes, packed, aligns=None):
    """[(field, offset, size)] of a struct body as cl lays it out (natural alignment, double and __int64 8, up to the
    pack: packed is the #pragma pack in force, True for 1, False for the default 8), or None when a member's type or
    array bound is not known (a base class, a template, a typedef). aligns: the alignment of the structs learned so
    far (their largest member's, kept under "<name>"), read and appended to"""
    aligns = {} if aligns is None else aligns
    pack = int(packed) if packed else 8
    top = 1
    body = re.sub(r"/\*.*?\*/", "", re.sub(r"//[^\n]*", "", body), flags=re.S)
    flat, i = [], 0
    while i < len(body):  # member functions' bodies out
        m = re.search(r"\)\s*(const\s*)?(:[^{;]*)?\{", body[i:])
        if not m:
            flat.append(body[i:])
            break
        flat.append(body[i:i + m.start() + 1] + ";")
        j, depth = i + m.end(), 1
        while depth and j < len(body):
            depth += {"{": 1, "}": -1}.get(body[j], 0)
            j += 1
        i = j
    items, depth, cur = [], 0, ""
    for ch in "".join(flat):
        depth += {"{": 1, "}": -1}.get(ch, 0)
        if ch == ";" and depth == 0:
            items.append(cur.strip())
            cur = ""
        else:
            cur += ch
    fields, off = [], 0
    for it in items:
        it = re.sub(r"^(public|private|protected)\s*:\s*", "", it).strip()
        if not it or it.startswith(("static", "typedef", "using", "enum", "friend", "template", "virtual")):
            continue
        fp = re.match(r"[^(]*\(\s*(?:__\w+\s*)?\*\s*(\w+)\s*\)\s*\(", it)  # a pointer to a function
        if fp:
            al = min(4, pack)
            top = max(top, al)
            off = (off + al - 1) // al * al
            fields.append((fp.group(1), off, 4))
            off += 4
            continue
        if "(" in it and not re.search(r"\[[^\]]*\(", it):  # a member function's declaration
            continue
        if it.startswith(("union", "struct")) and "{" in it:
            inner = {}
            sub = _layout(it[it.index("{") + 1:it.rindex("}")], sizes, packed, inner)
            if sub is None:
                return None
            if it.startswith("union"):
                size = max((s for _, _, s in sub), default=0)
                rel = [(n, 0, s) for n, _, s in sub]
            else:
                size = max((o + s for _, o, s in sub), default=0)
                rel = sub
            for bound in re.findall(r"\[([^\]]+)\]", it[it.rindex("}"):]):
                try:
                    size *= int(eval(bound, {"__builtins__": {}}, {}))
                except Exception:
                    return None
            al = inner.get("<last>", 1)
            top = max(top, al)
            off = (off + al - 1) // al * al
            fields += [(n, off + o, s) for n, o, s in rel]
            off += (size + al - 1) // al * al
            fields.append(("", off, 0))  # the struct's end, past an array's first element's fields
            continue
        it = re.sub(r"\b(volatile|const|mutable|struct|class|union)\b", "", it).strip()
        first, *more = it.split(",")  # int a, *b, c[3];
        m = re.match(r"(.+?)([\s*&]+)(\w+)\s*((?:\[[^\]]+\])*)\s*(=.*)?$", first)
        if not m:
            return None
        typ = re.sub(r"^(\w+::)+", "", m.group(1).strip())
        decls = [(m.group(2), m.group(3), m.group(4))]
        for d in more:
            dm = re.match(r"\s*([*&\s]*)(\w+)\s*((?:\[[^\]]+\])*)\s*(=.*)?$", d)
            if not dm:
                return None
            decls.append(dm.groups()[:3])
        for ptr, name, arr in decls:
            size = 4 if "*" in ptr or "&" in ptr else sizes.get(typ)
            if size is None:
                return None
            n = 1
            for a in re.findall(r"\[([^\]]+)\]", arr):
                a = re.sub(r"sizeof\s*\(\s*(?:struct\s+)?(\w+)\s*\)", lambda s: str(sizes.get(s.group(1), "None")), a)
                try:
                    n *= int(eval(a, {"__builtins__": {}}, {}))
                except Exception:
                    return None
            # a type with no alignment learned (the game's, read from a header): as a struct of ints
            natural = 4 if "*" in ptr or "&" in ptr else aligns.get(typ, min(size, 8 if typ in _SIZES else 4))
            al = min(natural, pack)
            top = max(top, al)
            off = (off + al - 1) // al * al
            fields.append((name, off, size * n))
            off += size * n
    aligns["<last>"] = top
    return fields


def _packed(text, pos):
    """the #pragma pack in force at pos, as cl keeps it: pack(n), pack(), pack(push[, id][, n]), pack(pop[, id][, n]).
    A named pop goes back to its push, dropping the younger ones; an id not on the stack pops nothing, nor does a pop
    of an empty stack; a number after a pop is the pack from there on"""
    stack, cur = [], 8
    for a in re.findall(r"#pragma\s+pack\s*\(([^)]*)\)", text[:pos]):
        parts = a.replace(" ", "").split(",")
        name = next((p for p in parts[1:] if not p.isdigit()), None)
        if parts[0] == "push":
            stack.append((name, cur))
        elif parts[0] == "pop":
            at = len(stack) - 1 if name is None else max((i for i, (n, _) in enumerate(stack) if n == name), default=-1)
            if at >= 0:
                cur = stack[at][1]
                del stack[at:]
        elif not parts[0]:
            cur = 8
        if parts[-1].isdigit():
            cur = int(parts[-1])
    return cur


def _learn(text, sizes, packed_all=None, aligns=None):
    aligns = {} if aligns is None else aligns
    for _ in range(4):
        for kind, name, pos, body in _blocks(text):
            if name in sizes:
                continue
            packed = packed_all if packed_all is not None else _packed(text, pos)
            lay = _layout(body, sizes, packed, aligns)
            if lay:
                end = max((o + s for _, o, s in lay), default=0)
                al = aligns["<last>"]
                aligns[name] = al
                sizes[name] = (end + al - 1) // al * al


def _game_like(name, lay, game, where):
    """The program's type a local struct is a copy of although its name does not say so exactly: the one sharing the
    most (field, offset) pairs, at least 3 of them, or 2 when the struct's name contains the type's (ViewLocal, View),
    or 1 and a long field name only that type has (a Settings copy's currentProfileIndex; short names like next,
    parent, flags recur in structs that are no copies);
    pads and padding-like names do not count. None when no type stands out."""
    hits = {}
    names = [n for n, _, _ in lay if n and not re.match(r"(pad|unk|field_|gap|res|_)", n)]
    for n, o, _ in lay:
        if n in names:
            for g in where.get((n, o), ()):
                hits[g] = hits.get(g, 0) + 1
    if not hits:
        return None
    best = max(hits.values())
    top = [g for g, c in hits.items() if c == best]
    named = [g for g, c in hits.items() if c >= 2 and len(g) >= 4 and g in name]
    if named:
        return max(named, key=lambda g: (hits[g], len(g)))
    if best >= 3 and len(top) == 1:
        return top[0]
    only = [g for g in hits if any(len(n) >= 12 and [t for t, f in game.items() if n in f] == [g] for n in names)]
    return only[0] if len(only) == 1 else None


def layoutcheck(sol, files):
    """The local copies of the game's types in the sources against gen/<types header> (the database's layouts, pack 1).
    Errors:
    <P>C4 - a field of a struct named <Type>[Local|L|Self]_x<addr> is not where the program type's field of that
           name is (a member missing, a pad counted wrong, implicit alignment after a short or a char array);
    <P>C5 - a field not where its own comment says (// +0x6c0): the declarations before it do not add up;
    <P>C6 - a struct whose size is not what the comment at its name says (// 0x3c bytes): an array of it steps wrong;
    <P>C7 - the same as <P>C4 for a struct under a name of its own (ViewStateLocal_x...), the program type found by the
           fields it shares with it: fields swapped among themselves keep the set of offsets, which no comparison of
           machine code sees.
    Skipped: a line of the project's refcheck_reviewed.tsv (address, <P>C4|<P>C5|<P>C7, Struct.field, why) - a field of
    the same name that means another thing there, checked against the original's code."""
    gen = sol / "gen"
    hdr = (gen / TYPES_HEADER).read_text(encoding="utf-8", errors="replace") if (gen / TYPES_HEADER).exists() else ""
    base = dict(_SIZES)
    _learn(hdr, base, packed_all=True)
    game = {}
    for kind, name, pos, body in _blocks(hdr):
        lay = _layout(body, base, True)
        if lay:
            game[name] = {n: o for n, o, _ in lay}
    where = {}  # (field, offset) -> the game types having it, for a local copy under a name of its own
    for name, fields in game.items():
        for k in fields.items():
            where.setdefault(k, []).append(name)
    cfgp = gen / f"{DRIVER}.json"
    rpath = json.loads(cfgp.read_text(encoding="utf-8")).get("refcheck_reviewed") if cfgp.exists() else None
    rf = Path(rpath) if rpath else sol / "refcheck_reviewed.tsv"
    reviewed = set()
    if rf.exists():
        for ln in rf.read_text(encoding="utf-8").splitlines():
            p = ln.split("\t")
            if len(p) >= 3 and not ln.startswith("#"):
                reviewed.add((p[0].lower(), p[1], p[2]))
    errs = []
    for f in files:
        m = re.match(r"([0-9a-fA-F]{8})", Path(f).name)
        addr = f"0x{m.group(1).lower()}" if m else Path(f).name
        text = Path(f).read_text(encoding="utf-8", errors="replace")
        sizes, aligns = dict(base), {}
        _learn(text, sizes, aligns=aligns)
        for kind, name, pos, body in _blocks(text):
            if kind == "union":
                continue
            lay = _layout(body, sizes, _packed(text, pos), aligns)
            if not lay:
                continue
            offs = {n: o for n, o, _ in lay}
            said = re.search(r"\b(0x[0-9a-fA-F]+) bytes", text[pos:text.index("{", pos)])
            if said and sizes.get(name) not in (None, int(said.group(1), 16)) and \
                    (addr, f"{P}C6", name) not in reviewed:
                errs.append(f"{f}: error {P}C6: {name} is 0x{sizes[name]:x} bytes, its comment says {said.group(1)}")
            g = re.match(r"([A-Z][A-Za-z0-9]*?)(?:Local|L|Self)?_x[0-9a-f]{8}$", name)
            if g and g.group(1) in game:
                for n, o, _ in lay:
                    want = game[g.group(1)].get(n)
                    if want is not None and want != o and (addr, f"{P}C4", f"{name}.{n}") not in reviewed:
                        errs.append(f"{f}: error {P}C4: {name}.{n} at +0x{o:x}, the game's {g.group(1)}.{n} at "
                                    f"+0x{want:x}")
            elif name not in game:
                like = _game_like(name, lay, game, where)
                for n, o, _ in lay if like else ():
                    want = game[like].get(n)
                    if want is not None and want != o and (addr, f"{P}C7", f"{name}.{n}") not in reviewed:
                        errs.append(f"{f}: error {P}C7: {name}.{n} at +0x{o:x}, the game's {like}.{n} at +0x{want:x} "
                                    f"({name} looks like a copy of {like})")
            depth = 0
            for line in body.split("\n"):  # the fields' own offset comments, at the struct's own level
                c = re.match(r"^\s*[^/(,]*?\b(\w+)\s*(?:\[[^\]]*\])*\s*(?:,[^;/]*)?;\s*//\s*\+\s*(0x[0-9a-fA-F]+)\b", line)
                if depth == 0 and c and c.group(1) in offs and offs[c.group(1)] != int(c.group(2), 16) and \
                        (addr, f"{P}C5", f"{name}.{c.group(1)}") not in reviewed:
                    errs.append(f"{f}: error {P}C5: {name}.{c.group(1)} at +0x{offs[c.group(1)]:x}, its comment "
                                f"says {c.group(2)}")
                depth += line.count("{") - line.count("}")
    for e in errs:
        print(e)
    if errs:
        fail(f"{DRIVER}: {len(errs)} layout error(s); a field checked against the original's code goes into "
                 f"{rf} (address, check, Struct.field, why)")


# the printf/scanf family, by a part of the called name; a program's own formatting functions (a part of their names)
# come from the project: rt.json "format_functions", carried into gen/<driver>.json
FORMAT_NAMES = ("printf", "scanf", "Sprintf", "FormatMessage")


def _format_call(extra=()):
    names = FORMAT_NAMES + tuple(n for n in extra if n not in FORMAT_NAMES)
    return re.compile(r"(?<![\w\"])((?:\w+::)*\w*(?:" + "|".join(map(re.escape, names)) + r")\w*)\s*\(", re.I)


_CONV = re.compile(r"%([-+ #0]*)(\*|\d+)?(?:\.(\*|\d+))?(I64|hh|h|ll|l|L|w)?(\[\^?\]?[^\]]*\]|[a-zA-Z%])")


def _split_args(text, start):
    """the arguments of a call whose '(' is just before start: (list, position past the ')'), or None"""
    args, cur, depth, i, q = [], "", 0, start, None
    while i < len(text):
        c = text[i]
        if q:
            cur += c
            if c == "\\":
                cur += text[i + 1]
                i += 1
            elif c == q:
                q = None
        elif c in "\"'":
            q = c
            cur += c
        elif c in "([{":
            depth += 1
            cur += c
        elif c in ")]}":
            if depth == 0:
                args.append(cur.strip())
                return args, i + 1
            depth -= 1
            cur += c
        elif c == "," and depth == 0:
            args.append(cur.strip())
            cur = ""
        else:
            cur += c
        i += 1
    return None


def _c_string(lit):
    return lit[1:-1].replace('\\\\', "\0").replace('\\n', "\n").replace('\\t', "\t").replace('\\"', '"').replace("\0", "\\")


def _decl_of(name, before):
    """(type, stars, is array) of the nearest declaration of a variable or parameter before a position"""
    pat = re.compile(r"(?:^|[;{}(,\"])\s*((?:(?:const|volatile|static|register)\s+)*(?:(?:unsigned|signed|long|short|struct|class)\s+)*"
                     r"[A-Za-z_][\w:]*)\s*((?:\*\s*(?:const\s*)?)*)&?\s*" + re.escape(name) + r"\s*(\[[^\]]*\])?\s*(?=[=;,)\[])")
    hit = None
    for m in pat.finditer(before):
        if not m.group(1).strip().startswith(("return", "else", "case", "goto", "delete", "new", "sizeof", "throw")):
            hit = m
    if hit is None:  # int a, b, name;
        for m in re.finditer(r"(?:^|[;{}])\s*((?:(?:const|static|volatile)\s+)*(?:(?:unsigned|signed)\s+)?[A-Za-z_]\w*)\s+"
                             r"(?:[*\s]*\w+(?:\[[^\]]*\])?(?:\s*=[^,;]*)?\s*,\s*)+([*\s]*)" + re.escape(name) +
                             r"\s*(\[[^\]]*\])?\s*(?=[=;,])", before):
            if not m.group(1).strip().startswith(("return", "else", "case")):
                hit = m
    if hit is None:
        return None
    typ = re.sub(r"\b(const|volatile|static|register|struct|class)\b", "", hit.group(1))
    typ = re.sub(r"^(\w+::)+", "", " ".join(typ.split()))
    return typ, hit.group(2).count("*"), bool(hit.group(3))


def _ternary_branch(a):
    """x of `c ? x : y` at the top level, else None"""
    depth, q = 0, None
    for i, ch in enumerate(a):
        if q:
            q = None if ch == q else q
        elif ch in "\"'":
            q = ch
        elif ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == "?" and depth == 0:
            j = a.find(":", i)
            return a[i + 1:j].strip() if j > 0 else None
    return None


def _arg_type(arg, before, fields):
    """(type, pointer depth) an argument expression has, None when the expression is beyond this reading. The type by
    a cast, a literal, a variable's declaration or a field's name in the file's structs"""
    a = arg.strip()
    while a.startswith("(") and a.endswith(")") and _split_args(a, 1) and _split_args(a, 1)[1] == len(a):
        a = a[1:-1].strip()
    if a.startswith('"') or a.startswith('L"') or a.endswith(".c_str()"):
        return "char", 1
    first = _ternary_branch(a)
    if first:
        return _arg_type(first, before, fields)
    if a.startswith("'"):
        return "int", 0
    if re.fullmatch(r"-?(0[xX][0-9a-fA-F]+|\d+)[uUlL]*", a):
        return "int", 0
    if re.fullmatch(r"-?\d*\.\d*(?:[eE][-+]?\d+)?[fF]?", a):
        return ("float" if a[-1] in "fF" else "double"), 0
    c = re.match(r"(?:static_cast|reinterpret_cast|const_cast)\s*<\s*((?:unsigned\s+|signed\s+|const\s+)*[\w:]+)\s*(\**)\s*>", a) or \
        re.match(r"\(\s*((?:unsigned\s+|signed\s+|const\s+)*[\w:]+)\s*(\**)\s*\)(?=\s*[\w(&*])", a)
    if c:
        return re.sub(r"^(\w+::)+", "", " ".join(c.group(1).replace("const", "").split())), c.group(2).count("*")
    addr = a.startswith("&")
    if addr:
        a = a[1:].strip()
    m = re.fullmatch(r"(\w+)((?:\s*\[[^\]]*\])*)", a)
    if m:
        d = _decl_of(m.group(1), before)
        if d is None:
            return None
        typ, stars, arr = d
        stars += 1 if arr else 0
        stars -= len(re.findall(r"\[", m.group(2)))
        return (typ, stars + 1) if addr else (typ, stars) if stars >= 0 else None
    f = re.fullmatch(r"[\w.\->\[\]\s*()]*(?:\.|->)\s*(\w+)((?:\s*\[[^\]]*\])*)", a)
    if f and f.group(1) in fields:
        typ, stars, arr = fields[f.group(1)]
        stars += 1 if arr else 0
        stars -= len(re.findall(r"\[", f.group(2)))
        return (typ, stars + 1) if addr else (typ, stars) if stars >= 0 else None
    return None


def formatcheck(sol, files):
    """printf/scanf-family calls in the sources (and the program's own formatting functions, format_functions of
    gen/<driver>.json): each conversion of a format string the source names (a literal, a program's
    string by the address in its name or the program header's constant) against the type of its argument. Errors <P>C8: "%d" into a
    short (the two bytes after it overwritten), "%hd" into an int (its upper half stale), "%f" into a double, a float or
    __int64 to "%d" or an int to "%f" (the arguments after it read shifted), too few arguments, a value to "%s". An
    argument this reading cannot type (a call, an expression) is left alone. Skipped: a line of refcheck_reviewed.tsv
    (address, <P>C8, callee:argument index, why)."""
    gen = sol / "gen"
    cfgp = gen / f"{DRIVER}.json"
    cfg = json.loads(cfgp.read_text(encoding="utf-8")) if cfgp.exists() else {}
    format_call = _format_call(cfg.get("format_functions") or ())
    img = _Image(Path(cfg["original"]).read_bytes()) if Path(cfg.get("original", "")).is_file() else None
    hdr = (gen / cfg.get("header", HEADER)).read_text(encoding="utf-8", errors="replace") if (gen / cfg.get("header", HEADER)).exists() else ""
    named = {m.group(1): int(m.group(2), 16) for m in
             re.finditer(r"inline (?:const )?char \*const (\w+) = reinterpret_cast<(?:const )?char \*>\(0x([0-9a-f]{8})\)", hdr)}
    rpath = cfg.get("refcheck_reviewed")
    rf = Path(rpath) if rpath else sol / "refcheck_reviewed.tsv"
    reviewed = set()
    if rf.exists():
        for ln in rf.read_text(encoding="utf-8").splitlines():
            p = ln.split("\t")
            if len(p) >= 3 and not ln.startswith("#"):
                reviewed.add((p[0].lower(), p[1], p[2]))

    def game_string(a):
        b = img.read(a, 200) if img else b""
        z = b.find(b"\0")
        return b[:z].decode("latin-1") if z >= 0 else None

    def fmt_of(arg):
        a = arg.strip()
        lit = re.findall(r'"(?:[^"\\]|\\.)*"', a)
        if lit and re.fullmatch(r'(?:\(\s*[\w\s*]+\)\s*)?L?(?:\s*"(?:[^"\\]|\\.)*")+', a):
            return "".join(_c_string(s) for s in lit)
        m = re.fullmatch(r"(?:\(\s*[\w\s*]+\)\s*|reinterpret_cast<[^>]*>\()?((?:\w+::)*\w+|0x[0-9a-fA-F]+)\)?", a)
        if not m:
            return None
        n = m.group(1).split("::")[-1]
        if n.startswith("0x"):
            return game_string(int(n, 16))
        if n in named:
            return game_string(named[n])
        h = re.search(r"_([0-9a-f]{8})$", n)
        if h and 0x400000 <= int(h.group(1), 16):
            return game_string(int(h.group(1), 16))
        return None

    errs = []
    for f in files:
        m = re.match(r"([0-9a-fA-F]{8})", Path(f).name)
        addr = f"0x{m.group(1).lower()}" if m else Path(f).name
        text = Path(f).read_text(encoding="utf-8", errors="replace")
        code = re.sub(r"/\*.*?\*/", lambda x: " " * len(x.group(0)), text, flags=re.S)
        code = re.sub(r"//[^\n]*", lambda x: " " * len(x.group(0)), code)
        if not format_call.search(code):
            continue
        fields = {}  # a field's name -> its declaration, when the file's structs agree on it
        for kind, sname, pos, body in _blocks(code):
            for name in set(re.findall(r"(\w+)\s*(?:\[[^\]]*\])*\s*;", body)):
                d = _decl_of(name, body)
                if d:
                    fields[name] = None if name in fields and fields[name] != d else d
        fields = {k: v for k, v in fields.items() if v}
        for call in format_call.finditer(code):
            head = code[max(0, call.start() - 60):call.start()]
            if re.search(r"(using|typedef|define|RT_HOOK_)[^\n]*$", head) or call.group(1).startswith("RT_HOOK"):
                continue
            got = _split_args(code, call.end())
            if not got:
                continue
            args = got[0]
            k = next((i for i, a in enumerate(args) if (s := fmt_of(a)) is not None and "%" in s), None)
            if k is None:
                continue
            if re.fullmatch(r"\s*(?:extern\s*\"C\"\s*)?(?:__declspec\([^)]*\)\s*)?(?:\w+\s*\*?\s*)*(?:__\w+\s*)?$", code[code.rfind("\n", 0, call.start()) + 1:call.start()]) and \
                    code[got[1]:got[1] + 40].lstrip()[:1] in (";", "{") and any("..." in a for a in args):
                continue  # a declaration
            callee = call.group(1).split("::")[-1]
            scan = "scanf" in callee.lower()
            before = code[:call.start()]
            i = k + 1
            for c in _CONV.finditer(fmt_of(args[k])):
                _, width, prec, ln, conv = c.groups()
                ln = ln or ""
                if conv == "%" or (scan and c.group(0).startswith("%*")):
                    continue
                if not scan:
                    i += (width == "*") + (prec == "*")
                if i >= len(args):
                    if (addr, f"{P}C8", f"{callee}:{i}") not in reviewed:
                        errs.append(f"{f}: error {P}C8: {callee}: format {fmt_of(args[k])!r}: no argument for {c.group(0)}")
                    break
                t = _arg_type(args[i], before, fields)
                why = None
                if t:
                    typ, stars = t
                    size = _SIZES.get(typ)
                    real = typ in ("float", "double")
                    if scan:
                        want = {"s": None, "c": 1, "[": 1}.get(conv[0])
                        if conv[0] in "fFeEgGaA":
                            want = 8 if ln in ("l", "L") else 4
                        elif conv[0] in "diouxXn":
                            want = {"h": 2, "hh": 1, "I64": 8, "ll": 8}.get(ln, 4)
                        if stars == 0:
                            why = "takes a pointer"
                        elif stars == 1 and want and size and size != want:
                            why = f"writes {want} bytes into a {typ}"
                        elif stars == 1 and want and real != (conv[0] in "fFeEgGaA") and size:
                            why = f"writes another kind of number into a {typ}"
                    elif stars == 0 and size:
                        if conv[0] in "fFeEgGaA" and not real:
                            why = f"reads a double, the argument is a {typ}"
                        elif conv[0] in "diouxXcC" and (real or (size == 8) != (ln in ("I64", "ll"))):
                            why = f"reads {'8' if ln in ('I64', 'll') else '4'} bytes, the argument is a {typ}"
                        elif conv[0] in "sSpn" and size != 4:  # an int may be a pointer the source keeps as one
                            why = f"reads a pointer, the argument is a {typ}"
                    elif stars and conv[0] in "fFeEgGaA":
                        why = f"reads a double, the argument is a {typ} pointer"
                if why and (addr, f"{P}C8", f"{callee}:{i}") not in reviewed:
                    errs.append(f"{f}: error {P}C8: {callee}: {c.group(0)} of {fmt_of(args[k])!r} {why} ({args[i]})")
                i += 1
    for e in errs:
        print(e)
    if errs:
        fail(f"{DRIVER}: {len(errs)} format error(s); a call checked against the original's code goes into "
                 f"{rf} (address, {P}C8, callee:argument index, why)")


_REGISTER_ABI = re.compile(r"^// 0x([0-9a-f]{8})  [^\n]*\n// register arguments \((.*?), stack purge (\d+)\)", re.M)
_REG32 = {"EAX": "EAX", "AX": "EAX", "AL": "EAX", "AH": "EAX", "ECX": "ECX", "CX": "ECX", "CL": "ECX", "CH": "ECX",
          "EDX": "EDX", "DX": "EDX", "DL": "EDX", "DH": "EDX", "EBX": "EBX", "BX": "EBX", "BL": "EBX", "BH": "EBX",
          "ESI": "ESI", "SI": "ESI", "EDI": "EDI", "DI": "EDI", "EBP": "EBP"}


def register_abis(hdr):
    """{address: ([(parameter, location, bytes)], return location, stack purge)} of the functions the header says take
    an argument in a register (its "register arguments" lines) - a location the 32-bit register ('ECX' for CL, CX
    too) or 'Stack:4' (the offset from the entry ESP)"""
    out = {}
    for m in _REGISTER_ABI.finditer(hdr):
        ret, params = None, []
        for part in re.split(r",\s*(?=[\w<>]+: )", m.group(2)):
            name, _, loc = part.partition(": ")
            regs = [x.split(":")[0] for x in loc.split(",")]
            size = int(loc.split(",")[0].split(":")[1]) if ":" in loc.split(",")[0] else 4
            st = re.match(r"Stack\[0x([0-9a-f]+)\]", regs[0])
            where = f"Stack:{int(st.group(1), 16)}" if st else _REG32.get(regs[0], regs[0])
            if name == "return":
                ret = regs
            else:
                params.append((name, where, size))
        out[int(m.group(1), 16)] = (params, ret, int(m.group(3)))
    return out


def abi_fits(conv, params, ret, purge, nargs=None):
    """whether a C++ declaration of that convention (__cdecl, __stdcall, __fastcall, __thiscall; nargs parameters,
    a member's this counted, when known) passes and returns what the header's register convention says: its
    registers (__thiscall: ECX; __fastcall: the first two of 4 bytes or less in ECX, EDX), the stack words in
    order (8 bytes a double's), the bytes its RET removes"""
    if nargs is not None and nargs != len(params):
        return False
    regs = {"__fastcall": ["ECX", "EDX"], "__thiscall": ["ECX"]}.get(conv, [])
    stack = 4
    for i, p in enumerate(params):
        loc, size = p[1], (p[2] if len(p) > 2 else 4)
        if regs and (conv == "__fastcall" and size <= 4 or conv == "__thiscall" and i == 0):
            if loc != regs.pop(0):
                return False
            continue
        if conv == "__thiscall" and i == 0:
            return False
        if loc != f"Stack:{stack}":
            return False
        stack += (size + 3) // 4 * 4
    callee_pops = conv in ("__stdcall", "__fastcall", "__thiscall")
    if purge != (stack - 4 if callee_pops else 0) and purge < 0x10000:  # (0x7fffffff: it does not return)
        return False
    return ret is None or ret[0] in ("<VOID>", "EAX", "AL", "AX", "EDX", "ST0")


def _asm_text(text):
    """the inline assembly of a source: __asm/_asm { ... } blocks and __asm lines (a macro's too)"""
    out = []
    for m in re.finditer(r"\b_?_asm\s*\{(.*?)\}", text, re.S):
        out.append((m.start(1), m.group(1)))
    for m in re.finditer(r"\b_?_asm\b(?!\s*\{)([^\n\\]*?)(?=\b_?_asm\b|\\?\n|$)", text):
        out.append((m.start(1), m.group(1)))
    return out


_ADDR_SYM = re.compile(r"\b([A-Za-z_]\w*?_([0-9a-fA-F]{8}))\b(?!_rt[0-9a-fA-F]{8})")
_ASM_REF = re.compile(r"\b(call|jmp|j[a-z]{1,3}|loop\w*)\s+(?:near\s+|short\s+)?(?:dword ptr\s+)?([A-Za-z_]\w*)|"
                      r"\b(push|mov\s+\w+\s*,|lea\s+\w+\s*,)\s*(?:offset\s+)([A-Za-z_]\w*)", re.I)


def _reviewed(sol, cfg, codes):
    rpath = cfg.get("refcheck_reviewed")
    rf = Path(rpath) if rpath else sol / "refcheck_reviewed.tsv"
    reviewed = set()
    if rf.exists():
        for ln in rf.read_text(encoding="utf-8").splitlines():
            p = ln.split("\t")
            if len(p) >= 3 and not ln.startswith("#") and p[1] in codes:
                reviewed.add((p[0].lower(), p[1], p[2].lower()))
    return rf, reviewed


def abicheck(sol, files):
    """<P>B1 - inline assembly naming a game function by its address-named symbol (Name_<addr>): CALL, JMP, a Jcc, or
    its address taken (push/mov/lea offset). Such a symbol is the game's entry where no C++ defines the function and,
    before coffren renamed the C++ behind hooks (rename_hooked), was the C++ function where its source is built - the
    startup crash of an Unproven build: a thunk passing its output in ESI ran the __cdecl C++ replacement of the
    callee, which read it from the stack. Call it by its address (the program header's <Name>_call, or a
    pointer of the address: call dword ptr [target]). The C++ calls of such symbols are checked on the objects, by
    their decorated names (objcheck, <P>B3). A file's own function (its address in its name, its <P>_REPLACE lines) is
    not counted. Skipped: a line of refcheck_reviewed.tsv (address, <P>B1, the callee's address, why)."""
    gen = sol / "gen"
    cfgp = gen / f"{DRIVER}.json"
    cfg = json.loads(cfgp.read_text(encoding="utf-8")) if cfgp.exists() else {}
    fn = functions(sol) if (gen / "functions.tsv").exists() else {}
    rf, reviewed = _reviewed(sol, cfg, (f"{P}B1",))
    errs = []
    for f in files:
        f = Path(f)
        text = f.read_text(encoding="utf-8", errors="replace")
        text = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text, flags=re.S)
        text = re.sub(r"//[^\n]*", "", text)
        own = {int(x, 16) for x in REPLACE.findall(text)}
        m = re.match(r"([0-9a-fA-F]{8})(_|\.|$)", f.name)
        if m:
            own.add(int(m.group(1), 16))
        addr = f"0x{min(own):08x}" if own else f.name
        for at, body in _asm_text(text):
            for c in _ASM_REF.finditer(body):
                op, sym = (c.group(1), c.group(2)) if c.group(1) else (c.group(3).split()[0], c.group(4))
                s = _ADDR_SYM.fullmatch(sym)
                if not s:
                    continue
                ea = int(s.group(2), 16)
                if ea in own or (fn and ea not in fn) or (addr, f"{P}B1", f"0x{ea:08x}") in reviewed:
                    continue
                line = text.count("\n", 0, at + c.start()) + 1
                errs.append(f"{f}({line}): error {P}B1: {op.lower()} {sym} in inline assembly - a game function by its "
                            f"symbol: call it by its address (0x{ea:08x})")
    for e in errs:
        print(e)
    if errs:
        fail(f"{DRIVER}: {len(errs)} game function(s) named in inline assembly; one checked against the original's "
                 f"code goes into {rf} (address, {P}B1, callee address, why)")


# ---------------------------------------------------------------------------------------------- MSVC's decoration
_MPRIM = {"C": 1, "D": 1, "E": 1, "F": 2, "G": 2, "H": 4, "I": 4, "J": 4, "K": 4, "M": 4, "N": 8, "O": 8}
_MPRIM_ = {"J": 8, "K": 8, "N": 1, "W": 2, "D": 1, "E": 1, "F": 2, "G": 2, "H": 4, "I": 4, "S": 2, "U": 4}
_MCONV = {"A": "__cdecl", "B": "__cdecl", "E": "__thiscall", "F": "__thiscall", "G": "__stdcall", "H": "__stdcall",
          "I": "__fastcall", "J": "__fastcall"}


def _mskip_name(s, j):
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
    """(the bytes a parameter of the mangled type at s[i] is, the index past it); bytes None: not known (a class by
    value); index -1: not read"""
    if i >= len(s):
        return None, -1
    c = s[i]
    if c.isdigit():
        n = int(c)
        return (refs[n] if n < len(refs) else None), i + 1
    if c in _MPRIM:
        return _MPRIM[c], i + 1
    if c == "X":
        return 0, i + 1
    if c == "_":
        return _MPRIM_.get(s[i + 1:i + 2]), i + 2
    if c in "PQRSAB":
        j = i + 1
        if s[j:j + 1] == "E":  # __ptr64
            j += 1
        if s[j:j + 1] == "6":  # a function's pointer: its convention, return and parameters
            sig = _msig(s, j + 2, [])
            return 4, sig[1]
        n, k = _mtype(s, j + 1, refs)  # the pointee, after its const/volatile
        return 4, k
    if c in "UVT":
        return None, _mskip_name(s, i + 1)
    if c == "W":
        return 4, _mskip_name(s, i + 2)
    return None, -1


def _msig(s, i, refs):
    """([the parameters' bytes], the index past the list) from a return type at s[i]; None: not read"""
    if s[i:i + 1] == "?":  # a class returned by value: ?A + type
        i += 2
    if s[i:i + 1] == "@":  # a constructor's or destructor's: no return type
        i += 1
    else:
        n, i = _mtype(s, i, refs)
    if i < 0:
        return None, -1
    if s[i:i + 1] == "X":
        return [], i + 2
    sizes = []
    while i < len(s) and s[i] not in "@Z":
        start = i
        n, i = _mtype(s, i, refs)
        if i < 0:
            return None, -1
        if i - start > 1:
            refs.append(n)
        sizes.append(n)
    return sizes, i + (2 if s[i:i + 1] == "@" else 1)


def decoration(name):
    """(convention, [each parameter's bytes, a member's this first] or None) a decorated name says: _f __cdecl,
    _f@N __stdcall and @f@N __fastcall (N bytes: their count unknown - None, N), a C++ name's own; None when it says
    nothing read here (a template, a variable)"""
    m = re.fullmatch(r"([_@])(\w+?)(?:@(\d+))?", name)
    if m:
        conv = "__fastcall" if m.group(1) == "@" else "__stdcall" if m.group(3) else "__cdecl"
        return conv, None, int(m.group(3)) if m.group(3) else None
    k = name.find("@@")
    if not name.startswith("?") or k < 0:
        return None
    s = name[k + 2:]
    if s[:1] in "YZ" or s[:1] in "CDKLST":  # a function, a static member: its convention
        i, this = 2, False
    elif s[:1] in "ABEFIJMNQRUV":  # a member: this's const/volatile, then its convention
        i, this = 3, True
    else:
        return None
    conv = _MCONV.get(s[i - 1:i])
    sizes = _msig(s, i, [])[0] if conv else None
    if conv is None:
        return None
    if sizes is not None and this:
        sizes = [4] + sizes
    return conv, sizes, None


def objcheck(sol, objs):
    """<P>B3 - an object's reference to a game function whose convention passes arguments in registers (the program header's
    "register arguments") under a decorated name that does not pass them so. Such a name links to the game's entry
    (aliases; the C++ behind a hook is <name>_impl: rename_hooked), so a call through it - or its address taken as a
    callback - must be of the function's own convention: __thiscall (this in ECX) or __fastcall (ECX, EDX) with the
    stack words and the RET the header says, as many parameters. Read from the objects, not the text: every form of
    call (::f, (f)(x), a macro's, a case's) is a reference. Not counted: src/matched's objects (the original's bytes),
    a source's own function, the adapters of an LTCG round's glue (<name>_rt<addr>). Skipped: a line of
    refcheck_reviewed.tsv (address, <P>B3, the callee's address, why)."""
    sol = Path(sol)
    gen = sol / "gen"
    cfgp = gen / f"{DRIVER}.json"
    cfg = json.loads(cfgp.read_text(encoding="utf-8")) if cfgp.exists() else {}
    hp = gen / cfg.get("header", HEADER)
    abis = register_abis(hp.read_text(encoding="utf-8", errors="replace") if hp.exists() else "")
    if not abis:
        return
    mat = {f.stem.lower() for f in matched(sol).values()}
    rf, reviewed = _reviewed(sol, cfg, (f"{P}B3",))
    errs = []
    for p in objs:
        stem = Path(p).stem.lower()
        base = stem[:-5] if stem.endswith(".glue") else stem
        if base in mat:
            continue
        m = re.match(r"([0-9a-f]{8})(_|$)", base)
        own = int(m.group(1), 16) if m else None
        addr = f"0x{own:08x}" if own is not None else base
        for name, sec, storage in symbols(p):
            if storage != 2 or sec != 0 or name.startswith("_rt_") or re.search(r"_rt[0-9a-fA-F]{8}", name):
                continue
            if name.startswith(f"_{LOW}_"):  # an address label of a symbol header (a symbol header a source tree generates), not a call
                continue
            core = re.match(r"\?([^@]*)", name).group(1) if name.startswith("?") else _undecorated(name)[1]
            t = re.search(r"_([0-9a-fA-F]{8})$", core)
            if not t:
                continue
            ea = int(t.group(1), 16)
            if ea == own or ea not in abis or (addr, f"{P}B3", f"0x{ea:08x}") in reviewed:
                continue
            params, ret, purge = abis[ea]
            d = decoration(name)
            ok = False
            if d is not None:
                conv, sizes, nbytes = d
                ok = abi_fits(conv, params, ret, purge, len(sizes) if sizes is not None else None)
                if ok and sizes is not None and None not in sizes:
                    ok = all((a > 4) == (p[2] > 4) for a, p in zip(sizes, params))
                if ok and nbytes is not None:  # _f@N / @f@N: N, every parameter's bytes
                    ok = nbytes == sum((p[2] + 3) // 4 * 4 for p in params)
            if not ok:
                where = ", ".join(f"{n} {loc}" for n, loc, size in params)
                how = f"as {d[0]}" + (f" of {len(d[1])} parameter(s)" if d and d[1] is not None else "") if d else \
                    "by a name whose convention is not read"
                errs.append(f"{p}: error {P}B3: {name} (0x{ea:08x}) referred to {how}; the function takes {where} "
                            f"(RET {purge}): call it through {HEADER}'s _call adapter")
    for e in errs:
        print(e)
    if errs:
        fail(f"{DRIVER}: {len(errs)} reference(s) of register-convention game functions by another convention; one "
                 f"checked against the original's code goes into {rf} (address, {P}B3, callee address, why)")


class _Image:
    """a PE file's bytes by virtual address, enough to read a string"""

    def __init__(self, data):
        self.d = data
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        self.base = struct.unpack_from("<I", data, pe + 24 + 28)[0]
        n = struct.unpack_from("<H", data, pe + 6)[0]
        so = pe + 24 + struct.unpack_from("<H", data, pe + 20)[0]
        self.secs = [struct.unpack_from("<IIII", data, so + 40 * i + 8) for i in range(n)]

    def read(self, va, n):
        for vs, sva, rs, ro in self.secs:
            off = va - self.base - sva
            if 0 <= off < vs:
                return bytes(self.d[ro + off:ro + min(off + n, rs)])
        return b""


KEEP = 0x00F00000 | 0x1000 | 0x01000000 | 0x800 | 0x200  # alignment, COMDAT, relocation overflow, remove, info
MAP = {b".text": (b".cdat", 0xC0000040), b".rdata": (b".crdat", 0x40000040),
       b".data": (b".cdat", 0xC0000040), b".bss": (b".cbs", 0xC0000080),
       b".xdata": (b".crdat", 0x40000040)}  # a C++ EH frame's tables (FuncInfo, unwind map): read-only data


def comdat_code(d, first, nsec, symtab, nsym, size):
    """{name: digest} of the external functions an object defines in COMDAT sections of their own: the code with
    each relocation field zeroed, and each relocation's addend (table[0] and table[1] differ only there) and target:
    by name, a static one by what it holds (its section's bytes and relocations in turn, once each)"""
    secfmt = "<i" if size == 20 else "<h"
    strtab = symtab + size * nsym
    syms, i = [], 0
    while i < nsym:
        o = symtab + size * i
        raw = d[o:o + 8]
        if raw[:4] == b"\0\0\0\0":
            s = strtab + struct.unpack_from("<I", raw, 4)[0]
            name = bytes(d[s:d.index(b"\0", s)]).decode("latin-1")
        else:
            name = bytes(raw).rstrip(b"\0").decode("latin-1")
        value = struct.unpack_from("<I", d, o + 8)[0]
        sec = struct.unpack_from(secfmt, d, o + 12)[0]
        typ = struct.unpack_from("<H", d, o + size - 4)[0]
        storage, naux = d[o + size - 2], d[o + size - 1]
        syms.append((name, value, sec, typ, storage))
        syms.extend([None] * naux)
        i += 1 + naux

    def digest(no, seen):
        h = first + 40 * (no - 1)
        rsize, rptr, relptr = struct.unpack_from("<III", d, h + 16)
        nrel = struct.unpack_from("<H", d, h + 32)[0]
        code = bytearray(d[rptr:rptr + rsize]) if rptr else bytearray(rsize)
        tgt = []
        for k in range(nrel):
            off, idx, rt = struct.unpack_from("<IIH", d, relptr + 10 * k)
            addend = int.from_bytes(code[off:off + 4], "little")
            code[off:off + 4] = bytes(4)
            t = syms[idx] if 0 <= idx < len(syms) else None
            if t and (t[2] <= 0 or t[4] == 2 or t[2] > nsec):
                what = t[0]
            elif t and t[2] not in seen:
                seen.add(t[2])
                what = f"local:{t[1]}:{digest(t[2], seen)}"
            else:
                what = f"local:{t[1] if t else '?'}"  # its own section (a jump table), or one on the way here
            tgt.append(f"{off}:{rt}:{addend}:{what}")
        return hashlib.sha256(bytes(code) + "|".join(tgt).encode()).hexdigest()

    out = {}
    for s in syms:
        if not s or s[4] != 2 or not s[3] & 0x20 or s[2] <= 0 or s[1] != 0 or s[2] > nsec:
            continue
        if struct.unpack_from("<I", d, first + 40 * (s[2] - 1) + 36)[0] & 0x1000:
            out[s[0]] = digest(s[2], {s[2]})
    return out


def coffren(objs):
    """the MSVC linker puts code sections before data ones and .rsrc last: C++ code and data renamed to data sections
    (same name lengths), merged into the solution's section after the program's; execute is given back after linking.
    Checked on the way: no static initializer (<P>C2), and no function name two objects define as COMDATs of
    different code (<P>C3) - the linker keeps one of them, and the other source silently runs another class's member
    (two sources' local types of one name)"""
    comdats = {}
    for path in objs:
        raw = Path(path).read_bytes()
        d = bytearray(raw)
        sig1, sig2 = struct.unpack_from("<HH", d, 0)
        if sig1 == 0 and sig2 == 0xFFFF:  # /bigobj: ANON_OBJECT_HEADER_BIGOBJ, 20-byte symbols
            machine = struct.unpack_from("<H", d, 6)[0]
            nsec, symtab, nsym = struct.unpack_from("<III", d, 44)
            first, strtab = 56, symtab + 20 * nsym
        else:
            machine, nsec = sig1, sig2
            symtab, nsym = struct.unpack_from("<II", d, 8)
            first, strtab = 20 + struct.unpack_from("<H", d, 16)[0], symtab + 18 * nsym
        if machine != 0x14C:
            sys.exit(f"{path}: error {P}C1: not an x86 COFF object (/GL makes IL objects: turn it off)")
        size = 20 if sig1 == 0 and sig2 == 0xFFFF else 18
        for name, digest in comdat_code(d, first, nsec, symtab, nsym, size).items():
            comdats.setdefault(name, {}).setdefault(digest, path)
        for i in range(nsec):
            h = first + 40 * i
            nm = bytes(d[h:h + 8])
            if nm.startswith(b"/"):
                s = strtab + int(nm[1:].rstrip(b"\0"))
                full, loc = bytes(d[s:d.index(b"\0", s)]), s
            else:
                full, loc = nm.rstrip(b"\0"), h
            if full.startswith((b".CRT$X", b".tls")):
                fail(f"{path}: error {P}C2: {full.decode()} - a static object with a constructor/destructor or "
                         f"thread_local: no runtime runs them (initialize it in a function)")
            for k, (v, ch) in MAP.items():
                if full == k or full.startswith(k + b"$"):
                    d[loc:loc + len(k)] = v
                    old = struct.unpack_from("<I", d, h + 36)[0]
                    struct.pack_into("<I", d, h + 36, (old & KEEP) | ch)
                    break
        if d != raw:  # an object done by an earlier build keeps its time: nothing to link again for it
            Path(path).write_bytes(bytes(d))
    clash ={n: v for n, v in comdats.items() if len(v) > 1}
    for name, by in sorted(clash.items()):
        print(f"{list(by.values())[0]}: error {P}C3: {name} is defined with different code in "
              + ", ".join(Path(p).name for p in by.values())
              + " - the linker keeps one (rename the sources' local types)")
    if clash:
        fail()


ADDR = re.compile(r"_([0-9A-Fa-f]{8})(?![0-9A-Fa-f])")


def symbols(path):
    """[(name, section number, storage class)] of a COFF object's symbol table (plain or /bigobj)"""
    d = Path(path).read_bytes()
    sig1, sig2 = struct.unpack_from("<HH", d, 0)
    if sig1 == 0 and sig2 == 0xFFFF:
        symtab, nsym = struct.unpack_from("<II", d, 48)
        size, secfmt = 20, "<i"
    else:
        symtab, nsym = struct.unpack_from("<II", d, 8)
        size, secfmt = 18, "<h"
    strtab = symtab + size * nsym
    out, i = [], 0
    while i < nsym:
        o = symtab + size * i
        raw = d[o:o + 8]
        if raw[:4] == b"\0\0\0\0":
            s = strtab + struct.unpack_from("<I", raw, 4)[0]
            name = d[s:d.index(b"\0", s)].decode("latin-1")
        else:
            name = raw.rstrip(b"\0").decode("latin-1")
        sec = struct.unpack_from(secfmt, d, o + 12)[0]
        storage, naux = d[o + size - 2], d[o + size - 1]
        out.append((name, sec, storage))
        i += 1 + naux
    return out


def directives(path, lines):
    """an x86 object of one .drectve section: linker directives (/ALTERNATENAME:...) the link takes like command-line
    options - MSBuild hands the linker its options in a response file of its own, and @file does not nest"""
    text = (" " + " ".join(lines) + " ").encode("ascii")
    hdr = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 0, 0)
    sec = b".drectve" + struct.pack("<IIIIIIHHI", 0, 0, len(text), 20 + 40, 0, 0, 0, 0, 0x00100A00)
    if not Path(path).exists() or Path(path).read_bytes() != hdr + sec + text:
        Path(path).write_bytes(hdr + sec + text)




def hooked(sol, objs):
    """{object path: {address}} of the objects of a source whose <P>_REPLACE lines name a hook (RT_HOOK_..: the game
    calls the function in registers, the C++ behind it is __cdecl) - its own object and its glue's (<stem>.glue.obj);
    every hooked address of the file. The sources read are the .cpp files under src/ whose objects are linked (not
    src/user_kept), whatever the configuration"""
    stems = {}
    for p in objs:
        stems.setdefault(Path(p).stem.lower(), []).append(p)
    out = {}
    for f in sorted((Path(sol) / "src").rglob("*.cpp")):
        if f.relative_to(Path(sol) / "src").parts[:1] == ("user_kept",):
            continue
        base = f.stem[:-5] if f.stem.lower().endswith(".glue") else f.stem
        mine = stems.get(base.lower(), []) + stems.get(base.lower() + ".glue", [])
        if not mine:
            continue
        text = f.read_text(encoding="utf-8", errors="replace")
        text = re.sub(r"/\*.*?\*/", "", re.sub(r"//[^\n]*", "", text), flags=re.S)
        for m in REPLACE_IMPL.finditer(text):
            ea = int(m.group(1), 16)
            if m.group(2).lower().endswith(f"_{ea:08x}"):  # the function itself: its own convention
                continue
            for p in mine:
                out.setdefault(p, set()).add(ea)
    return out


def _undecorated(name):
    """(prefix, name, suffix) of a C symbol: _f, _f@8 (__stdcall), @f@8 (__fastcall); a C++ name: ("?", its own name,
    the rest)"""
    if name.startswith("?"):
        k = name.find("@")
        return ("?", name[1:k], name[k:]) if k > 0 else ("", name, "")
    m = re.fullmatch(r"([_@]?)(\w+?)(@\d+)?", name)
    return (m.group(1), m.group(2), m.group(3) or "") if m else ("", name, "")


def rename_impls(path, eas):
    """the object's external function symbols of the game functions at eas (<name>_<addr>, or a C++ name of that own
    name; defined or referenced) renamed <name>_<addr>_impl: the C++ function behind a hook is not the game's function
    to the other objects - a reference to <name>_<addr> there links to the game's entry (aliases), which jumps to the
    hook; the hook and the glue keep theirs (a relocation names its symbol by index). Data of such a name stays.
    Returns the names renamed; done once (a name ending _impl stays)"""
    d = bytearray(Path(path).read_bytes())
    sig1, sig2 = struct.unpack_from("<HH", d, 0)
    if sig1 == 0 and sig2 == 0xFFFF:
        symtab, nsym = struct.unpack_from("<II", d, 48)
        size = 20
    else:
        symtab, nsym = struct.unpack_from("<II", d, 8)
        size = 18
    strtab = symtab + size * nsym
    strsize = struct.unpack_from("<I", d, strtab)[0]
    if strtab + strsize != len(d):
        sys.exit(f"{path}: error {P}A3: the string table is not the object's end - its symbols cannot be renamed")
    tags = {f"_{ea:08x}" for ea in eas}
    tail, done, i = bytearray(), [], 0
    while i < nsym:
        o = symtab + size * i
        raw = bytes(d[o:o + 8])
        if raw[:4] == b"\0\0\0\0":
            s = strtab + struct.unpack_from("<I", raw, 4)[0]
            name = d[s:d.index(b"\0", s)].decode("latin-1")
        else:
            name = raw.rstrip(b"\0").decode("latin-1")
        naux = d[o + size - 1]
        function = struct.unpack_from("<H", d, o + size - 4)[0] >> 4 == 2  # DTYPE_FUNCTION (0x20)
        if d[o + size - 2] == 2 and function and not name.startswith("_rt_"):
            pre, core, suf = _undecorated(name)
            if core[-9:].lower() in tags:
                new = f"{pre}{core}_impl{suf}".encode("latin-1")
                if len(new) <= 8:
                    d[o:o + 8] = new.ljust(8, b"\0")
                else:
                    d[o:o + 8] = b"\0\0\0\0" + struct.pack("<I", strsize + len(tail))
                    tail += new + b"\0"
                done.append(name)
        i += 1 + naux
    if done:
        d += tail
        struct.pack_into("<I", d, strtab, strsize + len(tail))
        Path(path).write_bytes(bytes(d))
    return done


def rename_hooked(sol, objs):
    """rename_impls on every hooked object (hooked) - before coffren digests the COMDATs (an inline function's
    reference to the C++ is then the same whether its object was compiled again or not). Returns the count renamed"""
    n = 0
    for p, eas in sorted(hooked(sol, objs).items()):
        n += len(rename_impls(p, eas))
    return n


def aliases(sol, objs, rsp):
    """the link's /ALTERNATENAME lines: every symbol the C++ declares with an address and nothing defines -> the
    export's label L<address> (the game's function, global or import slot); each src/matched function's _rt_m_<addr>
    -> its own symbol in <addr>.obj. The C++ behind the hooks has been renamed <name>_impl before (rename_hooked): a
    reference of another object to the game function at its address is the game's entry, as it is in a
    configuration that does not build it"""
    sol = Path(sol)
    labels = set(re.findall(r"^PUBLIC L([0-9a-f]{8})$", (sol / "gen" / "asm" / "public.inc").read_text(encoding="utf-8"),
                            re.M))
    mat = matched(sol)
    defined, undefined, lines, bad = set(), {}, [], 0
    for p in objs:
        for name, sec, storage in symbols(p):
            if storage != 2:  # external symbols only
                continue
            if sec > 0:
                defined.add(name)
            elif sec == 0:
                undefined.setdefault(name, p)
        # a source's own /alternatename (a library member aliased to the game's function <Name>_<addr>): its target is
        # wanted as if referenced - an address-named one gets its alias here like any other
        for tgt in re.findall(rb"/alternatename:[^=\s\"]+=([^\s\"]+)", Path(p).read_bytes(), re.I):
            undefined.setdefault(tgt.decode("latin-1"), p)
    for name, p in sorted(undefined.items()):
        tags = ADDR.findall(name)
        if name in defined or not tags or name.startswith("_rt_"):
            continue
        tag = tags[-1].lower()
        if tag not in labels:
            print(f"{p}: error {P}A1: {name} names 0x{tag}, but the export has no label there (not a function, global "
                  f"or import slot the database knows)")
            bad += 1
            continue
        lines.append(f"/ALTERNATENAME:{name}=L{tag}")
    for ea, f in sorted(mat.items()):
        obj = next((p for p in objs if Path(p).stem.lower() == f.stem.lower()), None)
        syms = [n for n, sec, st in (symbols(obj) if obj else []) if st == 2 and sec > 0 and
                any(t.lower() == f"{ea:08x}" for t in ADDR.findall(n))]
        if len(syms) != 1:
            print(f"{f}: error {P}A2: {len(syms)} functions named with _{ea:08x} in it (one needed)")
            bad += 1
            continue
        lines.append(f"/ALTERNATENAME:_rt_m_{ea:08x}={syms[0]}")
    if bad:
        fail()
    directives(rsp, lines)
    print(f"{DRIVER}: {len(lines)} link alias(es): C++ names -> the game's labels, src/matched entries -> their functions")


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


def replace_inc(sol, exe):
    """the replace.inc this exe was assembled with: its configuration's (<exe's folder>/obj, the project's IntDir), else
    gen/asm's (prebuild without an intdir)"""
    own = Path(exe).parent / "obj" / "replace.inc"
    return own if own.exists() else Path(sol) / "gen" / "asm" / "replace.inc"


def build_all(sol, configs=("Release", "Unproven")):
    """the configurations built at once (their cl count shared: EnforceProcessCountAcrossBuilds), each one's log in
    build/<configuration>.log. Exit 0 only when all of them built"""
    import subprocess
    import time
    sol = Path(sol)
    vswhere = Path(os.environ.get("ProgramFiles(x86)", "")) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
    found = subprocess.run([str(vswhere), "-latest", "-products", "*", "-requires", "Microsoft.Component.MSBuild", "-find",
                            "MSBuild\\**\\Bin\\MSBuild.exe"], capture_output=True, text=True).stdout.split("\n")[0].strip()
    if not found:
        sys.exit(f"{DRIVER}: no MSBuild.exe (vswhere)")
    (sol / "build").mkdir(exist_ok=True)
    runs, t0 = [], time.time()
    for c in configs:
        log = open(sol / "build" / f"{c}.log", "w", encoding="utf-8", errors="replace")
        runs.append((c, log, subprocess.Popen(
            [found, str(next(sol.glob("*.sln"))), f"-p:Configuration={c}", "-p:Platform=x86", "-m", "-nr:false", "-v:m"]
            + [f"-p:{p}" for p in os.environ.get(f"{DRIVER.upper()}_PROPS", "").split()], stdout=log, stderr=subprocess.STDOUT)))
    bad = 0
    for c, log, p in runs:
        rc = p.wait()
        log.close()
        print(f"{DRIVER}: {c}: exit {rc}, {time.time() - t0:.0f} s, log {log.name}")
        bad |= rc != 0
    sys.exit(1 if bad else 0)


# the sections rt vsproj assembles under another name (rt_vs.SECTION_ALIASES), named back after linking
SECTION_NAMES = {".rsrd": ".rsrc", ".gfidz": ".gfids", ".tlz": ".tls"}


def postlink(sol, exe, game):
    sol, exe = Path(sol), Path(exe)
    cfg = json.loads((sol / "gen" / f"{DRIVER}.json").read_text(encoding="utf-8"))
    o = Path(cfg["original"]).read_bytes()
    n = bytearray(exe.read_bytes())
    pn, sn = sections(n)
    for name, h, va, vs, ro, rs in sn:
        if name in SECTION_NAMES:
            n[h:h + 8] = SECTION_NAMES[name].encode().ljust(8, b"\0")
        if name == SECTION:
            struct.pack_into("<I", n, h + 36, 0xE0000060)  # code + initialized data, execute, read, write
    po, so = sections(o)
    pn, sn = sections(n)
    names = {s[0]: s for s in sn}
    for name, h, va, vs, ro, rs in so:  # the original's sections where they were: its RVAs stay valid
        if name not in names or names[name][2] != va:
            sys.exit(f"{exe}: error {P}L1: section {name} is not at the original's rva 0x{va:x}")
    extra = [s[0] for s in sn if s[0] not in {x[0] for x in so}]
    if any(s[2] < max(x[2] for x in so) for s in sn if s[0] in extra):
        sys.exit(f"{exe}: error {P}L2: an added section ({extra}) before the original's last one")
    # the original's loader fields: file characteristics, entry, versions, subsystem .. data directories
    oo, on = po + 24, pn + 24
    n[pn + 22:pn + 24] = o[po + 22:po + 24]
    n[on + 16:on + 20] = o[oo + 16:oo + 20]
    n[on + 40:on + 56] = o[oo + 40:oo + 56]
    n[on + 68:on + 96] = o[oo + 68:oo + 96]
    n[on + 96:on + 224] = o[oo + 96:oo + 224]
    for k in (4, 5):  # certificates, base relocations
        n[on + 96 + 8 * k:on + 104 + 8 * k] = bytes(8)
    n[on + 64:on + 68] = bytes(4)
    # no relocations for the C++ code: an ASLR original (DYNAMIC_BASE) loads at its base from now on
    struct.pack_into("<H", n, on + 70, struct.unpack_from("<H", n, on + 70)[0] & ~0x40)
    exe.write_bytes(bytes(n))
    # every byte of the original's sections the same, but the jumps at the replaced entries
    fn = functions(sol)
    inc = replace_inc(sol, exe).read_text(encoding="utf-8")
    rep = sorted(int(x, 16) for x in re.findall(r"^RT_R_([0-9a-f]{8}) EQU", inc, re.M))
    base = cfg["image_base"]
    allowed = [(ea - base, ea - base + fn[ea][1]) for ea in rep]
    bad = []
    for name, h, va, vs, ro, rs in so:
        size = min(vs, rs)
        a = o[ro:ro + size]
        nm = names[name]
        c = bytes(n[nm[4]:nm[4] + min(size, nm[5])]).ljust(size, b"\0")
        if a == c:
            continue
        for i in range(size):
            if a[i] != c[i] and not any(lo <= va + i < hi for lo, hi in allowed):
                bad.append(f"{name} 0x{base + va + i:08x}")
                if len(bad) >= 20:
                    break
    if bad:
        sys.exit(f"{exe}: error {P}L3: differs from the original outside the replaced entries: " + ", ".join(bad))
    mod = cfg.get("refcheck_module")  # build_refcheck.py of RETools: capstone, outside this standard-library script
    if mod and Path(mod).exists():
        import importlib.util
        spec = importlib.util.spec_from_file_location("build_refcheck", mod)
        rc = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(rc)
        if hasattr(rc, "use_naming"):  # its messages and the section by this solution's names
            rc.use_naming(P, DRIVER, SECTION)
        rc.refcheck(sol, exe, o, bytes(n), base, rep, fn, cfg.get("refcheck_reviewed"))
        if hasattr(rc, "implcheck") and rc.implcheck(exe, bytes(n), exe.with_suffix(".map")):
            sys.exit(f"{exe}: error {P}L9: a source calls the C++ behind another one's hook")
    else:
        print(f"{DRIVER}: warning {P}L0: no reference check module ({mod or f'gen/{DRIVER}.json names none'}): "
              f"{P}L4..{P}L6 skipped")
    hdr = struct.unpack_from("<I", o, po + 24 + 60)[0]
    same_file = len(o) == len(n) and o[hdr:] == bytes(n[hdr:])
    print(f"{DRIVER}: {exe.name}: the original's sections identical" +
          (f" but the {len(rep)} replaced entries; C++ in {extra}" if rep or extra else "") +
          ("; the whole file past the headers identical to the original" if same_file else ""))
    if game:  # next to the original, named after it: <original>_vs.exe (Release), <original>_asm.exe (Asm: build/Asm/)
        tag = "vs" if exe.parent.name == "Release" else exe.parent.name.lower()
        dst = Path(game) / (Path(cfg["original"]).stem + f"_{tag}.exe")
        shutil.copyfile(exe, dst)
        print(f"{DRIVER}: copied to {dst}")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if len(sys.argv) > 2:  # every command names the solution folder first: its names
        use_naming(sys.argv[2])
    if cmd == "prebuild":
        args = (sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else "Release", sys.argv[4] if len(sys.argv) > 4 else None)
        if KEEP_GOING and args[2]:
            # MSBuild fails a step on any output line `file : error CODE:`, whatever the exit code: prebuild's errors
            # wait in DEFERRED, coffren prints them (after the compile, which then reports its own in this round)
            import contextlib
            import io
            buf = io.StringIO()
            try:
                with contextlib.redirect_stdout(buf):
                    prebuild(*args)
            except SystemExit:
                print(buf.getvalue(), end="")
                raise
            if _FAILED:
                (Path(args[2]) / DEFERRED).write_text(buf.getvalue(), encoding="utf-8")
                print(f"{DRIVER}: {len(_FAILED)} prebuild check(s) failed - their errors at coffren ({DEFERRED})")
            else:
                print(buf.getvalue(), end="")
        else:
            prebuild(*args)
    elif cmd == "coffren":
        # @file: the objects one per line (the project passes them so: a command line holds a few hundred at most)
        objs = [ln.strip() for x in sys.argv[4:] for ln in
                (Path(x[1:]).read_text().splitlines() if x.startswith("@") else [x]) if ln.strip()]
        objs = [o for o in objs if Path(o).exists()]  # a source excluded from this configuration made none
        if objs and (Path(objs[0]).parent / DEFERRED).exists():
            print((Path(objs[0]).parent / DEFERRED).read_text(encoding="utf-8"), end="")
        objcheck(sys.argv[2], objs)
        n = rename_hooked(sys.argv[2], objs)
        print(f"{DRIVER}: {n} symbol(s) of the C++ behind hooks renamed _impl")
        coffren(objs)
        aliases(sys.argv[2], objs, sys.argv[3])
        if _FAILED or (objs and (Path(objs[0]).parent / DEFERRED).exists()):
            sys.exit(f"{DRIVER}: the errors above ({DRIVER.upper()}_KEEP_GOING: every check ran)")
    elif cmd == "postlink":
        postlink(sys.argv[2], sys.argv[3], sys.argv[4] if len(sys.argv) > 4 and sys.argv[4] else "")
    elif cmd == "build":
        build_all(sys.argv[2], sys.argv[3:] or ("Release", "Unproven"))
    else:
        sys.exit(__doc__)
