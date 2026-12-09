"""Mutation tests of rt_equiv: how strong is the check? A verified source of a function (one that matches byte for
byte) gets one fault at a time - a comparison turned (<, <=, ==...), + for -, && for ||, a constant one off, an
assignment left out - each mutant is compiled with the program's compiler, its object linked by hand into a range of
its own (relocations by the address a symbol's name carries, the CRT's by the program's labels), the entry jumps
there, and run B goes on every snapshot of the function against run A. A mutant some snapshot tells apart is killed;
one every snapshot runs the same survived (a fault the snapshots do not reach, or one that changes nothing they
look at); one that compiles to the original's bytes is no fault. The killed share of the faulty ones is the strength.
"""
import re
import tempfile
from pathlib import Path

import rt_equiv as E
import rt_match
from retools.rewrite import link as linker
from retools.rewrite.link import PLACE, REL_DIR32, REL_DIR32NB, REL_REL32, SKIP_SECTION  # noqa: F401
from retools.core.crt import crt_alias_table
from rt_vs import TYPE_INFO_VFTABLE, type_info_vftable


def crt_aliases(funclist, prog=None, extra=None):
    """{link symbol: address} of the CRT functions compiled code may call, by the program's own labels (rt_vs); with
    the program's path also its type_info vftable (a catch's type descriptor points to it), as rt vsproj links it"""
    by_name = {}
    for e in funclist:
        by_name.setdefault(e[3], int(e[0], 16))
    out = {}
    for sym, names in crt_alias_table(extra).items():
        ea = next((by_name[n] for n in names if n in by_name), None)
        if ea is not None:
            out[sym] = ea
    vft = type_info_vftable(prog) if prog else None
    if vft is not None:
        out[TYPE_INFO_VFTABLE] = vft
    return out


def link(obj, entry, aliases, place=PLACE, image_base=0x400000, pointer=None):
    """retools.rewrite.link.link: ({address: bytes}, (start, end) of the placed sections) of the object in place of
    the original; E.EquivError on a symbol nothing gives an address"""
    try:
        return linker.link(obj, entry, aliases, place, image_base, pointer)
    except linker.LinkError as e:
        raise E.EquivError(str(e)) from None


# ---- mutants of a source
MUTATIONS = [
    ("<= to <", r"<=", "<"), ("< to <=", r"(?<![<\-])<(?![<=])", "<="), (">= to >", r">=", ">"),
    ("> to >=", r"(?<![>\-])>(?![>=])", ">="), ("== to !=", r"==", "!="), ("!= to ==", r"!=", "=="),
    ("&& to ||", r"&&", "||"), ("|| to &&", r"\|\|", "&&"),
    ("+ to -", r"(?<![+\-eE])\+(?![+=])", "-"), ("- to +", r"(?<![\-eE])-(?![\->=]|\d)", "+"),
    ("++ to --", r"\+\+", "--"), ("+= to -=", r"\+=", "-="), ("-= to +=", r"-=", "+="),
    ("constant + 1", r"(?<![\w.])(0x[0-9a-fA-F]+|\d+)(?![\w.])", None),
]


def body_span(src, entry):
    """(start, end) of the definition's body of the function named with _<entry>: what mutants change"""
    tag = f"_{entry:08x}"
    for m in re.finditer(re.escape(tag) + r"\s*\(", src):
        i = src.index(")", m.end())
        j = i + 1
        while j < len(src) and src[j] in " \t\r\n":
            j += 1
        if j < len(src) and src[j] == "{":
            depth, k = 0, j
            while k < len(src):
                depth += {"{": 1, "}": -1}.get(src[k], 0)
                if depth == 0:
                    return j + 1, k
                k += 1
    raise E.EquivError(f"no definition of a function named with {tag}")


def mutants(src, entry, limit=None):
    """[(what, line, source)] - one change each, inside the function's body, outside comments and strings"""
    lo, hi = body_span(src, entry)
    body = src[lo:hi]
    masked = re.sub(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',
                    lambda m: " " * len(m.group(0)), body, flags=re.S)
    out = []
    for what, pat, rep in MUTATIONS:
        for m in re.finditer(pat, masked):
            if rep is None:
                v = int(m.group(1), 0)
                new = (hex(v + 1) if m.group(1).lower().startswith("0x") else str(v + 1))
            else:
                new = rep
            s = src[:lo + m.start()] + new + src[lo + m.end():]
            out.append((what, src.count("\n", 0, lo + m.start()) + 1, s))
    # an assignment left out: a statement line `x = ...;` (not a declaration with an initialiser)
    for m in re.finditer(r"^([ \t]*)([^\n;{}]*[^=!<>+\-*/%&|^\n]=[^=][^\n;]*;)[ \t]*$", masked, re.M):
        text = m.group(2).strip()
        if re.match(r"(const\s+)?[A-Za-z_][\w:<>,\s]*[\s*&]+[A-Za-z_]\w*\s*=", text):
            continue  # a declaration: leaving it out does not compile, or keeps the variable
        s = src[:lo + m.start(2)] + ";" + " " * 0 + src[lo + m.end(2):]
        out.append(("assignment left out", src.count("\n", 0, lo + m.start()) + 1, s))
    return out[:limit] if limit else out


def mutate(orig, snaps, entry, end, spec, src_text, compile_fn, aliases, boundary=None, limit=None, log=print):
    """every mutant of the source against the snapshots: {"killed", "survived", "same", "stillborn",
    "inconclusive", "survivors": [(what, line)], "strength"}"""
    base_obj, err = compile_fn(src_text)
    if base_obj is None:
        raise E.EquivError(f"the source does not compile: {err[-400:]}")
    base_code = link(base_obj, entry, aliases)[0]
    # the source itself is the check's zero: it must be equivalent on every snapshot, or the check is broken
    for s in snaps:
        v = E.run_pair(orig, None, s, entry, end, boundary, spec, code=base_code, inside=[link_range(base_code)])[2]
        if v.verdict != "equivalent":
            raise E.EquivError(f"the source itself is not equivalent on a snapshot: {v.verdict} {v.why}")
    res = {"killed": 0, "survived": 0, "same": 0, "stillborn": 0, "inconclusive": 0, "survivors": [], "kills": []}
    for what, line, text in mutants(src_text, entry, limit):
        obj, _ = compile_fn(text)
        if obj is None:
            res["stillborn"] += 1
            continue
        try:
            code = link(obj, entry, aliases)[0]
        except E.EquivError:
            res["stillborn"] += 1
            continue
        if code == base_code:
            res["same"] += 1
            continue
        verdicts = [E.run_pair(orig, None, s, entry, end, boundary, spec, code=code,
                               inside=[link_range(code)])[2] for s in snaps]
        kinds = {v.verdict for v in verdicts}
        if "differs" in kinds:
            res["killed"] += 1
            res["kills"].append((what, line, next(v.why for v in verdicts if v.verdict == "differs")))
        elif kinds == {"equivalent"}:
            res["survived"] += 1
            res["survivors"].append((what, line))
        else:
            res["inconclusive"] += 1
        log(f"  {what} (line {line}): {'killed' if 'differs' in kinds else 'survived' if kinds == {'equivalent'} else 'inconclusive'}")
    faulty = res["killed"] + res["survived"]
    res["strength"] = round(res["killed"] / faulty, 3) if faulty else None
    return res


def link_range(code):
    """the range of a linked mutant's own code (outside the image): run B counts it as the program's code"""
    own = [a for a in code if a >= PLACE]
    return min(own), max(a + len(code[a]) for a in own)


def compiler(cfg, rt, entry, header):
    """compile_fn(source text) -> (object bytes | None, output): the project's compiler and flags, the header"""
    cl = cfg.get("match_cl")
    flags = cfg.get("match_flags") or rt_match.DEFAULT_FLAGS
    data = Path(header).read_bytes() if header else None
    from retools.core.naming import Naming
    nm = Naming.of_config(cfg)

    def compile_fn(text):
        with tempfile.TemporaryDirectory() as d:
            w = Path(d)
            (w / "cand.cpp").write_text(text, encoding="utf-8")
            if data is not None:
                (w / nm.types_header).write_bytes(data)
            return rt_match.compile_src(w / "cand.cpp", w, cl, f"{flags} /D{nm.self_define(entry)}", rt)
    return compile_fn


def verified_source(project_dir, entry):
    """the source of the latest round that verified the function byte for byte (match/<round>/src/<addr>.cpp)"""
    import json
    best = None
    for v in Path(project_dir, "match").glob("*/verified.jsonl"):
        for ln in v.read_text(encoding="utf-8").splitlines():
            r = json.loads(ln)
            if r.get("verdict") == "match" and int(r["addr"], 16) == entry:
                src = v.parent / "src" / f"{entry:08x}.cpp"
                if src.exists() and (best is None or v.stat().st_mtime > best[0]):
                    best = (v.stat().st_mtime, src)
    return best[1] if best else None


def mutate_cli(cfg, b, a, rt, out):
    """rt equiv mutate <addr> [--src FILE] [--limit N]: the strength of the check on the function's snapshots"""
    import json
    import sys
    if len(a.args) != 1:
        raise rt.RtError("equiv mutate <addr> [--src <file.cpp>] [--limit N]")
    f = b.call("resolve", at=a.args[0]).get("function")
    if not f:
        raise rt.RtError(f"equiv mutate: {a.args[0]} is in no function")
    entry = int(f["entry"], 16)
    src = Path(a.src) if a.src else verified_source(rt.project_dir(cfg["name"]), entry)
    if not src or not src.exists():
        raise rt.RtError(f"equiv mutate: no verified source of 0x{entry:08x} (--src)")
    snaps = [E.Snapshot.load(p) for p in sorted((out / f"{entry:08x}").glob("*.snap"))] \
        if (out / f"{entry:08x}").exists() else []
    if not snaps:
        raise rt.RtError(f"equiv mutate: no snapshots of 0x{entry:08x} (rt equiv capture)")
    from retools.core import resources
    spec = E.read_specs(resources.of_config(cfg, rt.project_dir(cfg["name"]))).get(entry)
    if spec is None:
        raise rt.RtError(f"equiv mutate: 0x{entry:08x} has no prototype in the journal (rt sig)")
    end = E.extent(E.function_blocks(b, entry))[1]
    try:
        r = mutate(E.PeImage(cfg["binary"]), snaps, entry, end, spec, src.read_text(encoding="utf-8"),
                   compiler(cfg, rt, entry, rt_match.header_path(cfg, rt)), crt_aliases(b.call("funclist"), extra=cfg.get("crt_aliases")),
                   E.load_boundary(rt, cfg, b), a.limit, log=lambda s: print(s, file=sys.stderr))
    except E.EquivError as e:
        raise rt.RtError(f"equiv mutate: {e}")
    rec = {"addr": f"0x{entry:08x}", "name": f["name"], "source": str(src), "snapshots": len(snaps),
           **{k: r[k] for k in ("killed", "survived", "same", "stillborn", "inconclusive", "strength")},
           "survivors": [f"{w} (line {ln})" for w, ln in r["survivors"]]}
    with open(rt.project_dir(cfg["name"]) / "equiv" / "mutations.jsonl", "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\n")
    print(f"{rec['addr']} {rec['name']}: {r['killed']} of {r['killed'] + r['survived']} faults found on "
          f"{len(snaps)} snapshots (strength {r['strength']}); {r['same']} the same code, {r['stillborn']} not "
          f"compiled, {r['inconclusive']} inconclusive")
    for s in rec["survivors"]:
        print(f"  survived: {s}")
    return 0
