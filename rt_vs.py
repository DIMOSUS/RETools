"""rt vsproj <dir>: a Visual Studio solution that builds the program from the database byte for byte (the MASM export
of rt asm) and takes C++ in place of its functions, one at a time.

    rt -p <project> vsproj <dir> [--force] [--fresh]

<dir>/gen (regenerated every run, keep it out of version control):
  asm/program.asm + part_NNN.inc   the export, each function's entry under a guard: with RT_R_<addr> defined its first
                                   6+ bytes become JMP dword ptr [<the pointer <P>_REPLACE defines>] and INT3 filler - the
                                   rest of the body stays where it was, so nothing else moves: jump tables, funclets, data
                                   and every other function keep their addresses
  asm/public.inc                   the CRT functions of the program that compiled C++ may call (memset, _ftol2, __allmul..)
  <program>.h                      rt header: types, addresses, _call / RT_HOOK_ adapters
  functions.tsv                    every function: entry, name, whether its entry can take the jump (and why not)
  <driver>.props                   what the project file takes from the database: alignment, merges, CRT aliases, paths
  solution.json                    the solution's names (retools/core/naming.py, rt.json "naming"): the macros'
                                   prefix <P>, the headers, the build driver, the C++ section
The solution itself (<name>.sln, <name>.vcxproj, tools/<driver>.py, include/<p>_replace.h, src/<p>_support.cpp,
README.md) is written when missing (--force: again, src/ never). replace.inc is written before each build from the
<P>_REPLACE lines of src, in the configuration's build/<configuration>/obj (tools/<driver>.py prebuild): both can build
at once.

C++ compiles into sections of its own (tools/<driver>.py coffren renames them: .text/.rdata/.data/.bss -> .cdat/.crdat/
.cbs as data, so the linker puts them after every section of the program, the resources' included - those are
assembled as .rsrd and named .rsrc again after linking), merged into one section (.<p>) after the program's. The program's
sections keep their RVAs: the original's loader fields (imports, resources, TLS, entry) stay valid and are copied in.
"""
import time
import bisect
import hashlib
import json
import re
import shutil
import struct
import sys
from pathlib import Path
from retools.rewrite import admission, buildplan, legacy_records, ownership
from retools.rewrite.evidence import Evidence
from retools.core.naming import Naming

BUILD = Path(__file__).resolve().parent / "retools" / "build"  # the driver and the templates a solution is made of


def template(rel):
    """a file of retools/build as text (any line ends of the checkout read as \\n: the files are written with
    their own below)"""
    return (BUILD / rel).read_text(encoding="utf-8")


# the CRT functions the C++ may call and the checkers know by name (retools/core/crt.py)
from retools.core.crt import CRT_ALIASES, CRT_KNOWN, crt_alias_table, crt_names  # noqa: E402,F401


EH_HANDLER = "___CxxFrameHandler3"  # without it in the program no C++ EH frame is built
TYPE_INFO_VFTABLE = "??_7type_info@@6B@"  # a thrown or caught type's descriptor points to it (type_info_vftable)
# the CRT's frame prologs: a function calling one registers an exception frame without touching FS:[0] itself
FRAME_PROLOGS = ("__EH_prolog", "__EH_prolog3", "__EH_prolog3_catch", "__EH_prolog3_GS", "__EH_prolog3_catch_GS",
                 "__SEH_prolog4", "__SEH_prolog4_GS")
# an SEH frame's (__try/__except): calling the prolog or pushing the handler. The current cl /GS- compiles __try with
# __except_handler3, which the game does not have (its __except_handler4 checks the scope table against the security
# cookie): such a function is not built
SEH_MARKS = ("__SEH_prolog4", "__SEH_prolog4_GS", "__except_handler4", "__except_handler3")
# the rt match modes the solution builds a source the same way (object: cl /c alone; ltcg is cl /GL + link /LTCG)
VS_MODES = ("object",)
PATCH = 6  # JMP dword ptr [m32]: FF 25 + the pointer's address
CODE = re.compile(r"^\s+d[bdw] .*; ([0-9a-f]{8}) ")
LABEL = re.compile(r"^L([0-9a-f]{8}) LABEL ")
DATA = re.compile(r"^\s+(db|dw|dd) (.*?)\s*(;.*)?$")


def line_bytes(line):
    """the bytes a db/dw/dd line of the export assembles to, None for anything else"""
    m = DATA.match(line)
    if not m:
        return None
    items, depth, cur = [], 0, ""
    for ch in m.group(2):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            items.append(cur)
            cur = ""
        else:
            cur += ch
    items.append(cur)
    return len(items) * {"db": 1, "dw": 2, "dd": 4}[m.group(1)]


def guard_parts(asm, entries, labels=()):
    """put each function's entry of the part files under its guard; {entry: (patch bytes or 0, why not)}. labels: entries
    that must have a label (made public for the C++ side) - one is put where nothing referred to the function"""
    info = {}
    # who refers to each label (the address of the code line a reference belongs to): a jump target within a
    # function's first bytes that only the function itself jumps to (a loop back to its start) does not keep the
    # entry from its jump - once replaced, the original's body runs no more
    refs, here = {}, None
    for part in sorted(asm.glob("part_*.inc")):
        for ln in part.read_text(encoding="utf-8").splitlines():
            m = CODE.match(ln)
            if m:
                here = int(m.group(1), 16)
            if not LABEL.match(ln):
                for lab in re.findall(r"\bL([0-9a-f]{8})\b", ln):
                    refs.setdefault(lab, set()).add(here)
    order = sorted(entries)

    def own_only(lab, a):
        """every reference to label lab is from the function at a (up to the next entry)"""
        k = bisect.bisect_right(order, a)
        end = order[k] if k < len(order) else 1 << 32
        got = refs.get(lab, set())
        return all(r is not None and a <= r < end for r in got)
    for part in sorted(asm.glob("part_*.inc")):
        lines = part.read_text(encoding="utf-8").splitlines()
        out, i = [], 0
        while i < len(lines):
            m = CODE.match(lines[i])
            a = int(m.group(1), 16) if m else None
            if a is None or a not in entries:
                out.append(lines[i])
                i += 1
                continue
            if a in labels and not (out and out[-1].startswith(f"L{a:08x} LABEL")):
                out.append(f"L{a:08x} LABEL BYTE")
            j, size, why, inner = i, 0, None, []
            while size < PATCH:
                if j >= len(lines):
                    why = "the section ends within its first bytes"
                    break
                ln = lines[j]
                if LABEL.match(ln):
                    lab = ln.split()[0]
                    if j > i and own_only(lab[1:], a):  # only the function's own (dead once replaced) code
                        inner.append((lab, size))
                        j += 1
                        continue
                    why = f"a jump target in its first {PATCH} bytes ({lab})"
                    break
                mj = CODE.match(ln)
                if j > i and mj and int(mj.group(1), 16) in entries:
                    why = f"shorter than {PATCH} bytes: the function at 0x{mj.group(1)} follows"
                    break
                n = line_bytes(ln)
                if n is None:
                    why = f"no data line within its first {PATCH} bytes ({ln.strip()[:40]})"
                    break
                size += n
                j += 1
            tag = f"{a:08x}"
            if why:
                info[a] = (0, why)
                out.append(f"IFDEF RT_R_{tag}")
                out.append(f'  .ERR <0x{tag} cannot be replaced: {why}>')
                out.append("ENDIF")
                out.append(lines[i])
                i += 1
                continue
            info[a] = (size, "")
            out.append(f"IFDEF RT_R_{tag}")
            if inner:  # the function's own jumps into its first bytes still assemble: into the dead jump
                out.append(f"rt_s_{tag} LABEL BYTE")
                out.extend(f"{lab} EQU rt_s_{tag} + {off}" for lab, off in inner)
            out.append(f"IFDEF RT_J_{tag}")  # a function of src/matched: JMP straight to its symbol (linker alias)
            out.append(f"  jmp RT_J_{tag} ; the C++ function: E9 rel32 (an external target, so never short)")
            out.append("  db " + ",".join(["0CCh"] * (size - 5)))
            out.append("ELSE")
            out.append("  db 0FFh,025h ; JMP dword ptr [the C++ side's pointer]")
            out.append(f"  dd RT_T_{tag}")
            if size > PATCH:
                out.append("  db " + ",".join(["0CCh"] * (size - PATCH)))
            out.append("ENDIF")
            out.append("ELSE")
            out.extend(lines[i:j])
            out.append("ENDIF")
            i = j
        text = "\n".join(out) + "\n"
        # sections the linker treats by name go under another one (the driver's postlink names them back): .rsrc it
        # puts after everything (the C++ section must come last), .gfids and .tls of a VS2015 image it merges away
        for name, alias in SECTION_ALIASES.items():
            text = text.replace(f'ALIAS("{name}")', f'ALIAS("{alias}")')
        part.write_text(text, encoding="utf-8", newline="\n")
    return info


SECTION_ALIASES = {".rsrc": ".rsrd", ".gfids": ".gfidz", ".tls": ".tlz"}  # back: the driver's SECTION_NAMES


def frame_functions(asm, entries, prologs=(), seh=()):
    """{entry: "eh" | "seh"} of the entries whose code registers an exception frame: a line of it touches FS:[0], or
    calls one of prologs (addresses of FRAME_PROLOGS); a function's code is its lines up to the next entry. "seh": a
    line calls or pushes one of seh (addresses of SEH_MARKS) - __try/__except, not built (SEH_MARKS); "eh": a C++ EH
    frame, its file compiled with the frame (buildplan.EH_FLAGS)"""
    calls = re.compile(r"CALL 0x(" + "|".join(f"{p:x}" for p in prologs) + r")\s*$") if prologs else None
    marks = re.compile(r"(CALL|PUSH) 0x(" + "|".join(f"{p:x}" for p in seh) + r")\s*$") if seh else None
    out, cur, is_seh = {}, None, set()
    for part in sorted(asm.glob("part_*.inc")):
        for ln in part.read_text(encoding="utf-8").splitlines():
            m = CODE.match(ln)
            if not m:
                continue
            a = int(m.group(1), 16)
            if a in entries:
                cur = a
            if cur is None:
                continue
            if "FS:[0x0]" in ln.split(";", 1)[1] or calls and calls.search(ln):
                out[cur] = "eh"
            if marks and marks.search(ln):
                is_seh.add(cur)
    return {ea: "seh" if ea in is_seh else k for ea, k in out.items()}


def type_info_vftable(prog):
    """the address of the program's type_info vftable: a type descriptor's first field (the descriptor of type_info
    itself, before its name ".?AVtype_info@@"), None when the program has none"""
    d = Path(prog).read_bytes()
    at = d.find(b".?AVtype_info@@\0")
    if at < 8:
        return None
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    base = struct.unpack_from("<I", d, pe + 0x34)[0]
    so = pe + 24 + struct.unpack_from("<H", d, pe + 20)[0]
    for i in range(struct.unpack_from("<H", d, pe + 6)[0]):
        vs, va, rs, ro = struct.unpack_from("<IIII", d, so + 40 * i + 8)
        if ro <= at - 8 < ro + rs:
            v = struct.unpack_from("<I", d, at - 8)[0]
            return v if base <= v < base + struct.unpack_from("<I", d, pe + 0x50)[0] else None
    return None


def c_ident(name):
    return re.sub(r"\W", "_", name)


_STAGE = {}  # the stage's path -> the solution's (in_place): what the run's messages name


def shown(p):
    """a path of the stage as the solution's"""
    s = str(p)
    for stage, real in _STAGE.items():
        if s.startswith(stage):
            return real + s[len(stage):]
    return s


def in_place(a, rt, run):
    """run(a) - a with out the stage of retools.rewrite.inplace - and the solution brought to what it made: written
    only where the bytes differ, deleted only where no longer made, moved where moved; a failed run leaves it as it
    was, one the solution changed under writes nothing (rt.RtError)"""
    import types
    from retools.rewrite import inplace
    out = Path(a.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    try:
        with inplace.Staged(out) as st:
            _STAGE[str(st.dir)] = str(out)
            try:
                r = run(types.SimpleNamespace(**dict(vars(a), out=str(st.dir))))
                st.commit()
            finally:
                _STAGE.pop(str(st.dir), None)
    except inplace.Changed as e:
        raise rt.RtError(str(e))
    return r


def vsproj_only_proven(cfg, a, rt, b=None):
    """rt vsproj --only proven: src/proven and src/unproven/static made again from match/proven_static.jsonl and the
    project's source list - seconds, where the full run re-checks every matched source and re-runs the equivalences on
    snapshots (minutes). It reuses gen/ of the last full run, so it refuses when the database's journals changed since
    (gen/<driver>.json keeps their sha256): the headers, hooks and replaceable entries would be stale. The solution is
    updated in place (in_place)"""
    return in_place(a, rt, lambda a2: _vsproj_only_proven(cfg, a2, rt, b))


def _vsproj_only_proven(cfg, a, rt, b=None):
    import rt_proven
    out = Path(a.out).resolve()
    gen = out / "gen"
    try:
        nm = Naming.of_solution(out)
        made = json.loads((gen / nm.driver_json).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise rt.RtError(f"vsproj --only proven: {e} - run the full rt vsproj first")
    from retools.core import resources
    project = resources.of_config(cfg, rt.project_dir(cfg["name"]))  # the journal where rt.json says
    if made.get("gen_inputs_sha256") != rt_proven.gen_inputs_sha256(project, cfg["binary"]):
        raise rt.RtError("vsproj --only proven: the database's journals or the program changed since gen/ was made "
                         "(or gen/ is of an rt vsproj that did not record them) - run the full rt vsproj")
    replaceable, framed, eh = proven_step_inputs(gen, nm)
    prog = Path(cfg["binary"])
    import hashlib
    decisions = []
    rt_proven.vsproj_proven(out, rt, cfg, replaceable, hashlib.sha256(prog.read_bytes()).hexdigest(), framed,
                            matched_path, decisions_out=decisions, bridge=b, frameless=eh)
    ownership.record(out)
    check_plan(out, rt)
    write_admission(out, decisions + kept_decisions(out), only=PROVEN_KINDS + (ownership.KEPT,))
    name = c_ident(prog.stem).lower()
    write_sources(out, name)
    write_filters(out, name, nm)
    print(f"solution: {shown(out / (name + '.sln'))} (src/proven and src/unproven/static only)")
    return 0


def frame_sets(frames, aliases):
    """(the framed functions not built - SEH frames, and every frame when the program has no EH_HANDLER -, those
    built with their C++ EH frame) of frame_functions' {entry: kind} and the link aliases found"""
    eh = {ea for ea, k in frames.items() if k == "eh"} if EH_HANDLER in aliases else set()
    return {ea for ea in frames if ea not in eh}, eh


def proven_step_inputs(gen, nm):
    """(replaceable entries, framed functions not built, functions built with their C++ EH frame) of a solution's gen/
    as the last full run wrote it (functions.tsv, the export's parts, <driver>.json's aliases): what the proven step
    takes, the same for rt vsproj and rt vsproj --only proven"""
    entries, replaceable = {}, set()
    for ln in (gen / "functions.tsv").read_text(encoding="utf-8").splitlines()[1:]:
        ea, n, patch = (ln.split("\t") + ["", "", ""])[:3]
        entries[int(ea, 16)] = n
        if patch not in ("", "0"):
            replaceable.add(int(ea, 16))
    prologs = [ea for ea, n in entries.items() if n in FRAME_PROLOGS]
    seh = [ea for ea, n in entries.items() if n in SEH_MARKS]
    aliases = json.loads((gen / nm.driver_json).read_text(encoding="utf-8")).get(
        "aliases", {})
    return (replaceable, *frame_sets(frame_functions(gen / "asm", set(entries), prologs, seh), aliases))


ADMISSION = "admission.jsonl"
PROVEN_KINDS = ("proven", "unproven/static")  # the rows rt vsproj --only proven makes again


def kept_decisions(out):
    """a Decision (refuse, kind user_kept) of each function file of src/user_kept: edited in the solution, moved out
    of the tool's folders (retools.rewrite.ownership), not built"""
    from retools.rewrite.evidence import Decision, reason
    return [Decision(ea, ownership.KEPT, "refuse", (reason("edited", "edited in the solution: kept out of the build"),),
                     rel.replace("\\", "/"), admission.CURRENT) for rel, ea in buildplan.scan(out).kept_functions()]


def write_admission(out, decisions, only=None):
    """gen/admission.jsonl, a line per Decision the importers made and carried out (address, kind, decision,
    reasons and their codes, evidence - the record's file:line -, the artifact's sha256 - the code built -,
    admission_policy) - written from the decisions, not guessed from the files; only: the kinds this run made again
    (rt vsproj --only proven) - the other rows are kept as they were"""
    path = Path(out) / "gen" / ADMISSION
    rows = [d for d in decisions if only is None or d.kind in only]
    kept = []
    if only is not None and path.exists():
        kept = [ln for ln in path.read_text(encoding="utf-8").splitlines()
                if ln.strip() and json.loads(ln).get("kind") not in only]
    lines = sorted(kept + [json.dumps(r.row()) for r in rows], key=lambda ln: (json.loads(ln)["addr"], ln))
    path.write_text("".join(ln + "\n" for ln in lines), encoding="utf-8", newline="\n")
    return rows


def check_plan(out, rt):
    """the solution's BuildPlan with an entry replaced twice in one configuration: refused (rt.RtError: exit 1),
    each with its files - before the project file is written; the build would stop at it (<P>R3, replaced twice)"""
    bad = buildplan.scan(out).conflicts()
    if bad:
        raise rt.RtError("vsproj: an entry replaced more than once - the project is not written:" + "".join(
            f"\n    {c}: 0x{ea:08x} by " + ", ".join(rels) for c, ea, rels in bad))


def vsproj_cli(cfg, b, a, rt):
    """rt: the caller's module (PE helpers, RtError). The solution is updated in place (in_place): made whole in a stage,
    then only what changed written"""
    if getattr(a, "only", None) == "proven":
        return vsproj_only_proven(cfg, a, rt, b)
    import rt_proven

    def run(a2):
        with rt_proven.headers_frozen():  # asked only after the run wrote gen/'s headers, which it never writes again
            return _vsproj_cli(cfg, b, a2, rt)
    return in_place(a, rt, run)


def _vsproj_cli(cfg, b, a, rt):
    out = Path(a.out).resolve()
    gen = out / "gen"
    asm = gen / "asm"
    asm.mkdir(parents=True, exist_ok=True)
    nm = Naming.of_config(cfg)  # the solution's names: gen/solution.json, read by the tools that see only the folder
    nm.write(out)
    # gen/'s inputs before the export reads them: an edit meanwhile makes the next --only proven refuse, not pass
    from retools.core import resources
    project = resources.of_config(cfg, rt.project_dir(cfg["name"]))  # the journal where rt.json says
    gen_inputs = __import__("rt_proven").gen_inputs_sha256(project, cfg["binary"])
    for f in asm.glob("part_*.inc"):
        f.unlink()
    res = b.call("export_asm", out=str(asm), comments=True, shift=0, rpc_timeout=3600)
    print(f"export: {res['units']} code units, {res['labels']} labels -> {shown(asm)}")
    info = b.call("info")
    base = int(info["image_base"], 16)
    prog = Path(cfg["binary"])
    name = c_ident(prog.stem).lower()
    funcs = b.call("funclist")
    entries = {}
    for e in funcs:
        try:
            ea = int(e[0], 16)
        except ValueError:
            continue
        entries[ea] = e[3]
    # the CRT functions compiled C++ may call: public labels of the program's own, linked by /ALTERNATENAME
    by_name = {}
    for ea, n in entries.items():
        by_name.setdefault(n, ea)
    aliases, missing, pub = {}, [], set()
    for sym, names in crt_alias_table(cfg.get("crt_aliases")).items():
        ea = next((by_name[n] for n in names if n in by_name), None)
        if ea is None:
            missing.append(sym)
            continue
        aliases[sym] = f"L{ea:08x}"
        pub.add(ea)
    g = guard_parts(asm, set(entries), pub)
    if pub - set(g):
        raise rt.RtError("vsproj: no code line at the CRT functions " + ", ".join(f"0x{x:08x}" for x in sorted(pub - set(g))))
    ok = sum(1 for v in g.values() if v[0])
    print(f"entries: {ok} of {len(g)} can be replaced; the others say why in gen/functions.tsv")
    with open(gen / "functions.tsv", "w", encoding="utf-8", newline="\n") as f:
        f.write("entry\tname\tpatch_bytes\tnot_replaceable\n")
        for ea in sorted(g):
            f.write(f"0x{ea:08x}\t{entries[ea]}\t{g[ea][0]}\t{g[ea][1]}\n")
    # every label public: C++ names the game's functions and data by their address (Foo_004a1230, g_Bar_00505670),
    # and the build step after compiling links each such symbol to L<address> (/ALTERNATENAME in the alias object)
    labels = set()
    for part in asm.glob("part_*.inc"):
        labels.update(re.findall(r"^L([0-9a-f]{8}) LABEL", part.read_text(encoding="utf-8"), re.M))
    vft = type_info_vftable(prog)
    if vft is not None and f"{vft:08x}" in labels:  # a thrown or caught type's descriptor: the game's type_info
        aliases[TYPE_INFO_VFTABLE] = f"L{vft:08x}"
    else:
        missing.append(TYPE_INFO_VFTABLE)
    (asm / "public.inc").write_text("; every label of the export, public for the C++ side (rt vsproj)\n" +
                                    "".join(f"PUBLIC L{x}\n" for x in sorted(labels)), encoding="utf-8", newline="\n")
    p = (asm / "program.asm").read_text(encoding="utf-8")
    p = p.replace("EXTERN ___ImageBase:BYTE\n", "EXTERN ___ImageBase:BYTE\nINCLUDE public.inc\nINCLUDE replace.inc\n", 1)
    (asm / "program.asm").write_text(p, encoding="utf-8", newline="\n")
    hdr = b.call("export_c", types=".*", functions=".*", archives=None, globals=".*", adapters=True)
    import rt_header03
    # COM methods __stdcall (the export leaves their function types without a convention: __cdecl in C++)
    (gen / nm.header).write_text(rt_header03.com_stdcall(hdr["c"], hdr), encoding="utf-8", newline="\n")
    print(f"header: {hdr['types']} types, {hdr['functions']} functions, {hdr['globals']} globals, "
          f"{hdr['adapters']} adapters -> gen/{nm.header}")
    # the C++03 one the matched sources include (rt match compiles them with it, rt_header03.py)
    import rt_header03
    h03 = b.call("export_c", types=".*", functions=".*", archives=None, globals=".*", adapters=False)
    text03, nf03, ng03 = rt_header03.convert(h03["c"], b.call("health").get("identity", ""), h03, naming=nm)
    (gen / nm.types_header).write_text(text03, encoding="utf-8", newline="\n")
    print(f"header: {nm.types_header} (C++03, {nf03} functions, {ng03} globals declared with their addresses)")
    # the project's pinned inline-asm helpers, which matched sources may include (rt match: match_asm_header)
    import rt_match
    asm_path, asm_data = rt_match.asm_header(cfg, rt) if cfg.get("match_asm_header") else (None, None)
    if asm_path is not None:
        (gen / nm.asm_header).write_bytes(asm_data)
        print(f"header: {nm.asm_header} (the pinned inline-asm helpers, {asm_path})")
    elif cfg.get("match_asm_header"):
        print(f"warning: {asm_data} - sources that include {nm.asm_header} will not build")
    sa, fa = rt.pe_alignment(prog)
    merges = dict(res.get("merges", {}))
    # /MAP: the symbols' addresses and objects, for the driver's postlink <P>L9 (build_refcheck.implcheck)
    link = (f"/ALIGN:{sa} /FILEALIGN:{fa} /NOCOFFGRPINFO /EMITTOOLVERSIONINFO:NO /EMITVOLATILEMETADATA:NO /MAP "
            + " ".join(f"/MERGE:{k}={v}" for k, v in merges.items())
            + f" /MERGE:.crdat={nm.section} /MERGE:.cdat={nm.section} /MERGE:.cbs={nm.section} "
            + " ".join(f"/ALTERNATENAME:{k}={v}" for k, v in sorted(aliases.items())))
    (gen / nm.driver_props).write_text(nm.render(PROPS).format(
        base=f"0x{base:x}", link=link, original=str(prog), python=sys.executable, header=nm.header,
        gamedir=str(prog.parent)),
        encoding="utf-8", newline="\r\n")
    (gen / nm.driver_json).write_text(json.dumps({
        "original": str(prog), "image_base": base, "aliases": aliases, "missing_aliases": missing,
        "header": nm.header, "identity": b.call("health").get("identity"),
        # the replacements' references checked by hand (the driver's postlink <P>L5/<P>L6): the project's list
        "refcheck_reviewed": str(rt.project_dir(cfg["name"]) / "refcheck_reviewed.tsv"),
        "refcheck_module": str(Path(__file__).resolve().parent / "build_refcheck.py"),  # needs capstone
        # the program's own printf-like functions (a part of their names) the driver's <P>C8 checks too: rt.json's
        **({"format_functions": list(cfg["format_functions"])} if cfg.get("format_functions") else {}),
        # what gen/ was made from (taken before the export): rt vsproj --only proven reuses gen/ only while it is
        # the same - every journal and the program
        "gen_inputs_sha256": gen_inputs}, indent=1),
        encoding="utf-8")
    if missing:
        print("CRT functions the program does not have (the support source gives the shifts and __aullrem): "
              + ", ".join(missing))
    write_solution(out, name, a.force, nm)
    # a verdict made with another header or program is checked again with the solution's (rt match)
    import hashlib
    import rt_match
    context = {"header_sha256": hashlib.sha256((gen / nm.types_header).read_bytes()).hexdigest(),
               "binary_sha256": hashlib.sha256(Path(prog).read_bytes()).hexdigest(),
               # a source verified with the asm helpers: only with the pinned ones (a record without: not checked)
               "asm_header_sha256": hashlib.sha256(asm_data).hexdigest() if asm_path is not None else None}
    cl, flags = cfg.get("match_cl"), cfg.get("match_flags") or rt_match.DEFAULT_FLAGS
    rechecked = []
    # each function checked again with the flags it was verified with (a round of /O1 CRT functions, say)
    verified_flags = {}
    for v in sorted((rt.project_dir(cfg["name"]) / "match").rglob("verified.jsonl"), key=lambda p: p.stat().st_mtime):
        for ln in v.read_text(encoding="utf-8").splitlines():
            r = json.loads(ln)
            if r.get("verdict") == "match" and r.get("flags"):
                verified_flags[int(r["addr"], 16)] = r["flags"]

    matched_ahead = {}  # (address, source's path): rt match's verdict, made at once below
    shared = SharedBridge(b)

    def match_again(ea, src):
        return rt_match.match(cfg, shared, ea, src, cl, verified_flags.get(ea, flags), rt, header=gen / nm.types_header)

    def recheck(ea, src):
        if not cl:
            return None  # no rt match here: cannot be checked again (admission: Unproven for a record that lacks
            # its context, left out for one of another)
        v = matched_ahead.get((ea, str(src))) or match_again(ea, src)
        rechecked.append((ea, v["verdict"]))
        return v["verdict"] == "match"
    if cl:  # what the import will ask for, one by one (each cl a process)
        import os
        from concurrent.futures import ThreadPoolExecutor
        todo = []
        for ea, (v, _, r) in legacy_records.latest(rt.project_dir(cfg["name"]) / "match", "verified.jsonl",
                                                   keep=lambda r: r.get("verdict") == "match").items():
            src = v.parent / "src" / f"{ea:08x}.cpp"
            if (r.get("mode") or "object") in VS_MODES and r.get("header_sha256") != context["header_sha256"] and src.exists():
                todo.append((ea, src))
        with ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool:
            matched_ahead.update(zip(((ea, str(src)) for ea, src in todo), pool.map(lambda t: match_again(*t), todo)))
    framed, eh = frame_sets(frame_functions(asm, set(entries), [ea for n, ea in by_name.items() if n in FRAME_PROLOGS],
                                            [ea for n, ea in by_name.items() if n in SEH_MARKS]), aliases)
    # the files of these are compiled with their frame (retools.rewrite.buildplan)
    (gen / buildplan.FRAMED).write_text("".join(f"0x{ea:08x}\n" for ea in sorted(eh)), encoding="utf-8", newline="\n")
    print(f"exception frames: {len(eh)} C++ EH frames built with the frame (/EHs), {len(framed)} not built "
          f"({'SEH: __try/__except' if EH_HANDLER in aliases else f'the program has no {EH_HANDLER}'})")
    import rt_proven
    rt_proven.clear(out)  # src/proven, src/unproven/static: made last, never in the other kinds' way
    left = []
    decisions = []  # gen/admission.jsonl: every importer's decisions
    n, moved = import_admitted(out, rt.project_dir(cfg["name"]) / "match", {ea for ea, v in g.items() if v[0]},
                               context, recheck, framed=framed, notes=left, decisions_out=decisions)
    left = [(ea, why) for ea, why in left if ea not in moved]
    to_proof, to_unproven = matched_by_proof(out, rt.project_dir(cfg["name"]) / "match", decisions)
    left += [(ea, MATCHED_BUILT) for ea in sorted(to_proof)]  # an equivalence or the proven step stands in
    moved |= to_unproven
    print(f"matched functions left to a proof (the solution's cl builds them, rt match matched VS2005's): "
          f"{len(to_proof)} to the proven step, {len(to_unproven)} with no proven_static record to src/unproven/matched")
    print(f"matched functions: {n[0]} copied to src/matched, {n[1]} there already, {n[2]} changed since verified "
          f"(not copied), {n[3]} whose entry cannot take the jump (not copied: their assembly is those bytes), "
          f"{n[4]} verified with another header or program that no longer match (left out), "
          f"{len(left)} the solution cannot build as verified (left out), {len(moved)} moved to Unproven "
          f"(src/unproven/matched: the record lacks its context, not checked again here)"
          + "".join(f"\n    {ea:#010x} {entries.get(ea, '?')}: {why}" for ea, why in left)
          + "".join(f"\n    {ea:#010x} {entries.get(ea, '?')}: to Unproven" for ea in sorted(moved)))
    if rechecked:
        print(f"  checked again with gen/{nm.types_header}: {sum(1 for _, x in rechecked if x == 'match')} of {len(rechecked)} "
              f"match" + "".join(f"\n    {ea:#010x}: {x}" for ea, x in rechecked if x != "match"))
    elif n[4] and not cl:
        print(f"  ({cfg['name']}'s rt.json has no match_cl: they cannot be checked again here - run verify_pilot.py)")
    # sources matched in rt match's LTCG mode, joined to the program by generated glue (rt_ltcg's probes)
    own = set()
    for f in (out / "src").rglob("*.cpp") if (out / "src").is_dir() else []:
        if ownership.kept(f.relative_to(out / "src").parts):
            continue
        part = f.relative_to(out / "src").parts[:1]
        m = re.match(r"([0-9a-fA-F]{8})(_|$)", f.stem)
        if part == ("matched",) and m:
            own.add(int(m.group(1), 16))
        elif part not in (("equiv",), (LTCG_DIR,), ("unproven",)):
            text = re.sub(r"//[^\n]*", "", f.read_text(encoding="utf-8", errors="replace"))
            own |= {int(x, 16) for x in nm.replace_re().findall(text)}
    own |= to_proof  # left to the proven step by matched_by_proof: no LTCG match of it stands in
    lt_notes, lt_unproven = [], set()
    steps = [("up to the LTCG step", time.time())]

    def rematch_ltcg(ea, src, r):
        """rt match --ltcg again with gen/<types header> (the program's cl and link, the round's context files), its glue
        checked again by rt_ltcg's probes: (True, glue) or (False, why). On the threads of rematch_many: its bridge the
        shared one"""
        import rt_ltcg
        ctx = {"link": cfg.get("match_link"),
               "defs": [p for p in [src.with_name(f"{src.stem}.defs.cpp")] if p.exists()],
               "stubs": [p for p in [src.with_name(f"{src.stem}.stubs.cpp")] if p.exists()]}
        f = r.get("flags") or flags
        v = rt_match.match(cfg, shared, ea, src, cl, f, rt, header=gen / nm.types_header, ltcg=ctx)
        rechecked.append((ea, v["verdict"]))
        if v["verdict"] != "match":
            return False, f"{v['verdict']}: {v.get('why') or ''}"[:200]
        glue = rt_ltcg.check(cfg, shared, ea, src, ctx, cl, f, rt, header=gen / nm.types_header)
        return (True, glue) if glue.get("ok") else (False, f"its glue: {glue.get('why')}")

    def rematch_many(items):
        """rematch_ltcg of [(address, source, record)] at once (each cl and link a process of its own; one by one they were
        most of a run after a change of the headers: 209 at 2.3 s)"""
        import os
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool:
            return list(pool.map(lambda t: rematch_ltcg(*t), items))
    rematch_ltcg.many = rematch_many
    taken = import_ltcg(out, rt.project_dir(cfg["name"]) / "match", {ea for ea, v in g.items() if v[0]},
                        context["header_sha256"], own, lt_notes, keep_of=lambda a: re.findall(
                            r"_(E[A-Z]X)", (re.search(r"_rt_keep((?:_[A-Z0-9]+)+)", b.call("resolve", at=hex(a)).get(
                                "convention") or "") or [None, ""])[1]),
                        binary_sha=context["binary_sha256"], framed=framed, asm_sha=context["asm_header_sha256"],
                        unproven=lt_unproven, decisions_out=decisions, rematch=rematch_ltcg if cl else None,
                        by_proof=proven_addresses(rt.project_dir(cfg["name"]) / "match"))
    left = [(ea, why) for ea, why in left if ea not in taken | lt_unproven]
    print(f"ltcg-matched functions: {len(taken)} in src/{LTCG_DIR} with their glue, {len(lt_unproven)} moved to "
          f"Unproven (src/{'/'.join(LTCG_UNPROVEN)}), {len(lt_notes) - len(lt_unproven)} left out"
          + "".join(f"\n    {ea:#010x} {entries.get(ea, '?')}: {why}" for ea, why in lt_notes))
    steps.append(("LTCG", time.time()))
    vsproj_equiv(out, cfg, b, rt, prog, {ea for ea, v in g.items() if v[0]}, context["binary_sha256"], left,
                 taken=moved | lt_unproven, decisions=decisions, frameless=eh, fresh=getattr(a, "fresh", False))
    steps.append(("snapshots", time.time()))
    # rt match sources proven by equiv_static without snapshots (match/proven_static.jsonl): src/proven - with the
    # inputs rt vsproj --only proven takes (gen/ as written above)
    p_replaceable, p_framed, p_eh = proven_step_inputs(gen, nm)
    rt_proven.vsproj_proven(out, rt, cfg, p_replaceable, context["binary_sha256"], p_framed, matched_path,
                            decisions_out=decisions, bridge=b, frameless=p_eh)
    steps.append(("proven", time.time()))
    print("seconds of the steps: " + ", ".join(f"{n} {t1 - t0:.0f}" for (_, t0), (n, t1) in zip(steps, steps[1:])))
    ownership.record(out)  # what the tool's folders hold now is the tool's: an edit by the next run is the user's
    check_plan(out, rt)
    rows = write_admission(out, decisions + kept_decisions(out))
    print(f"admission (policy {rows[0].policy if rows else '-'}): gen/{ADMISSION}, {len(rows)} decisions - "
          + ", ".join(f"{k} {sum(1 for r in rows if r.decision == k)}" for k in ("release", "unproven", "refuse")))
    write_sources(out, name)
    write_filters(out, name)
    print(f"solution: {shown(out / (name + '.sln'))} (reload the project in Visual Studio to see files added since it "
          f"was opened)")
    return 0


class SharedBridge:
    """the bridge for the threads of one reading step (the database does not change in a run): one question at a time,
    each asked once, its answer kept"""

    def __init__(self, bridge):
        import threading
        self.bridge, self.lock, self.answers = bridge, threading.Lock(), {}

    def call(self, op, **kw):
        import copy
        key = (op, json.dumps(kw, sort_keys=True, default=str))
        with self.lock:
            if key not in self.answers:
                self.answers[key] = self.bridge.call(op, **kw)
        return copy.deepcopy(self.answers[key])

    def __getattr__(self, name):
        return getattr(self.bridge, name)


def vsproj_equiv(out, cfg, b, rt, prog, replaceable, binary_sha256, left, taken=(), decisions=None, frameless=(),
                 fresh=False):
    """sources found equivalent on the game's snapshots (rt equiv, verify_equiv.py): src/equiv, their own <P>_REPLACE.
    frameless: the functions built with their C++ EH frame - an equivalence run on the source compiled without it
    (a record not bound to the object with the frame) goes to Unproven when the frame changes its object code.
    The sandbox (unicorn, setup.cmd --equiv) is loaded only when there is something of it: a round's
    verified_equiv.jsonl or src/equiv; without it the step is left out with a line why, src/equiv as it was"""
    match_dir = rt.project_dir(cfg["name"]) / "match"
    if not any(match_dir.rglob(EQUIV["records"])) and not (out / "src" / EQUIV["dir"]).is_dir():
        return None
    try:
        import equiv_mutate
        import equiv_source
        import rt_equiv
    except ImportError as e:
        print(f"equivalent functions: left out - the equivalence sandbox is not installed ({e}; setup.cmd --equiv); "
              f"src/equiv left as it is")
        return None
    matched_now = set()
    for v in match_dir.rglob("verified.jsonl"):
        matched_now |= {int(json.loads(ln)["addr"], 16) for ln in v.read_text(encoding="utf-8").splitlines()
                        if json.loads(ln).get("verdict") == "match"}
    matched_now -= {ea for ea, _ in left}  # not in src/matched: an equivalent source may stand in
    matched_now |= set(taken)  # in src/unproven/matched or src/unproven/ltcg: one file per function
    # an entry the solution's own code replaces (a <P>_REPLACE line in src/ outside src/equiv and src/matched, a
    # hand-written source): the hand-written one stays, no copy is taken
    nm = Naming.of_solution(out, cfg)
    for f in (out / "src").rglob("*.cpp") if (out / "src").is_dir() else []:
        if {"equiv", "matched", "unproven", LTCG_DIR, ownership.KEPT} & set(f.relative_to(out / "src").parts[:1]):
            continue
        text = re.sub(r"/\*.*?\*/", "", re.sub(r"//[^\n]*", "", f.read_text(encoding="utf-8", errors="replace")),
                      flags=re.S)
        matched_now |= {int(m.group(1), 16) for m in nm.replace_re().finditer(text)}
    ectx = {"header_sha256": equiv_source.header_sha256(equiv_source.headers(out)),
            "binary_sha256": binary_sha256, "snapshots_sha256": lambda ea: snapshots_now(rt_equiv, rt, cfg, ea)}
    rechecked_e = []  # (address, the run's verdict, or why it could not be run again)
    # what the original's callers may read: compared on a rerun too - less what match/contract_reviewed.tsv says no
    # caller of the original reads (verify_equiv takes the same off the contract it compares)
    contract_of = contract_reader(cfg, rt, b, contract_reviewed(match_dir))
    import rt_proven
    from retools.core import resources as _res
    compile_object = rt_proven.object_compiler(out, rt)
    facts_now = rt_proven.facts_reader(cfg, _res.of_config(cfg, rt.project_dir(cfg["name"])), b)

    def object_check(r, text):  # a record bound to its object code: by it (step 3, D4)
        return rt_proven.object_holds(r, text, int(r["addr"], 16), prog, compile_object, facts_now)

    # built with its C++ EH frame, run without it: not the solution's code - unless the frame changes nothing of it
    # (a source with no object to destroy compiles to the same code either way)
    def frame_changes(ea, v):
        src = v.parent / "src" / f"{ea:08x}.cpp"
        text = src.read_text(encoding="utf-8") if src.exists() else ""
        plain = compile_object(text, [], ea, frame=False)
        return plain is None or plain != compile_object(text, [], ea, frame=True)
    runs = legacy_records.latest(match_dir, EQUIV["records"], keep=lambda r: r.get("verdict") == EQUIV["verdict"])
    compile_object.warm(equiv_step_objects(runs, frameless, match_dir))  # (each asked one by one below otherwise)
    frameless = {ea for ea in frameless if ea in runs and frame_changes(ea, runs[ea][0])}

    audit_ctx = {}

    def audit_holds(ea, text, code, own, bridge):
        """the static audit (static_check) of the code linked now: clean, or the differences the round's reviewer
        approved for the record (its static_key2 - the same function, source and original, the same differences)
        - None when it holds, else why not (review 349baac P2-10: a rerun on the snapshots alone took a record
        verified in another context back to Release)"""
        import hashlib
        import static_check
        try:
            audit = static_check.audit_source(bridge, audit_ctx["image"], audit_ctx["functions"], ea, code, own,
                                              audit_ctx["dumpbin"])
        except (static_check.AuditError, OSError) as e:
            return f"its static audit: {e}"
        if audit["status"] == "clean":
            return None
        rec = runs[ea][2] if ea in runs else {}
        key2 = static_check.review_key_v2(audit, {"addr": f"0x{ea:08x}", "binary_sha256": binary_sha256,
                                                  "source_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()})
        if key2 is not None and key2 == rec.get("static_key2") and rec.get("static_accepted"):
            return None
        return f"its static audit now ({audit['status']}) is not the one approved"

    rerun = {}  # (address, the source's sha256) -> (recheck_equiv's answer, what the rerun says)
    shared = SharedBridge(b)

    def rerun_job(ea, text):
        """(a job of rt_equiv.evaluate_many running the source on the function's snapshots, None) or (None, its
        answer without a run); in a thread (rerun_all)"""
        try:
            code, own = equiv_source.code_of(text, ea, equiv_source.headers(out), audit_ctx["aliases"], rt)
            why = audit_holds(ea, text, code, own, shared)
            if why:
                return None, (False, f"not run again: {why}")
            paths = snapshot_paths(rt_equiv, rt, cfg, ea)
            spec = specs_now.get(ea)
            if not paths or spec is None:
                return None, (None, "not run again: " + ("no snapshots of it" if not paths else
                                                         "no prototype of it in the journal"))
            spec = spec.with_contract(contract_of(ea)) if contract_of(ea) is not None else spec
            blocks = rt_equiv.function_blocks(shared, ea)
            linked = rt_equiv.linked_sha256(code, [own])
            return {"key": (ea, hashlib.sha256(text.encode("utf-8")).hexdigest()), "addr": ea, "blocks": blocks,
                    "spec": spec, "paths": [str(p) for p in paths], "code": code, "inside": [own],
                    "keys": {str(p): rt_equiv.verdict_key(linked, binary_sha256, p, spec, blocks, audit_ctx["boundary"])
                             for p in paths} if not fresh else None}, None
        except rt_equiv.EquivError as e:
            first = next((ln.strip() for ln in str(e).splitlines() if ": error" in ln or "fatal error" in ln),
                         str(e).splitlines()[0] if str(e) else "")
            first = re.sub(r"\S*[\\/](?=[^\\/\s]+\(\d+\))", "", first)  # the compile's temporary folder: not a fact
            return None, (False, f"not run again: {first[:200]}")

    def rerun_all(items):
        """rerun's answers for [(address, source text)]: compiled and audited at once (each cl and dumpbin a process),
        run on every core; a snapshot's row made of the very same inputs comes from the verdict cache
        (rt_equiv.VerdictCache, verdict_key - B's linked code, the original, the snapshot, prototype, contract, blocks,
        boundary, rules - with a share run again; a row a run does not give again empties it and all run)"""
        import os
        from concurrent.futures import ThreadPoolExecutor
        import static_check
        if not audit_ctx:
            table = rt_equiv.load_boundary_table(rt, cfg, b)
            funcs = b.call("funclist")
            audit_ctx.update(image=static_check.Image(cfg["binary"]), dumpbin=static_check.find_dumpbin(rt),
                             functions={int(f[0], 16): f[3] for f in funcs}, aliases=equiv_mutate.crt_aliases(funcs, extra=cfg.get("crt_aliases")),
                             table=table, boundary=rt_equiv.boundary_sha256(table))
            equiv_source.cl_env(rt)  # the toolchain's environment once, before the threads
        for ea, _ in items:
            contract_of(ea)  # its scan is the raw bridge's and its memo unlocked: here, before the threads
        jobs = []
        with ThreadPoolExecutor(max_workers=os.cpu_count() or 4) as pool:
            for (ea, text), (job, said) in zip(items, pool.map(lambda t: rerun_job(*t), items)):
                if job is None:
                    rerun[(ea, hashlib.sha256(text.encode("utf-8")).hexdigest())] = said
                else:
                    jobs.append(job)
        cache = None if fresh else rt_equiv.VerdictCache(
            rt.project_dir(cfg["name"]) / "equiv" / "verdict_cache.sqlite")
        got = dict(rt_equiv.evaluate_many(cfg["binary"], audit_ctx["table"], jobs, cache=cache))
        if cache is not None and cache.mismatches:
            print(f"the verdict cache gave {len(cache.mismatches)} row(s) a run does not give again (first: "
                  f"{cache.mismatches[0][1]}) - emptied, every snapshot run again")
            cache.clear()
            got = dict(rt_equiv.evaluate_many(cfg["binary"], audit_ctx["table"], jobs))
        for key, res in got.items():
            v = res["verdict"]
            rerun[key] = (False, f"not run again: {res.get('why', '')[:200]}") if v == "refused" else (v == "equivalent", v)

    def recheck_equiv(ea, src):
        text = Path(src).read_text(encoding="utf-8")
        key = (ea, hashlib.sha256(text.encode("utf-8")).hexdigest())
        if key not in rerun:
            rerun_all([(ea, text)])
        answer, said = rerun[key]
        rechecked_e.append((ea, said))
        return answer
    # an equivalence proves only the paths its snapshots ran: a function whose verdict left blocks of the original
    # unrun is left out (rt.json "equiv_partial": true takes it all the same)
    partial = partial_equivalences(match_dir)
    taken_otherwise = set(matched_now)  # matched byte for byte (src/matched, src/ltcg) or replaced by hand
    # ... unless the value-graph check proved it on every path (match/static_proofs.jsonl: that text, the solution's
    # headers, the committed equiv_static.py)
    proof_why = {}
    if (match_dir / "static_proofs.jsonl").exists():
        import rt_proven
        from retools.core import resources
        proven = static_proofs(match_dir, out, binary_sha256, rt_proven.compiler_version(rt), rt_proven.journal_sha256(
            resources.of_config(cfg, rt.project_dir(cfg["name"]))), why=proof_why, object_check=object_check)
    else:
        proven = {}
    proven_partial = {ea for ea in partial if ea in proven and proven[ea] == equiv_source_sha(match_dir, ea)}
    if not cfg.get("equiv_partial"):
        matched_now |= set(partial) - proven_partial
    if proven_partial:
        print(f"equivalent functions with unrun blocks proven on every path by equiv_static: {len(proven_partial)} "
              f"taken")
    # what a caller of the original may read beyond the prototype (equiv_contract: the program's code now) that the
    # verdict did not compare (one of EQUIV_RULES 1 compared none of it - review 349baac P1-2): its snapshots prove
    # nothing of it. Taken with a static proof of that very text (static_proofs.jsonl); else not here - the proven
    # step has it (match/proven_static.jsonl: Release when proven, Unproven when not)
    from retools.core import resources as _r
    specs_now = rt_equiv.read_specs(_r.of_config(cfg, rt.project_dir(cfg["name"])))
    gaps = contract_gaps(runs, specs_now, contract_of)
    gap_out = {ea for ea in gaps if not (ea in proven and proven[ea] == equiv_source_sha(match_dir, ea))}
    matched_now |= gap_out
    if gaps:
        print(f"equivalent functions whose callers may read what their verdict did not compare: {len(gaps)}, "
              f"{len(gaps) - len(gap_out)} proven statically, {len(gap_out)} left to the proven step"
              + "".join(f"\n    {ea:#010x}: {', '.join(gaps[ea])}" for ea in sorted(gap_out)))
    # a verdict Release takes is one of the judgement now: its static audit accepted (static_accepted), compared by
    # EQUIV_RULES now, with the compiler now (review 349baac P2-9, P2-11: records of the waves before the audit and
    # before 19b4731's fix, a cl update changing every function's code) - else, as a gap, unless a static proof of
    # that text holds: the proven step has it
    compiler_now = rt_proven.compiler_version(rt)
    unaudited = {ea: why for ea, why in ((ea, verdict_unaudited(r, compiler_now))
                                         for ea, (_, _, r) in runs.items() if ea not in gap_out) if why}
    unaudited_out = {ea for ea in unaudited if not (ea in proven and proven[ea] == equiv_source_sha(match_dir, ea))}
    matched_now |= unaudited_out
    if unaudited:
        print(f"equivalent functions whose verdict is not one of the judgement now: {len(unaudited)}, "
              f"{len(unaudited) - len(unaudited_out)} proven statically, {len(unaudited_out)} left to the proven step"
              + "".join(f"\n    {ea:#010x}: {unaudited[ea]}" for ea in sorted(unaudited_out)))
    pub = out / "gen" / "asm" / "public.inc"
    over_copies = proofs_over_copies(
        {ea: x for ea, x in runs.items() if ea not in matched_now}, match_dir,
        lambda r, text: rt_proven.shipped_holds(r, text, int(r["addr"], 16), out, prog, compile_object, facts_now),
        set(re.findall(r"^PUBLIC L([0-9a-f]{8})$", pub.read_text(encoding="utf-8"), re.M)) if pub.exists() else None)
    matched_now |= set(over_copies)
    if over_copies:
        print(f"equivalent functions whose proven text is another than the one the snapshots ran: {len(over_copies)}, "
              f"left to the proven step" + "".join(f"\n    {ea:#010x}: {s}" for ea, s in sorted(over_copies.items())))

    def admits(r):
        """None when Release admits the record r (the gates above on it, not on the function's latest one): it
        audited and of the judgement now, no gap of the callers' contract - or a static proof of its very text"""
        ea = int(r["addr"], 16)
        why = verdict_unaudited(r, compiler_now) or \
            ", ".join(contract_gaps({ea: (None, None, r)}, specs_now, contract_of).get(ea, []))
        return None if not why or proven.get(ea) == r.get("source_sha256") else why
    # the reruns the imports below will ask for, one by one, made at once; asked for one more: made then
    ahead = []
    for ea, (v, _, r) in sorted(runs.items()):
        src = v.parent / "src" / f"{ea:08x}.cpp"
        if ea in replaceable and not r.get("object_sha256") and src.exists():
            ahead.append((ea, src.read_text(encoding="utf-8")))
    rerun_all(ahead)
    mine = []
    e, moved = import_admitted(out, match_dir, replaceable, ectx, recheck_equiv, kind=EQUIV, skip=matched_now,
                               decisions_out=mine, object_check=object_check, frameless=frameless, admits=admits)
    if moved:
        print(f"equivalent functions moved to Unproven (src/unproven/equiv: the record lacks its context, not run "
              f"again here, or it ran without the function's exception frame): {len(moved)}"
              + "".join(f"\n    {ea:#010x}" for ea in sorted(moved)))
    # the rest of them still built, in a configuration of their own (Unproven): src/unproven, never in Release
    unproven = set() if cfg.get("equiv_partial") else partial_copies(partial, proven_partial | taken_otherwise, match_dir)
    u = import_matched(out, match_dir, replaceable, ectx, recheck_equiv, kind=UNPROVEN,
                       skip=(equiv_addresses(match_dir) - unproven) | moved, decisions_out=mine,
                       object_check=object_check)
    if unproven:
        print(f"unproven equivalent functions: {u[0] + u[1]} in src/{UNPROVEN['dir']} (built only in the "
              f"configuration Unproven)")
    if partial:
        print(f"equivalent functions whose verdict ran only some of the original's blocks, not proven otherwise: "
              f"{len(set(partial) - proven_partial)} "
              + ("(taken: equiv_partial)" if cfg.get("equiv_partial") else "left out (rt.json equiv_partial takes them)")
              + "".join(f"\n    {ea:#010x}: its static proof is not taken: {proof_why[ea]}"
                        for ea in sorted(set(partial) & set(proof_why))))
    print(f"equivalent functions: {e[0]} copied to src/equiv, {e[1]} there already, {e[2]} changed since verified "
          f"(not copied), {e[3]} whose entry cannot take the jump, {e[4]} verified with another header or program "
          f"that are no longer equivalent (left out)")
    if decisions is not None:  # gen/admission.jsonl
        import dataclasses
        from retools.rewrite.evidence import Decision, reason
        ran = dict(rechecked_e)
        for d in mine:  # a refusal after a rerun on the snapshots says what the rerun gave
            if d.decision == "refuse" and d.addr in ran and ran[d.addr] != "equivalent":
                d = dataclasses.replace(d, reasons=(reason("rerun", f"run again on the snapshots: {ran[d.addr]}"),))
            decisions.append(d)
        if not cfg.get("equiv_partial"):  # a partial verdict proves only the paths its snapshots ran (the step's rule)
            decisions += [Decision(ea, EQUIV["dir"], "refuse", (reason(
                "partial-coverage", f"its verdict ran {partial[ea]} of the original's blocks"
                + (f"; its static proof is not taken: {proof_why[ea]}" if ea in proof_why else "")),),
                "", admission.CURRENT) for ea in sorted(set(partial) - proven_partial)]
        decisions += [Decision(ea, EQUIV["dir"], "refuse", (reason(
            "contract-wider", f"its callers may read what its verdict did not compare ({', '.join(gaps[ea])}) and "
                              f"no static proof of it is taken" + (f": {proof_why[ea]}" if ea in proof_why else "")),),
            "", admission.CURRENT) for ea in sorted(gap_out - (set() if cfg.get("equiv_partial") else set(partial)))]
        decisions += [Decision(ea, EQUIV["dir"], "refuse", (reason(
            "unaudited", f"{unaudited[ea]}, and no static proof of it is taken"
                         + (f": {proof_why[ea]}" if ea in proof_why else "")),), "", admission.CURRENT)
            for ea in sorted(unaudited_out - (set() if cfg.get("equiv_partial") else set(partial)))]
    if rechecked_e:  # every one that is not equivalent now, with its address and why: none left out unseen
        print(f"  run again on the snapshots with gen/{nm.header}: {sum(1 for _, x in rechecked_e if x == 'equivalent')} "
              f"of {len(rechecked_e)} equivalent"
              + "".join(f"\n    {ea:#010x}: {x}" for ea, x in rechecked_e if x != "equivalent"))
    return e


def verdict_unaudited(r, compiler):
    """why the equivalence record r is not a verdict of the judgement now - no static audit accepted
    (static_accepted), another comparison (equiv_rules below rt_equiv.EQUIV_RULES: none before 2), another compiler
    (compiler_version) - else None"""
    import rt_equiv
    out = []
    if not r.get("static_accepted"):
        out.append("no static audit accepted (static_accepted)")
    if r.get("equiv_rules", 1) < rt_equiv.EQUIV_RULES:
        out.append(f"compared by EQUIV_RULES {r.get('equiv_rules', 1)}, now {rt_equiv.EQUIV_RULES}")
    if r.get("compiler_version") != compiler:
        out.append(f"made with the compiler {r.get('compiler_version')}, now {compiler}")
    return "; ".join(out) or None


def equiv_step_objects(runs, frameless, match_dir):
    """what vsproj_equiv's object checks compile, for compile_object.warm: (text, deps, address[, frame]) of each record
    bound to its object (the snapshots' and static_proofs'), and both frames of a framed one"""
    out = []
    for ea, (v, _, r) in runs.items():
        src = v.parent / "src" / f"{ea:08x}.cpp"
        if not src.exists():
            continue
        text = src.read_text(encoding="utf-8")
        if r.get("object_sha256"):
            out.append((text, r.get("deps") or [], ea))
        if ea in frameless:
            out += [(text, [], ea, False), (text, [], ea, True)]
    for line in (Path(match_dir) / "static_proofs.jsonl").read_text(encoding="utf-8").splitlines() \
            if (Path(match_dir) / "static_proofs.jsonl").exists() else ():
        r = json.loads(line)
        src = Path(r.get("source") or "")
        if r.get("object_sha256") and src.is_file():
            out.append((src.read_text(encoding="utf-8"), r.get("deps") or [], int(r["addr"], 16)))
    return out


def contract_gaps(runs, specs, contract_of):
    """{address: [what its original's callers may read that its verdict did not compare]} of the latest equivalence
    records runs ({address: (file, line, record)}): the callers' contract now (contract_of(address):
    equiv_contract.Contract.to_json, None when it cannot be known here) beyond the prototype now (specs: rt_equiv.Spec
    by address), against the one the record compared (its "contract" - none in a verdict of EQUIV_RULES 1:
    rt_equiv.Spec.uncovered). A function with no prototype or no contract known has a gap of that. ST0 is no gap of a
    verdict of EQUIV_RULES 1: it compared no x87 state of any function (not its depth either), so a caller's ST0 does
    not single one out - a verdict made again compares it"""
    out = {}
    for ea, (_, _, r) in sorted(runs.items()):
        spec, live = specs.get(ea), contract_of(ea)
        if spec is None or live is None:
            out[ea] = ["no prototype of it in the journal" if spec is None else "its callers' contract is not known here"]
            continue
        v2 = r.get("equiv_rules", 1) >= 2
        if v2 and r.get("prototype") != spec.prototype:  # review c2fd657 #3: what it covered is the prototype it
            # compared against (void -> int: EAX was not compared), not the one now - a verdict that recorded none
            # is held out too
            out[ea] = [f"compared against the prototype {r.get('prototype') or '(none recorded)'}, now "
                       f"{spec.prototype}"]
            continue
        got = [g for g in spec.uncovered(live, r.get("contract") if v2 else None) if v2 or g != "ST0"]
        if got:
            out[ea] = got
    return out


CONTRACT_REVIEWED = "contract_reviewed.tsv"  # <project>/match/: address, what (EAX|ECX|EDX|flags), why


def contract_reviewed(match_dir):
    """{address: {"EAX" | "ECX" | "EDX" | "flags"}} of match/contract_reviewed.tsv (address, what, why; # comments): a
    register or the flags a function leaves that its callers' contract says a caller of the original may read, and
    that every caller of the original writes before it reads - checked by hand at the instructions, its callers'
    callers too where it returns with it (the scan does not tie a caller's paths to the callee's: a function that
    returns AX 0xffff on the way that leaves a callee's EDX, whose one caller zeroes EDX then). A line without a
    why is none"""
    out = {}
    p = Path(match_dir) / CONTRACT_REVIEWED
    for ln in p.read_text(encoding="utf-8").splitlines() if p.exists() else []:
        f = ln.split("\t")
        if ln.strip() and not ln.startswith("#") and len(f) >= 3 and f[2].strip() and \
                f[1].strip() in ("EAX", "ECX", "EDX", "flags"):
            out.setdefault(int(f[0], 16), set()).add(f[1].strip())
    return out


def contract_less(contract, what):
    """the callers' contract (equiv_contract.Contract.to_json) without what (a set of contract_reviewed's)"""
    if contract is None or not what:
        return contract
    c = dict(contract, read={r: b for r, b in (contract.get("read") or {}).items() if r not in what})
    if "flags" in what:
        c["flags"] = []
    return c


def contract_reader(cfg, rt, b, reviewed=None):
    """contract_of(address): what the original's callers may read after the function returns, by the program's code
    and the database now (equiv_contract.Contract.to_json) - None when that cannot be known here (no equiv_static, or
    its scan failed: the caller takes it as a gap, not as nothing); less reviewed's (contract_reviewed) of it"""
    reviewed = reviewed or {}
    try:
        import equiv_static
        from retools.core import resources
        prog = equiv_static.Program(cfg["binary"], resources.of_config(cfg, rt.project_dir(cfg["name"])), b)
    except ImportError as e:
        print(f"equivalent functions: the callers' contracts cannot be read ({e}) - every verdict's is a gap")
        return lambda ea: None
    memo = {}

    def of(ea):
        if ea not in memo:
            try:
                memo[ea] = prog.contract(ea).to_json()
            except Exception as e:  # a scan's fault is no contract: the verdict is held as one not compared
                print(f"  {ea:#010x}: its callers' contract: {type(e).__name__}: {e}")
                memo[ea] = None
        return contract_less(memo[ea], reviewed.get(ea))
    return of


def equiv_addresses(match_dir):
    """every address an equivalence verdict holds for"""
    out = set()
    for v in match_dir.rglob(EQUIV["records"]):
        for ln in v.read_text(encoding="utf-8").splitlines():
            r = json.loads(ln)
            if r.get("verdict") == EQUIV["verdict"]:
                out.add(int(r["addr"], 16))
    return out


def static_proofs(match_dir, out, binary_sha, compiler, journal, why=None, object_check=None):
    """{address: source sha256} of match/static_proofs.jsonl's proven records made in the solution's context now -
    import_proven's (agreed R06 Q2: a partial coverage by snapshots proves nothing, the proof must hold for what is
    built): the equiv_static.py of this RETools, the program (binary_sha), the compiler (its version), the project's
    journals (journal_sha256) and the headers by the compile's include manifest (deps: rt_proven.header_sha256 of
    the solution `out`). A record lacking any of them promotes nothing (a static_proofs.py older than R06 recorded
    the checker and the folders' sha256 only). why: a dict, {address: the reasons of its last proven record not
    taken}"""
    p = match_dir / "static_proofs.jsonl"
    if not p.exists():
        return {}
    import rt_proven
    tool = rt_proven.tool_sha256()  # equiv_static.py and equiv_contract.py
    got = {}
    for _, r in legacy_records.lines(p):  # any line of it proven in this context (not only the last)
        if r.get("verdict") not in ("proven", "proven-float", "proven-parts"):
            continue
        ea = int(r["addr"], 16)
        if r.get("object_sha256") and object_check is not None:  # bound to its object code (step 3)
            src = Path(r.get("source") or "")
            not_now = object_check(r, src.read_text(encoding="utf-8")) if src.is_file() else "its source is gone"
            if not_now is None:
                got[ea] = r["source_sha256"]
            elif why is not None:
                why[ea] = not_now
            continue
        want = {"tool_sha256": tool, "binary_sha256": binary_sha, "compiler_version": compiler,
                "journal_sha256": journal, "header_sha256": rt_proven.header_sha256(out, r.get("deps"))}
        found = admission.reasons(r, want, strict=tuple(want))
        if found:
            if why is not None:
                why[ea] = admission.say(found)
        else:
            got[ea] = r["source_sha256"]
    if why is not None:
        for ea in got:
            why.pop(ea, None)
    return got


def equiv_source_sha(match_dir, ea):
    """the source sha256 of the function's latest equivalence verdict"""
    got = legacy_records.latest(match_dir, EQUIV["records"],
                                keep=lambda r: r.get("verdict") == EQUIV["verdict"] and int(r["addr"], 16) == ea)
    return got[ea][2]["source_sha256"] if ea in got else None


def partial_equivalences(match_dir):
    """{address: "K/M"} of the functions whose latest equivalence verdict ran K of the original's M blocks, K < M"""
    latest = {ea: r.get("blocks") or "0/1" for ea, (_, _, r) in
              legacy_records.latest(match_dir, EQUIV["records"],
                                    keep=lambda r: r.get("verdict") == EQUIV["verdict"]).items()}
    out = {}
    for ea, km in latest.items():
        k, m = (int(x) for x in km.split("/"))
        if k < m:
            out[ea] = km
    return out


def snapshot_paths(rt_equiv, rt, cfg, ea):
    """the function's snapshots of the game, then the inputs made from them (equiv_inputs)"""
    import equiv_inputs
    return equiv_inputs.all_paths(rt_equiv.snapshots_dir(rt, cfg), equiv_inputs.inputs_dir(rt, cfg), ea)


def snapshots_now(rt_equiv, rt, cfg, ea):
    """the sha256 of the function's snapshots and inputs as they are now (rt_equiv.snapshots_sha256), None with
    none"""
    paths = snapshot_paths(rt_equiv, rt, cfg, ea)
    return rt_equiv.snapshots_sha256(paths) if paths else None


def matched_path(dst, addr, name):
    """src/matched/<Namespace>/<addr>_<Name>.cpp of a function (Parser::Item::Ctor -> Parser/<addr>_Item_Ctor.cpp)"""
    parts = [re.sub(r"\W", "_", x) for x in (name or "").split("::") if x]
    ns = parts[0] if len(parts) > 1 else "Global"
    short = "_".join(parts[1:] if len(parts) > 1 else parts)[:60]
    return dst / ns / (f"{addr:08x}_{short}.cpp" if short else f"{addr:08x}.cpp")


MATCHED = {"dir": "matched", "records": "verified.jsonl", "verdict": "match", "tag": "RT: rewritten",
           "first": lambda r, rnd, tag: (f"this source compiles to the game's bytes with VS 2005's cl 14.00.50727 (rt "
                                         f"match, {rnd}, source sha256 {r['source_sha256']}); here the current compiler "
                                         f"builds it and the game's entry jumps to it.")}
EQUIV = {"dir": "equiv", "records": "verified_equiv.jsonl", "verdict": "equivalent", "tag": "RT: verified-equiv",
         "first": lambda r, rnd, tag: (f"does to the program's state what the game's function does on "
                                       f"{r.get('snapshots')} snapshots of the game, the original's blocks "
                                       f"{r.get('blocks')} run (rt equiv, {rnd}, source sha256 {r['source_sha256']}); "
                                       f"its REPLACE line makes the game's entry jump to it.")}


LTCG_DIR = "ltcg"
LTCG_UNPROVEN = ("unproven", "ltcg")  # an LTCG match whose record names no types header (admission policy 2)
LTCG_DEFINES = "defines.txt"


def header_names(out):
    """{address: name} of the program header in gen/ (its Name_addr constants: the adapters Name_call, RT_HOOK_Name)"""
    h = out / "gen" / Naming.of_solution(out, default=True).header
    if not h.exists():
        return {}
    return {int(m.group(2), 16): m.group(1) for m in
            re.finditer(r"constexpr uintptr_t (\w+)_addr = 0x([0-9a-fA-F]{8});", h.read_text(encoding="utf-8"))}


GLUE_C = {"ptr": "void *", "i8": "char", "i16": "short", "i32": "int", "i64": "__int64", "f32": "float",
          "f64": "double", "void": "void"}


def result_regs(f):
    """the registers a glue record's function returns in"""
    return {"void": (), "f32": (), "f64": (), "i64": ("EAX", "EDX")}.get(f["ret"], ("EAX",))


def keep_wrapper(f, keep, ea):
    """a naked entry for a function the database says keeps registers (keepregs: _rt_keep_ECX_EDX): the game's
    callers count on them across the call, the current compiler does not keep them - saved, the stack arguments copied,
    the source's function called, the registers restored, the stack cleaned as its convention does"""
    # EBX/ESI/EDI/EBP the compiler keeps itself; a result's register is not kept (ltcg_glue refuses such a keep)
    regs = [r.lower() for r in ("EAX", "ECX", "EDX") if r in keep and r not in result_regs(f)]
    fast = {"__fastcall": 2, "__thiscall": 1}.get(f["conv"], 0)
    words = 0
    for k in f["params"]:
        if fast and k in ("ptr", "i8", "i16", "i32"):
            fast -= 1
            continue
        words += 2 if k in ("i64", "f64") else 1
    n = len(regs)
    body = [f"push {r}" for r in regs]
    body += [f"push dword ptr [esp + {4 * n + 4 * words}]"] * words
    body.append(f"call {f['symbol']}")
    if f["conv"] == "__cdecl" and words:
        body.append(f"add esp, {4 * words}")
    body += [f"pop {r}" for r in reversed(regs)]
    body.append(f"ret {4 * words if f['conv'] != '__cdecl' else 0}")
    return (["// the database: it keeps " + " ".join(keep) + " - the game's callers count on that",
             f"__declspec(naked) static void rt_keep_{ea:08x}()", "{", "\t__asm", "\t{"]
            + [f"\t\t{x}" for x in body] + ["\t}", "}"])


def ltcg_glue(rec, hdr, notes, keep_of=lambda a: (), naming=None):
    """the glue file of an LTCG match (rt_ltcg.check's record) and the defines its source is compiled with - or None
    (why in notes): for each callee the database calls otherwise than the source declares, a shim of the source's
    declaration that calls the program's function through the header (Name_call, or its address with the database's
    convention), the source's calls renamed to it by a define; the function's entry: a <P>_REPLACE to the source's
    function (the database's convention is the declared one) or to RT_HOOK_Name of an impl calling it"""
    nm = naming or Naming()
    ea = int(rec["addr"], 16)
    lines, defines = [], [nm.self_define(ea)]
    me = None
    for f in rec["glue"]["functions"]:
        a = int(f["addr"], 16)
        params = ", ".join(f"{GLUE_C[k]} a{n}" for n, k in enumerate(f["params"])) or "void"
        types = ", ".join(GLUE_C[k] for k in f["params"]) or "void"
        args = ", ".join(f"a{n}" for n in range(len(f["params"])))
        ret = GLUE_C[f["ret"]]
        same_conv = f["conv"] == f["db_conv"] or {f["conv"], f["db_conv"]} <= {"__cdecl"}
        # the source's parameter n is the database's perm[n] (rt_ltcg: mapped by storage): the database's order
        perm = f.get("perm") or list(range(len(f["params"])))
        inv = sorted(range(len(perm)), key=lambda n: perm[n])  # the source's parameter at each database position
        db_types = ", ".join(GLUE_C[f["params"][n]] for n in inv) or "void"
        db_params = ", ".join(f"{GLUE_C[f['params'][n]]} b{j}" for j, n in enumerate(inv)) or "void"
        db_args = ", ".join(f"a{n}" for n in inv)  # the source's arguments in the database's order
        src_args = ", ".join(f"b{perm[n]}" for n in range(len(perm)))  # the database's, in the source's
        reordered = perm != sorted(perm)
        if f["self"]:
            me = (f, params, types, args, ret, same_conv, db_params, src_args, reordered)
            continue
        if not f["adapter"] and same_conv and not reordered:
            continue  # called as the database has it: straight to the program's code
        name = hdr.get(a)
        if not name:
            notes.append((ea, f"{f['symbol']}: no {a:#010x} in gen/{nm.header}"))
            return None
        if f["member"] or not f["extern_c"]:
            notes.append((ea, f"{f['symbol']}: a callee to adapt that is a member or not extern \"C\""))
            return None
        shim = f"{f['symbol']}_rt{ea:08x}"
        defines.append(f"{f['symbol']}={shim}")
        target = (f"&{name}_call" if f["adapter"] else f"{name}_addr")
        cast_conv = "__cdecl" if f["adapter"] else f["db_conv"]
        call = f"(({ret} ({cast_conv} *)({db_types})){target})({db_args})"
        lines += [f"// {f['name']} ({a:#010x}): called as the database has it",
                  f'extern "C" {ret} {f["conv"]} {shim}({params})', "{",
                  f"\t{'return ' if ret != 'void' else ''}{call};", "}", ""]
    if me is None:
        notes.append((ea, "no record of the function itself in its glue"))
        return None
    f, params, types, args, ret, same_conv, db_params, src_args, reordered = me
    if not f["adapter"]:
        if reordered:
            notes.append((ea, f"{f['symbol']}: its parameters in another order than the database's standard prototype"))
            return None
        if not same_conv:
            notes.append((ea, f"{f['symbol']}: declared {f['conv']}, the database has {f['db_conv']}"))
            return None
        if f["member"] or not f["extern_c"]:
            notes.append((ea, f"{f['symbol']}: a member or not extern \"C\" - not taken yet"))
            return None
        keep = keep_of(ea)
        clash = sorted(set(keep) & set(result_regs(f)))
        if clash:
            notes.append((ea, f"{f['symbol']}: the database keeps {' '.join(clash)}, which it returns in"))
            return None
        lines.append(f'extern "C" {ret} {f["conv"]} {f["symbol"]}({params});')
        if keep:
            lines += keep_wrapper(f, keep, ea) + [nm.replace_line(ea, f"rt_keep_{ea:08x}")]
        else:
            lines.append(nm.replace_line(ea, f["symbol"]))
    else:
        name = hdr.get(ea)
        if not name:
            notes.append((ea, f"no {ea:#010x} in gen/{nm.header}"))
            return None
        if f["member"] or not f["extern_c"]:
            notes.append((ea, f"{f['symbol']}: a member or not extern \"C\" with a register convention"))
            return None
        lines += [f'extern "C" {ret} {f["conv"]} {f["symbol"]}({params});', "",
                  "// the game's callers pass the arguments as the database has them; the hook hands them on",
                  f"static {ret} __cdecl rt_impl({db_params})", "{",
                  f"\t{'return ' if ret != 'void' else ''}{f['symbol']}({src_args});", "}",
                  f"RT_HOOK_{name}(rt_impl);", nm.replace_line(ea, f"{name}_hook")]
    return lines, defines


def ltcg_rules(binary_sha):
    """the rules of an LTCG match (retools.rewrite.admission.evaluate_admission, in this order) - pure: the
    candidate's facts carry its round, its glue as ltcg_glue made it ((lines, defines) or None and why)"""
    def glue_checked(c, e, ctx, policy):
        g = e.record.get("glue") or {}
        if not g.get("ok"):
            return admission.decide(c, e, ctx, "refuse", "no-glue", "ltcg match without glue: " + (g.get("why") or
                                                                                                 "not checked"),
                                    policy=policy)

    def context(c, e, ctx, policy):
        rnd = c.facts["round"]
        # the program a record lacks: not this one; the asm helpers it lacks: none used
        found = dict(admission.reasons(e.record, ctx.want, ctx.strict, policy))
        if "binary_sha256" in found:
            return admission.decide(c, e, ctx, "refuse", f"context-{found['binary_sha256']}:binary_sha256",
                                    f"ltcg match verified on another program ({rnd}: verify_pilot.py --ltcg again)",
                                    policy=policy)
        if "asm_header_sha256" in found:
            return admission.decide(c, e, ctx, "refuse", "context-other:asm_header_sha256",
                                    f"ltcg match verified with other inline-asm helpers ({rnd}: the asm header is not the "
                                    f"pinned one now - verify_pilot.py --ltcg again)", policy=policy)
        again = c.facts.get("matched_again")  # rt match --ltcg run again with the types header now (step 3, D3)
        if "header_sha256" in found and again is not None:
            if again is True:  # the same bytes again, its glue checked again: as one made with it
                c.facts["legacy"] = False
                return None
            return admission.decide(c, e, ctx, "refuse", "rematched", f"ltcg match run again with the types header now: "
                                    f"{again}", policy=policy)
        if found.get("header_sha256") == "other":
            return admission.decide(c, e, ctx, "refuse", "context-other:header_sha256",
                                    f"ltcg match verified with another types header ({rnd}: verify_pilot.py --ltcg again)",
                                    policy=policy)
        c.facts["legacy"] = found.get("header_sha256") == "missing"  # no header recorded: Unproven (policy 2)

    def built(c, e, ctx, policy):
        if c.facts["glue"] is None:
            return admission.decide(c, e, ctx, "refuse", "glue", c.facts.get("glue_why") or "no glue", policy=policy)
        # what VS 2005 took and the current compiler refuses: a file-local operator new/delete (C2323)
        if re.search(r"\bstatic\b[^;{]*\boperator\s+(new|delete)\b", c.text):
            return admission.decide(c, e, ctx, "refuse", "static-new-delete", "ltcg match with a static operator "
                                    "new/delete: the current compiler refuses it", policy=policy)
        # what the source names with an address must be a label of the export (the link aliases it there): a
        # global inside another item of the database (an array's element) is not one
        lines, defs = c.facts["glue"]
        shimmed = {d.split("=")[0] for d in defs[1:]}
        names = set(re.findall(r"\b([A-Za-z_]\w*_([0-9a-fA-F]{8}))\b", re.sub(r"//[^\n]*", "", c.text)))
        missing = sorted({t.lower() for n, t in names if int(t, 16) != c.addr and n not in shimmed
                          and ctx.labels is not None and t.lower() not in ctx.labels})
        if missing:
            return admission.decide(c, e, ctx, "refuse", "no-label", "ltcg match naming addresses the export has no "
                                    "label for: " + ", ".join(f"0x{t}" for t in missing), policy=policy)

    def taken(c, e, ctx, policy):
        r, ea, rnd, legacy = e.record, c.addr, c.facts["round"], c.facts["legacy"]
        first = (f"// {r.get('name')} ({ea:#010x}): this source compiles to the game's bytes with VS 2005's cl "
                 f"14.00.50727 /GL, linked /LTCG with its context (rt match --ltcg, {rnd}, source sha256 "
                 f"{r['source_sha256']}); here the current compiler builds it without /GL, the glue file next to it "
                 f"joins it to the program as the database's prototypes have it.")
        if legacy:
            first = (f"// UNPROVEN {r.get('name')} ({ea:#010x}): matched in rt match's LTCG mode ({rnd}, source "
                     f"sha256 {r['source_sha256']}), its record names no types header it was verified with and it is not "
                     f"verified again here (verify_pilot.py --ltcg); built only in the configuration Unproven, never "
                     f"in Release.")
        body = first + "\n// RT: ltcg " + f"{ea:#010x}\n" + c.text
        lines, defs = c.facts["glue"]
        return admission.decide(
            c, e, ctx, "unproven" if legacy else "release", "context-missing:header_sha256" if legacy else "match",
            f"to Unproven: no header_sha256 in the record ({rnd}), and an LTCG match is not checked again here"
            if legacy else "matched byte for byte in rt match's LTCG mode, its glue checked",
            kind="/".join(LTCG_UNPROVEN) if legacy else LTCG_DIR, policy=policy,
            artifact=hashlib.sha256(c.text.encode("utf-8")).hexdigest(), body=body, glue=lines, defines=defs,
            name=r.get("name"))

    return (glue_checked, admission.replaceable("ltcg match whose entry cannot take the jump"), admission.framed(),
            context, admission.source_unchanged(lambda c, e: f"ltcg match changed since verified ({c.facts['src']})"),
            built, taken)


def import_ltcg(out, match_dir, replaceable, header_sha, skip, notes, keep_of=lambda a: (), binary_sha=None,
                framed=(), asm_sha=None, unproven=None, decisions_out=None, rematch=None, by_proof=None):
    """the sources rt match --ltcg matched (verified.jsonl, mode ltcg, verdict match) whose glue holds (rt_ltcg.check,
    verify_pilot.py --ltcg): the source as it was verified to src/ltcg/<Namespace>/<addr>_<Name>.cpp, and next to it
    <addr>_<Name>.glue.cpp (ltcg_glue) and the source's defines in src/ltcg/defines.txt. src/ltcg is the tool's own:
    made again on every run. A record verified with another gen/<types header> is left out (the round run again makes it
    hold); one verified on another program (binary_sha: the current one's sha256; a record without one is left out
    too) or of a function with an exception frame the solution does not build (framed: SEH, frame_sets) is not taken
    either; a C++ EH frame is built with the function (rt match compared its EH tables too).
    A record without the types header it was verified with (none recorded) cannot be checked again here: it goes to
    src/unproven/ltcg (the configuration Unproven), its address into unproven and a line into notes.
    The decisions are ltcg_rules' (evaluate_admission, pure), all made before a file is written; decisions_out (a
    list): every Decision. rematch(ea, src, record) -> (True, glue) | (False, why): a record of another or no
    types header is matched again (rt match --ltcg, the program's toolchain) with the solution's - the same bytes and
    its glue checked again take it as one made with it (step 3, D3; the glue made from that check).
    Returns the addresses taken into Release"""
    nm = Naming.of_solution(out, default=True)
    dst = out / "src" / LTCG_DIR
    dst_u = out / "src" / Path(*LTCG_UNPROVEN)
    for parts in ((LTCG_DIR,), LTCG_UNPROVEN):  # a file edited there: to src/user_kept, not built
        ownership.empty(out, parts)
    unproven = set() if unproven is None else unproven
    hdr = header_names(out)
    pub = out / "gen" / "asm" / "public.inc"
    labels = set(re.findall(r"^PUBLIC L([0-9a-f]{8})$", pub.read_text(encoding="utf-8"), re.M)) if pub.exists() \
        else None
    # an object match of it, later: src/matched's
    latest = legacy_records.latest(
        match_dir, "verified.jsonl", keep=lambda r: r.get("verdict") == "match" and r.get("mode") == "ltcg",
        drop=lambda r: r.get("verdict") == "match")
    ctx = admission.Context(LTCG_DIR, frozenset(replaceable), frozenset(framed), frozenset(skip),
                            frozenset(labels) if labels is not None else None,
                            {"binary_sha256": binary_sha, "asm_header_sha256": asm_sha, "header_sha256": header_sha},
                            ("binary_sha256",) if binary_sha is not None else (), ltcg_rules(binary_sha))
    decisions = []

    def to_rematch(ea, r):  # matched again here: its glue from that check
        return (rematch is not None and ea not in skip and ea in replaceable and (r.get("glue") or {}).get("ok")
                and "header_sha256" in dict(admission.reasons(r, ctx.want, ctx.strict))
                and r.get("binary_sha256") == binary_sha)
    asked = [(ea, v.parent / "src" / f"{ea:08x}.cpp", r) for ea, (v, _, r) in sorted(latest.items()) if to_rematch(ea, r)]
    many = getattr(rematch, "many", None)
    answers = dict(zip((t[0] for t in asked), many(asked) if many and asked else [rematch(*t) for t in asked]))
    for ea, (v, line, r) in sorted(latest.items()):
        src = v.parent / "src" / f"{ea:08x}.cpp"
        glue, why, again = None, [], None
        if ea in answers:
            ok, got = answers[ea]
            again = True if ok else got
            if ok:
                r = dict(r, glue=got)
        if ea not in skip and (r.get("glue") or {}).get("ok"):
            glue = ltcg_glue(r, hdr, why, keep_of, naming=nm)  # read here (the database's conventions), decided below
        cand = admission.Candidate(ea, r.get("name"), src.read_text(encoding="utf-8") if src.exists() else "",
                                   {"round": v.parent.name, "src": src, "glue": glue, "matched_again": again,
                                    "glue_why": why[0][1] if why else None})
        decisions.append(admission.evaluate_admission(cand, Evidence("ltcg", ea, r.get("verdict"), r, str(v), line),
                                                      ctx))
    # an LTCG match is no proof of the object the solution builds (VS2005's cl /GL matched, the current cl builds it
    # without /GL - review of ddaeaba #5, as src/matched: matched_by_proof): by_proof (proven_addresses: proven in
    # proven_static.jsonl) - a release goes to the proven step (refused), any other to Unproven with its glue
    if by_proof is not None:
        import dataclasses
        from retools.rewrite.evidence import reason
        for i, d in enumerate(decisions):
            if d.decision == "release":
                decisions[i] = dataclasses.replace(
                    d, decision="refuse" if d.addr in by_proof else "unproven",
                    kind=d.kind if d.addr in by_proof else "/".join(LTCG_UNPROVEN),
                    reasons=(reason("ltcg-built-by-cl", LTCG_BUILT if d.addr in by_proof else
                                    LTCG_BUILT.replace("the proven step decides", "not proven in proven_static.jsonl: "
                                                       "Unproven")),))
    # carried out
    taken, defines, defines_u = set(), [], []
    for d in decisions:
        if d.decision == "refuse":
            notes.append((d.addr, d.why))
        elif d.decision in ("release", "unproven"):
            legacy = d.decision == "unproven"
            to = matched_path(dst_u if legacy else dst, d.addr, d.payload.get("name"))
            to.parent.mkdir(parents=True, exist_ok=True)
            to.write_text(d.payload["body"], encoding="utf-8", newline="\n")
            g = to.with_name(to.stem + ".glue.cpp")
            g.write_text("\n".join([f"// {d.payload.get('name')} ({d.addr:#010x}): the glue of {to.name} (rt vsproj, "
                                    f"from rt_ltcg's probes) - do not edit", f"#include \"{nm.replace_header}\"",
                                    f"#include \"{nm.header}\"", "", f"using namespace {nm.namespace};", ""]
                                   + d.payload["glue"]) + "\n",
                         encoding="utf-8", newline="\n")
            (defines_u if legacy else defines).append(str(to.relative_to(out)).replace("/", "\\") + "\t"
                                                      + ";".join(d.payload["defines"]))
            if legacy:
                unproven.add(d.addr)
                notes.append((d.addr, d.why))
            else:
                taken.add(d.addr)
    for d, lines in ((dst, defines), (dst_u, defines_u)):
        if lines:
            (d / LTCG_DEFINES).write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    if decisions_out is not None:
        decisions_out += decisions
    return taken


UNPROVEN = dict(EQUIV, dir="unproven", tag="RT: unproven-equiv",
                first=lambda r, rnd, tag: (f"UNPROVEN: equivalent on {r.get('snapshots')} snapshots of the game, but "
                                           f"its verdict ran {r.get('blocks')} of the original's blocks and no other "
                                           f"proof holds (rt equiv, {rnd}, source sha256 {r['source_sha256']}); built "
                                           f"only in the configuration Unproven, never in Release."))


# a record without a field of its context that cannot be checked again here (admission policy 2): Unproven, in a
# folder of its own under src/unproven (the folders of the other Unproven kinds are left alone by each import)
MATCHED_UNPROVEN = dict(MATCHED, dir="unproven/matched", tag="RT: unproven-matched",
                        first=lambda r, rnd, tag: (f"UNPROVEN: matched byte for byte (rt match, {rnd}, source sha256 "
                                                   f"{r['source_sha256']}) with a header or program the record does "
                                                   f"not name, not checked again here; built only in the "
                                                   f"configuration Unproven, never in Release."))
EQUIV_UNPROVEN = dict(EQUIV, dir="unproven/equiv", tag="RT: unproven-equiv",
                      first=lambda r, rnd, tag: (f"UNPROVEN: equivalent on {r.get('snapshots')} snapshots of the game "
                                                 f"(rt equiv, {rnd}, source sha256 {r['source_sha256']}) with a header "
                                                 f"or program the record does not name, not run again here, or "
                                                 f"compiled without the exception frame it is built with here; built "
                                                 f"only in the configuration Unproven, never in Release."))
UNPROVEN_SUBDIRS = buildplan.UNPROVEN_SUBDIRS  # src/unproven/<these>: not UNPROVEN's own namespaces


LTCG_BUILT = ("matched with VS2005's cl /GL and /LTCG (rt match --ltcg), built by the solution's compiler without "
              "/GL: its object is no proof - the proven step decides (review of ddaeaba #5)")
MATCHED_BUILT = ("matched byte for byte with VS2005 (rt match), built by the solution's compiler: its object is no "
                 "proof - the proven step decides (review 349baac P2-2)")


def partial_copies(partial, gone, match_dir):
    """the equivalent functions whose verdict ran only some blocks that keep a copy in src/unproven: not those of gone,
    nor one with a proven record - the copy's <P>_REPLACE would make the proven step skip it, the proven text would
    reach neither Release nor the check (9 such); the proven step decides, as for matched and LTCG"""
    return set(partial) - set(gone) - proven_addresses(match_dir)


def proofs_over_copies(runs, match_dir, holds, labels=None):
    """the functions an equivalence on snapshots would keep in Release with its own text while proven_static's latest
    record proves another text of them that holds now (holds(record, text), rt_proven.shipped_holds: None when it does;
    its source as proven; no rule revoked, no second opinion against it; every address it names a label of the export):
    the proof covers every path, the snapshots what they ran, and a later fix of a source would never ship (a copy
    kept reading an uninitialized local). The proven step takes them; a record that does not hold leaves the copy as it
    was - a function the proven step refused would have no C++ at all. runs: {address: (its file, line, the equivalence's
    record)}"""
    import equiv_static
    import rt_proven
    records = legacy_records.last_lines(Path(match_dir) / rt_proven.RECORDS)
    out = {}
    for ea, (_, _, e) in runs.items():
        r = records[ea][1] if ea in records else {}
        if r.get("verdict") not in rt_proven.PROVEN_KINDS or r.get("source_sha256") == e.get("source_sha256") or \
                rt_proven.symex_refutes(r.get("symex")) or equiv_static.unsound(r):
            continue
        src = Path(r.get("source") or "")
        if not (r.get("object_sha256") and src.is_file()):
            continue
        text = src.read_text(encoding="utf-8")
        named = admission.Candidate(ea, r.get("name"), text, {}).named_addresses()
        if rt_proven.sha(text) == r["source_sha256"] and holds(r, text) is None and \
                (labels is None or all(int(a, 16) == ea or a in labels for a in named)):
            out[ea] = src
    return out


def proven_addresses(match_dir):
    """the addresses whose latest match/proven_static.jsonl record is proven (or proven-float): what the proven step
    can take into Release. One not proven stays with its own kind's Unproven copy (src/unproven/matched,
    src/unproven/ltcg with its glue): the proven step's Unproven refuses an LTCG round's source behind a register hook
    or a __stdcall one (no glue there) - 19 LTCG functions had no C++ in either configuration after ddaeaba #5"""
    return {ea for ea, (_, r) in legacy_records.last_lines(Path(match_dir) / "proven_static.jsonl").items()
            if str(r.get("verdict")).startswith("proven")}


def matched_by_proof(out, match_dir, decisions):
    """src/matched leaves Release (review 349baac P2-2: rt match matched VS2005's bytes, the solution's cl builds
    another object - some not proven on a register a caller reads): a function proven in
    match/proven_static.jsonl (proven_addresses), or whose record of this very source found no concrete difference
    (rt_proven.not_refuted: a policy decision; gen/matched_left.tsv tells the proven step), goes to the
    proven step (Release while that record holds for the code built), its file removed; any other to
    src/unproven/matched (Unproven). decisions: their release decisions replaced. (addresses to the proven step,
    addresses to Unproven)"""
    import dataclasses
    import rt_proven
    from retools.rewrite.evidence import reason
    dst = out / "src" / MATCHED["dir"]
    records = proven_addresses(match_dir)
    latest = legacy_records.last_lines(Path(match_dir) / "proven_static.jsonl")
    to_proof, to_unproven, left = set(), set(), []
    for f in sorted(dst.rglob("*.cpp")) if dst.is_dir() else []:
        m = re.match(r"([0-9a-fA-F]{8})(_|$)", f.stem)
        if not m:
            continue
        ea = int(m.group(1), 16)
        text = f.read_text(encoding="utf-8")
        said = re.search(r"source sha256 ([0-9a-f]{64})", text.split("\n", 1)[0])
        r = latest[ea][1] if ea in latest else {}
        unrefuted = said and r.get("source_sha256") == said.group(1) and rt_proven.not_refuted(r)
        if unrefuted:
            left.append(f"0x{ea:08x}\t{said.group(1)}\n")
        if ea in records or unrefuted:
            f.unlink()
            to_proof.add(ea)
        else:
            to = out / "src" / MATCHED_UNPROVEN["dir"] / f.relative_to(dst)
            to.parent.mkdir(parents=True, exist_ok=True)
            f.unlink()
            to.write_text(text.replace(f"// {MATCHED['tag']} ", f"// {MATCHED_UNPROVEN['tag']} ", 1), encoding="utf-8",
                          newline="\n")
            to_unproven.add(ea)
    for d in sorted(dst.rglob("*"), reverse=True) if dst.is_dir() else []:
        if d.is_dir() and not any(d.iterdir()):
            d.rmdir()
    (out / "gen").mkdir(parents=True, exist_ok=True)
    (out / "gen" / rt_proven.MATCHED_LEFT).write_text("".join(left), encoding="utf-8", newline="\n")
    for i, d in enumerate(decisions):
        if d.kind == MATCHED["dir"] and d.decision == "release" and d.addr in to_proof | to_unproven:
            decisions[i] = dataclasses.replace(
                d, decision="refuse" if d.addr in to_proof else "unproven",
                kind=d.kind if d.addr in to_proof else MATCHED_UNPROVEN["dir"],
                reasons=(reason("matched-built-by-cl", MATCHED_BUILT if d.addr in to_proof else
                                "matched byte for byte with VS2005 (rt match), built by the solution's compiler, not "
                                "proven in proven_static.jsonl: Unproven (review 349baac P2-2)"),))
    return to_proof, to_unproven


def import_admitted(out, match_dir, replaceable, context, recheck, kind=MATCHED, skip=(), framed=(), notes=None,
                    decisions_out=None, object_check=None, frameless=(), admits=None):
    """import_matched of a kind (MATCHED, EQUIV), then the records it moved to Unproven - those lacking a field of
    their context that could not be checked again here, and those verified without the exception frame the solution
    builds (frameless) - into src/unproven/matched or src/unproven/equiv. Returns (import_matched's counts, the
    addresses moved to Unproven)"""
    moved = set()
    n = import_matched(out, match_dir, replaceable, context, recheck, kind=kind, skip=skip, framed=framed,
                       notes=notes, unproven=moved, decisions_out=decisions_out, object_check=object_check,
                       frameless=frameless, admits=admits)
    to = MATCHED_UNPROVEN if kind is MATCHED else EQUIV_UNPROVEN
    # what they hold to besides the fields they lack (the snapshots, another value of a field): the policy before;
    # their decision (unproven) is the first import's
    import_matched(out, match_dir, replaceable, context, None, kind=to, skip=skip, framed=framed, only=moved,
                   policy=1)
    return n, moved


def import_equiv(out, match_dir, replaceable, context=None, recheck=None, skip=()):
    """the sources verify_equiv.py found equivalent (verified_equiv.jsonl, verdict equivalent) to
    src/equiv/<Namespace>/<addr>_<Name>.cpp, each with its own <P>_REPLACE line - as import_matched does it (the latest
    round, copies edited here kept, the verdict's context: the program header's sha256, the binary's and snapshots_sha256 - a
    function of the address giving its snapshots' now, which a record must have and match; recheck(addr, source)
    runs the source on the snapshots again). A function matched byte for byte (skip) is src/matched's: not taken."""
    return import_matched(out, match_dir, replaceable, context, recheck, kind=EQUIV, skip=skip)


def import_matched(out, match_dir, replaceable, context=None, recheck=None, kind=MATCHED, skip=(), framed=(),
                   notes=None, unproven=None, only=None, policy=None, decisions_out=None, object_check=None,
                   frameless=(), admits=None):
    """the sources rt match verified byte for byte (verified.jsonl of every round, verdict match) to
    src/matched/<Namespace>/<addr>_<Name>.cpp, when not there yet, still the text that was verified (its sha256) and the
    entry can take the jump (replaceable); a file of the function elsewhere in src/matched (an older layout) is moved
    there. Of several rounds that verified a function, the latest (its verified.jsonl written last) is the one: a copy
    of another text (an earlier round's, or this round's before it was verified again) is replaced by it, unless the
    copy was edited here (its text neither a verified source's nor the one its first line names by sha256).
    A verdict holds for the header and the program it was made with: context gives the solution's (header_sha256 of
    gen/<types header>, binary_sha256); a source verified with others is checked again by recheck(addr, source) (rt match
    with the solution's header) - one that no longer matches, or with no recheck, is not taken and its copy as it was
    verified leaves src/matched (the build would otherwise jump to code of another layout). The same holds for every
    copy kept as it is: one the tool made (not edited here) stays only while a record verified its text in the
    solution's context, or recheck passes on the copy's own text - whatever became of the round's source (edited,
    removed) or of the round itself. A copy edited here is the solution's own code and is left alone.
    What the solution cannot build as it was verified is not taken (its copy the tool made leaves src/matched), each
    with a line (address, why) in notes: a record of another rt match mode than VS_MODES (ltcg: cl /GL, linked /LTCG
    with a context - the solution compiles without /GL; it proves nothing here, and recheck is the object mode), and
    a function of framed (an exception frame the solution does not build: SEH, frame_sets).
    frameless: the functions the solution builds with their C++ EH frame, for a kind whose verdict is made on the
    source compiled without it (EQUIV: equiv_source) - a record not bound to its object code (object_sha256: the
    object check compiles it with the frame) goes to unproven as one lacking its context does. (rt match verifies the
    frame itself: its EH tables are compared too.)
    A record lacking a field of its context (retools.rewrite.admission, policy 2) is checked again as one of another;
    when recheck cannot run here (None, or no recheck) its address goes to unproven (a set; the caller builds it in
    Unproven: import_admitted) with a line in notes. only: the addresses to take (None: all); policy: admission's.
    object_check(record, text): a record bound to its object code (object_sha256) holds by it - None when it does
    (rt_proven.object_holds), else why not - and its other context fields do not count (step 3, D4).
    decisions_out (a list): a Decision of each record taken or not (retools.rewrite.evidence). A copy whose text is
    none the tool wrote (edited or added by hand) goes to src/user_kept first, not built. The rules here are still
    the importer's own
    (a rerun - rt match, the snapshots - runs in the middle of them), not admission.evaluate_admission's.
    (copied, kept, changed, not replaceable, stale)"""
    notes = [] if notes is None else notes
    import hashlib
    import tempfile
    sha = lambda t: hashlib.sha256(t.encode("utf-8")).hexdigest()

    def in_context(r):
        # retools.rewrite.admission: a value of each function's own (the snapshots a verdict was made on) a record
        # must have; asm helpers no longer pinned: a source verified with them is not in context
        return not context or admission.holds(r, context, policy=policy)

    def held(r, text):
        """the record holds for this text now: by its object code when bound to it, else by its context fields"""
        if r.get("object_sha256") and object_check is not None:
            return context is None or (all(r.get(k) == w(int(r["addr"], 16)) for k, w in context.items() if callable(w))
                                       and object_check(r, text) is None)
        return in_context(r)

    def copy_holds(ea, body):
        """a copy's own text proved in the solution's context: a record of that text made in it, else checked again"""
        if any(held(r, body) for r in by_text.get(sha(body), [])):
            return True
        if not recheck:
            return False
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / f"{ea:08x}.cpp"
            p.write_text(body, encoding="utf-8", newline="\n")
            return bool(recheck(ea, p))
    dst = out / "src" / kind["dir"]
    pub = out / "gen" / "asm" / "public.inc"
    labels = set(re.findall(r"^PUBLIC L([0-9a-f]{8})$", pub.read_text(encoding="utf-8"), re.M)) if pub.exists() \
        else None
    have = {}
    for f in dst.rglob("*.cpp") if dst.is_dir() else []:
        if kind["dir"] == UNPROVEN["dir"] and f.relative_to(dst).parts[0] in UNPROVEN_SUBDIRS:
            continue  # another Unproven kind's
        m = re.match(r"([0-9a-fA-F]{8})(_|$)", f.stem)
        if m:
            have[int(m.group(1), 16)] = f
    latest, verified_shas = {}, {}  # address -> (round dir, record) of the latest round; every verified text's sha256
    by_text = {}  # a verified text's sha256 -> the records that verified it (their header, binary)
    all_shas = {}  # address -> every text of it any record of the kind verified (only or not, skipped or not)
    other_mode = {}  # address -> the mode of a record the solution cannot reproduce (and its round)
    ref = {}  # address -> the file:line of its latest record
    for v, line, r in legacy_records.every(match_dir, kind["records"]):
        if r.get("verdict") != kind["verdict"]:
            continue
        ea = int(r["addr"], 16)
        all_shas.setdefault(ea, set()).add(r.get("source_sha256"))
        if ea in skip or only is not None and ea not in only:
            continue
        if (r.get("mode") or "object") not in VS_MODES:
            other_mode[ea] = (r["mode"], v.parent.name)
            continue
        latest[ea] = (v.parent, r)
        ref[ea] = f"{v}:{line}"
        verified_shas.setdefault(ea, set()).add(r["source_sha256"])
        # a copy kept is held by a record of its text only when that record is one Release admits (admits(r): None,
        # else why not) - the gates on the latest record would hold an older copy otherwise (review of ddaeaba #4)
        if admits is None or admits(r) is None:
            by_text.setdefault(r["source_sha256"], []).append(r)
    copied = kept = changed = fixed = stale = 0
    # a copy whose text is none the tool wrote - not a verified one, not the one its first line names - is the
    # solution's: an edited text proves nothing, so it is moved to src/user_kept and not built (agreed: as the
    # emptied folders' - retools.rewrite.ownership); the tool's copy is made again where the record holds
    for ea, f in sorted(have.items()):
        text = f.read_text(encoding="utf-8")
        body = text.split("\n", 2)[2] if text.count("\n") >= 2 else ""
        named = re.search(r"source sha256 ([0-9a-f]{64})", text.split("\n", 1)[0])
        if not (sha(body) in all_shas.get(ea, ()) or named and sha(body) == named.group(1)):
            ownership.keep(out, f)
            del have[ea]
    from retools.rewrite.evidence import Decision, reason
    out_kind = kind["dir"]
    decisions = [] if decisions_out is None else decisions_out

    def decided(ea, decision, code, text, r=None, artifact="", kind_of=None, said=True):
        """a Decision of ea; a refusal or a move said in notes (said=False: counted only, as before)"""
        decisions.append(Decision(ea, kind_of or out_kind, decision, (reason(code, text),),
                                  f"{ref.get(ea, '')}", admission.CURRENT if policy is None else policy, artifact))
        if said and decision == "refuse":
            notes.append((ea, text))

    for ea, (mode, rnd) in sorted(other_mode.items()):
        if ea not in latest:
            decided(ea, "refuse", f"mode:{mode}", f"verified in rt match's {mode} mode only ({rnd}): "
                    + ("cl /GL, linked /LTCG with its context - the solution compiles without /GL"
                       if mode == "ltcg" else "a build the solution does not make"))
    # a copy the tool made of a function no round verifies any more: kept only if its text still holds; of one that
    # is someone else's now (skip: matched byte for byte, replaced by hand elsewhere in src/), not kept at all
    for ea, f in sorted(have.items()):
        if ea in latest:
            continue
        text = f.read_text(encoding="utf-8")
        body = text.split("\n", 2)[2] if text.count("\n") >= 2 else ""
        named = re.search(r"source sha256 ([0-9a-f]{64})", text.split("\n", 1)[0])
        mine = bool(named and sha(body) == named.group(1))
        if mine and (ea in skip or context is not None and not copy_holds(ea, body)):
            f.unlink()
            stale += 1
    for ea, (rnd, r) in sorted(latest.items()):
        tag = f"{ea:08x}"
        src = rnd / "src" / f"{tag}.cpp"
        to = matched_path(dst, ea, r.get("name"))
        if ea not in replaceable:
            fixed += 1
            decided(ea, "refuse", "not-replaceable", "its entry cannot take the jump", said=False)
            continue
        src_ok = src.exists() and sha(src.read_text(encoding="utf-8")) == r["source_sha256"]
        text = have[ea].read_text(encoding="utf-8") if ea in have else ""
        body = text.split("\n", 2)[2] if text.count("\n") >= 2 else ""
        named = re.search(r"source sha256 ([0-9a-f]{64})", text.split("\n", 1)[0])
        untouched = sha(body) in verified_shas[ea] or bool(named and sha(body) == named.group(1))
        if ea in framed:  # a frame the solution does not build: not the function that was verified
            decided(ea, "refuse", "exception-frame", admission.FRAME_NOT_BUILT)
            if ea in have and untouched:
                have[ea].unlink()
            continue
        if ea in frameless and not r.get("object_sha256") and not out_kind.startswith("unproven"):
            # built with its frame, verified without it: its context is not the solution's
            if unproven is not None:
                unproven.add(ea)
                decided(ea, "unproven", "frameless-verdict", f"to Unproven: {admission.FRAMELESS}",
                        kind_of=f"unproven/{out_kind}")
                notes.append((ea, decisions[-1].why))
            else:
                decided(ea, "refuse", "frameless-verdict", admission.FRAMELESS)
            if ea in have and untouched:
                have[ea].unlink()
            continue
        # what the source names with an address must be a label of the export (as import_ltcg checks): a global
        # inside another item of the database (an array's element) links to nothing
        names_text = re.sub(r"//[^\n]*", "", src.read_text(encoding="utf-8") if src_ok else body)
        missing = sorted({t.lower() for t in re.findall(r"\b[A-Za-z_]\w*_([0-9a-fA-F]{8})\b", names_text)
                          if int(t, 16) != ea and labels is not None and t.lower() not in labels})
        if missing:
            decided(ea, "refuse", "no-label", "it names addresses the export has no label for: "
                    + ", ".join(f"0x{t}" for t in missing))
            if ea in have and untouched:
                have[ea].unlink()
            continue
        # the verdict's context against the solution's: another header or program - verified again, or not taken
        if r.get("object_sha256") and object_check is not None and src_ok:
            if not held(r, src.read_text(encoding="utf-8")):
                stale += 1
                decided(ea, "refuse", "object", "verified code that is not this function's now: " + (
                    object_check(r, src.read_text(encoding="utf-8")) or "other snapshots"), said=False)
                if ea in have and untouched:
                    have[ea].unlink()
                continue
        elif not in_context(r) and src_ok:
            again = recheck(ea, src) if recheck else None
            if not again:
                found = admission.reasons(r, context, policy=policy)
                if again is None and unproven is not None and admission.only_missing(found):
                    unproven.add(ea)
                    decided(ea, "unproven", "context-missing:" + ",".join(k for k, _ in found),
                            f"to Unproven: {admission.say(found)}, and it cannot be checked again here",
                            kind_of=f"unproven/{out_kind}")
                    notes.append((ea, decisions[-1].why))
                else:
                    decided(ea, "refuse", "context", (f"not {kind['verdict']} again with the solution's context: "
                                                      if again is False else "verified in another context, not "
                                                      "checked again here: ") + admission.say(found), said=False)
                stale += 1
                if ea in have and untouched:
                    have[ea].unlink()
                continue
            # holds in this context now
            by_text.setdefault(r["source_sha256"], []).append(
                dict(r, **{k: v(ea) if callable(v) else v for k, v in context.items()}))
        if ea in have:
            if sha(body) == r["source_sha256"] or not untouched or not src_ok:
                # kept as it is: a copy the tool made must hold in the solution's context by its own text (the
                # round's source may be edited or gone - it proves nothing about this copy)
                if untouched and context is not None and not copy_holds(ea, body):
                    have[ea].unlink()
                    stale += 1
                    decided(ea, "refuse", "copy-context", "the copy's own text does not hold in the solution's "
                            "context", said=False)
                    continue
                if have[ea] != to:  # the layout changed: moved, its text as it is
                    to.parent.mkdir(parents=True, exist_ok=True)
                    have[ea].rename(to)
                kept += 1  # this round's copy (an edited one went to src/user_kept above)
                decided(ea, "unproven" if out_kind.startswith("unproven") else "release", kind["verdict"],
                        f"{kind['verdict']} (the copy kept as the tool made it)", artifact=sha(body))
                continue
            have[ea].unlink()  # an earlier round's copy as it was verified: the latest round's replaces it
        if not src_ok:
            changed += 1
            decided(ea, "refuse", "source-changed", f"changed since verified ({src})", said=False)
            continue
        to.parent.mkdir(parents=True, exist_ok=True)
        code_text = src.read_text(encoding="utf-8")
        to.write_text(f"// {r.get('name')} (0x{tag}): {kind['first'](r, rnd.name, tag)}\n"
                      f"// {kind['tag']} 0x{tag}\n" + code_text, encoding="utf-8", newline="\n")
        copied += 1
        decided(ea, "unproven" if out_kind.startswith("unproven") else "release", kind["verdict"], kind["verdict"],
                artifact=sha(code_text))
    for d in sorted(dst.rglob("*"), reverse=True) if dst.is_dir() else []:  # folders emptied by the moves
        if d.is_dir() and not any(d.iterdir()):
            d.rmdir()
    return copied, kept, changed, fixed, stale


def source_defines(out):
    """{a source's path under the solution (src\\..., backslashes): its defines ";"-joined, as the project file gives
    them} - a matched function's file <P>_SELF_<addr> (the types header leaves its declaration to the file), an LTCG
    source its line of src/ltcg/defines.txt (<P>_SELF_<addr>, callees to their shims)"""
    return buildplan.scan(out).defines()


def compile_check(out, vcvars, sources=None, jobs=None, log=None):
    """[{file, verdict: "compiles" | "does not compile", errors: [its first error lines], defines}] - each source
    compiled as the solution compiles it (equiv_source.FLAGS, gen/ include/ src/lib, the file's own defines), in
    order of the files. sources: other .cpp files (each with <P>_SELF_<addr> when its name starts with an address);
    default every src/**/*.cpp of the solution. No database, no proof: what a change of the headers breaks"""
    import os
    from concurrent.futures import ThreadPoolExecutor
    import equiv_source
    from retools.platform import msvc
    out = Path(out)
    inc = equiv_source.headers(out)
    nm = Naming.of_solution(out, default=True)
    if not (out / "gen" / nm.header).exists():
        raise FileNotFoundError(f"no {out / 'gen' / nm.header}: not a solution of rt vsproj")
    plan = buildplan.scan(out)
    defines = plan.defines()
    eh = {(out / r).resolve() for r in plan.framed()}  # with their C++ EH frame
    files = sorted(Path(s).resolve() for s in sources) if sources is not None else \
        sorted(f for f in (out / "src").rglob("*.cpp") if not ownership.kept(f.relative_to(out / "src").parts))

    def defs_of(f):
        try:
            r = str(f.relative_to(out)).replace("/", "\\")
        except ValueError:
            r = None
        if r in defines:
            return defines[r].split(";")
        m = re.match(r"([0-9a-fA-F]{8})(_|$)", f.stem)  # a source not of src/: a round's, by its name
        return [nm.self_define(int(m.group(1), 16))] if m and not (r or "").startswith("src\\") else []

    def one(f):
        d = defs_of(f)
        r = msvc.compile_path(f, equiv_source.FLAGS + (" " + buildplan.EH_FLAGS if Path(f).resolve() in eh else ""),
                              inc, vcvars, d)
        errors = [ln.strip() for ln in r.output.splitlines() if ": error" in ln or "fatal error" in ln]
        v = {"file": str(f), "verdict": "compiles" if r.ok else "does not compile", "errors": errors[:5],
             "defines": d}
        if log:
            log(v)
        return v
    with ThreadPoolExecutor(max_workers=jobs or os.cpu_count() or 4) as pool:
        return list(pool.map(one, files))


def compile_check_cli(cfg, a, rt):
    """rt compile-check <solution> [--sources FILE...] [--jobs N] [--json]: exit 0 every source compiles, 3 not"""
    import json as json_
    out = Path(a.out).resolve()
    res = compile_check(out, rt.vcvars_bat(), a.sources, a.jobs)
    bad = [v for v in res if v["verdict"] != "compiles"]
    for v in res if a.json else bad:
        if a.json:
            print(json_.dumps(v, ensure_ascii=False))
        else:
            print(f"{v['file']}: does not compile" + "".join(f"\n    {e}" for e in v["errors"][:3]))
    if not a.json:
        print(f"compile-check: {len(res) - len(bad)} of {len(res)} sources compile with {shown(out / 'gen')}"
              + (f"; {len(bad)} do not" if bad else ""))
    return 3 if bad else 0


def write_sources(out, name):
    """the project's list of src/**/*.cpp between its markers, written again (Visual Studio lists the files of the
    project file; a wildcard there it expands once, at load, and puts its files outside the filters' folders)"""
    proj = out / f"{name}.vcxproj"
    text = proj.read_text(encoding="utf-8")
    begin, end = "<!-- rt vsproj: sources begin", "<!-- rt vsproj: sources end -->"
    if begin not in text:
        print(f"{proj}: no source list markers - sources not listed (rt vsproj --force writes the project again)")
        return
    plan = buildplan.scan(out)  # the sources, their defines and configurations

    def item(s):
        r, defs, only = s.rel, s.defines, s.unproven_only
        if not defs and not only and not s.eh:
            return f'    <ClCompile Include="{r}" />\r\n'
        body = (f'      <PreprocessorDefinitions>{defs};%(PreprocessorDefinitions)</PreprocessorDefinitions>\r\n'
                if defs else "")
        if s.eh:  # with its C++ EH frame, as the game's function has it (buildplan.EH_FLAGS: /EHs, C++03 destructors)
            body += ("      <ExceptionHandling>SyncCThrow</ExceptionHandling>\r\n"
                     "      <AdditionalOptions>/Zc:implicitNoexcept- %(AdditionalOptions)</AdditionalOptions>\r\n")
        if only:  # an unproven replacement: compiled in the configuration Unproven alone
            body += "      <ExcludedFromBuild Condition=\"'$(Configuration)'!='Unproven'\">true</ExcludedFromBuild>\r\n"
        return f'    <ClCompile Include="{r}">\r\n{body}    </ClCompile>\r\n'

    items = "".join(item(s) for s in plan.compiled())
    a = text.index(begin)
    a = text.index("\n", a) + 1
    b = text.index(end)
    text = text[:a] + "  <ItemGroup>\r\n" + items + "  </ItemGroup>\r\n  " + text[b:]
    proj.write_bytes(text.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8"))


def write_solution(out, name, force, nm):
    files = {
        f"{name}.sln": SLN.format(name=name, guid=GUID),
        f"{name}.vcxproj": nm.render(VCXPROJ.format(name=name, guid=GUID)),
        nm.driver_script: DRIVER,
        f"include/{nm.replace_header}": nm.render(REPLACE_H),
        "README.md": nm.render(README.format(name=name)),
        ".gitignore": "gen/\nbuild/\n.vs/\n*.user\nbuild_*.log\n",
        ".editorconfig": EDITORCONFIG,
        ".clang-format": CLANG_FORMAT,
    }
    for rel, text in files.items():
        p = out / rel
        # the build steps follow the generator, always; the project calls them, and has what they write in its paths
        if p.exists() and not force and rel not in (nm.driver_script, f"{name}.vcxproj"):
            continue
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="\r\n" if rel.endswith((".sln", ".vcxproj", ".filters")) else "\n")
    sup = out / "src" / nm.support_source
    if not sup.exists():
        sup.parent.mkdir(parents=True, exist_ok=True)
        sup.write_text(nm.render(SUPPORT), encoding="utf-8", newline="\n")


def write_filters(out, name, nm=None):
    """<name>.vcxproj.filters, written again on every run: Solution Explorer's folders, each file listed by name -
    Visual Studio applies wildcards in a filters file unreliably (files of src/matched landed at the root); the
    project lists the same files (write_sources). Reload the project in VS after rt vsproj added files"""
    import uuid
    nm = nm or Naming.of_solution(out, default=True)
    rels = [s.rel for s in buildplan.scan(out).compiled()]
    folders = {"src", "include", "gen"}
    for r in rels:  # every folder of a file, and each of its parents
        parts = r.split("\\")[:-1]
        folders |= {"\\".join(parts[:k]) for k in range(1, len(parts) + 1)}
    fl = "".join(f'    <Filter Include="{f}"><UniqueIdentifier>{{{uuid.uuid5(uuid.NAMESPACE_URL, f"{nm.prefix.lower()}vs/" + f)}}}'
                 f'</UniqueIdentifier></Filter>\n' for f in sorted(folders))
    cl = "".join(f'    <ClCompile Include="{r}"><Filter>{r.rsplit(chr(92), 1)[0]}</Filter></ClCompile>\n' for r in rels)
    hs = sorted(str(p.relative_to(out)).replace("/", "\\") for p in (out / "include").glob("*.h")) + [f"gen\\{nm.header}"]
    hd = "".join(f'    <ClInclude Include="{h}"><Filter>{h.rsplit(chr(92), 1)[0]}</Filter></ClInclude>\n' for h in hs)
    text = FILTERS.replace("@FOLDERS@", fl).replace("@SOURCES@", cl).replace("@HEADERS@", hd)
    (out / f"{name}.vcxproj.filters").write_text(text, encoding="utf-8", newline="\r\n")



GUID = "{6C1E4A2B-3F57-4D8E-9A41-0B2C7D5E9F13}"

# the code style of src/ and include/: tabs (4 columns), every opening brace on a line of its own. .editorconfig is
# what Visual Studio's own C++ formatter reads; .clang-format the same for clang-format (VS: Tools > Options > Text
# Editor > C/C++ > Code Style > Formatting, "Enable ClangFormat support", or the command line)
EDITORCONFIG = template("templates/editorconfig")

CLANG_FORMAT = template("templates/clang-format")

SLN = template("templates/solution.sln")

FILTERS = template("templates/filters.xml")

PROPS = template("templates/build.props")

VCXPROJ = template("templates/project.vcxproj")

REPLACE_H = template("templates/replace.h")

SUPPORT = template("templates/support.cpp")

DRIVER = template("driver.py")

README = template("templates/README.md")
