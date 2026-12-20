"""rt -p <project> pair match|diff <source>: the project's functions paired with another build's, and the pairs
compared by their decompilations. <source> is the project names come from (another build of the same program,
studied as a project of its own); the project of -p is the one they go to.

    rt -p new pair match old                               both bridges give the function lists; projects/new/pair/old/
    rt -p new pair match old --source-funcs F --funcs G    the lists from files (rt functions output or
                                                           RtExportDecomp's functions.tsv): no bridge
    rt -p new pair diff old --source-export D1 --export D2 RtExportDecomp's exports of both
                                                           (rt -p <p> script ghidra_scripts/RtExportDecomp.java <dir>)
    rt -p new pair port old [--strict]                     old's journals carried over by the pairs: port/*.csv,
                                                           port/types.h, for rt -p new apply after a review

match writes pairs.tsv (from, to, name, how, score, n_from, n_to), globals.tsv (from, to, votes, total),
inconsistent.tsv and stats.txt; diff writes classes.tsv and diff/<from>.diff. How the pairing goes and what a pair
says: retools/pair/match.py; the classes: retools/pair/decomp.py; what port carries and leaves:
retools/pair/port.py. Here: what is read from the code (capstone: each function's features, its indirect calls) and
the command."""
import struct
import time
from pathlib import Path

from retools.pair import decomp, match


def features(img, funcs, addresses=None):
    """{address: the function's features}: name, size, n (instructions), strs, imps, flts, imms (frozensets),
    calls (direct callees in order), data (absolute data references in order). img: match.Image; funcs [(address,
    name, size)] sorted. A function's bytes end at its size or at the next function, whichever is first.
    addresses (lo, hi): immediates in it are addresses, not constants (default the image's own extent; give both
    builds the same - the union of theirs - or a constant one image covers and the other does not is a difference)"""
    try:
        from capstone import CS_ARCH_X86, CS_MODE_32, Cs
        from capstone.x86 import X86_OP_IMM, X86_OP_MEM
    except ImportError as e:
        raise match.PairError("rt pair match needs capstone in .venv (setup.cmd --equiv, or pip install capstone)") from e
    lo, hi = addresses or (img.base, img.base + img.size)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    fset = {a for a, _, _ in funcs}
    res = {}
    for i, (a, name, size) in enumerate(funcs):
        end = a + max(size, 1)
        if i + 1 < len(funcs):
            end = min(end, funcs[i + 1][0]) if size else funcs[i + 1][0]
        code = img.read(a, end - a)
        strs, imps, flts, imms, calls, datarefs = set(), set(), set(), set(), [], []
        n = 0
        for ins in md.disasm(code, a):
            n += 1
            for op in ins.operands:
                absolute = op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0
                if op.type == X86_OP_IMM:
                    v = op.imm & 0xFFFFFFFF
                elif absolute:
                    v = op.mem.disp & 0xFFFFFFFF
                elif op.type == X86_OP_MEM and op.mem.disp and (op.mem.disp & 0xFFFFFFFF) >= img.base:
                    v = op.mem.disp & 0xFFFFFFFF  # table[reg*4]
                else:
                    continue
                if v in img.imports:
                    imps.add(img.imports[v])
                    continue
                if ins.mnemonic == "call" and op.type == X86_OP_IMM:
                    if v in fset:
                        calls.append(v)
                    continue
                if ins.mnemonic.startswith("j"):
                    continue
                s = img.sec(v)
                if s:
                    st = img.cstr(v)
                    if st:
                        strs.add(st)
                        continue
                    if s[2] == "rodata" and absolute:
                        raw = img.read(v, op.size)
                        if op.size == 4 and len(raw) == 4:
                            flts.add(("f", round(struct.unpack("<f", raw)[0], 5)))
                            continue
                        if op.size == 8 and len(raw) == 8:
                            flts.add(("d", round(struct.unpack("<d", raw)[0], 9)))
                            continue
                    if s[2] != "code" and v not in fset:
                        datarefs.append(v)
                elif op.type == X86_OP_IMM and v > 0x100 and v not in (0xFFFFFFFF, 0xFFFFFFFE) and not lo <= v < hi:
                    imms.add(v)
        res[a] = dict(name=name, size=size, n=n, strs=frozenset(strs), imps=frozenset(imps),
                      flts=frozenset(flts), imms=frozenset(imms), calls=calls, data=datarefs)
    return res


def indirect_calls(img, funcs):
    """{function: [the addresses of its indirect CALLs (CALL reg, CALL [mem]) in address order]}"""
    from capstone import CS_ARCH_X86, CS_MODE_32, Cs
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    out = {}
    for i, (a, _, size) in enumerate(funcs):
        end = a + max(size, 1)
        if i + 1 < len(funcs):
            end = min(end, funcs[i + 1][0]) if size else funcs[i + 1][0]
        out[a] = [ins.address for ins in md.disasm(img.read(a, end - a), a)
                  if ins.mnemonic == "call" and not ins.op_str.startswith("0x")]
    return out


def port_cli(rt, cfg, a, out, library):
    """rt pair port: the source's journals carried over by the pairs into <out>/port/"""
    from retools.core import resources
    from retools.pair import port
    pairs = Path(a.pairs) if a.pairs else out / "pairs.tsv"
    if not pairs.exists():
        raise rt.RtError(f"no {pairs}: rt pair match {a.source} first, or --pairs")
    src = rt.load_project(a.source)
    res = resources.of_config(src, rt.project_dir(a.source))
    paths = {role: res.path(role) for role in ("names", "comments", "signatures", "callsites", "data", "types")}
    to_funcs = function_list(rt, cfg, a.funcs)
    sites_from = sites_to = None
    if not a.no_callsites:
        try:
            ia, ib = match.Image(a.source_exe or src["binary"]), match.Image(a.exe or cfg["binary"])
            sites_from = indirect_calls(ia, function_list(rt, src, a.source_funcs))
            sites_to = indirect_calls(ib, to_funcs)
        except ImportError as e:
            raise rt.RtError("rt pair port needs capstone for the call sites (or --no-callsites)") from e
    pairs_rows = port.read_pairs(pairs)
    p = port.Port(paths, pairs_rows, decomp.read_globals(pairs.with_name("globals.tsv")),
                  {x: n for x, n, _ in to_funcs}, library, a.strict, a.source, sites_from, sites_to)
    image = match.Image(a.exe or cfg["binary"])
    identity = f"program {cfg['program']} sha256 {rt.sha256_of(a.exe or cfg['binary'])} base 0x{image.base:08x}"
    written = p.write(out / "port", identity)
    for k, v in p.stats.items():
        print(f"{k}: {v}")
    print(f"{len(pairs_rows)} pairs; review, then: rt -p {cfg['name']} apply " + " ".join(str(w) for w in written))
    return 0


def out_dir(rt, cfg, a):
    return Path(a.out) if a.out else rt.project_dir(cfg["name"]) / "pair" / a.source


def function_list(rt, cfg, path):
    """[(address, name, size)] from a file (rt functions output or functions.tsv), else from the project's bridge"""
    if path:
        return match.parse_functions(Path(path).read_text(encoding="utf-8", errors="replace"))
    b = rt.start_bridge(cfg)
    try:
        res = b.call("functions", regex=".*", limit=10_000_000)
    finally:
        b.close()
    items = res["items"] if isinstance(res, dict) else res
    return sorted((int(f["entry"], 16), f["name"], int(f["size"])) for f in items)


def pair_cli(cfg, a, rt):
    library = tuple(x for x in (a.library or "").split(",") if x)
    out = out_dir(rt, cfg, a)
    if a.action == "match":
        src = rt.load_project(a.source)
        lines = []

        def log(s):
            print(s)
            lines.append(s)
        t0 = time.time()
        try:
            ia, ib = match.Image(a.source_exe or src["binary"]), match.Image(a.exe or cfg["binary"])
            span = (min(ia.base, ib.base), max(ia.base + ia.size, ib.base + ib.size))
            A = features(ia, function_list(rt, src, a.source_funcs), span)
            B = features(ib, function_list(rt, cfg, a.funcs), span)
            log(f"{a.source}: {len(A)} functions; {cfg['name']}: {len(B)}")
            m = match.Matcher(A, B)
            m.run(log)
            match.write(m, out, log, library)
        except match.PairError as e:
            raise rt.RtError(str(e)) from e
        log(f"{time.time() - t0:.0f} s; written to {out}")
        (out / "stats.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
        return 0
    if a.action == "port":
        try:
            return port_cli(rt, cfg, a, out, library)
        except match.PairError as e:
            raise rt.RtError(str(e)) from e
    if not (a.source_export and a.export):
        raise rt.RtError("pair diff: --source-export and --export (RtExportDecomp's folders: rt -p <project> script "
                         "ghidra_scripts/RtExportDecomp.java <dir>, bridge stopped)")
    pairs = Path(a.pairs) if a.pairs else out / "pairs.tsv"
    if not pairs.exists():
        raise rt.RtError(f"no {pairs}: rt pair match {a.source} first, or --pairs")
    counts = decomp.diff(a.source_export, a.export, decomp.read_pairs(pairs),
                         decomp.read_globals(pairs.with_name("globals.tsv")), out, library)
    print(", ".join(f"{c} {counts[c]}" for c in decomp.CLASSES if counts[c]) +
          f" of {sum(counts.values())} pairs; {out / 'classes.tsv'}")
    return 0
