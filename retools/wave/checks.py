"""The checks of a wave and of what it admitted: a writer's (try_batch), the dispatcher's from scratch (verify), every proof
again after the database or the checker changed (reprove), after a shared header changed (rebind), and a reviewed
source the checker proves now (promote)."""
import json
import time
from collections import Counter

from retools.wave import registry, sources
from retools.wave.checker import Checker, prove_many
from retools.wave.config import WaveError, rows, sha256, write_rows

TRY_JOBS, TRY_BUDGET = 4, 60  # a writer's check: one foreground command; the dispatcher checks again with the full budget


def one_line(text, n):
    return " ".join((text or "").split())[:n]


def keys(addresses):
    """the entries of a command line in the records' spelling"""
    return {f"0x{int(x, 16):08x}" for x in addresses}


def replaced_once(cfg, folder):
    """({entry: (source, name)}, entries two files replace) of the sources under a folder"""
    out, twice = {}, set()
    for p in sources.sources_under(folder):
        for ea, name in sources.replacements(sources.read(p), cfg.naming):
            key = f"0x{ea:08x}"
            if key in out and out[key][0] != p:
                twice.add(key)
            out.setdefault(key, (p, name))
    return out, sorted(twice)


def try_batch(cfg, wave, k, only=(), budget=TRY_BUDGET):
    """every source of a writer's batch checked in one command, a line per function, and the batch's report written:
    the claim is what the checker printed. With `only` those again, the others keep their last claim. What only the
    writer knows comes from notes_<k>.jsonl ({"addr", "note", "db", "com_sites"}), merged in at every run"""
    w = cfg.have_wave(wave)
    batch = [r["addr"] for r in rows(w / f"batch_{k:02d}.jsonl")]
    if not batch:
        raise WaveError(f"no batch {k} in {w}")
    src, _ = replaced_once(cfg, w / "src")
    report = {r["addr"]: r for r in rows(w / f"report_{k}.jsonl")}
    only = keys(only)
    todo = [(int(x, 16), src[x][0]) for x in batch if x in src and (not only or x in only)]
    results = prove_many(cfg, todo, TRY_JOBS, budget, partial=True) if todo else []
    for r in results:
        p, name = src[r["addr"]]
        old = report.get(r["addr"], {})
        report[r["addr"]] = old | {"addr": r["addr"], "name": cfg.full(name), "claim": r["verdict"],
                                   "runs": old.get("runs", 0) + 1, "source": p.relative_to(w).as_posix(),
                                   "note": old.get("note", ""), "db": old.get("db", "")}
    for x in batch:
        if x not in src:
            report[x] = report.get(x, {}) | {"addr": x, "name": "", "claim": "gave_up", "note": "not written", "db": ""}
    for n in rows(w / f"notes_{k}.jsonl"):
        if n.get("addr") in report:
            report[n["addr"]] |= {f: v for f, v in n.items() if f != "addr"}
    write_rows(w / f"report_{k}.jsonl", [report[x] for x in batch if x in report])
    for r in sorted(results, key=lambda r: batch.index(r["addr"])):
        why = one_line(r.get("why"), 420)
        print(f"{r['addr']} {cfg.bare(src[r['addr']][1])}: {r['verdict']}" + (f" - {why}" if why else ""))
        if r["verdict"] == "not proven":
            for side, d in zip("AB", r.get("diff") or []):
                print(f"    {side}: {d[:200]}")
    missing = [x for x in batch if x not in src]
    if missing:
        print("not written yet:", " ".join(missing))


def verify(cfg, wave, jobs=6, only=()):
    """verdicts.jsonl: every replaced entry of the wave's sources checked again from scratch, set against the writers'
    claims. Only a `proven` of this run admits a function as proven. With `only` those again, the other records stay.
    Returns the false claims (a proof claimed that this run does not give)"""
    w = cfg.have_wave(wave)
    src, twice = replaced_once(cfg, w / "src")
    said = {r["addr"]: r for p in sorted(w.glob("report_*.jsonl")) for r in rows(p)}
    only = keys(only)
    if only - set(src):
        raise WaveError(f"no source in the wave for {', '.join(sorted(only - set(src)))}")
    todo = [(int(x, 16), src[x][0]) for x in sorted(only or src)]
    if not todo:
        raise WaveError(f"no source under {w / 'src'}")
    t0 = time.time()

    def line(r):
        print(f"{r['addr']} {str(r.get('name')):28} checker {r['verdict']:13} claim {said.get(r['addr'], {}).get('claim')}",
              flush=True)

    got = prove_many(cfg, todo, min(jobs, len(todo)), said=line)
    for r in got:
        c = said.get(r["addr"], {})
        r |= {"claim": c.get("claim"), "note": c.get("note"), "db": c.get("db")}
    new = {r["addr"] for r in got}
    old = [r for r in rows(w / "verdicts.jsonl") if r["addr"] not in new] if only else []
    write_rows(w / "verdicts.jsonl", sorted(old + got, key=lambda r: r["addr"]))
    print(f"{len(got)} sources in {time.time() - t0:.0f} s: {dict(Counter(r['verdict'] for r in got))}")
    false = [r for r in got if r["claim"] in ("proven", "proven-float") and r["verdict"] != r["claim"]]
    for r in false:
        print(f"FALSE CLAIM {r['addr']}: claimed {r['claim']}, checker {r['verdict']}: {one_line(r.get('why'), 160)}")
    if not only:
        for x in sorted(set(src) - set(said)):
            print(f"unmatched {x}: a source without a claim")
        for x in sorted(set(said) - set(src)):
            print(f"unmatched {x}: a claim ({said[x].get('claim')}) without a source")
        for x in twice:
            print(f"unmatched {x}: replaced by more than one source file (only {src[x][0].name} checked)")
    return false


def reprove(cfg, jobs=8, budget=None):
    """every graph_proven entry checked again with today's database and checker; the records are left as they are and
    the verdicts go to build/reprove.jsonl. A proof holds for the prototypes it was made with. True: all still proven"""
    src = sources.replaced(cfg.naming, cfg.src)
    todo = [int(r["entry"], 16) for r in rows(registry.records_path(cfg)) if r.get("status") == "graph_proven"]
    if not todo:
        print("no graph_proven record")
        return True
    have, lost = [ea for ea in todo if ea in src], [ea for ea in todo if ea not in src]
    got = prove_many(cfg, [(ea, src[ea]) for ea in have], jobs, budget, partial=True) if have else []
    write_rows(cfg.sol / "build" / "reprove.jsonl", got)
    print(f"{len(got)} of {len(todo)} checked again: {dict(Counter(r['verdict'] for r in got))}")
    bad = [r for r in got if r["verdict"] != "proven"]
    for r in bad:
        print(f"{r['addr']} {r.get('name')}: {r['verdict']} - {one_line(r.get('why'), 260)}")
    for ea in lost:
        print(f"0x{ea:08x}: no source in src/")
    return not bad and not lost and len(got) == len(have)


def header_hashes(cfg, text):
    """{include/<path>: SHA-256} of the solution's headers a source's text includes"""
    return {f"include/{k}": sha256(v) for k, v in sorted(sources.headers_of(text, [cfg.include]).items())}


def _save(path, lines):
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def rebind(cfg, apply=False):
    """the graph_proven records whose bound headers changed, proven again and bound to the headers as they are now;
    one that does not prove is left as it was and listed. True: none was left"""
    path = registry.records_path(cfg)
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    todo = []
    for i, ln in enumerate(lines):
        r = json.loads(ln) if ln.strip() else {}
        bound = (r.get("proof_binding") or {}).get("headers")
        if r.get("status") == "graph_proven" and any(
                not (cfg.sol / h).is_file() or sha256(cfg.sol / h) != d for h, d in (bound or {}).items()):
            todo.append((i, r))
    if not todo:
        print("no record binds a header that changed")
        return True
    checker, failed = Checker(cfg), 0
    for i, r in todo:
        b = r["proof_binding"]
        src = cfg.sol / b["source"]
        if sha256(src) != b["source_sha256"]:
            print(f"{r['entry']}: the source changed too - check and admit it again")
            failed += 1
            continue
        res = checker.check(int(r["entry"], 16), src)
        if res["verdict"] != "proven":
            print(f"{r['entry']}: {res['verdict']} with the new headers - left as it was: {one_line(res.get('why'), 160)}")
            failed += 1
            continue
        new = header_hashes(cfg, sources.read(src))
        changed = sorted({p for p, _ in set(new.items()) ^ set(b["headers"].items())})
        b["headers"] = new
        if res.get("tool_sha256"):
            b["checker"] = f"RETools equiv_static.check_linked, tool_sha256 {res['tool_sha256']}"
        lines[i] = json.dumps(r)
        print(f"{r['entry']}: proven again with {', '.join(changed)}")
    if apply:
        _save(path, lines)
    print(f"{len(todo) - failed} rebound, {failed} left" + ("" if apply else " (nothing written; --apply)"))
    return not failed


def promote(cfg, only=(), apply=False):
    """the entries accepted in review whose source the checker proves today (a prototype or a checker rule added since)
    become graph_proven; their review stays as it is"""
    only = keys(only)
    path = registry.records_path(cfg)
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    todo = []
    for i, ln in enumerate(lines):
        r = json.loads(ln) if ln.strip() else {}
        rv = r.get("adversarial_review") or {}
        if r.get("status") == "tested" and rv.get("outcome") == "accepted" and rv.get("source") \
                and (not only or r["entry"] in only):
            todo.append((i, r))
    if not todo:
        print("no reviewed entry to check")
        return
    checker, promoted = Checker(cfg), 0
    compiler = checker.compiler()
    for i, r in todo:
        rv = r["adversarial_review"]
        src = cfg.sol / rv["source"]
        if not src.is_file() or sha256(src) != rv["source_sha256"]:
            print(f"{r['entry']}: the source is not the reviewed one - left")
            continue
        res = checker.check(int(r["entry"], 16), src)
        if res["verdict"] != "proven":
            print(f"{r['entry']}: {res['verdict']}")
            continue
        r["status"] = "graph_proven"
        r["context"] = (r.get("context") or "") + (
            " Later the value-graph checker proved the same source (rt wave promote: a prototype or a checker rule "
            "added since); the review is kept as it was.")
        r["proof_binding"] = registry.proof_binding(cfg, rv["source"], rv["source_sha256"],
                                                    header_hashes(cfg, sources.read(src)), compiler,
                                                    res.get("tool_sha256"))
        lines[i] = json.dumps(r)
        promoted += 1
        print(f"{r['entry']}: proven - graph_proven, review kept")
    if apply and promoted:
        _save(path, lines)
    print(f"{promoted} of {len(todo)} promoted" + ("" if apply else " (nothing written; --apply)"))
