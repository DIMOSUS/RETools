"""The checks of a wave and of what it admitted: a writer's (try_batch), the dispatcher's from scratch (verify), the proofs
again after the database or the checker changed (reprove) or a shared header did (rebind), and a reviewed source the
checker proves now (promote).

A proof is checked again only when something it rests on moved (renew): evidence/proof_inputs.jsonl keeps, for every
graph_proven entry, the linked code it was made of and the facts of the database it read."""
import json
import re
import time
from collections import Counter
from pathlib import Path

from retools.wave import link, registry, sources
from retools.wave.checker import JOBS, Checker, prove_many, unbuilt
from retools.wave.config import WaveError, rows, sha256, write_rows, write_whole

TRY_JOBS, TRY_BUDGET = 4, 60  # a writer's check, beside the other writers': the dispatcher's has JOBS and the full budget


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
    link.show_unlabelled(cfg, w)
    missing = [x for x in batch if x not in src]
    if missing:
        print("not written yet:", " ".join(missing))


def verify(cfg, wave, jobs=JOBS, only=()):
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


def under_headers(cfg, wave, jobs=JOBS):
    """the solution's own sources that include a header the wave changes, compiled with the wave's copy: what a landing
    would break - a name two headers have, a field renamed. Printed; True: nothing"""
    own = cfg.have_wave(wave) / "include"
    moved = {str(p.resolve()) for p in own.rglob("*.h*") if (q := cfg.include / p.relative_to(own)).is_file()
             and sources.read(q) != sources.read(p)}
    pairs = []
    for f in sorted(cfg.src.rglob("*.cpp")):
        if "unproven" in f.parts:
            continue
        text = sources.read(f)
        if not any(str(Path(h).resolve()) in moved for h in sources.headers_of(text, [own, cfg.include]).values()):
            continue
        entries = [ea for ea, _ in sources.replacements(text, cfg.naming)]
        if entries:
            pairs.append((min(entries), f))
    bad = unbuilt(cfg, pairs, own, jobs) if pairs else []
    print(f"{len(pairs)} source(s) of the solution include a header the wave changes: {len(bad)} do not build with it")
    for f, why in bad:
        print(f"  {cfg.rel(f)}: {why[:300]}")
    return not bad


def inputs_path(cfg):
    return cfg.evidence / "proof_inputs.jsonl"


def keep_inputs(cfg, records):
    """what the proofs of these checks rest on, kept for renew"""
    new = {r["addr"]: {"entry": r["addr"], "source_sha256": r["source_sha256"]} | r["inputs"]
           for r in records if r.get("verdict") == "proven" and r.get("inputs")}
    if new:
        write_rows(inputs_path(cfg), [x for _, x in sorted(({r["entry"]: r for r in rows(inputs_path(cfg))} | new).items())])


def renew(cfg, proofs, jobs=JOBS, budget=None, every=False):
    """({entry: "held" or the record of a new check}) of (entry, source) pairs proven before: only those whose code or
    facts moved since their proof are checked again (every: all of them). An entry the checker lost is missing"""
    out, why = {}, {}
    if not every:
        kept = {r["entry"]: r for r in rows(inputs_path(cfg))}
        made = [(ea, src, kept.get(f"0x{ea:08x}")) for ea, src in proofs]
        made = [(ea, src, m if m and m["source_sha256"] == sha256(src) else None) for ea, src, m in made]
        t0, why = time.time(), Checker(cfg).moved(made, jobs)
        out = {ea: "held" for ea, w in why.items() if w is None}
        print(f"{len(out)} of {len(proofs)} proofs hold: the same code and facts ({time.time() - t0:.0f} s)", flush=True)
        for w, n in Counter(w for w in why.values() if w).most_common():
            print(f"  {n} to check again: {w}", flush=True)
    todo = [(ea, src) for ea, src in proofs if ea not in out]
    if todo:
        t0 = time.time()
        got = prove_many(cfg, todo, jobs, budget, partial=True)
        print(f"{len(got)} checked in {time.time() - t0:.0f} s: {dict(Counter(r['verdict'] for r in got))}", flush=True)
        keep_inputs(cfg, got)
        out |= {int(r["addr"], 16): r for r in got}
    return out


def reprove(cfg, jobs=JOBS, budget=None, every=False):
    """every graph_proven entry against today's database and checker: those whose proof moved (renew) checked again. The
    records are left as they are, the new verdicts go to build/reprove.jsonl. True: all still proven"""
    src = sources.replaced(cfg.naming, cfg.src)
    todo = [int(r["entry"], 16) for r in rows(registry.records_path(cfg)) if r.get("status") == "graph_proven"]
    if not todo:
        print("no graph_proven record")
        return True
    have, lost = [ea for ea in todo if ea in src], [ea for ea in todo if ea not in src]
    got = renew(cfg, [(ea, src[ea]) for ea in have], jobs, budget, every) if have else {}
    new = [r for _, r in sorted(got.items()) if r != "held"]
    write_rows(cfg.sol / "build" / "reprove.jsonl", new)
    bad = [r for r in new if r["verdict"] != "proven"]
    for r in bad:
        print(f"{r['addr']} {r.get('name')}: {r['verdict']} - {one_line(r.get('why'), 260)}")
    for ea in lost:
        print(f"0x{ea:08x}: no source in src/")
    print(f"{len(got) - len(bad)} of {len(todo)} proofs stand")
    return not bad and not lost and len(got) == len(have)


def header_hashes(cfg, text):
    """{include/<path>: SHA-256} of the solution's headers a source's text includes"""
    return {f"include/{k}": sha256(v) for k, v in sorted(sources.headers_of(text, [cfg.include]).items())}


def _save(path, lines):
    write_whole(path, "\n".join(lines) + "\n")


def rebind(cfg, apply=False, jobs=JOBS):
    """every graph_proven record bound to the headers as they are now: its proof still holds (renew: the same code and
    facts - a prototype of a callee may have changed though no header did) or was made again. One that does not prove is
    left as it was and listed; one the checker never proved here (no inputs kept) and no header change reaches is left
    alone. True: none was"""
    path = registry.records_path(cfg)
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    todo, bound, failed = {}, 0, 0
    kept = {r["entry"] for r in rows(inputs_path(cfg))}
    for i, ln in enumerate(lines):
        r = json.loads(ln) if ln.strip() else {}
        b = r.get("proof_binding") or {}
        if r.get("status") != "graph_proven" or r["entry"] not in kept and all(
                (cfg.sol / h).is_file() and sha256(cfg.sol / h) == d for h, d in (b.get("headers") or {}).items()):
            continue
        if sha256(cfg.sol / b["source"]) != b["source_sha256"]:
            print(f"{r['entry']}: the source changed too - check and admit it again")
            failed += 1
            continue
        todo[int(r["entry"], 16)] = (i, r)
    if not todo:
        print(f"{failed} left" if failed else "no proof to bind again")
        return not failed
    got = renew(cfg, [(ea, cfg.sol / r["proof_binding"]["source"]) for ea, (_, r) in todo.items()], jobs)
    for ea, (i, r) in todo.items():
        b, res = r["proof_binding"], got.get(ea, {"verdict": "error", "why": "the checker ended without a record"})
        own = res != "held" and res["verdict"] == "error" and re.fullmatch(r"no address for (\S+)", res.get("why") or "")
        if own and not re.search(r"_[0-9A-Fa-f]{8}\b", own.group(1)):
            # the source is the one proven; a callee is now the solution's own code (a linked library, a function
            # written since), which a check against the original cannot place: the proof stands for the code it was
            # made on, and says so
            print(f"{r['entry']}: calls {own.group(1)}, the solution's own code now - the proof kept, with a note")
            b["headers"] = header_hashes(cfg, sources.read(cfg.sol / b["source"]))
            b["note"] = (f"proven before {own.group(1)} became the solution's own code; the check against the original "
                         f"cannot place it, so the proof was not made again with these headers")
            lines[i] = json.dumps(r)
            bound += 1
            continue
        if res != "held" and res["verdict"] != "proven":
            print(f"{r['entry']}: {res['verdict']} with the new headers - left as it was: {one_line(res.get('why'), 160)}")
            failed += 1
            continue
        b["headers"] = header_hashes(cfg, sources.read(cfg.sol / b["source"]))
        if res != "held" and res.get("tool_sha256"):
            b["checker"] = registry.checker_text(res["tool_sha256"])
        lines[i] = json.dumps(r)
        bound += 1
    if apply:
        _save(path, lines)
    print(f"{bound} rebound, {failed} left" + ("" if apply else " (nothing written; --apply)"))
    return not failed


def promote(cfg, only=(), apply=False, jobs=JOBS):
    """the entries accepted in review whose source the checker proves today (a prototype or a checker rule added since)
    become graph_proven; their review stays as it is"""
    only = keys(only)
    path = registry.records_path(cfg)
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    todo = {}
    for i, ln in enumerate(lines):
        r = json.loads(ln) if ln.strip() else {}
        rv = r.get("adversarial_review") or {}
        if r.get("status") != "tested" or rv.get("outcome") != "accepted" or not rv.get("source") \
                or only and r["entry"] not in only:
            continue
        src = cfg.sol / rv["source"]
        if not src.is_file() or sha256(src) != rv["source_sha256"]:
            print(f"{r['entry']}: the source is not the reviewed one - left")
            continue
        todo[r["entry"]] = (i, r, src)
    if not todo:
        print("no reviewed entry to check")
        return
    got = prove_many(cfg, [(int(x, 16), src) for x, (_, _, src) in todo.items()], jobs, partial=True)
    proven = [r for r in got if r["verdict"] == "proven"]
    print(f"{len(got)} checked: {dict(Counter(r['verdict'] for r in got))}")
    for res in proven:
        i, r, src = todo[res["addr"]]
        rv = r["adversarial_review"]
        r["status"] = "graph_proven"
        r["context"] = (r.get("context") or "") + (
            " Later the value-graph checker proved the same source (rt wave promote: a prototype or a checker rule "
            "added since); the review is kept as it was.")
        r["proof_binding"] = registry.proof_binding(cfg, rv["source"], rv["source_sha256"],
                                                    header_hashes(cfg, sources.read(src)), res.get("compiler"),
                                                    res.get("tool_sha256"))
        lines[i] = json.dumps(r)
        print(f"{r['entry']}: proven - graph_proven, review kept")
    if apply and proven:
        _save(path, lines)
        keep_inputs(cfg, proven)
    print(f"{len(proven)} of {len(todo)} promoted" + ("" if apply else " (nothing written; --apply)"))
