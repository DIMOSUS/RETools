"""The dispatcher's steps of a wave, each one command: prepare (batches, prototypes, the writers' packets), check (the
call sites the wave's types reach, every source from scratch, name conflicts, the reviewers' packets) and land
(admission, proofs again under changed headers, the build with its usual repairs, the project's checks, the registry,
names, the smoke test) - stopping at the first step that fails. The agents themselves are started by the dispatcher."""
import json
import re
import subprocess
import sys

from retools.wave import admit, calltypes, checks, database, directx, link, packets, registry, select, sources
from retools.wave.config import WaveError, rows


def step(text):
    print(f"== {text}", flush=True)


def run(cfg, words, timeout, stdout=None):
    print("$ " + " ".join(words), flush=True)
    try:
        return subprocess.run(words, cwd=cfg.sol, timeout=timeout, stdout=stdout,
                              stderr=subprocess.STDOUT if stdout else None).returncode
    except subprocess.TimeoutExpired:
        raise WaveError(f"{words[1] if len(words) > 1 else words[0]}: no end in {timeout} s") from None
    except OSError as e:
        raise WaveError(f"{words[0]}: {e}") from None


def prepare(cfg, wave, kind, start, per_batch, max_bytes):
    step("batches")
    select.batches(cfg, wave, kind, start, per_batch=per_batch, max_bytes=max_bytes)
    step("prototypes")
    database.prototypes(cfg, wave, apply=True)
    step("packets")
    packets.writers(cfg, wave)


def check(cfg, wave, groups, jobs, no_verify=False):
    w = cfg.have_wave(wave)
    if not no_verify:
        step("call sites the wave's types reach")  # (the writers are done: the database may be written)
        calltypes.callsigs(cfg, wave, apply=True)
        directx.outs(cfg, apply=True)
        step("every source again")
        checks.verify(cfg, wave, jobs)
    step("the solution's sources under the wave's headers")
    checks.under_headers(cfg, wave, jobs)
    step("names")
    link.show_unlabelled(cfg, w)
    if sources.show_conflicts(cfg, w):
        (w / "CONSOLIDATE.md").write_text(cfg.template("CONSOLIDATE.md", WAVE=wave), encoding="utf-8")
        print(f"many of them: one agent merges them first ({cfg.rel(w / 'CONSOLIDATE.md')})")
    step("review")
    if not any(r["verdict"] != "proven" for r in rows(w / "verdicts.jsonl")):
        print("everything proven: no review")
        return
    packets.reviewers(cfg, wave, groups)


def build(cfg):
    """Release and Unproven; again when the build asks for what a landing usually needs: link aliases for the
    functions whose sources still wait in a wave, and the sorting of the reference check's one-level reports"""
    words, timeout = cfg.argv("build") or ([sys.executable, cfg.naming.driver_script, "build", str(cfg.sol), "Release",
                                            "Unproven"], 1200)
    log = cfg.sol / "build" / "Release.log"
    for last in (False, False, True):
        if run(cfg, words, timeout) == 0:
            return
        text = sources.read(log) if log.exists() else ""
        if last:
            break
        if "LNK2019" in text or "LNK2001" in text:
            fixed = link.pending(cfg)
        elif f"error {cfg.naming.code}L5" in text:
            fixed = link.deep_references(cfg)
        else:
            break
        if not fixed:
            break
    raise WaveError(f"the build failed: {log}")


def reports(text):
    """the JSON objects of a check's output, each begun at the start of a line; the lines between them are diagnostics.
    WaveError: none, one that does not parse (cut off, malformed) or one without a verdict"""
    dec, out, at = json.JSONDecoder(), [], 0
    for m in re.finditer(r"^[ \t]*\{", text, re.M):
        if m.start() < at:
            continue
        try:
            obj, at = dec.raw_decode(text, m.end() - 1)
        except json.JSONDecodeError as e:
            raise WaveError(f"the release check's report does not parse: {e}") from None
        if not isinstance(obj.get("verdict"), str):
            raise WaveError("the release check's report has no verdict")
        out.append(obj)
    if not out:
        raise WaveError("the release check printed no report")
    return out


def release_check(cfg, wave):
    c = cfg.argv("release_check", wave)
    if c is None:
        print("no release check: rt.json wave.release_check is not set")
        return
    out = cfg.sol / "build" / f"{wave}_release_check.log"
    with open(out, "w", encoding="utf-8") as f:
        rc = run(cfg, *c, stdout=f)
    s = cfg.settings["release_check"]
    report = s.get("report") if isinstance(s, dict) else None
    text = sources.read(out)
    if report == "exit" or report is None and not re.search(r"^[ \t]*\{", text, re.M):
        print(f"release check: exit {rc} ({cfg.rel(out)})")
        if rc:
            raise WaveError("the release check did not pass")
        return
    try:
        said = reports(text)
    except WaveError as e:
        raise WaveError(f"{e} ({cfg.rel(out)})") from None
    every = [r["verdict"] for r in said] + [x.get("verdict") for r in said for x in r.get("checks") or []
                                            if isinstance(x, dict)]
    bad = [v for v in every if v != "passed"]
    print(f"release check: exit {rc}, {len(every) - len(bad)} passed, {len(bad)} other ({cfg.rel(out)})")
    if rc or bad:
        raise WaveError("the release check did not pass")


def smoke(cfg, wave):
    c = cfg.argv("smoke", wave)
    if c is None:
        print("no smoke test: rt.json wave.smoke is not set")
    elif run(cfg, *c):
        raise WaveError("the smoke test failed")


def land(cfg, wave):
    step("admit")
    admit.admit(cfg, wave, take_headers=True)
    step("proofs under changed headers")
    if not checks.rebind(cfg, apply=True):
        raise WaveError("a proof does not hold with the new headers")
    step("build")
    build(cfg)
    step("release check")
    release_check(cfg, wave)
    step("registry")
    registry.run(cfg, "validate")
    step("names")
    database.names(cfg, wave, apply=True)
    registry.run(cfg, "summary")
    step("smoke test")
    smoke(cfg, wave)
