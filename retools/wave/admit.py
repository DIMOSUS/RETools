"""A wave's checked sources into the solution (admit): a file goes in when every entry it replaces is `proven` in
verdicts.jsonl or accepted by a review of this very source, and the file still has the SHA-256 recorded there. It is
copied to src/<same path> and the project, its headers to include/, and each entry gets a record in the registry
(evidence/functions.jsonl) - graph_proven with its proof binding, or tested with its review."""
import fnmatch
import json
import re
import shutil
from pathlib import Path

from retools.rewrite import buildplan
from retools.wave import registry, sources
from retools.wave.checks import header_hashes, keep_inputs
from retools.wave.config import WaveError, rows, sha256, write_rows

ITEM = re.compile(r'^[ \t]*<ClCompile Include="([^"]+)".*$', re.M)


def review_lines(wave):
    """({(entry, source SHA-256): review line} accepted without a finding, {(entry, source SHA-256): [reviewer]} with
    a finding or another outcome) of review_<k>.jsonl, in the order of k. Keyed by the source: a review of an older
    source neither hides nor blocks the review of the source as it is now; only a new source lifts a finding"""
    out, found = {}, {}
    k_of = lambda p: p.stem.split("_", 1)[1]
    for p in sorted(wave.glob("review_*.jsonl"), key=lambda p: (not k_of(p).isdigit(), int(k_of(p)) if k_of(p).isdigit()
                                                                else 0, k_of(p))):
        for r in rows(p):
            key = (r["addr"], r["source_sha256"])
            if r.get("outcome") != "accepted" or r.get("findings"):
                found.setdefault(key, []).append(f"reviewer {k_of(p)}")
                continue
            r |= {"reviewer": f"wave {wave.name} reviewer {k_of(p)}", "file": p}
            if key in out:
                out[key].setdefault("more", []).append(r)
            else:
                out[key] = r
    return {k: r for k, r in out.items() if k not in found}, found


def accepted_reviews(wave):
    """{(entry, source SHA-256): review line} accepted without a finding while no reviewer of the same source has one;
    another reviewer's acceptance becomes a second pass ("more")"""
    return review_lines(wave)[0]


def add_to_project(cfg, rels):
    """the .vcxproj and its filters list each new source a wildcard item does not compile already (both texts are made
    before either is written)"""
    out = []
    if not rels:
        return
    for p in sorted(cfg.sol.glob("*.vcxproj")) + sorted(cfg.sol.glob("*.vcxproj.filters")):
        text = p.read_bytes().decode("utf-8")
        nl = "\r\n" if "\r\n" in text else "\n"
        items = list(ITEM.finditer(text))
        if not items:
            raise WaveError(f"{p.name} lists no source: add one by hand first")
        listed = [m.group(1).lower().rpartition("\\") for m in items]
        new = [r for r in (x.replace("/", "\\") for x in rels) if not any(
            r.lower().rpartition("\\")[0] == folder and fnmatch.fnmatchcase(r.lower().rpartition("\\")[2], name)
            for folder, _, name in listed)]
        wild = next((m for m in items if "*" in m.group(1) and m.group(0).rstrip().endswith(("/>", "</ClCompile>"))), None)
        tail = "><Filter>src</Filter></ClCompile>" if p.suffix == ".filters" else " />"
        # after a wildcard item of one line, else before the first item: never inside an item of several lines
        at = wild.end() + text[wild.end():].index("\n") + 1 if wild else items[0].start()
        out.append((p, (text[:at] + "".join(f'    <ClCompile Include="{r}"{tail}{nl}' for r in new) + text[at:]).encode("utf-8")))
    for p, data in out:
        p.write_bytes(data)


def review_copy(cfg, path, wave_name):
    """the reviewer's report kept as evidence: evidence/results/waves/<wave>_<review_k>.jsonl (its path)"""
    dest = cfg.evidence / "results" / "waves" / f"{wave_name}_{Path(path).stem}.jsonl"
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not dest.exists() or dest.read_bytes() != Path(path).read_bytes():
        shutil.copyfile(path, dest)
    return cfg.rel(dest)


def choose(cfg, wave, verdicts, reviews, findings=None):
    """([(source, destination, its verdict rows)], done) of what may go in; what stays is printed with its reason.
    findings: {(entry, source SHA-256): [reviewer]} of the reviews that did not accept it"""
    findings = findings or {}
    done = sources.replaced(cfg.naming, cfg.src)
    recorded = {int(r["entry"], 16) for r in rows(registry.records_path(cfg)) if r.get("status") != "partial"}
    framed = buildplan.framed(cfg.sol)
    ok = lambda r: r["verdict"] == "proven" or (r["addr"], r["source_sha256"]) in reviews
    by_file, out = {}, []
    for r in verdicts:
        by_file.setdefault(Path(r["source"]).resolve(), []).append(r)
    src_dir = (wave / "src").resolve()
    for src, rs in sorted(by_file.items()):
        why, eas = None, {int(r["addr"], 16) for r in rs}
        if not src.is_relative_to(src_dir):
            why = "not a source of this wave"
        elif any((r["addr"], r["source_sha256"]) in findings for r in rs):
            why = "a review's finding stands: " + ", ".join(
                f"{r['addr']} ({', '.join(findings[r['addr'], r['source_sha256']])})" for r in rs
                if (r["addr"], r["source_sha256"]) in findings)
        elif not all(map(ok, rs)):
            why = "not every entry proven or accepted in review: " + ", ".join(
                f"{r['addr']} {r['verdict']}" for r in rs if not ok(r))
        elif not src.exists() or any(sha256(src) != r["source_sha256"] for r in rs):
            why = "the source changed after the check"
        elif {ea for ea, _ in sources.replacements(sources.read(src), cfg.naming)} != eas:
            why = "the file replaces entries the verdicts do not cover"
        elif eas & recorded:
            why = "an entry already has a registry record"
        elif any(ea in done and not _left_by_a_broken_run(done[ea], src, cfg.src / src.relative_to(src_dir)) for ea in eas):
            why = "an entry is already replaced in src/"
        elif eas & set(framed):  # the checker compiles it with its C++ EH frame, the project would not
            why = "gen/framed.txt: it needs a C++ EH frame, which the project gives only rt vsproj's own folders"
        if why:
            print(f"{src.relative_to(wave).as_posix() if src.is_relative_to(wave) else src}: kept in the wave ({why})")
        else:
            out.append((src, cfg.src / src.relative_to(src_dir), rs))
    while True:  # a call by a C++ name ("needs") ships only with that function's replacement: in src/, or going in now
        have = set(done) | {int(r["addr"], 16) for _, _, rs in out for r in rs}
        drop = {src: miss for src, _, rs in out
                if (miss := [n for r in rs for n in r.get("needs", []) if int(n, 16) not in have])}
        if not drop:
            return out
        for src, miss in drop.items():
            print(f"{src.relative_to(wave).as_posix()}: kept in the wave (needs {', '.join(miss)}, not admitted)")
        out = [x for x in out if x[0] not in drop]


def _left_by_a_broken_run(have, src, dest):
    """src/ already holds this very file at its place, without a record: an admission that stopped half-way"""
    return have.resolve() == dest.resolve() and dest.read_bytes() == src.read_bytes()


BASE = "include_base.json"  # in the wave's folder: {header: SHA-256} of include/ as the wave's writers saw it


def record_base(cfg, wave):
    """include/'s hashes as they are now, for the headers the wave has no copy of yet"""
    old = base_of(wave)
    now = {h.relative_to(cfg.include).as_posix(): sha256(h) for h in sources.headers_under(cfg.include, cfg.naming)}
    now |= {k: v for k, v in old.items() if (wave / "include" / k).exists()}
    (wave / BASE).write_text(json.dumps(now, indent=0, sort_keys=True) + "\n", encoding="utf-8")


def base_of(wave):
    p = wave / BASE
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def wave_headers(cfg, wave, chosen, take):
    """([(header, destination)] to copy, [(name, admitted sources that include it)] of changed existing ones): the
    wave's headers the chosen sources include, directly or through each other; with take every changed copy of an
    existing header too - one is changed to keep the solution's own sources consistent with the wave's types"""
    inc, dirs = wave / "include", [wave / "include", cfg.include]
    need = {}
    for src, _, _ in chosen:
        sources.headers_of(sources.read(src), dirs, need)
    if take:
        for h in sources.headers_under(inc, cfg.naming):
            rel = h.relative_to(inc).as_posix()
            if (cfg.include / rel).exists() and rel not in need:
                need[rel] = h
                sources.headers_of(sources.read(h), dirs, need)
    copy, changed = [], []
    for rel, h in sorted(need.items()):
        dest = cfg.include / rel
        if not h.is_relative_to(inc) or dest.exists() and dest.read_bytes() == h.read_bytes():
            continue
        if dest.exists():
            changed.append((rel, [cfg.rel(p) for p in sources.sources_under(cfg.src)
                                  if rel in sources.headers_of(sources.read(p), [cfg.include])]))
        if take or not dest.exists():
            copy.append((h, dest))
    return copy, changed


def admit(cfg, wave_name, dry=False, take_headers=False, force_headers=False):
    """False when an existing header changed and --take-headers was not given: check the sources that include it first
    (with it, rt wave rebind proves them again)"""
    wave = cfg.have_wave(wave_name)
    if not (wave / "verdicts.jsonl").exists():
        raise WaveError(f"no {wave / 'verdicts.jsonl'}: rt wave check {wave_name} first")
    reviews, findings = review_lines(wave)
    chosen = choose(cfg, wave, rows(wave / "verdicts.jsonl"), reviews, findings)
    copy, changed = wave_headers(cfg, wave, chosen, take_headers)
    for rel, users in changed:
        print(f"include/{rel}: the wave changes an existing header; "
              + ("taken - prove again: " if take_headers else "check again with it first: ")
              + (", ".join(users) or "no admitted source includes it"))
    print(f"{len(chosen)} file(s), {sum(len(rs) for _, _, rs in chosen)} entr(ies) admitted, {len(copy)} new header(s)"
          + (" (dry run)" if dry else ""))
    if changed and not take_headers:
        return False
    base = base_of(wave)
    moved = [rel for rel, _ in changed if base.get(rel) != sha256(cfg.include / rel)]
    if moved and not force_headers:
        text = (f"include/ has moved on since the wave copied {', '.join(moved)} (or the wave keeps no record of it): taking "
                f"the wave's copy could undo later work. Merge the changes into it, then rt wave admit {wave_name} "
                f"--take-headers --force-headers")
        if not dry:
            raise WaveError(text)
        print(text)
    if dry or not (chosen or copy):
        return True
    add_to_project(cfg, [cfg.rel(dest) for _, dest, _ in chosen])  # first: a file it cannot write stops here
    for h, dest in copy:
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(h, dest)
        base[dest.relative_to(cfg.include).as_posix()] = sha256(dest)
    if copy:
        (wave / BASE).write_text(json.dumps(base, indent=0, sort_keys=True) + "\n", encoding="utf-8")
    if not chosen:
        return True
    kept = cfg.evidence / "results" / "waves" / f"{wave_name}.jsonl"
    kept.parent.mkdir(parents=True, exist_ok=True)
    write_rows(kept, [{k: v for k, v in r.items() if k != "inputs"} for r in rows(wave / "verdicts.jsonl")])
    lines = []
    for src, dest, rs in chosen:
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dest)
        for r in rs:
            rv = None if r["verdict"] == "proven" else reviews[(r["addr"], r["source_sha256"])]
            lines.append(json.dumps(reviewed(cfg, wave_name, r, dest, kept, rv) if rv
                                    else proven(cfg, wave_name, r, dest, kept)))
            print(f"  {r['addr']} {r.get('name')} -> {cfg.rel(dest)}" + (" (reviewed)" if rv else ""))
    keep_inputs(cfg, [r for _, _, rs in chosen for r in rs])
    path, going = registry.records_path(cfg), {r["addr"] for _, _, rs in chosen for r in rs}
    old = [ln for ln in (path.read_text(encoding="utf-8").splitlines() if path.exists() else []) if ln.strip()]
    old = [ln for ln in old if json.loads(ln)["entry"] not in going]  # a partial record: an investigation, now done
    path.write_text("".join(ln + "\n" for ln in old + lines), encoding="utf-8", newline="\n")
    return True


def proven(cfg, wave, r, dest, kept):
    note = r.get("note") if r.get("claim") == "proven" else None
    return {
        "entry": r["addr"], "status": "graph_proven", "original_sha256": cfg.original_sha256,
        "context": f"Wave {wave}: rt wave prove (RETools equiv_static.check_linked, exact value graph) proved the source "
                   f"against the original entry under the database's prototype; the dispatcher checked it again from "
                   f"scratch (rt wave verify)." + (f" Agent note: {note[:300]}" if note else ""),
        "evidence": [{"ref": cfg.rel(kept), "description": "Dispatcher verdicts of the wave, with source hashes"}],
        "proof_binding": registry.proof_binding(cfg, cfg.rel(dest), r["source_sha256"],
                                                header_hashes(cfg, sources.read(dest)), r.get("compiler"),
                                                r.get("tool_sha256"))}


def reviewed(cfg, wave, r, dest, kept, rv):
    passes = [{"reviewer": x["reviewer"], "context": x.get("checked") or "-",
               "evidence": [{"ref": review_copy(cfg, x["file"], wave), "description": "The reviewer's report line"}]}
              for x in [rv] + rv.get("more", [])]
    return {
        "entry": r["addr"], "status": "tested", "original_sha256": cfg.original_sha256,
        "context": f"Wave {wave}: the value-graph checker left it {r['verdict']}"
                   + (f" ({r['why'][:200]})" if r.get("why") else "")
                   + "; an independent review of the source accepted it, the linked Release build and its checks pass "
                     "with it.",
        "evidence": [{"ref": cfg.rel(kept), "description": "Dispatcher verdicts of the wave, with source hashes and the "
                                                           "checker's differences"}],
        "adversarial_review": {"source": cfg.rel(dest), "source_sha256": r["source_sha256"], "outcome": "accepted",
                               "limitations": rv.get("limitations") or "-", "passes": passes}}
