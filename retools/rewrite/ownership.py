"""Who owns a file in the folders rt vsproj empties and writes again on every run (in its stage: retools.rewrite.inplace
brings the solution to it, writing only what changed) - src/ltcg, src/unproven/ltcg,
src/proven, src/unproven/static: the tool, while a file is what the tool left there (gen/owned.json: the sha256 of
every file of those folders as the last run left them); the solution, once it was edited or added by hand. The
folders kept between runs (src/matched, src/equiv, src/unproven and unproven/matched, unproven/equiv) know a copy of
the tool's by its text (a verified one, or the one its first line names: rt_vs.import_matched); any other file
there is the solution's and is moved the same way (keep). A file
of the solution's is not deleted with the folder: it is moved to src/user_kept/<its path under src/> and is not
built - not in the project, not in the plan, not replacing anything (the build driver and the importers leave
src/user_kept alone): an edited text proves nothing, and Release (src/proven, src/ltcg) or the in-game checks of
Unproven must not be passed by it. Each move is said; gen/admission.jsonl lists the kept files.
Without gen/owned.json (a solution of an rt vsproj before it) every file there is the tool's, as before.

Standard library only."""
import hashlib
import json
import shutil
from pathlib import Path

EMPTIED = (("ltcg",), ("unproven", "ltcg"), ("proven",), ("unproven", "static"))
KEPT = "user_kept"  # src/user_kept: the solution's files moved out of the tool's folders
MANIFEST = "owned.json"  # in gen/


def sha(p):
    """sha256 of a file's bytes (read in pieces: a program's file too); the one file hash of rt, decomp_diff,
    retools.rewrite and retools.wave"""
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def rel_of(out, p):
    return Path(p).relative_to(Path(out)).as_posix()


def manifest(out):
    """{path in the solution (posix): sha256} of the tool's files as the last run left them, None without one"""
    p = Path(out) / "gen" / MANIFEST
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def record(out):
    """gen/owned.json of the tool's folders as they are now (the end of a run: every file there is the tool's)"""
    out = Path(out)
    got = {}
    for parts in EMPTIED:
        d = out / "src" / Path(*parts)
        for f in sorted(d.rglob("*")) if d.is_dir() else []:
            if f.is_file():
                got[rel_of(out, f)] = sha(f)
    (out / "gen").mkdir(parents=True, exist_ok=True)
    (out / "gen" / MANIFEST).write_text(json.dumps(got, indent=0, sort_keys=True) + "\n", encoding="utf-8")
    return got


def empty(out, parts, said=print):
    """src/<parts> emptied: the tool's files deleted, the solution's moved to src/user_kept/<same path> (a name taken
    there already: .1, .2 ... before its suffix). Returns [(old path, new path)] of the moved ones"""
    out = Path(out)
    d = out / "src" / Path(*parts)
    if not d.is_dir():
        return []
    owned = manifest(out)
    moved = []
    for f in sorted(d.rglob("*")):
        if not f.is_file() or owned is None:
            continue
        if owned.get(rel_of(out, f)) == sha(f):
            continue
        moved.append(keep(out, f, said))
    shutil.rmtree(d)
    return moved


def keep(out, f, said=print):
    """the solution's file f (in a tool's folder) moved to src/user_kept/<its path under src/>, not built (a name
    taken there already: .1, .2 ... before its suffix); a line said. Returns (old path, new path)"""
    out, f = Path(out), Path(f)
    rel = rel_of(out, f)
    to = out / "src" / KEPT / f.relative_to(out / "src")
    k = 0
    while to.exists():
        k += 1
        to = to.with_name(f"{f.stem}.{k}{f.suffix}")
    to.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(f), str(to))
    said(f"rt vsproj: {rel} was edited in the solution (not what the tool wrote): kept as {rel_of(out, to)}, "
         f"not built")
    return rel, rel_of(out, to)


def kept(parts):
    """a path under src/ (parts) is of src/user_kept"""
    return tuple(parts[:1]) == (KEPT,)
