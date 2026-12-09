"""The records rt vsproj admits from, read as they have always been written (JSONL of rt match, verify_equiv.py,
static_proofs.py, proven_static.py; the TSV lists of reviews and in-game failures) and chosen as the importers have
always chosen them: of several rounds the latest (its file written last), of one file the last line. Each record
comes with where it was read (file, line). A field a record lacks is evidence.MISSING to admission - never a default.

Standard library only."""
import json
import os
import re
import time
from pathlib import Path


def lines(path):
    """[(line number, record)] of a JSONL file (blank lines skipped); none when it is not there"""
    p = Path(path)
    if not p.exists():
        return []
    return [(i, json.loads(ln)) for i, ln in enumerate(p.read_text(encoding="utf-8").splitlines(), 1) if ln.strip()]


def by_age(match_dir, name):
    """the files named name under match_dir (every round), oldest first (by the time each was written)"""
    return sorted(Path(match_dir).rglob(name), key=lambda p: p.stat().st_mtime)


def every(match_dir, name):
    """[(file, line, record)] of every round's file named name, oldest file first, its lines in order"""
    return [(v, i, r) for v in by_age(match_dir, name) for i, r in lines(v)]


def latest(match_dir, name, keep, drop=lambda r: False):
    """{address: (file, line, record)}: per address the last record keep(r) takes, over every round's file oldest
    first; a later record drop(r) takes removes the address (an LTCG match followed by an object match of it)"""
    out = {}
    for v, i, r in every(match_dir, name):
        if keep(r):
            out[int(r["addr"], 16)] = (v, i, r)
        elif drop(r):
            out.pop(int(r["addr"], 16), None)
    return out


def last_lines(path):
    """{address: (line, record)} of one JSONL file: per address its last line"""
    return {int(r["addr"], 16): (i, r) for i, r in lines(path)}


def tsv(path, columns):
    """[[field, ...]] of a TSV list with a header line: rows whose first field is an address and that have at least
    `columns` fields"""
    p = Path(path)
    if not p.exists():
        return []
    out = []
    for ln in p.read_text(encoding="utf-8").splitlines()[1:]:
        f = ln.split("\t")
        if len(f) >= columns and re.fullmatch(r"0x[0-9a-fA-F]{8}", f[0]):
            out.append(f)
    return out


def run_id():
    """an id of a producer's run: its start (UTC), its process and a random part"""
    import secrets
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + f"-{os.getpid()}-{secrets.token_hex(3)}"


def append(path, record, run):
    """record with {"run": run} as one line at the end of a JSONL file, flushed to the disk: a run that stops keeps
    every line it wrote (a file written whole at the end loses them all); readers take an address's last line"""
    rec = dict(record, run=run)
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(rec) + "\n")
        f.flush()
        os.fsync(f.fileno())
    return rec
