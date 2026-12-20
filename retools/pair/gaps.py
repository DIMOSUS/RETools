"""Candidates for the functions rt pair match left unpaired, by the object files' order (rt pair gaps).

A linker keeps the order of the functions inside an object file while it moves the object files about. So a
function x of the build names go to that has no pair, between two paired functions t1 < x < t2, most likely comes
from a function of the source between their partners s1 < y < s2 - when s1 < s2 and they are near each other (one
object file). For each unpaired function the unpaired source functions in that gap are its candidates; a gap with
one candidate and one unpaired function on each side is the strongest case (`single`).

A candidate is a place to look, not a pair: the function may be new in this build, or the source's one inlined.
Reading both (rt decomp in each project) decides; then rt pair port with the pair added to pairs.tsv.
Standard library only."""
import bisect
import csv
from pathlib import Path


def own(name, library):
    """a function of the program's own: not in a library namespace, not an import thunk, not an exception funclet"""
    return name.split("::")[0] not in library and ".DLL::" not in name.upper() \
        and not name.startswith(("Unwind@", "Catch@", "Unwind_", "Catch_"))


def gaps(pairs, from_funcs, to_funcs, library=(), maxspan=0x8000):
    """[row] per unpaired function of to_funcs: to, to_size, to_name, before, after (the paired neighbours), from_gap,
    n (candidates), single, candidates ("address:size:name" ...). pairs [(from, to, ...)]; *_funcs [(address, name,
    size)]"""
    to2from = {b: a for a, b, *_ in pairs}
    from_paired = {a for a, *_ in pairs}
    to_paired = sorted(to2from)
    src = sorted((a, n, s) for a, n, s in from_funcs if own(n, library))
    src_at = [a for a, _, _ in src]
    unpaired_to = sorted((b, n, s) for b, n, s in to_funcs if b not in to2from and own(n, library))
    in_gap = {}  # (t1, t2) -> the unpaired functions of this build between them
    rows = []
    for x, name, size in unpaired_to:
        i = bisect.bisect_left(to_paired, x)
        t1 = to_paired[i - 1] if i else None
        t2 = to_paired[i] if i < len(to_paired) else None
        s1, s2 = to2from.get(t1), to2from.get(t2)
        cands = []
        if s1 is not None and s2 is not None and s1 < s2 and s2 - s1 < maxspan:
            j, k = bisect.bisect_right(src_at, s1), bisect.bisect_left(src_at, s2)
            cands = [f for f in src[j:k] if f[0] not in from_paired]
        in_gap.setdefault((t1, t2), []).append(x)
        rows.append({"to": f"0x{x:08x}", "to_size": size, "to_name": name,
                     "before": f"0x{t1:08x}" if t1 is not None else "",
                     "after": f"0x{t2:08x}" if t2 is not None else "",
                     "from_gap": f"0x{s1:08x}-0x{s2:08x}" if s1 is not None and s2 is not None else "",
                     "n": len(cands), "key": (t1, t2),
                     "candidates": " ".join(f"0x{a:08x}:{s}:{n}" for a, n, s in cands)})
    for r in rows:
        key = r.pop("key")
        r["single"] = "yes" if r["n"] == 1 and len(in_gap[key]) == 1 else ""
    return rows


FIELDS = ("to", "to_size", "to_name", "before", "after", "from_gap", "n", "single", "candidates")


def write(rows, path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, delimiter="\t", lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
