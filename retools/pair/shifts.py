"""Where a struct's layout moved between the builds, by the pairs (rt pair shifts).

For each pair whose source prototype's first parameter is `T *` (the object the function works on), the sets of
[reg+disp] displacements of both functions (rt_pair.displacements: reg not ESP/EBP). An offset only the source's
function uses is matched to the nearest offset only the other's uses, within 0x200; the shift (to - from) votes
for (T, source offset). Per type, the votes sorted by offset show the segments: below some offset no shift, above
it +d - a member inserted (or -d: removed). A vote is a hint (the base register may hold another object, the
function may touch two types); a segment many pairs agree on is the finding, to be checked in the code (rt dis of
both functions). Standard library only."""
import collections
import re

PRIMITIVE = {"void", "char", "int", "uint", "short", "ushort", "byte", "long", "ulong", "float", "double", "bool",
             "unsigned", "signed", "wchar_t", "dword", "word"}
FIRST_POINTER = re.compile(r"\(\s*(?:const\s+|struct\s+|class\s+)?(\w+)\s*\*\s*\w*")


def first_types(protos):
    """{function: T} of the prototypes {function: prototype} whose first parameter is `T *` of a type of the
    program's (not a primitive, not Ghidra's undefinedN)"""
    out = {}
    for a, proto in protos.items():
        m = FIRST_POINTER.search(proto)
        if m and m.group(1).lower() not in PRIMITIVE and not m.group(1).startswith("undefined"):
            out[a] = m.group(1)
    return out


def votes(pairs, types, disp_from, disp_to, window=0x200):
    """({T: Counter((from offset, shift): pairs)}, {T: the pairs counted}); disp_*: {function: set of offsets}"""
    v = collections.defaultdict(collections.Counter)
    n = collections.Counter()
    for a, b, *_ in pairs:
        t = types.get(a)
        if not t or a not in disp_from or b not in disp_to:
            continue
        n[t] += 1
        x, y = disp_from[a], disp_to[b]
        only_b = sorted(y - x)
        for off in sorted(x - y):
            near = min(only_b, key=lambda w: abs(w - off), default=None)
            if near is not None and abs(near - off) <= window:
                v[t][(off, near - off)] += 1
    return v, n


def report(v, n, min_votes=2):
    """(the lines of shifts.txt - per type, most votes first: "T (N pairs): 0x58+0x8x6, ..." meaning the field
    at +0x58 is at +0x60 in the other build, by 6 pairs -, the rows of shifts.tsv)"""
    lines, rows = [], []
    for t in sorted(v, key=lambda t: (-sum(v[t].values()), t)):
        strong = sorted((o, d, k) for (o, d), k in v[t].items() if k >= min_votes)
        if not strong:
            continue
        lines.append(f"{t} ({n[t]} pairs): " + ", ".join(f"0x{o:x}{d:+#x}x{k}" for o, d, k in strong))
        rows += [(t, f"0x{o:x}", f"{d:+#x}", k, n[t]) for o, d, k in strong]
    return lines, rows
