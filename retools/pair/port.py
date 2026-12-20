"""What the source build's journals say, carried to the other build by the pairs (rt pair port).

The pairs of rt pair match (pairs.tsv, globals.tsv) turn the source project's journals into journals of the project
the names go to, for rt apply after a review:
  names.csv       a paired function's name (and the description of its plate, with a tag saying where it came from
                  and how sure the pair is); a mapped global's label
  signatures.csv  a paired function's prototype - the source's placement: rt abi --conflicts then says where the
                  other build's code puts the parameters
  callsites.csv   the prototype of an indirect call, when both functions have as many indirect calls: the i-th to
                  the i-th
  data.csv        a mapped global's type
  types.h         the source's types as they are (types have no addresses)
Every file starts with the identity line of the project it is for (rt apply checks it).

What is left out: functions in the library namespaces given (another compiler's library is other code), functions
without a namespace (unnamed or the program's own guesses), the other build's functions that are named already
(a name given there wins), a name two pairs would give (ambiguous: none of them gets it), Ghidra's own label names.

A pair's tier: medium - an anchor (a unique key, relaxed strings, a graph key) or a pair with a neighbour in address
order on both sides (support, as the linker keeps an object file's order); low - the rest. --strict keeps medium.

Standard library only."""
import collections
import csv
import re
from pathlib import Path

ANCHORS = ("anchor", "relaxed", "graph")
DEFAULT_LABEL = re.compile(r"^(?:LAB|DAT|PTR|switchD|caseD|s|u|UNK|BYTE|WORD|DWORD|QWORD|FLOAT|DOUBLE)_")
DEFAULT_FUNC = re.compile(r"^(?:FUN_|thunk_FUN_|SUB_|(?:Unwind|Catch)[@_])")


def records(lines):
    """CSV records of a journal's physical lines: blank and '#' lines are skipped only between records - inside a
    quoted field (a comment of many lines) they are text (as rt.csv_records)"""
    rec = ""
    for ln in lines:
        if not rec and (not ln.strip() or ln.lstrip().startswith("#")):
            continue
        rec += ln
        if rec.count('"') % 2 == 0:
            yield rec
            rec = ""
    if rec:
        yield rec


def read_journal(path, key_col, value_cols, keep=lambda row: True):
    """{address: the row's values} of a CSV journal, the last row of an address winning (a journal is in time
    order); comment lines (#) and the header out"""
    out = {}
    p = Path(path)
    if not p.exists():
        return out
    with open(p, encoding="utf-8-sig", newline="") as f:
        for row in csv.reader(records(f)):
            if not row or not row[0].lower().startswith("0x") or len(row) <= max(value_cols):
                continue
            if keep(row):
                out[int(row[key_col], 16)] = tuple(row[c] for c in value_cols)
    return out


def read_pairs(path):
    """[(from, to, name, how, score)] of a pairs.tsv"""
    out = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        p = line.split("\t")
        if len(p) >= 5 and p[0].lower().startswith("0x"):
            out.append((int(p[0], 16), int(p[1], 16), p[2], p[3], p[4]))
    return out


def support(pairs, radius=3, near=0x4000):
    """{from: the pairs within radius of it by the source's address whose both sides are near it and on the same
    side} - a pair with none is isolated: not wrong for that (a lone function, a moved one), but less sure"""
    rows = sorted((a, b) for a, b, *_ in pairs)
    out = {}
    for i, (a, b) in enumerate(rows):
        s = 0
        for j in range(max(0, i - radius), min(len(rows), i + radius + 1)):
            da, db = rows[j][0] - a, rows[j][1] - b
            if j != i and abs(da) < near and abs(db) < near and (da > 0) == (db > 0):
                s += 1
        out[a] = s
    return out


def describe(text, limit=600):
    """a plate's description: its lines before the first [tag] line, at most limit characters"""
    lines = []
    for ln in text.splitlines():
        if ln.startswith("["):
            break
        lines.append(ln)
    s = "\n".join(lines).strip()
    return s[:limit] + (" ..." if len(s) > limit else "")


class Port:
    """the rows of each journal; stats {what: count}. src: the source project's journal paths by role (names,
    comments, signatures, callsites, data, types); pairs, globals_map {from: to}; target_names {to: its name}:
    the other build's functions; sites_from / sites_to {function: [indirect call addresses]} (None: no call sites);
    library: namespaces left out; source: the source's name, for the tags"""

    def __init__(self, src, pairs, globals_map, target_names, library=(), strict=False, source="source",
                 sites_from=None, sites_to=None):
        self.stats = collections.Counter()
        self.names, self.signatures, self.callsites, self.data = [], [], [], []
        sup = support(pairs)
        plates = read_journal(src["comments"], 0, (2,), lambda r: r[1] == "plate")
        labels = read_journal(src["names"], 0, (2,), lambda r: r[1] == "label" and r[2])
        protos = read_journal(src["signatures"], 0, (1, 2), lambda r: "(" in r[2])  # not keepregs / vtbltype rows
        def own(name):
            return not (name.split("::")[0] in library or "::" not in name or DEFAULT_FUNC.match(name)
                        or ".DLL::" in name.upper())
        uses = collections.Counter(p[2] for p in pairs if own(p[2]))  # a name of two pairs is ambiguous, whatever
        chosen = []                                                    # else leaves one of them out
        for a, b, name, how, score in pairs:
            if not own(name):
                self.stats["left out: library or unnamed"] += 1
                continue
            if uses[name] > 1:
                self.stats["left out: a name two pairs give"] += 1
                continue
            if b in target_names and not DEFAULT_FUNC.match(target_names[b]):
                self.stats["left out: named there already"] += 1
                continue
            tier = "medium" if how.startswith(ANCHORS) or sup.get(a, 0) >= 1 else "low"
            if strict and tier == "low":
                self.stats["left out: low (--strict)"] += 1
                continue
            chosen.append((a, b, name, how, score, tier))
        taken = []
        for a, b, name, how, score, tier in chosen:
            taken.append((a, b))
            self.stats[f"functions {tier}"] += 1
            desc = describe(plates.get(a, ("",))[0])
            tag = (f"[pair, {tier}] from {source} 0x{a:08x} {name} by rt pair match ({how}, score {score}, "
                   f"neighbours in address order {sup.get(a, 0)}); addresses in the text above are {source}'s")
            self.names.append((f"0x{b:08x}", "func", name, f"{desc}\n{tag}" if desc else tag))
            if a in protos:
                self.signatures.append((f"0x{b:08x}", name, protos[a][1]))
        self.stats["signatures"] = len(self.signatures)
        for x, y in sorted(globals_map.items()):
            lab = labels.get(x, ("",))[0]
            if lab and not DEFAULT_LABEL.match(lab):
                self.names.append((f"0x{y:08x}", "label", lab, f"from {source} 0x{x:08x} {lab} (rt pair match)"))
                self.stats["labels"] += 1
        types = read_journal(src["data"], 0, (1,))
        self.data = [(f"0x{globals_map[x]:08x}", t[0]) for x, t in sorted(types.items()) if x in globals_map]
        self.stats["data types"] = len(self.data)
        if sites_from is not None:
            sites = read_journal(src["callsites"], 0, (1,))
            for a, b in taken:
                x, y = sites_from.get(a, []), sites_to.get(b, [])
                mine = [s for s in x if s in sites]
                if not mine:
                    continue
                if len(x) != len(y):
                    self.stats["left out: call sites of pairs whose indirect calls differ in count"] += len(mine)
                    continue
                self.callsites += [(f"0x{t:08x}", sites[s][0]) for s, t in zip(x, y) if s in sites]
            self.stats["call sites"] = len(self.callsites)
        self.types = Path(src["types"]) if src.get("types") and Path(src["types"]).exists() else None

    def write(self, out, identity):
        """the journals into the folder out; identity: the line they start with ("program X sha256 H base B")"""
        out = Path(out)
        out.mkdir(parents=True, exist_ok=True)
        written = []
        for fname, header, rows in (("names.csv", ("address", "kind", "name", "comment"), self.names),
                                    ("signatures.csv", ("address", "function", "prototype"), sorted(self.signatures)),
                                    ("callsites.csv", ("address", "prototype"), sorted(self.callsites)),
                                    ("data.csv", ("address", "type"), self.data)):
            if not rows:
                continue
            with open(out / fname, "w", encoding="utf-8", newline="") as f:
                f.write(f"# {identity}\n")
                w = csv.writer(f, lineterminator="\n")
                w.writerow(header)
                w.writerows(rows)
            written.append(out / fname)
        if self.types:
            text = self.types.read_text(encoding="utf-8-sig").splitlines()
            body = [ln for ln in text[:5] if not re.match(r"^\s*//\s*program\s", ln)] + text[5:]
            (out / "types.h").write_text(f"// {identity}\n" + "\n".join(body) + "\n", encoding="utf-8")
            written.append(out / "types.h")
        return written
