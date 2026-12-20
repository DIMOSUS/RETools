"""Pairs of functions and globals between two builds of one program (rt pair match).

Two builds - another version, another compiler, a port - have most functions in common, at other addresses, with
other register choices, other inlining, often other code order. What a compiler does not change is kept as features
of each function: the strings it refers to, the imports it calls, the float and double constants it reads, its
distinctive immediates, its direct callees and the absolute data references it makes. Pairing (Matcher.run):

  1. anchors - a feature key unique on both sides (strings+imports+floats, strings, floats+immediates, imports);
  2. relaxed strings - the best string-set similarity, clear of the next one and taken by no other function;
  3. rounds until nothing is added:
     - globals: a pair's data references aligned in order vote for a global's other address;
     - graph keys: the set of paired callees, or of mapped globals, unique on both sides;
     - neighbours: the callees and callers of a pair, paired by similarity with a margin over the next best;
     - call sequences: two call lists of one length whose paired calls line up pair the rest by position;
     - object order: between two pairs near each other on both sides the unpaired functions in between pair in
       order (the linker keeps an object file's order).

A pair says its functions look alike by these features, not that they do the same: inlining, another library
version or a layout change make a true pair look different, and a short function can look like another. The check
of consistency (callees paired on both sides, none of them each other's pair) lists the doubtful ones.

Standard library only: the images through retools.formats.pe; the features themselves are read from the code by
rt_pair.features (capstone)."""
import collections
import re

from retools.formats import pe

EXEC = 0x20000000
WRITE = 0x80000000
DISCARD = 0x02000000
DIR_RESOURCE = 2


class PairError(Exception):
    pass


class Image:
    """a PE32 image as the loader maps it: its sections, the data sections' kinds and its imports by IAT slot"""

    def __init__(self, path):
        with open(path, "rb") as f:
            data = f.read()
        try:
            lay = pe.parse(data)
        except pe.PeError as e:
            raise PairError(f"{path}: not a PE image ({e})") from e
        if not lay.is_pe32:
            raise PairError(f"{path}: not a PE32 image")
        self.path, self.base, self.size = str(path), lay.image_base, lay.size_of_image
        self.secs = []  # (va, end, bytes, kind): code, rodata (read-only data), data
        rsrc = lay.directory(DIR_RESOURCE)[0]
        for s in lay.sections:
            if s.chars & DISCARD or (rsrc and s.rva <= rsrc < s.rva + max(s.vsize, 1)):
                continue  # .reloc and the like; the resources (no code refers into them)
            kind = "code" if s.chars & EXEC else "data" if s.chars & WRITE else "rodata"
            va = self.base + s.rva
            self.secs.append((va, va + s.vsize, s.loaded(data), kind))
        self.imports = {slot: f"{dll.lower()}!{name}" for slot, dll, name in pe.imports(lay, data)}

    def sec(self, va):
        for lo, hi, data, kind in self.secs:
            if lo <= va < hi:
                return lo, data, kind
        return None

    def read(self, va, n):
        s = self.sec(va)
        return s[1][va - s[0]:va - s[0] + n] if s else b""

    def cstr(self, va):
        """the string at va (ASCII, 4 characters or more; a UTF-16 one as "W:text"), else None"""
        s = self.sec(va)
        if not s or s[2] == "code":
            return None
        b = self.read(va, 256)
        m = re.match(rb"[\x20-\x7e\t\r\n]{4,}(?=\x00)", b)
        if m:
            return m.group().decode()
        m = re.match(rb"((?:[\x20-\x7e]\x00){4,})\x00\x00", b)
        if m:
            return "W:" + m.group(1).decode("utf-16le")
        return None


def parse_functions(text):
    """[(address, name, size)] sorted, of `rt functions` output ("0xADDR  Name  SIZE") or of RtExportDecomp's
    functions.tsv (address, size, namespace, name, file)"""
    lines = text.splitlines()
    out = []
    if lines and lines[0].startswith("address\tsize\tnamespace\tname"):
        for ln in lines[1:]:
            p = ln.split("\t")
            if len(p) >= 4:
                ns, name = p[2], p[3]
                out.append((int(p[0], 16), f"{ns}::{name}" if ns and ns != "Global" else name, int(p[1] or 0)))
    else:
        for ln in lines:
            p = ln.split()
            if len(p) >= 3 and p[0].lower().startswith("0x"):
                try:
                    out.append((int(p[0], 16), p[1], int(p[-1])))
                except ValueError:
                    pass
    return sorted(out)


def jacc(x, y):
    if not x and not y:
        return 1.0
    return len(x & y) / len(x | y)


class Matcher:
    """A: the features of the build names come from, B: of the other. match {a: (b, how, score)}, rev {b: a};
    gmap/grev the globals; gvotes {a global: Counter of its B addresses}"""

    def __init__(self, A, B):
        self.A, self.B = A, B
        self.match, self.rev = {}, {}
        self.gmap, self.grev, self.gvotes = {}, {}, {}
        self.callers_a = collections.defaultdict(set)
        self.callers_b = collections.defaultdict(set)
        for a, f in A.items():
            for c in f["calls"]:
                self.callers_a[c].add(a)
        for b, f in B.items():
            for c in f["calls"]:
                self.callers_b[c].add(b)

    def add(self, a, b, how):
        if a in self.match or b in self.rev:
            return False
        self.match[a] = (b, how, round(self.sim(a, b), 3))
        self.rev[b] = a
        return True

    def mapped_calls(self, a):
        return frozenset(self.match[c][0] for c in self.A[a]["calls"] if c in self.match)

    def mapped_data(self, a):
        return frozenset(self.gmap[d] for d in self.A[a]["data"] if d in self.gmap)

    def sim(self, a, b):
        fa, fb = self.A[a], self.B[b]
        s = w = 0.0
        for k, wk in (("strs", 3), ("imps", 2), ("flts", 2), ("imms", 2)):
            if fa[k] or fb[k]:
                s += wk * jacc(fa[k], fb[k])
                w += wk
        # paired callees and mapped globals: only what is known on both sides counts (unknown is no difference)
        mc = self.mapped_calls(a)
        cb = frozenset(c for c in fb["calls"] if c in self.rev)
        if mc and cb:
            s += 3 * jacc(mc, cb)
            w += 3
        md = self.mapped_data(a)
        db = frozenset(d for d in fb["data"] if d in self.grev)
        if md and db:
            s += 3 * jacc(md, db)
            w += 3
        s += 1.5 * min(fa["n"], fb["n"]) / max(fa["n"], fb["n"], 1)
        w += 1.5
        ca, cbn = len(set(fa["calls"])), len(set(fb["calls"]))
        s += 1.0 * (min(ca, cbn) + 1) / (max(ca, cbn) + 1)
        w += 1.0
        return s / w

    def unique_key_pass(self, name, ka_f, kb_f, minsim=0.5):
        ka, kb = collections.defaultdict(list), collections.defaultdict(list)
        for a in self.A:
            if a not in self.match:
                k = ka_f(a)
                if k:
                    ka[k].append(a)
        for b in self.B:
            if b not in self.rev:
                k = kb_f(b)
                if k:
                    kb[k].append(b)
        n = 0
        for k, la in ka.items():
            lb = kb.get(k)
            if len(la) == 1 and lb and len(lb) == 1 and self.sim(la[0], lb[0]) >= minsim:
                n += self.add(la[0], lb[0], name)
        return n

    def anchors(self):
        def key(f, kind):
            if kind == "sif":
                return (f["strs"], f["imps"], f["flts"]) if (f["strs"] or f["imps"] or len(f["flts"]) >= 2) else None
            if kind == "s":
                return f["strs"] or None
            if kind == "fi":
                return (f["flts"], f["imms"]) if len(f["flts"]) + len(f["imms"]) >= 3 else None
            return f["imps"] if len(f["imps"]) >= 2 else None
        for kind, nm in (("sif", "anchor:strs+imps+flts"), ("s", "anchor:strs"), ("fi", "anchor:flts+imms"),
                         ("i", "anchor:imps")):
            self.unique_key_pass(nm, lambda a: key(self.A[a], kind), lambda b: key(self.B[b], kind))

    def relaxed_strs(self):
        A, B = self.A, self.B
        inv = collections.defaultdict(set)
        for b in B:
            if b not in self.rev and len(B[b]["strs"]) >= 2:
                for s in B[b]["strs"]:
                    inv[s].add(b)
        best = {}
        for a in A:
            if a in self.match or len(A[a]["strs"]) < 2:
                continue
            c = set()
            for s in A[a]["strs"]:
                c |= inv.get(s, set())
            sc = sorted(((jacc(A[a]["strs"], B[b]["strs"]), b) for b in c), reverse=True)
            if sc and sc[0][0] >= 0.4 and (len(sc) == 1 or sc[0][0] - sc[1][0] >= 0.1):
                best[a] = sc[0][1]
        byb = collections.defaultdict(list)
        for a, b in best.items():
            byb[b].append(a)
        n = 0
        for b, la in byb.items():
            if len(la) == 1 and 0.3 <= (B[b]["n"] + 1) / (A[la[0]]["n"] + 1) <= 3.0:
                n += self.add(la[0], b, "relaxed:strs")
        return n

    def map_globals(self):
        votes = collections.defaultdict(collections.Counter)
        for a, (b, _, _) in self.match.items():
            # aligned by order of first appearance: fully when the distinct sequences are of one length, weakly
            # when they are within 80% of each other
            ua, ub = list(dict.fromkeys(self.A[a]["data"])), list(dict.fromkeys(self.B[b]["data"]))
            if ua and len(ua) == len(ub):
                for x, y in zip(ua, ub):
                    votes[x][y] += 2
            elif ua and ub and min(len(ua), len(ub)) >= 0.8 * max(len(ua), len(ub)):
                for x, y in zip(ua, ub):
                    votes[x][y] += 1
        gmap, grev = {}, {}
        claims = collections.defaultdict(list)
        for x, c in votes.items():
            (y, v), = c.most_common(1)
            if v >= 2 and v >= 0.7 * sum(c.values()):
                claims[y].append((v, x))
        for y, lx in claims.items():
            lx.sort(reverse=True)
            if len(lx) == 1 or lx[0][0] >= 2 * lx[1][0]:
                gmap[lx[0][1]] = y
                grev[y] = lx[0][1]
        self.gmap, self.grev, self.gvotes = gmap, grev, votes
        return len(gmap)

    def graph_keys(self):
        B = self.B

        def ka(a):
            k = self.mapped_calls(a)
            return k if len(k) >= 2 else None

        def kb(b):
            k = frozenset(c for c in B[b]["calls"] if c in self.rev)
            return k if len(k) >= 2 else None

        def ga(a):
            k = self.mapped_data(a)
            return k if len(k) >= 2 else None

        def gb(b):
            k = frozenset(d for d in B[b]["data"] if d in self.grev)
            return k if len(k) >= 2 else None
        return self.unique_key_pass("graph:callees", ka, kb, 0.55) + self.unique_key_pass("graph:globals", ga, gb, 0.55)

    def neighbours(self, thr=0.62, margin=0.05):
        n = 0
        for a, (b, _, _) in list(self.match.items()):
            for na, nb in ((self.A[a]["calls"], self.B[b]["calls"]), (self.callers_a[a], self.callers_b[b])):
                ua = [x for x in dict.fromkeys(na) if x not in self.match]
                ub = [y for y in dict.fromkeys(nb) if y not in self.rev]
                if not ua or not ub:
                    continue
                sc = {(x, y): self.sim(x, y) for x in ua for y in ub}
                for (x, y), s in sorted(sc.items(), key=lambda kv: -kv[1]):
                    if s < thr:
                        break
                    if x in self.match or y in self.rev:
                        continue
                    # a margin over the next best alternative for x and for y
                    alt = max([v for (p, q), v in sc.items() if (p == x) != (q == y)] or [0])
                    if s - alt >= margin:
                        n += self.add(x, y, "neighbour")
        return n

    def call_sequence(self, thr=0.45):
        """a pair with call sequences of one length whose paired calls line up: the rest pair by position"""
        n = 0
        for a, (b, _, _) in list(self.match.items()):
            sa, sb = self.A[a]["calls"], self.B[b]["calls"]
            if not sa or len(sa) != len(sb):
                continue
            if not all(self.match[x][0] == y for x, y in zip(sa, sb) if x in self.match and y in self.rev) \
                    or any((x in self.match) != (y in self.rev) for x, y in zip(sa, sb)):
                continue
            for x, y in zip(sa, sb):
                if x not in self.match and y not in self.rev and self.sim(x, y) >= thr:
                    n += self.add(x, y, "callseq")
        return n

    def order_fill(self, thr=0.5, maxgap=40, maxspan=0x6000):
        """between two consecutive pairs (by A address) whose B sides are increasing and near, the unpaired functions
        of both gaps aligned by similarity, in order (dynamic programming)"""
        sa, sb = sorted(self.A), sorted(self.B)
        ia, ib = {a: i for i, a in enumerate(sa)}, {b: i for i, b in enumerate(sb)}
        pairs = sorted((a, self.match[a][0]) for a in self.match)
        n = 0
        for (a1, b1), (a2, b2) in zip(pairs, pairs[1:]):
            if not (b1 < b2 and b2 - b1 < maxspan and a2 - a1 < maxspan):
                continue
            ga = [x for x in sa[ia[a1] + 1:ia[a2]] if x not in self.match]
            gb = [y for y in sb[ib[b1] + 1:ib[b2]] if y not in self.rev]
            if not ga or not gb or len(ga) > maxgap or len(gb) > maxgap:
                continue
            S = [[self.sim(x, y) for y in gb] for x in ga]
            P = [[0.0] * (len(gb) + 1) for _ in range(len(ga) + 1)]
            for i in range(len(ga) - 1, -1, -1):
                for j in range(len(gb) - 1, -1, -1):
                    take = S[i][j] - thr + P[i + 1][j + 1] if S[i][j] >= thr else float("-inf")
                    P[i][j] = max(take, P[i + 1][j], P[i][j + 1])
            i = j = 0
            while i < len(ga) and j < len(gb):
                if S[i][j] >= thr and abs(P[i][j] - (S[i][j] - thr + P[i + 1][j + 1])) < 1e-9:
                    n += self.add(ga[i], gb[j], "order")
                    i += 1
                    j += 1
                elif P[i][j] == P[i + 1][j]:
                    i += 1
                else:
                    j += 1
        return n

    def run(self, log=lambda s: None, rounds=40):
        self.anchors()
        log(f"anchors {len(self.match)}")
        self.relaxed_strs()
        log(f"relaxed {len(self.match)}")
        for r in range(rounds):
            g = self.map_globals()
            k, nb, rs, cs, of = (self.graph_keys(), self.neighbours(), self.relaxed_strs(), self.call_sequence(),
                                 self.order_fill())
            log(f"round {r}: globals {g}, graph keys +{k}, neighbours +{nb}, relaxed +{rs}, callseq +{cs}, "
                f"order +{of} -> {len(self.match)}")
            if k + nb + rs + cs + of == 0:
                break
        self.map_globals()

    def inconsistent(self):
        """[(agreement, a, b, how)] of the pairs whose callees are paired on both sides, none of them each other's
        pair (inlining drops a callee on one side; none agreeing is a contradiction)"""
        out = []
        for a, (b, how, _) in self.match.items():
            ma = self.mapped_calls(a)
            cb = frozenset(c for c in self.B[b]["calls"] if c in self.rev)
            if ma and cb and not ma & cb:
                out.append((0.0, a, b, how))
        return sorted(out)


def write(m, out, log, library=()):
    """pairs.tsv, globals.tsv, inconsistent.tsv and stats.txt into the folder out (a Path). library: namespaces
    left out of the share of paired functions (the CRT, the STL: another compiler's are other code)"""
    out.mkdir(parents=True, exist_ok=True)
    A, B = m.A, m.B
    with open(out / "pairs.tsv", "w", encoding="utf-8", newline="\n") as f:
        f.write("from\tto\tname\thow\tscore\tn_from\tn_to\n")
        for a in sorted(m.match):
            b, how, _ = m.match[a]
            f.write(f"0x{a:08x}\t0x{b:08x}\t{A[a]['name']}\t{how}\t{m.sim(a, b):.3f}\t{A[a]['n']}\t{B[b]['n']}\n")
    with open(out / "globals.tsv", "w", encoding="utf-8", newline="\n") as f:
        f.write("from\tto\tvotes\ttotal\n")
        for x in sorted(m.gmap):
            c = m.gvotes[x]
            f.write(f"0x{x:08x}\t0x{m.gmap[x]:08x}\t{c[m.gmap[x]]}\t{sum(c.values())}\n")
    bad = m.inconsistent()
    with open(out / "inconsistent.tsv", "w", encoding="utf-8", newline="\n") as f:
        f.write("from\tto\tname\thow\n")
        for _, a, b, how in bad:
            f.write(f"0x{a:08x}\t0x{b:08x}\t{A[a]['name']}\t{how}\n")
    log(f"inconsistent pairs (paired callees on both sides, none agreeing): {len(bad)} "
        f"{dict(collections.Counter(x[3] for x in bad))}")
    own = [a for a in A if A[a]["name"].split("::")[0] not in library and ".DLL::" not in A[a]["name"].upper()]
    got = [a for a in own if a in m.match]
    tot, ins = sum(A[a]["n"] for a in own), sum(A[a]["n"] for a in got)
    log(f"functions {len(own)}{' outside ' + ', '.join(library) if library else ''}: paired {len(got)} "
        f"({100.0 * len(got) / max(len(own), 1):.1f}%), by instructions {100.0 * ins / max(tot, 1):.1f}%")
    log(f"how: {dict(collections.Counter(m.match[a][1] for a in got))}")
    log(f"globals mapped {len(m.gmap)}")
