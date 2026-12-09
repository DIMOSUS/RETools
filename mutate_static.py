"""mutate_static.py [--plan] [--per-rule N] [--control N] [--per-function N] [--jobs N] [--seconds S] --out FILE: mutants
of proven sources judged by equiv_static. equiv_mutate.py judges by snapshots: a rule of equiv_static is never put to a
wrong program by it. Here one change per mutant in a proven source (a relational or arithmetic operator, a constant + 1, two
arguments swapped, a call left out, an assignment left out, return 0): a mutant "proven" is a hole in a rule or an
equivalent mutant, to be read. Functions: the proven records whose facts name each rule asked for, smallest first, and a
control of records that name none. Writes no record; a line per mutant in FILE, read again to go on after a stop.
RETOOLS_ROOT, RT_RECORDS: as match/proven_static.py's."""
import argparse
import hashlib
import json
import multiprocessing as mp
import os
import random
import re
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
RULES = ("frame_garbage", "congruence", "tail_com", "push_slot", "push_unread", "indirect_edx", "icall_extents",
         "deferred_cleanup", "euf_tier", "loop_relation", "merge_more")
PROVEN = ("proven", "proven-float")


def body_of(text, fn):
    """(start, end) of the definition's body of the C++ function fn (rt_proven.function_of's: maybe Class::name), None
    when not found"""
    name = re.escape(fn.split("::")[-1])
    for m in re.finditer(r"\b" + name + r"\s*\(", text):
        depth, k = 1, m.end()
        while k < len(text) and depth:
            depth += {"(": 1, ")": -1}.get(text[k], 0)
            k += 1
        j = re.match(r"\s*(?:const\s*)?\{", text[k:])
        if not j:
            continue
        lo = k + j.end()
        depth, e = 1, lo
        while e < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[e], 0)
            e += 1
        return lo, e - 1
    return None


def masked(body):
    """the body with comments and literals blank, the same length"""
    return re.sub(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',
                  lambda m: " " * len(m.group(0)), body, flags=re.S)


def split_args(s):
    """the top-level commas of an argument list: [(start, end)] of each argument"""
    out, depth, start = [], 0, 0
    for i, c in enumerate(s):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            out.append((start, i))
            start = i + 1
    out.append((start, len(s)))
    return out


KEYWORDS = {"if", "while", "for", "switch", "return", "sizeof", "__asm", "reinterpret_cast", "static_cast"}


def calls(m):
    """(name start, open paren, close paren) of the call expressions of the masked body"""
    for c in re.finditer(r"([A-Za-z_][\w:]*)\s*\(", m):
        if c.group(1) in KEYWORDS:
            continue
        depth, k = 1, c.end()
        while k < len(m) and depth:
            depth += {"(": 1, ")": -1}.get(m[k], 0)
            k += 1
        if not depth:
            yield c.start(), c.end() - 1, k - 1


def mutants(text, fn):
    """[(what, line, source)]: one change each, inside fn's body, outside comments and literals"""
    from equiv_mutate import MUTATIONS
    span = body_of(text, fn)
    if span is None:
        return []
    lo, hi = span
    m = masked(text[lo:hi])
    out = []

    def add(what, a, b, new):
        out.append((what, text.count("\n", 0, lo + a) + 1, text[:lo + a] + new + text[lo + b:]))

    for what, pat, rep in MUTATIONS:
        for x in re.finditer(pat, m):
            if rep is None:
                v = int(x.group(1), 0)
                add(what, x.start(), x.end(), hex(v + 1) if x.group(1).lower().startswith("0x") else str(v + 1))
            else:
                add(what, x.start(), x.end(), rep)
    for x in re.finditer(r"^([ \t]*)([^\n;{}]*[^=!<>+\-*/%&|^\n]=[^=][^\n;]*;)[ \t]*$", m, re.M):
        if not re.match(r"(const\s+)?[A-Za-z_][\w:<>,\s]*[\s*&]+[A-Za-z_]\w*\s*=", x.group(2).strip()):
            add("assignment left out", x.start(2), x.end(2), ";")
    for a, p, c in calls(m):
        args = split_args(m[p + 1:c])
        if len(args) >= 2 and all(m[p + 1 + s:p + 1 + e].strip() for s, e in args):
            (s1, e1), (s2, e2) = args[0], args[1]
            one, two = text[lo + p + 1 + s1:lo + p + 1 + e1], text[lo + p + 1 + s2:lo + p + 1 + e2]
            if one.strip() != two.strip():
                add("two arguments swapped", p + 1 + s1, p + 1 + e2, two + "," + one)
        # a statement that is the call alone
        before = m[:a].rstrip(" \t")
        if (not before or before[-1] in ";{}\n") and re.match(r"\s*;", m[c + 1:]):
            add("call left out", a, c + 1, "(void)0")
    for x in re.finditer(r"\breturn\b\s+([^;]+);", m):
        if x.group(1).strip() != "0":
            add("return 0", x.start(1), x.end(1), "0")
    return out


def pick(muts, n, rng):
    """at most n mutants, as many kinds of change as there are"""
    by = {}
    for t in muts:
        by.setdefault(t[0], []).append(t)
    for v in by.values():
        rng.shuffle(v)
    out = []
    while by and len(out) < n:
        for k in sorted(by):
            if by[k] and len(out) < n:
                out.append(by[k].pop())
        by = {k: v for k, v in by.items() if v}
    return out


def worker(conn):
    sys.path.insert(0, str(Path(os.environ["RT_MATCH_DIR"])))
    import proven_static as P
    import rt_proven
    from retools.rewrite import buildplan
    P.setup()
    w = P._W

    def judge(addr, text):
        fn, err = rt_proven.function_of(text, addr)
        if err:
            return {"verdict": "skip", "why": err}
        body = rt_proven.shipped_body(text, addr, fn, rt_proven.hook_of(P.SOL, addr), sol=P.SOL)
        try:
            b = w["equiv_source"].build(body, addr, w["inc"], w["aliases"], w["rt"], eh=addr in buildplan.framed(P.SOL))
        except w["E"].EquivError as e:
            return {"verdict": "no build", "why": str(e)[-160:]}
        sha = hashlib.sha256(b"".join(bytes(b.code[a]) for a in sorted(b.code) if a >= b.placed[0])).hexdigest()
        r = w["equiv_static"].check_linked(w["prog"], b.code, b.placed, addr)
        rules = sorted({f[1] for f in r.get("facts") or () if isinstance(f, (list, tuple)) and len(f) >= 2 and f[0] == "rule"})
        return {"verdict": r["verdict"], "why": (r.get("why") or "")[:200], "rules": rules, "code": sha}

    while True:
        j = conn.recv()
        if j is None:
            return
        try:
            conn.send(judge(j[0], j[1]))
        except Exception as e:
            conn.send({"verdict": "error", "why": f"{type(e).__name__}: {e}"[:200]})


class Pool:
    def __init__(self, n, seconds):
        self.n, self.seconds, self.ws = n, seconds, []

    def start(self):
        a, b = mp.Pipe()
        p = mp.Process(target=worker, args=(b,), daemon=True)
        p.start()
        return {"p": p, "c": a, "job": None, "t": 0}

    def run(self, jobs, done):
        self.ws = [self.start() for _ in range(self.n)]
        jobs = list(jobs)
        while jobs or any(w["job"] for w in self.ws):
            for i, w in enumerate(self.ws):
                if w["job"] is not None:
                    if w["c"].poll():
                        try:
                            done(w["job"], w["c"].recv())
                        except EOFError:
                            done(w["job"], {"verdict": "error", "why": "the worker died"})
                            self.ws[i] = w = self.start()
                        w["job"] = None
                    elif time.time() - w["t"] > self.seconds:
                        w["p"].kill()
                        done(w["job"], {"verdict": "time", "why": f"more than {self.seconds} s"})
                        self.ws[i] = w = self.start()
                if w["job"] is None and jobs:
                    w["job"] = jobs.pop(0)
                    w["c"].send((w["job"]["addr_i"], w["job"]["text"]))
                    w["t"] = time.time()
            time.sleep(0.05)
        for w in self.ws:
            w["c"].send(None)


def records(path):
    last = {}
    for ln in open(path, encoding="utf-8"):
        d = json.loads(ln)
        last[int(d["addr"], 16)] = d
    return last


def rules_of(r):
    return {f[1] for f in r.get("facts") or () if isinstance(f, (list, tuple)) and len(f) >= 2 and f[0] == "rule"}


def select(last, per_rule, control, rules=RULES):
    """{address: why chosen}: the smallest records of each rule, a control of those that name none of them"""
    good = [(d.get("original_size") or 0, a, d) for a, d in last.items() if d.get("verdict") in PROVEN]
    good.sort(key=lambda t: t[:2])
    out = {}
    counts = {}
    for rule in rules:
        xs = [t for t in good if rule in rules_of(t[2])]
        counts[rule] = len(xs)
        for _, a, _d in xs[:per_rule]:
            out.setdefault(a, []).append(rule)
    plain = [t for t in good if not (rules_of(t[2]) & set(rules)) and t[0] >= 40]
    random.Random(1).shuffle(plain)
    for _, a, _d in plain[:control]:
        out.setdefault(a, []).append("control")
    return out, counts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-rule", type=int, default=12)
    ap.add_argument("--control", type=int, default=20)
    ap.add_argument("--per-function", type=int, default=8)
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--seconds", type=int, default=90)
    ap.add_argument("--plan", action="store_true")
    ap.add_argument("--addr", nargs="*", help="only these functions")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    import rt
    match = Path(os.environ.get("RT_MATCH") or rt.project_dir(rt.default_project()) / "match")
    os.environ["RT_MATCH_DIR"] = str(match)
    sys.path.insert(0, str(HERE))
    sys.path.insert(0, str(match))
    recs = Path(os.environ.get("RT_RECORDS") or match)
    last = records(recs / "proven_static.jsonl")
    chosen, counts = select(last, a.per_rule, a.control)
    if a.addr:
        chosen = {int(x, 16): ["asked"] for x in a.addr}
    print("records naming each rule:", counts)
    print("functions:", len(chosen), flush=True)
    import rt_proven
    rng = random.Random(2)
    jobs = []
    seen = set()
    if Path(a.out).exists():
        for ln in open(a.out, encoding="utf-8"):
            d = json.loads(ln)
            seen.add((d["addr"], d["sha"]))
    for addr, why in sorted(chosen.items()):
        d = last[addr]
        text = Path(d["source"]).read_text(encoding="utf-8")
        fn, err = rt_proven.function_of(text, addr)
        if err:
            continue
        base = {"addr": f"0x{addr:08x}", "name": d.get("name"), "for": why, "source": d["source"]}
        jobs.append(base | {"addr_i": addr, "what": "baseline", "line": 0, "text": text})
        for what, line, s in pick(mutants(text, fn), a.per_function, rng):
            jobs.append(base | {"what": what, "line": line, "text": s})
    for j in jobs:
        j["addr_i"] = int(j["addr"], 16)
        j["sha"] = hashlib.sha256(j["text"].encode()).hexdigest()[:16]
    jobs = [j for j in jobs if (j["addr"], j["sha"]) not in seen]
    print("mutants and baselines to run:", len(jobs), flush=True)
    if a.plan:
        return
    out = open(a.out, "a", encoding="utf-8")
    base_code = {}
    n = [0]
    t0 = time.time()

    def done(j, r):
        n[0] += 1
        same = j["what"] != "baseline" and base_code.get(j["addr"]) == r.get("code")
        if j["what"] == "baseline":
            base_code[j["addr"]] = r.get("code")
        row = {k: j[k] for k in ("addr", "name", "for", "what", "line", "sha", "source")} | r | {"same_code": same}
        if r["verdict"] in PROVEN and j["what"] != "baseline" and not same:
            row["text"] = j["text"]
            print(f"SURVIVED {j['addr']} {j['name']} {j['what']} line {j['line']} {r.get('rules')}", flush=True)
        out.write(json.dumps(row) + "\n")
        out.flush()
        if n[0] % 25 == 0:
            print(f"{n[0]} of {len(jobs)}, {int(time.time() - t0)} s", flush=True)

    Pool(a.jobs, a.seconds).run(jobs, done)
    print("done", flush=True)


if __name__ == "__main__":
    main()
