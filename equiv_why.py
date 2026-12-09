"""equiv_why.py [--no-code] [--brief] [--off=rule] addr...: why a record is not proven, in one compact output - a diagnostic, it
decides nothing and writes no record (run by match/proven_static.py's setup, RETOOLS_ROOT, RT_RECORDS as there).

first_diff often shows a `mite` condition, not the difference. Here the check is run as proven_static runs it, the refusal
caught where it is raised (NotProven's frame: the checker is not touched), and shown by its class:
- the two sides part: the atoms of the two ways' conditions that are not common, the invariant of the pair they part
  from (locations with no relation to the other side first: where a relation is missing), Z3's model of the way;
- memory: the leaves of the two memories compared under feasible conditions (the stores only one side has, or with
  another value), not the first mite;
- a value (EAX, ...): its ways, each under its condition, the first where the two differ;
then the record's other facts: by_formula (what a float's formula left apart), the prototype, the contract's readers of EAX/ECX/EDX, the instructions around the
addresses named. The first line of each function names the file checked, and another file the next proven_static would
take (rt_proven.candidates; agents edited a copy that was not checked). --no-code: without the disassembly of the addresses named; --brief: the verdict alone; --off: a rule disabled."""
import json
import os
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
def _match_dir():
    """RT_MATCH, else the chosen project's match folder (rt use / RT_PROJECT), else None (no project chosen: the
    module imports, a run names one)"""
    if os.environ.get("RT_MATCH"):
        return Path(os.environ["RT_MATCH"])
    import rt
    try:
        return rt.project_dir(rt.default_project()) / "match"
    except rt.RtError:
        return None


MATCH = _match_dir()
if MATCH is not None:
    sys.path.insert(0, str(MATCH))
Z3MS = 4000


class Why:
    def __init__(self, es):
        self.es = es
        self.z3 = es.z3mod()
        self.show = es.show
        self.caught = []  # (why, the frame's locals), every NotProven of the check in order

    def install(self):
        es, caught = self.es, self.caught
        init = es.NotProven.__init__

        def spy(s, why, diff=None, nodes=None):
            init(s, why, diff, nodes)
            f = sys._getframe(1)
            caught.append((why, dict(f.f_locals), f.f_code.co_name))
        es.NotProven.__init__ = spy

    def chk(self, *fs):
        s = self.z3.Solver()
        s.set("timeout", Z3MS)
        s.add(*fs)
        return str(s.check()), s

    def feasible(self, c):
        if c.op == "c":
            return bool(c.val)
        try:
            return self.chk(self.es.z(c) == 1)[0] != "unsat"
        except Exception:  # (a term Z3 is not given as a whole: taken as feasible, the report only says more)
            return True

    def same(self, c, x, y):
        if x is y:
            return True
        try:
            return self.chk(self.es.z(c) == 1, self.es.z(x) != self.es.z(y))[0] == "unsat"
        except Exception:
            return False

    # ------------------------------------------------------------ memories, leaf by leaf
    def leaves(self, m, c, out, depth=0):
        es = self.es
        if m.op == "mite" and depth < 14:
            k, x, y = m.args
            c1, c2 = es.band(c, k), es.band(c, es.bnot(k))
            if self.feasible(c1):
                self.leaves(x, c1, out, depth + 1)
            if self.feasible(c2):
                self.leaves(y, c2, out, depth + 1)
        else:
            out.append((c, m))

    @staticmethod
    def chain(m):
        st = []
        while m.op == "mstore":
            st.append((m.args[1], m.args[2]))
            m = m.args[0]
        return st, m

    def cmp_leaf(self, a, b, c, ind, budget, out):
        show = self.show
        if a is b or self.same(c, a, b):
            return
        sa, ba = self.chain(a)
        sb, bb = self.chain(b)
        rest = list(sb)
        for x, y in sa:
            hit = next((p for p in rest if p[0] is x or self.same(c, p[0], x)), None)
            if hit is None:
                out.append(f"{ind}A only: [{show(x, 5)}] = {show(y, 6)}")
            else:
                rest.remove(hit)
                if not self.same(c, hit[1], y):
                    out.append(f"{ind}value at [{show(x, 4)}]: A {show(y, 7)} / B {show(hit[1], 7)}")
        for x, y in rest:
            out.append(f"{ind}B only: [{show(x, 5)}] = {show(y, 6)}")
        if ba is bb:
            return
        if budget <= 0:
            out.append(f"{ind}under: {show(ba, 3)} / {show(bb, 3)}")
        elif ba.op == "mite" or bb.op == "mite":
            self.diff_mem(ba, bb, c, ind + " ", budget - 1, out)
        elif ba.op == "mcall" and bb.op == "mcall" and ba.val == bb.val and len(ba.args) == len(bb.args):
            for i, (x, y) in enumerate(zip(ba.args[1:], bb.args[1:])):
                if x is not y and not self.same(c, x, y):
                    out.append(f"{ind}call {str(ba.val)[:40]} arg{i}: {show(x, 7)} / {show(y, 7)}")
            self.cmp_leaf(ba.args[0], bb.args[0], c, ind + " ", budget - 1, out)
        else:
            out.append(f"{ind}under: {ba.op} {str(ba.val)[:50]} / {bb.op} {str(bb.val)[:50]}: {show(ba, 4)} / {show(bb, 4)}")

    def diff_mem(self, a, b, c0, ind, budget, out):
        es, la, lb, n = self.es, [], [], 0
        self.leaves(a, c0, la)
        self.leaves(b, c0, lb)
        for ca, x in la:
            for cb, y in lb:
                if x is y:
                    continue
                cc = es.band(ca, cb)
                if not self.feasible(cc):
                    continue
                k = len(out)
                out.append(f"{ind}under {self.show(cc, 3)[:240]}")
                self.cmp_leaf(x, y, cc, ind + " ", budget, out)
                if len(out) == k + 1:
                    out.pop()
                else:
                    n += 1
                if n > 6:
                    return

    # ------------------------------------------------------------ a value, way by way
    def diff_value(self, a, b, c, out, depth=0):
        """the first ways of two values under c where they differ: ites taken apart, then the arguments of one head"""
        es, show = self.es, self.show
        if a is b or self.same(c, a, b) or len(out) > 16:
            return
        for t in (a, b):
            if t.op == "ite" and depth < 10:
                k, x, y = t.args
                r = (x, b) if t is a else (a, x)
                q = (y, b) if t is a else (a, y)
                c1, c2 = es.band(c, k), es.band(c, es.bnot(k))
                if self.feasible(c1):
                    self.diff_value(*r, c1, out, depth + 1)
                if self.feasible(c2):
                    self.diff_value(*q, c2, out, depth + 1)
                return
        if a.op == b.op and a.val == b.val and a.bits == b.bits and len(a.args) == len(b.args) and a.args and depth < 14:
            pairs = [(x, y) for x, y in zip(a.args, b.args) if x is not y and not self.same(c, x, y)]
            if len(pairs) == 1:
                self.diff_value(*pairs[0], c, out, depth + 1)
                return
        out.append(f"under {show(c, 3)[:240]}: A {show(a, 6)} / B {show(b, 6)}")

    # ------------------------------------------------------------ the two sides part
    def atoms(self, c, out=None):
        """c's conjuncts as a list (ors as one atom)"""
        out = [] if out is None else out
        if c.op == "and" and c.bits == 1:
            for a in c.args:
                self.atoms(a, out)
        elif c not in out:
            out.append(c)
        return out

    def pair_table(self, prod, p):
        show, lines, classes = self.show, [], {}
        for key, name in p.cls.items():
            classes.setdefault(name, []).append(key)
        one = {n: ms for n, ms in classes.items() if len({m[0] for m in ms}) == 1}
        both = {n: ms for n, ms in classes.items() if n not in one}
        fmt = lambda ms: " ".join(f"{m[0]}.{'.'.join(str(x) for x in m[1][1:])}" for m in sorted(ms, key=str))
        lines.append(f"  pair {prod.where(p)} id {p.id}: {len(both)} classes of both sides, {len(one)} of one side")
        for n, ms in sorted(one.items(), key=str):
            arr = [p.arrivals[k] for k in sorted(p.arrivals)]
            vs = [self.es.loc_read(a[1 if ms[0][0] == "A" else 2].copy(), ms[0][1]) for a in arr]
            lines.append(f"    ONE SIDE {fmt(ms)}: {' | '.join(show(v, 4)[:90] for v in vs[:3])}")
        for n, ms in sorted(both.items(), key=str):
            lines.append(f"    both {fmt(ms)}")
        for key, h in sorted(p.derived.items(), key=str):
            lines.append(f"    derived {key[0]}.{key[1]}: {h[0]} {show(h[2], 3) if h[0] == 'load' else (h[1], h[2])}")
        fx = {}
        for key, v in p.fixed.items():
            fx.setdefault(show(v, 3)[:60], []).append(f"{key[0]}.{key[1][1]}")
        lines.append("    fixed " + "; ".join(f"{'/'.join(v)}={k}" for k, v in sorted(fx.items(), key=str))[:700])
        lines.append(f"    memory {'general' if p.mem_general else 'fixed'}; underived {sorted(str(k) for k in p.underived)[:8]}")
        return lines

    def sides(self, loc):
        es, show = self.es, self.show
        ca, cb, c, p, prod = loc["ca"], loc["cb"], loc["c"], loc["p"], loc["self"]
        aa, ab = self.atoms(ca), self.atoms(cb)
        out = [f"  A's way: {len(aa)} atoms, B's: {len(ab)}; not common:"]
        out += [f"    A {show(t, 6)[:400]}" for t in aa if t not in ab][:8]
        out += [f"    B {show(t, 6)[:400]}" for t in ab if t not in aa][:8]
        r, s = self.chk(es.z(c) == 1)
        out.append(f"  the way both ({r})")
        if r == "sat" and hasattr(s, "model"):
            m = s.model()
            vals = sorted((str(d), m[d]) for d in m.decls() if d.arity() == 0)
            out.append("    model: " + " ".join(f"{k}={v}" for k, v in vals if not k.startswith("|"))[:600])
        sa, sb = loc["sa"], loc["sb"]
        if sa.mem is not sb.mem:
            d = []
            self.diff_mem(sa.mem, sb.mem, c, "    ", 4, d)
            out += ["  the memories at the fork:"] + (d[:24] or ["    no leaf differs under a short query"])
        out += self.pair_table(prod, p)
        return out

    def report(self, caught):
        if not caught:
            return ["  no NotProven was raised"]
        seen, out = set(), []
        for why, loc, fn in caught[:1] + caught[-1:]:
            if why in seen:
                continue
            seen.add(why)
            out.append(f"* {why[:300]}  [{fn}]")
            self.es.Z3C.clear()  # (its terms' ids are of their check's table: another check's memo is no memo of them)
            try:
                if "two sides part" in why and "ca" in loc:
                    out += self.sides(loc)
                elif why.startswith("memory") and ("sa" in loc or "SA" in loc):
                    d = []
                    sa, sb = loc.get("sa") or loc["SA"], loc.get("sb") or loc["SB"]
                    self.diff_mem(sa.mem, sb.mem, loc.get("c", self.es.const(1, 1)), "  ", 5, d)
                    out += d[:40] or ["  no leaf differs under a short query"]
                    if "p" in loc and "self" in loc:
                        out += self.pair_table(loc["self"], loc["p"])
                elif "va" in loc and "vb" in loc:
                    d = []
                    self.diff_value(loc["va"], loc["vb"], loc["c"], d)
                    out += ["  " + x[:1200] for x in d[:12]] or ["  no way differs under a short query"]
                    if "self" not in loc and "prod" in loc and "p" in loc:
                        out += self.pair_table(loc["prod"], loc["p"])
            except Exception as e:
                out.append(f"  (diagnostic: {type(e).__name__}: {e})")
        return out


def disassembler(path):
    import capstone
    exe = Path(path).read_bytes()
    pe = struct.unpack_from("<I", exe, 0x3c)[0]
    nsec = struct.unpack_from("<H", exe, pe + 6)[0]
    opt = struct.unpack_from("<H", exe, pe + 20)[0]
    base = struct.unpack_from("<I", exe, pe + 24 + 28)[0]
    secs = []
    for i in range(nsec):
        vs, va, _, raw = struct.unpack_from("<IIII", exe, pe + 24 + opt + 40 * i + 8)
        secs.append((base + va, vs, raw))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)

    def around(code, at, n=6):
        """the instructions of the original (or B's code) around the address"""
        for lo, bs in code.items():
            if lo <= at < lo + len(bs):
                ins = list(md.disasm(bytes(bs), lo))
                break
        else:
            for va, s, raw in secs:
                if va <= at < va + s:
                    lo = max(va, at - 48)
                    ins = list(md.disasm(exe[raw + at - va:raw + at - va + 48], at))
                    break
            else:
                return []
        k = next((i for i, x in enumerate(ins) if x.address >= at), 0)
        return [f"    {x.address:08x} {x.mnemonic} {x.op_str}" for x in ins[max(0, k - n // 2):k + n]]
    return around


def checked_file(r, text, chosen, sha):
    """the file this report checks (the record's source), and what is not as an edit of it would expect: its text moved on
    from the record's, or the next proven_static takes another file (chosen: rt_proven.candidates' (round, source))"""
    src = Path(r["source"]).as_posix()
    notes = []
    if sha(text) != r.get("source_sha256"):
        notes.append("edited since the record")
    if chosen and Path(chosen[1]).as_posix().split("/match/")[-1] != src.split("/match/")[-1]:
        notes.append(f"BUT proven_static would check {Path(chosen[1]).as_posix()}")
    return src + (f" ({'; '.join(notes)})" if notes else "")


def main():
    args = sys.argv[1:]
    code = "--no-code" not in args
    brief = "--brief" in args
    off = [a[6:] for a in args if a.startswith("--off=")]
    args = [a for a in args if not a.startswith("--")]
    import equiv_rules
    for name in off:
        equiv_rules.disabled(name).__enter__()
    import proven_static as P
    P.setup()
    w = P._W
    import rt_proven
    from retools.rewrite import buildplan
    es = w["equiv_static"]
    around = disassembler(w["cfg"]["binary"])
    recs = {}
    for line in open(P.RECS / "proven_static.jsonl", encoding="utf-8"):
        r = json.loads(line)
        recs[r["addr"]] = r
    why = Why(es)
    why.install()
    chosen = rt_proven.candidates(P.HERE)
    for a in args:
        addr = int(a, 16)
        key = f"0x{addr:08x}"
        r = recs.get(key)
        if not r:
            print("==", key, "no record")
            continue
        text = Path(r["source"]).read_text(encoding="utf-8")
        print("==", key, r.get("name"), r.get("original_size"), "bytes, checked file:",
              checked_file(r, text, chosen.get(addr), rt_proven.sha))
        print("  the record:", r.get("verdict"), "|", (r.get("why") or "")[:240])
        fn, err = rt_proven.function_of(text, addr)
        body = rt_proven.shipped_body(text, addr, fn, rt_proven.hook_of(P.SOL, addr), sol=P.SOL)
        built = w["equiv_source"].build(body, addr, w["inc"], w["aliases"], w["rt"], eh=addr in buildplan.framed(P.SOL))
        del why.caught[:]
        c = es.check_linked(w["prog"], built.code, built.placed, addr)
        print("  now:", c["verdict"], "|", (c.get("why") or "")[:300], "| seconds", c.get("seconds"), flush=True)
        if c.get("by_formula"):
            print("  by_formula:", " ".join(str(c["by_formula"]).split())[:1200])
        if c["verdict"] not in ("proven", "proven-float") and not brief:
            for ln in why.report(why.caught):
                print(ln[:1600])
            prog = w["prog"]
            try:
                ct = prog.contract(addr)
                print("  callers read:", {k: sorted(v) for k, v in ct.read.items()}, "flags", sorted(ct.flags), "st0", ct.st0)
            except Exception as e:
                print("  (contract:", e, ")")
            if code:
                shown = set()
                for m in re.finditer(r"(A|B) (?:cut )?0x([0-9a-f]{8})|\b(A|B) to cut 0x([0-9a-f]{8})", c.get("why") or ""):
                    s, at = m.group(1) or m.group(3), int(m.group(2) or m.group(4), 16)
                    if (s, at) in shown:
                        continue
                    shown.add((s, at))
                    print(f"  {s} at 0x{at:08x}:")
                    print("\n".join(around(built.code if s == "B" else {}, at)))
        sys.stdout.flush()
    w["b"] and None


if __name__ == "__main__":
    main()
