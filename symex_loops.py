"""symex_loops.py: the loops of the original and the replacement proven equal without a bound on their iterations
(equiv_symex.py gives `bounded` where a loop is cut).

The function is run in segments between cut points: the entry, and every pair of loop headers (A's, B's). From a
pair of states at a cut point A runs until it returns or reaches a loop header (one met in the bounded pass, or an
address this segment ran already: its own cycle), then B under A's path condition; the two ends must agree - both
return (the difference asked as always: result, kept registers, memory, calls), or both stand at loop headers
(the calls out so far equal) - the same pair the segment started from (an iteration: the back arrival) or a new one
(an inner or later loop: proven recursively, from this arrival). A side at a header while the other returns, or at
another header than its partner: the loops do not align, not proven.

A pair of headers is proven by an inductive relation between the two states: a conjunction of equalities among
their slots - the registers, the flags, the x87 and SSE registers, the bytes and aligned words of each side's own
frame - between the sides and with terms over the function's input (the value a slot had at the arrival), and the
memory outside the frames equal between the sides (one array) or untouched by the loop. The candidates are every
equality the arrival states satisfy; the states are then generalised (every slot a fresh symbol, memory a fresh
array when the loop writes it, the candidates assumed), the segment run once more from the headers, and at each back
arrival every candidate the solver can falsify is dropped (Houdini); a slot the loop writes first appears there and
is generalised too. At the fixpoint what remains holds at every iteration, and the returns and the arrivals at other
headers checked under it hold for every iteration count. The entry ESP and EBP, the return address and the frame
pointers in the frame are pinned (concrete; a loop changing them is not proven), the registers a loop writes must be
among the ones modelled. Relations beyond equalities, linear relations and orders between slots, and loops the two
sides rotated by an iteration (one testing s[i], the other s[i+1]) are not found: bounded then, as before. No
counterexample is produced here: a difference at a generalised state is not an input, so the verdict stays bounded,
and says where."""
import os
import time

import z3

import symex_state as S
from symex_state import bv, conc

import equiv_symex as X  # noqa: E402  (which imports this module only inside check: no cycle)

DEBUG = bool(os.environ.get("SYMEX_DEBUG"))
MAX_ROUNDS = 12
UNROLL = 8  # iterations of a loop one side has and the other has not (a fixed count, a call the other side makes)
REGS_GEN = ["EAX", "ECX", "EDX", "EBX", "EBP", "ESI", "EDI", "CF", "PF", "AF", "ZF", "SF", "OF", "DF",
            "ST0", "ST1", "ST2", "ST3", "ST4", "ST5", "ST6", "ST7", "C0", "C1", "C2", "C3",
            "FPUStatusWord", "FPUControlWord", "FPUTagWord", "MXCSR",
            "XMM0", "XMM1", "XMM2", "XMM3", "XMM4", "XMM5", "XMM6", "XMM7"]
OTHER_REGS = ["ESP", "EIP", "FS_OFFSET", "GS_OFFSET", "ES", "CS", "SS", "DS", "FS", "GS", "FPULastInstructionOpcode",
              "FPUDataPointer", "FPUInstructionPointer", "FPUPointerSelector", "FPUDataSelector"]


class Fail(Exception):
    """the induction gives up: why (the verdict stays bounded)"""


class Slot:
    """a part of a side's state: ("reg", name) or ("frame", address, size)"""
    __slots__ = ("kind", "key", "size", "side")

    def __init__(self, side, kind, key, size):
        self.side, self.kind, self.key, self.size = side, kind, key, size

    def __repr__(self):
        return f"{self.side}.{self.key}" if self.kind == "reg" else f"{self.side}.[0x{self.key:x}]{self.size}"

    def value(self, st):
        if self.kind == "reg":
            return st.reg(self.key)
        return st.load(bv(self.key, 32), self.size)

    def set(self, st, v):
        if self.kind == "reg":
            st.set_reg(self.key, v)
        else:
            for i in range(self.size):
                st.cmem[self.key + i] = z3.simplify(z3.Extract(8 * i + 7, 8 * i, v)) if self.size > 1 else v

    @property
    def name(self):
        return self.key if self.kind == "reg" else f"f{self.key:x}_{self.size}"


class PartSlot:
    """the low byte or word of a register (AL, AX): a view for the candidates - one side keeps a char in AL with
    the rest of EAX its own - never generalised itself (the register is)"""
    __slots__ = ("reg", "size", "side", "kind", "key")

    def __init__(self, reg, size):
        self.reg, self.size, self.side, self.kind = reg, size, reg.side, "part"
        self.key = f"{reg.key}:{size}"

    def __repr__(self):
        return f"{self.side}.{self.key}"

    def value(self, st):
        return z3.simplify(z3.Extract(8 * self.size - 1, 0, self.reg.value(st)))

    @property
    def name(self):
        return self.key


class MemSlot:
    """the word of memory at a constant offset from a word slot's value (what the loop reads through a pointer or
    at an index: mem[B.ESI + 8]); a part of the state like a slot, never generalised itself (the array is)"""
    __slots__ = ("base", "off", "size", "side", "kind")

    def __init__(self, base, off, size):
        self.base, self.off, self.size, self.side, self.kind = base, off, size, base.side, "mem"

    def __repr__(self):
        return f"mem[{self.base}{self.off:+#x}]{self.size}"

    def value(self, st):
        return st.peek(z3.simplify(self.base.value(st) + bv(self.off, 32)), self.size)

    @property
    def name(self):
        return f"m_{self.base.name}_{self.off:x}"


def frame_slots(side, addrs, have):
    """the slots of the frame bytes at addrs: aligned words where all four bytes are there, bytes otherwise"""
    out, done = [], set()
    for a in sorted(addrs):
        if a in done:
            continue
        w = a & ~3
        if all(w + i in have for i in range(4)) and w not in done:
            out.append(Slot(side, "frame", w, 4))
            done.update(range(w, w + 4))
        else:
            out.append(Slot(side, "frame", a, 1))
            done.add(a)
    return out


def valid_pointer(v):
    """what the original's input is assumed of an address it reads 4 bytes at (symex_state._domain, side A): a
    slot holding such a value may be read through by the new code at any offset up to the margin"""
    return z3.And(z3.UGE(v, bv(S.NULL_PAGE, 32)), z3.ULE(v, bv(S.TOP_USER - 4 - S.MARGIN, 32)),
                  z3.Or(z3.ULT(v + 4, bv(S.FRAME[0] - S.MARGIN, 32)), z3.UGE(v, bv(S.FRAME[1] + S.MARGIN, 32))))


class Cand:
    """a candidate of the relation: x == y (two slots), x == term (a term over the input: the value at the
    arrival), x == k * y + c (a linear relation: a pointer stepping by k against an index stepping by 1),
    valid(x) (the slot holds a pointer the original reads through)"""

    def __init__(self, x, y=None, k=None, c=None, valid=False):
        self.x, self.y, self.k, self.c, self.valid = x, y, k, c, valid

    def holds(self, sa, sb):
        st = {"A": sa, "B": sb}
        vx = self.x.value(st[self.x.side])
        if self.valid:
            return valid_pointer(vx)
        vy = self.y.value(st[self.y.side]) if hasattr(self.y, "value") else self.y
        if self.k is not None:
            return vx == bv(self.k, 32) * vy + self.c
        return vx == vy

    def __repr__(self):
        if self.valid:
            return f"valid({self.x})"
        if self.k is not None:
            return f"{self.x} == {self.k} * {self.y} + {str(self.c)[:30]}"
        return f"{self.x} == {self.y}" if hasattr(self.y, "value") else f"{self.x} == {str(self.y)[:40]}"


RELS = {"<s": lambda p, q: p < q, "<=s": lambda p, q: p <= q, "<u": z3.ULT, "<=u": z3.ULE, "!=": lambda p, q: p != q}


class Rel:
    """an order between two atoms - a word slot (or memory slot) plus a constant, or a constant: x + a <s y + b
    (the loop's guards: an index below its bound, a count above zero)"""

    def __init__(self, x, a, y, b, rel):
        self.x, self.a, self.y, self.b, self.rel = x, a, y, b, rel

    @staticmethod
    def atom(st, x, a):
        return bv(a, 32) if x is None else z3.simplify(x.value(st[x.side]) + bv(a, 32))

    def holds(self, sa, sb):
        st = {"A": sa, "B": sb}
        return RELS[self.rel](self.atom(st, self.x, self.a), self.atom(st, self.y, self.b))

    def __repr__(self):
        def s(x, a):
            return f"{a:#x}" if x is None else f"{x}{a:+#x}" if a else str(x)
        return f"{s(self.x, self.a)} {self.rel} {s(self.y, self.b)}"


def equalities(conds):
    """[(symbol, term)] of the conditions that equate a symbol to a term without it (B's symbol to A's, a symbol to
    its value): a substitution that makes equal values look equal. Deterministic: symbols equated to each other
    go to the one with the least name, then each class to the first term (by text) a condition gives it"""
    def is_sym(t):
        return z3.is_const(t) and t.decl().kind() == z3.Z3_OP_UNINTERPRETED and z3.is_bv(t)

    parent = {}

    def find(n):
        while parent.get(n, n) != n:
            n = parent[n]
        return n

    syms, terms = {}, {}
    for c in conds:
        if z3.is_app(c) and c.decl().kind() == z3.Z3_OP_EQ and c.num_args() == 2:
            x, y = c.arg(0), c.arg(1)
            if is_sym(x) and is_sym(y):
                syms[str(x)], syms[str(y)] = x, y
                a, b = sorted((find(str(x)), find(str(y))))
                if a != b:
                    parent[b] = a
                continue
            for p, q in ((x, y), (y, x)):
                if is_sym(p) and p.get_id() not in {t.get_id() for t in _consts(q)}:
                    syms[str(p)] = p
                    key = (str(q), str(p))
                    if find(str(p)) not in terms or key < terms[find(str(p))][0]:
                        terms[find(str(p))] = (key, q)
                    break
    out = [(syms[n], syms[find(n)]) for n in sorted(syms) if find(n) != n]
    out += [(syms[r], q) for r, (_, q) in sorted(terms.items()) if r in syms]
    return out


def _consts(t, seen=None):
    seen = set() if seen is None else seen
    if t.get_id() in seen:
        return []
    seen.add(t.get_id())
    if z3.is_const(t):
        return [t]
    out = []
    for ch in t.children():
        out += _consts(ch, seen)
    return out


class Result:
    def __init__(self):
        self.back = {}  # (header A, header B) -> [(state A, state B, obligations, extra conds)] arriving there again
        self.fails = []  # why pairs of ends did not agree (final when the relation no longer changes)


class Induction:
    def __init__(self, world, spec, ex, heads):
        self.w, self.spec, self.ex = world, spec, ex
        self.heads = heads  # {"A": set, "B": set}: the ex's own, which grows as cycles are met
        self.approx = set()
        self.loops = []  # what was proven: per pair of headers
        self.n = 0
        self.cache = {}  # (headers, the active cuts, the arrival's path) -> the relation last proven there: an inner loop is proven
        # again in every round of the outer one; starting from the relation of the last time (checked at the
        # arrival: what fails there is dropped) it converges in one round
        allowed = set()
        for r in REGS_GEN + OTHER_REGS:
            if r in world.regs:
                o, n = world.regs[r]
                allowed.update(range(o, o + n))
        self.allowed = allowed

    def sat(self, conds, what=""):
        t = time.time()
        r = self.ex.sat(conds)
        if DEBUG:
            print(f"  sat {what}: {r} {time.time() - t:.2f}s, {len(conds)} conds", flush=True)
            if r is None:
                s = z3.Solver()
                s.add(*conds)
                with open(os.environ["SYMEX_DEBUG"], "w", encoding="utf-8") as f:
                    f.write(s.sexpr())
        if r is None:
            raise Fail(f"the solver gave up ({what})")
        return r

    # ------------------------------------------------------------ a segment from a pair of states
    def run(self, ga, gb, active, assume, res, pending=()):
        """A from ga, B from gb under each of A's paths, to the return or a header; what the ends must satisfy
        checked, new loops proven; the back arrivals at active cuts into res. pending: B's accesses of earlier
        segments on this path not yet shown valid (obligations: (condition, why)) - shown by a later segment of the
        path where the original reads there, or a difference at the return"""
        ex = self.ex
        ex.cut = []
        ex.a_shapes, ex.a_contracts = {}, {}
        pa_all = ex.explore("A", assume, start=ga.fork(), stops=self.heads["A"])  # ga itself stays as it is
        if ex.cut:
            raise Fail("; ".join(sorted(set(ex.cut))))
        for pa in pa_all:
            try:
                self.run_a(pa, ga, gb, active, assume, res, pending)
            except Fail as e:  # recorded: the round goes on, its back arrivals may add what settles this in the next
                res.fails.append(str(e))

    def run_a(self, pa, ga, gb, active, assume, res, pending):
        """B under one path of A: see run()"""
        ex = self.ex
        if True:
            self.approx.update(pa.approx)
            pb_all = ex.explore("B", list(assume) + pa.pc, start=gb.fork(), stops=self.heads["B"])
            if ex.cut:
                raise Fail("; ".join(sorted(set(ex.cut))))
            if pa.at is None and any(pb.at is not None for pb in pb_all):
                # the new code at a loop header where the original returns: a loop rotated the other way (its
                # test at the top, the original's at the bottom) stands at its header before an iteration the
                # original never made - resumed, it must leave at once; else a loop with no counterpart on this
                # path of the original (the original calls a function, or steps a fixed count the new code loops
                # over): unrolled, up to UNROLL iterations
                pb_all = self.resumed("B", pb_all, list(assume) + pa.pc) or self.unrolled("B", gb, list(assume) + pa.pc)
            for pb in pb_all:
                self.approx.update(pb.approx)
                both = list(assume) + pa.pc + pb.pc
                if DEBUG:
                    print(f"  segment from 0x{ga.addr:08x}/0x{gb.addr:08x} ends: A {hex(pa.at) if pa.at else 'ret'} "
                          f"({pa.steps} steps), B {hex(pb.at) if pb.at else 'ret'} ({pb.steps} steps); active "
                          f"{[hex(k[0]) for k in active]}", flush=True)
                if pa.at is None and pb.at is None:
                    self.must_agree(pa, pb, both, True, "at the return", pending)
                    continue
                if pb.at is None:  # the original at a header where the new code returns: resumed, else unrolled
                    for pa2 in self.resumed("A", [pa], list(assume) + pb.pc) or self.unrolled("A", ga, list(assume) + pb.pc):
                        self.approx.update(pa2.approx)
                        self.must_agree(pa2, pb, list(assume) + pa2.pc + pb.pc, True, "at the return", pending)
                    continue
                rem = self.must_agree(pa, pb, both, False, f"before the loop at 0x{pa.at:08x}", pending)
                key = (pa.at, pb.at)
                mine = [k for k in active if k[0] == pa.at or k[1] == pb.at]
                if mine:
                    if mine != [key]:
                        raise Fail(f"the loops do not align: 0x{pa.at:08x} with 0x{pb.at:08x}, before "
                                   f"0x{mine[0][0]:08x} with 0x{mine[0][1]:08x}")
                    res.back.setdefault(key, []).append((pa, pb, rem, []))
                    continue
                sub = self.prove_cut(pa.at, pb.at, pa, pb, active, assume, rem)
                for k, v in sub.back.items():  # under the inner loop's relation too: carried with the states
                    res.back.setdefault(k, []).extend(v)
                res.fails += sub.fails

    def resumed(self, side, paths, assume):
        """the paths that stopped at a header run on from there (the header stays run: the next arrival stops),
        up to UNROLL times through the same header - a loop one side leaves an iteration later than the other
        (a strlen testing s[i] against one testing s[i+1]) - until every one returns: the finished paths (the
        returned ones among `paths` kept), or None when one stops at another header or keeps going"""
        out = [p for p in paths if p.at is None]
        todo = [(p, 0) for p in paths if p.at is not None]
        while todo:
            p, n = todo.pop()
            if n >= UNROLL:
                return None
            r = p.fork()
            r.done, r.at, r.steps = False, None, 0
            more = self.ex.explore(side, assume, start=r, stops=self.heads[side])
            if self.ex.cut or any(q.at is not None and q.at != p.at for q in more):
                self.ex.cut = []
                return None
            out += [q for q in more if q.at is None]
            todo += [(q, n + 1) for q in more if q.at is not None]
        return out

    def unrolled(self, side, g, assume):
        """the side's paths from g to its return with no cut point: its loops unrolled, each back edge at most
        UNROLL times (more: not proven)"""
        ex = self.ex
        saved, ex.bound, ex.max_paths = (ex.bound, ex.max_paths), UNROLL, 100  # the last resort: cheap or nothing
        try:
            out = ex.explore(side, assume, start=g.fork(), stops=None)
        except X.Budget as e:
            if str(e) == "time":
                raise
            raise Fail(f"a loop of {'the original' if side == 'A' else 'the new code'} with no counterpart on the "
                       f"other side: {e}")
        finally:
            ex.bound, ex.max_paths = saved
        if ex.cut:
            raise Fail(f"a loop of {'the original' if side == 'A' else 'the new code'} with no counterpart on the "
                       f"other side: {'; '.join(sorted(set(ex.cut)))}")
        return out

    def must_agree(self, pa, pb, assume, final, where, pending=()):
        """the two ends of a segment agree: the difference (at a header: the calls out and the memory written since
        the segment began) has no model. B's accesses (pending ones and this segment's) that the conditions do not
        show valid: a difference at the return, else returned to be carried on"""
        conds = self.ex.difference(pa, pb, self.spec, final=final, faults=False)
        if not final:
            conds += self.ex.mem_diff(pa, pb, pa.layer, pa.mem, pb.mem, "memory written")
        if conds and self.sat(assume + [z3.Or(*[c for c, _ in conds])], where):
            m = self.ex.solver.model()
            why = next(w for c, w in conds if z3.is_true(m.eval(c, model_completion=True)))
            if DEBUG:
                for c, w in conds:
                    if z3.is_true(m.eval(c, model_completion=True)):
                        print(f"  differs: {w}: {str(c)[:300]}")
                for st in (pa, pb):
                    print(f"  {st.side} stores: {[str(a)[:60] for a, _ in st.stores[::4]]}")
                    print(f"  {st.side} calls: {[(hex(conc(c.target) or 0), [str(x)[:40] for x in c.args]) for c in st.calls]}")
            raise Fail(f"a difference {where}: {why}")
        rem, open_ = [], list(pending) + list(pb.valid)
        while open_:
            if not self.sat(assume + [z3.Not(z3.And(*[v for v, _ in open_]))], where + " (faults)"):
                break
            m = self.ex.solver.model()
            bad = [(v, w) for v, w in open_ if z3.is_false(m.eval(v, model_completion=True))]
            rem += bad
            open_ = [o for o in open_ if o not in bad]
        if rem and DEBUG:
            for v, w in rem:
                print(f"  not shown valid: {w}: {str(v)[:200]}")
            print(f"  A pc: {[str(c)[:120] for c in pa.pc]}")
            print(f"  assume: {[str(c)[:80] for c in assume[-12:]]}")
        if rem and final:
            raise Fail(f"a difference {where}: the new code {rem[0][1]}")
        return rem

    # ------------------------------------------------------------ one pair of headers
    def prove_cut(self, ha, hb, ta, tb, active, assume, pending=()):
        """the relation at the headers (ha, hb) from the arrival (ta, tb), its fixpoint, and the final run from
        the generalised states: the Result of that run (its own back arrivals removed)"""
        self.n += 1
        j = self.n
        base = list(assume) + ta.pc + tb.pc
        for st in (ta, tb):
            if conc(st.reg("ESP")) is None:
                raise Fail(f"ESP symbolic at the loop header 0x{ha:08x}")
        slots = {"A": self.slots_of(ta), "B": self.slots_of(tb)}
        views = [PartSlot(s, n) for s in slots["A"] + slots["B"] if s.kind == "reg" and s.size == 4
                 and s.key != "EBP" for n in (1, 2)]
        pins = {}  # slot -> constant: the frame's pointers, EBP; not generalised
        cands = []
        lin = set()  # (x, y, k) of the linear candidates tried
        mems = {}  # (base slot, offset, size) -> MemSlot: the words of memory the loop reads
        atoms = set()  # (slot or None, offset) the loop's conditions compare: the orders tried between them
        mem_pinned = True
        # the key names the arrival's path too: two paths to the same headers in one round arrive with other terms
        # (the relation of one would be cut down to what holds on both, and never grow back)
        ckey = (ha, hb, tuple(active), hash(tuple(str(c) for c in ta.pc + tb.pc)))
        cached = self.cache.get(ckey)
        if cached is not None:
            cached = self.from_cache(cached, slots, ta, tb, base)
        if cached is not None:
            slots, pins, cands, lin, mems, atoms, mem_pinned = cached
        else:
            self.add_cands(slots["A"] + slots["B"] + views, ta, tb, pins, cands, base, with_terms=True)
        if DEBUG:
            cross = [c for c in cands if isinstance(c.y, Slot) and c.x.side != c.y.side]
            print(f"  cut 0x{ha:08x}/0x{hb:08x} (j={j}): {len(cands)} candidates at the arrival"
                  f"{' (from the last proof)' if cached else ''}, across the sides: {cross[:12]}", flush=True)
        rounds = 0
        while True:
            rounds += 1
            if rounds > MAX_ROUNDS:
                raise Fail(f"no fixpoint at 0x{ha:08x} in {MAX_ROUNDS} rounds")
            ga, gb, conds = self.generalise(ta, tb, ha, hb, j, slots, pins, cands, mem_pinned)
            assumed = list(cands)  # the candidates this round assumes: the ones checked at the back arrivals (a
            # candidate added below is assumed, then checked, in the next round: the induction needs its hypothesis)
            res = Result()
            self.run(ga, gb, active + [(ha, hb)], base + list(conds.values()), res, pending)
            changed = False
            for xa, xb, rem, extra in res.back.get((ha, hb), ()):  # extra: an inner loop's relation on the way
                if rem:
                    raise Fail(f"in the loop at 0x{ha:08x} the new code {rem[0][1]} where the original has not read")
                for x, g, side in ((xa, ga, "A"), (xb, gb, "B")):
                    if conc(x.reg("ESP")) != conc(g.reg("ESP")) or x.inline_stack != g.inline_stack:
                        raise Fail(f"ESP differs at the loop header 0x{ha:08x} ({side}: {conc(g.reg('ESP')):#x} "
                                   f"then {conc(x.reg('ESP'))})")
                    if any(o not in self.allowed for o in x.regs):
                        raise Fail(f"a register the loop writes is not modelled (offset "
                                   f"{min(o for o in x.regs if o not in self.allowed):#x})")
                    have = set(x.cmem)
                    new = have - {s.key + i for s in slots[side] if s.kind == "frame" for i in range(s.size)}
                    if new:
                        fresh = frame_slots(side, new, new)
                        slots[side] += fresh
                        self.add_cands(fresh, xa, xb, pins, cands, base + list(conds.values()) + extra + xa.pc + xb.pc,
                                       with_terms=False, others=slots["A"] + slots["B"])
                        changed = True
                if mem_pinned and not (xa.mem.eq(ga.mem) and xb.mem.eq(gb.mem)):
                    mem_pinned = False  # the loop writes memory: a fresh array, shared by the sides
                    changed = True
                both = base + list(conds.values()) + extra + xa.pc + xb.pc
                # the memory written in the iteration is the same on both sides (an array shared at the start)
                self.must_agree(xa, xb, both, False, f"in the loop at 0x{ha:08x}")
                if self.add_linear(xa, xb, ga, gb, ta, tb, slots, pins, cands, lin):
                    changed = True
                if self.add_memory(xa, xb, ga, gb, ta, tb, slots, pins, cands, base, mems):
                    changed = True
                if self.add_relations(xa, xb, ga, gb, ta, tb, slots, mems, pins, cands, base, atoms):
                    changed = True
                while True:
                    both = base + list(conds.values()) + extra + xa.pc + xb.pc
                    checks = [(c, c.holds(xa, xb)) for c in assumed if c in cands] + \
                             [(s, s.value(xa if s.side == "A" else xb) == bv(v, 8 * s.size)) for s, v in pins.items()]
                    live = [(k, z3.simplify(c)) for k, c in checks]
                    live = [(k, c) for k, c in live if not z3.is_true(c)]
                    if not live:
                        break
                    r = self.ex.sat(both + [z3.Not(z3.And(*[c for _, c in live]))])
                    if r is None:  # the solver gave up on the conjunction: one by one, an unknown dropped (sound)
                        self.ex.cut = []
                        bad = [k for k, c in live if self.ex.sat(both + [z3.Not(c)]) is not False]
                        self.ex.cut = []
                    elif not r:
                        break
                    else:
                        m = self.ex.solver.model()
                        bad = [k for k, c in live if z3.is_false(m.eval(c, model_completion=True))]
                    if not bad:
                        raise Fail(f"the relation at 0x{ha:08x} cannot be checked (the solver gave up)")
                    for k in bad:
                        if DEBUG:
                            print(f"  drop {k}", flush=True)
                        if isinstance(k, Slot):
                            if k.kind == "reg":
                                raise Fail(f"the loop at 0x{ha:08x} changes {k.key}")
                            del pins[k]  # a frame word taken for a pointer: a value after all
                            self.add_cands([k], xa, xb, pins, cands, both, with_terms=False,
                                           others=slots["A"] + slots["B"], unpin=True)
                        else:
                            cands.remove(k)
                            conds.pop(id(k), None)  # no longer assumed: the rest is checked without it
                        changed = True
            if DEBUG:
                print(f"  round {rounds} at 0x{ha:08x}: {len(cands)} candidates, {len(pins)} pins, memory "
                      f"{'pinned' if mem_pinned else 'shared'}, changed {changed}", flush=True)
                if not changed:
                    for c in cands:
                        print(f"    {c}")
            if not changed:
                if res.fails:
                    raise Fail(res.fails[0])
                break
        self.loops.append({"A": f"0x{ha:08x}", "B": f"0x{hb:08x}", "rounds": rounds, "invariant": len(cands),
                           "pinned": len(pins), "memory": "untouched" if mem_pinned else "shared",
                           "back_arrivals": len(res.back.pop((ha, hb), ())), "cached": cached is not None})
        self.cache[ckey] = (slots, dict(pins), list(cands), set(lin), dict(mems), set(atoms), mem_pinned)
        mine = ta.pc + tb.pc + list(conds.values())  # what this cut adds to the assumptions of the caller's run
        for v in res.back.values():
            for i, (xa, xb, rem, extra) in enumerate(v):
                v[i] = (xa, xb, rem, mine + extra)
        return res

    def from_cache(self, cached, slots, ta, tb, base):
        """the relation proven at these headers the last time, as the candidates of this arrival: a pin whose
        value differs here, or a frame slot the arrival lacks, gives the cache up; the candidates that do not hold
        at the arrival are dropped (the base case), the arrival's new frame slots added with their own"""
        c_slots, pins, cands, lin, mems, atoms, mem_pinned = cached
        here = {side: {(s.key, s.size) for s in slots[side] if s.kind == "frame"} for side in slots}
        for side in slots:
            if any(s.kind == "frame" and (s.key, s.size) not in here[side] for s in c_slots[side]):
                return None
        st = {"A": ta, "B": tb}
        for s, v in pins.items():
            if conc(s.value(st[s.side])) != v:
                return None
        pins, cands, lin, mems, atoms = dict(pins), list(cands), set(lin), dict(mems), set(atoms)
        # the slots: the cached ones (the candidates refer to them), plus the arrival's new frame slots
        out = {}
        for side in slots:
            known = {(s.key, s.size) for s in c_slots[side] if s.kind == "frame"}
            fresh = [s for s in slots[side] if s.kind == "frame" and (s.key, s.size) not in known]
            out[side] = list(c_slots[side]) + fresh
        if any(out[side] != c_slots[side] for side in out):
            new = [s for side in out for s in out[side] if s.kind == "frame"
                   and (s.key, s.size) not in {(t.key, t.size) for t in c_slots[side]}]
            self.add_cands(new, ta, tb, pins, cands, base, with_terms=True, others=out["A"] + out["B"])
        live = [(c, z3.simplify(c.holds(ta, tb))) for c in cands]
        live = [(c, h) for c, h in live if not z3.is_true(h)]
        keep = set(id(c) for c in cands)
        while live:
            r = self.ex.sat(base + [z3.Not(z3.And(*[h for _, h in live]))])
            if r is None:
                self.ex.cut = []
                return None
            if not r:
                break
            m = self.ex.solver.model()
            bad = [(c, h) for c, h in live if z3.is_false(m.eval(h, model_completion=True))]
            if not bad:
                return None
            for c, _ in bad:
                keep.discard(id(c))
            live = [(c, h) for c, h in live if id(c) in keep]
        cands = [c for c in cands if id(c) in keep]
        return out, pins, cands, lin, mems, atoms, mem_pinned

    def slots_of(self, st):
        side = st.side
        out = [Slot(side, "reg", r, self.w.regs[r][1]) for r in REGS_GEN if r in self.w.regs]
        out += frame_slots(side, set(st.cmem), set(st.cmem))
        return out

    def add_cands(self, new, sa, sb, pins, cands, ctx, with_terms, others=(), unpin=False):
        """the candidates of the new slots from the states (sa, sb): equal to another slot with the same value
        there (of new or others), to the term itself (with_terms: at the arrival, a term over the input), a valid
        pointer (what the states' conditions ctx imply of a word), or pinned (a register or frame word holding a
        frame address or the return address: EBP as a frame pointer, a saved EBP, a local's address)"""
        st = {"A": sa, "B": sb}
        subst = equalities(ctx)  # the symbols ctx equates (an outer loop's relation): the values compared modulo them
        vals, keys = {}, {}
        for s in list(others) + list(new):
            if s in pins or s in vals:
                continue
            vals[s] = z3.simplify(s.value(st[s.side]))
            k = vals[s]
            for _ in range(3):
                k2 = z3.simplify(z3.substitute(k, *subst)) if subst else k
                if k2.eq(k):
                    break
                k = k2
            keys[s] = k
        for s in new:
            v = vals[s]
            c = conc(v)
            if not unpin and c is not None and s.kind in ("reg", "frame") and s.size == 4 and (
                    S.State.in_frame(c) or c == S.RET_ADDR or any(c == r for r, _ in sa.inline_stack + sb.inline_stack)):
                pins[s] = c
                del vals[s]
                continue
            if with_terms:
                cands.append(Cand(s, v))
            if s.size == 4 and c is None and self.ex.sat(ctx + [z3.Not(valid_pointer(v))]) is False:
                cands.append(Cand(s, valid=True))
        self.ex.cut = []
        done = set()
        for s in new:
            if s in pins:
                continue
            for t in vals:
                if t is s or (t, s) in done or t.size != s.size or not keys[t].eq(keys[s]):
                    continue
                if t in new and (t.side, t.name) < (s.side, s.name):
                    continue  # the pair once
                done.add((s, t))
                cands.append(Cand(s, t))

    @staticmethod
    def add_linear(xa, xb, ga, gb, ta, tb, slots, pins, cands, lin):
        """linear candidates from the iteration: a word x stepping by a constant dx while y steps by dy, dy
        dividing dx, gives x == (dx/dy) * y + c with c from the arrival values (a pointer against an index, two
        pointers apart by a constant). Once per (x, y, k); True when any was added"""
        x_, g_, t_ = {"A": xa, "B": xb}, {"A": ga, "B": gb}, {"A": ta, "B": tb}
        steps = []
        for s in slots["A"] + slots["B"]:
            if s.size != 4 or s in pins:
                continue
            d = conc(z3.simplify(s.value(x_[s.side]) - s.value(g_[s.side])))
            if d is not None and d != 0:
                steps.append((s, d - (1 << 32) if d >= 1 << 31 else d))
        added = False
        for x, dx in steps:
            for y, dy in steps:
                if x is y or dx % dy or abs(dx // dy) > 256:
                    continue
                k = dx // dy
                if (x, y, k) in lin:
                    continue
                lin.add((x, y, k))
                c = z3.simplify(x.value(t_[x.side]) - bv(k, 32) * y.value(t_[y.side]))
                cands.append(Cand(x, y, k=k, c=c))
                added = True
        return added

    def add_memory(self, xa, xb, ga, gb, ta, tb, slots, pins, cands, base, mems):
        """memory candidates from the iteration's reads: a word read at a constant offset from a word slot's value
        (base + off, off within a page) is a memory slot; its candidates - equal to its value at the arrival (a
        term over the input: what the loop does not write), to a slot or memory slot holding the same value at the
        arrival (a load one side hoisted, the other repeats). Once per memory slot; True when any was added"""
        x_, g_, t_ = {"A": xa, "B": xb}, {"A": ga, "B": gb}, {"A": ta, "B": tb}
        words = [s for s in slots["A"] + slots["B"] if s.size == 4 and s not in pins]
        gvals = {s: s.value(g_[s.side]) for s in words}
        new = []
        for st in (xa, xb):
            seen = set()
            for _, a in st.reads:
                if a.get_id() in seen:
                    continue
                seen.add(a.get_id())
                for s in words:
                    off = conc(z3.simplify(a - gvals[s]))
                    if off is None or not (-0x1000 < (off if off < 1 << 31 else off - (1 << 32)) < 0x1000):
                        continue
                    off = off if off < 1 << 31 else off - (1 << 32)
                    off &= ~3  # the word holding the byte
                    key = (s, off, 4)
                    if key not in mems:
                        mems[key] = MemSlot(s, off, 4)
                        new.append(mems[key])
        if not new:
            return False
        others = words + [m for m in mems.values() if m not in new]
        self.add_cands(new, ta, tb, pins, cands, base, with_terms=True, others=others)
        return True

    def add_relations(self, xa, xb, ga, gb, ta, tb, slots, mems, pins, cands, base, atoms):
        """order candidates from the iteration's path conditions: every word of them that is a slot (or a memory
        slot) plus a constant, or a constant, is an atom; between any two atoms the orders (signed, unsigned,
        unequal) that hold at the arrival are candidates (an index below its bound, a count above zero: what the
        loop's guard keeps and the other side's guard needs). Once per atom pair; True when any was added"""
        g_ = {"A": ga, "B": gb}
        words = [s for s in slots["A"] + slots["B"] if s.size == 4 and s not in pins] + list(mems.values())
        by_id = {}
        for s in words:
            by_id[z3.simplify(s.value(g_[s.side])).get_id()] = s
        groups = []  # the atoms of each condition: orders tried within a condition's atoms (and with 0)
        seen = set()

        def walk(t, found):
            if t.get_id() in seen:
                return
            seen.add(t.get_id())
            if z3.is_bv(t) and t.size() == 32:
                k = t.get_id()
                if k in by_id:
                    found.add((by_id[k], 0))
                elif z3.is_app(t) and t.decl().kind() in (z3.Z3_OP_BADD, z3.Z3_OP_BSUB) and t.num_args() == 2:
                    x, y = t.arg(0), t.arg(1)
                    for p, q in ((x, y), (y, x)):
                        c = conc(q)
                        if c is not None and p.get_id() in by_id:
                            if t.decl().kind() == z3.Z3_OP_BSUB and p is not x:
                                continue  # c - p: no atom
                            if t.decl().kind() == z3.Z3_OP_BSUB:
                                c = -c
                            c = c - (1 << 32) if c >= 1 << 31 else c
                            if abs(c) < 0x1000:
                                found.add((by_id[p.get_id()], c))
                else:
                    c = conc(t)
                    if c is not None and c < 0x10000:
                        found.add((None, c))
            for ch in t.children():
                walk(ch, found)

        for st in (xa, xb):
            for c in st.pc:
                found = {(None, 0)}
                seen.clear()
                walk(c, found)
                if len(found) > 1:
                    groups.append(sorted(found, key=lambda a: (a[0] is None, repr(a[0]), a[1])))
        tries, pairs = [], set()
        for g in groups:
            for p in g:
                for q in g:
                    if p == q or p[0] is None and q[0] is None or p[0] is not None and p[0] is q[0] \
                            or (p, q) in atoms or (p, q) in pairs:
                        continue
                    pairs.add((p, q))
                    for rel in RELS:
                        tries.append(Rel(p[0], p[1], q[0], q[1], rel))
        atoms.update(pairs)
        if not tries:
            return False
        # those that hold at the arrival (the rest dropped in bulk)
        live = [(r, z3.simplify(r.holds(ta, tb))) for r in tries]
        live = [(r, c) for r, c in live if not z3.is_false(c)]
        while live:
            r_ = self.ex.sat(base + [z3.Not(z3.And(*[c for _, c in live]))])
            if r_ is None:
                live = []
                break
            if not r_:
                break
            m = self.ex.solver.model()
            live = [(r, c) for r, c in live if not z3.is_false(m.eval(c, model_completion=True))]
        self.ex.cut = []
        cands.extend(r for r, _ in live)
        return bool(live)

    def generalise(self, ta, tb, ha, hb, j, slots, pins, cands, mem_pinned):
        """fresh states at the headers: every slot a symbol (the pins their constants), memory a fresh array shared
        by the sides unless untouched by the loop; (ga, gb, the candidates as conditions on them)"""
        out = []
        L = None if mem_pinned else z3.Array(f"Lc{j}", S.BV32, S.BV8)
        for st, h in ((ta, ha), (tb, hb)):
            g = st.fork()
            g.tag = f"c{j}_"
            g.pc, g.pc_ids, g.calls, g.stores, g.reads, g.valid = [], set(), [], [], [], []
            g.visits, g.seen, g.approx = {}, set(), []
            g.steps, g.done, g.at, g.cut, g.opi, g.addr = 0, False, None, None, 1, h
            for s in slots[st.side]:
                if s in pins:
                    s.set(g, bv(pins[s], 8 * s.size))
                else:
                    s.set(g, z3.BitVec(f"{st.side}c{j}_{s.name}", 8 * s.size))
            if L is not None:
                g.mem, g.layers, g.layer_ends, g.havoc = L, [L], [], []
            out.append(g)
        ga, gb = out
        if L is None:  # untouched by the loop, equal between the sides at the arrival: B reads A's arrays
            gb.mem, gb.layers, gb.layer_ends = ga.mem, list(ga.layers), list(ga.layer_ends)
        conds = {id(c): z3.simplify(c.holds(ga, gb)) for c in cands}
        return ga, gb, {k: c for k, c in conds.items() if not z3.is_true(c)}


def prove(world, spec, heads, seconds, max_paths):
    """the function proven from its entry with its loops by induction: {"proven": bool, "why", "loops": [...]}"""
    t0 = time.time()
    ex = X.Explorer(world, bound=0, max_paths=max_paths, seconds=max(seconds, 1))
    ex.heads = {"A": set(heads["A"]), "B": set(heads["B"])}
    ind = Induction(world, spec, ex, ex.heads)
    out = {"proven": False, "why": "", "loops": ind.loops}
    try:
        for side in ("A", "B"):  # the headers of each side's own cycles, met on any input (the bounded pass saw
            try:                 # B's only under the paths of A that left its loops at once)
                ex.explore(side)
            except X.Budget as e:
                if str(e) == "time":
                    raise
        ex.cut = []
        res = Result()
        ind.run(S.State(world, "A"), S.State(world, "B"), [], [], res)
        if res.fails:
            raise Fail(res.fails[0])
        if ind.approx:
            out["why"] = "; ".join(sorted(ind.approx))[:300]
        else:
            out["proven"] = True  # every loop by its relation, or unrolled to its end (then no loop is listed)
    except Fail as e:
        out["why"] = str(e)
    except X.Budget as e:
        out["why"] = f"budget: {e}"
    out["seconds"] = round(time.time() - t0, 2)
    return out
