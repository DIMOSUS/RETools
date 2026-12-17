"""equiv_symex.py: the original function and its replacement run symbolically side by side, for an input on which
they differ - or, when every path of both is explored exactly, the proof that there is none. No game snapshots.

A is the original x86 of the program (its file), B the replacement as the solution's exe has it (the entry's JMP
[rt_r_<addr>] into the solution's section: the hook, the impl, the _call adapters). Both are lifted by Ghidra's SLEIGH
(pypcode, the database's own x86 specification) and run on ONE symbolic input (symex_state: the registers at the
entry, the memory array M0, the arguments above the entry ESP). The paths of A are enumerated with Z3; under each
path's condition the paths of B are enumerated; for each pair Z3 is asked for an input on which they differ: the
result (the prototype's storage and width), the kept registers and ESP, memory written outside the frames, the calls
out in order - the same target, the same arguments (the callee's prototype: stack words, register arguments), the
same memory at the call. A callee is uninterpreted: its result is one symbol per ordinal shared by both sides, and
after it memory outside the frame is a fresh array (it may have written anything), ECX EDX the flags and the SSE
registers fresh, EBX ESI EDI EBP (and keepregs) kept, the frame above its arguments kept unless a pointer to it
escaped. A model of the solver is a candidate: it is laid out as a snapshot (registers, every byte the paths read,
the callees' results) and run concretely in the equivalence sandbox (rt_equiv: Unicorn, A on the original image, B
with this function's code from the exe, each callee answered at its entry as the model says); the counterexample is
reported only when that run differs too.

Verdicts: counterexample (confirmed; the state) | proven (every path of both explored, nothing cut or approximated,
no difference) | bounded (no difference found; a loop cut at --bound visits of an instruction, a budget reached, an
approximation made: why) | unconfirmed (the solver's difference did not show concretely: a modelling gap, listed) |
out of scope (why). Assumptions: docs/verification.md, "Symbolic equivalence"."""
import json
import struct
import sys
import time
from pathlib import Path

import z3

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rt_equiv as E  # noqa: E402
import symex_state as S  # noqa: E402
import symex_world as W  # noqa: E402
from symex_world import OutOfScope  # noqa: E402

PAGE = 0x1000
REG_NAMES = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")
# the version of what equiv_symex can find: an earlier verdict on the same code against the same original stands
# while it is the one now (proven_static.py: rt_proven.symex_reusable), whatever else changed in its files - raised
# when it finds a new class of counterexamples (a difference it used to miss) or a verdict of it was wrong
SYMEX_RULES = 1


class Budget(Exception):
    pass


_NUMS = {}


def numerals(e, depth=4):
    """the constants a term holds near its top (a table's base is `table + 4*index`, a byte table's `table +
    zext(x)`; deeper is an address computed from memory, no table); a set, memoised per node of the DAG (the term
    kept with its entry, since Z3 gives a freed term's id to a new one)"""
    k = (e.get_id(), depth)
    hit = _NUMS.get(k)
    if hit is not None and hit[0].eq(e):
        return hit[1]
    if z3.is_bv_value(e):
        r = frozenset((e.as_long(),))
    elif depth == 0:
        r = frozenset()
    else:
        r = frozenset().union(*[numerals(c, depth - 1) for c in e.children()])
    _NUMS[k] = (e, r)
    return r


class Explorer:
    def __init__(self, world, bound=2, max_paths=400, max_steps=20000, seconds=120, solver_ms=20000):
        self.w = world
        self.bound, self.max_paths, self.max_steps = bound, max_paths, max_steps
        self.deadline = time.time() + seconds
        self.solver_ms = solver_ms
        self.solver = None  # the solver of the last query (its model)
        self.cut = []  # why paths were cut (the verdict is then at most bounded)
        self.a_shapes = {}  # ordinal -> set of contract shapes A's calls had there (B's indirect calls use them)
        self.a_contracts = {}
        self.heads = {"A": set(), "B": set()}  # the targets of the cycles' back edges met on each side (loop headers)

    def sat(self, conds):
        if time.time() > self.deadline:
            raise Budget("time")
        # a solver per query: one kept over the thousands of queries of a check answered, with assumptions, in
        # 20 s what a fresh one answers in 5 ms (a query of symex_loops with 200 conditions)
        self.solver = z3.Solver()
        self.solver.set("timeout", self.solver_ms)
        self.solver.add(*conds)
        r = self.solver.check()
        if r == z3.unknown:
            self.cut.append("solver unknown")
            return None
        return r == z3.sat

    # ------------------------------------------------------------ one side's paths
    def explore(self, side, assume=(), start=None, stops=None):
        """every path of the side from the entry to its return: finished states. A cut path (a loop past the
        bound, the step budget) is dropped and noted. From `start` (a state at a loop header, symex_loops) the paths
        end at the return or at an address of `stops` or one run earlier on the path (st.at: a loop header)"""
        self.assume_ = tuple(assume)
        first = start if start is not None else S.State(self.w, side)
        first.resolver = self.resolve_ro
        first.stops = stops
        todo = [first]
        out = []
        while todo:
            if len(out) + len(todo) > self.max_paths:
                raise Budget(f"more than {self.max_paths} paths on side {side}")
            st = todo.pop()
            try:
                forks = self.run_path(st, assume)
            except Budget as e:
                if str(e) == "time":
                    raise
                self.cut.append(str(e))
                continue
            if forks is None:
                out.append(st)
            else:
                for f in forks:
                    if f.cut:
                        self.cut.append(f.cut)
                    else:
                        todo.append(f)
        return out

    def run_path(self, st, assume):
        """runs st until it returns (None), is cut (Budget), or forks at a branch (the two states)"""
        while True:
            if st.done:
                return None
            if st.cut:
                raise Budget(st.cut)
            a = st.addr
            if st.stops is not None and st.steps and (a in st.stops or a in st.seen):
                st.done, st.at = True, a  # a loop header (known, or this path's own cycle): the segment ends
                return None
            st.seen.add(a)
            st.steps += 1
            if st.steps > self.max_steps:
                raise Budget(f"{self.max_steps} instructions on one path")
            if st.steps % 50 == 0 and time.time() > self.deadline:  # the terms' building takes time too
                raise Budget("time")
            ops, length = self.w.lift(st.side, a)
            i = st.opi  # past 1 when the path forked inside this instruction (rep with a symbolic count)
            st.opi = 1
            if i == 1:
                st.uniq.clear()
                st.uwhole.clear()
            nxt = a + length
            jump = None
            while i < len(ops):
                r = st.exec_op(ops[i])
                if r is None:
                    i += 1
                    continue
                kind = r[0]
                if kind == "rel":
                    i += r[1]
                    continue
                if kind == "abs":
                    jump = r[1]
                    break
                if kind == "cbranch":
                    _, cond, tgt = r
                    cond = z3.simplify(cond)
                    if z3.is_true(cond):
                        taken = True
                    elif z3.is_false(cond):
                        taken = False
                    else:
                        can_t = self.sat(list(assume) + st.pc + [cond])
                        can_f = self.sat(list(assume) + st.pc + [z3.Not(cond)])
                        if can_t is None or can_f is None:
                            can_t = can_f = True
                        if can_t and can_f:
                            other = st.fork()
                            other.assume(z3.Not(cond))
                            st.assume(cond)
                            self._branch(st, tgt, nxt, i)
                            self._branch(other, ("rel", 1), nxt, i)  # the fall-through op; may be the next insn
                            return [st, other]
                        taken = bool(can_t)
                        st.assume(cond if taken else z3.Not(cond))
                    if taken:
                        if tgt[0] == "rel":
                            i += tgt[1]
                            continue
                        jump = tgt[1]
                        break
                    i += 1
                    continue
                if kind == "call":
                    self.do_call(st, r[1], a, nxt)  # sets st.addr: after the call, or B's helper to run
                    jump = -1
                    break
                if kind == "ret":
                    t = S.conc(r[1])
                    if t is None:
                        raise OutOfScope(f"a return to a symbolic address at 0x{a:08x} ({st.side})")
                    if t == S.RET_ADDR:
                        st.done = True
                        return None
                    if st.inline_stack and st.inline_stack[-1][0] == t:
                        st.inline_stack.pop()
                    self.go(st, t)  # from one of B's helpers or an inlined callee: not a loop's edge
                    jump = -1
                    break
                if kind == "jmp":
                    t = S.conc(r[1])
                    if t is None:  # a switch: every target the input can reach is a path
                        targets = self.values(st, r[1], 64, f"the indirect jump at 0x{a:08x}")
                        forks = []
                        for t in targets:
                            s = st.fork() if len(targets) > 1 else st
                            s.assume(r[1] == S.bv(t, 32))
                            self.jump(s, a, t)
                            forks.append(s)
                        return forks
                    jump = t
                    break
                raise OutOfScope(f"control {kind}")
            if jump is None:
                st.addr = nxt
            elif jump >= 0:
                self.jump(st, a, jump)

    def jump(self, st, a, target):
        if target in st.seen:  # a cycle's back edge (a jump back to a block not yet run is the layout, no loop):
            self.heads[st.side].add(target)  # each one at most `bound` times on a path
            if st.stops is None:
                key = (a, target)
                st.visits[key] = st.visits.get(key, 0) + 1
                if st.visits[key] > self.bound:
                    st.cut = f"loop 0x{a:08x} -> 0x{target:08x} past {self.bound} back edges"
                    return
        self.go(st, target)

    def _branch(self, st, tgt, nxt, i):
        """where a forked state continues: an absolute target, or the op after the branch (the next instruction
        when the branch is the last op; else the rest of this instruction - not supported: a mid-instruction fork)"""
        if tgt[0] == "abs":
            self.jump(st, st.addr, tgt[1])
        else:
            ops, _ = self.w.lift(st.side, st.addr)
            if i + tgt[1] >= len(ops):
                st.addr = nxt
            else:  # the rest of this instruction (a rep's next round, or past it): from that op
                st.opi = i + tgt[1]
                if tgt[1] <= 0:
                    key = (st.addr, st.opi)
                    st.visits[key] = st.visits.get(key, 0) + 1
                    if st.visits[key] > self.bound:
                        st.cut = f"rep at 0x{st.addr:08x} past {self.bound} rounds"

    def values(self, st, term, limit, what):
        """the values a term can take on the path (the solver, one model at a time), up to limit; more is out of
        scope. For a switch's target, a table's bytes"""
        out = []
        excl = []
        while len(out) <= limit:
            r = self.sat(list(self.assume_) + st.pc + excl)
            if r is None:
                raise OutOfScope(f"{what}: the solver gave up")
            if not r:
                return out
            v = self.solver.model().eval(term, model_completion=True).as_long()
            out.append(v)
            excl.append(term != S.bv(v, term.size()))
        raise OutOfScope(f"{what}: more than {limit} values")

    def resolve_ro(self, st, a, n):
        """a load at a symbolic address that can only fall into a read-only section of the file (a switch's
        table, a byte table): an if-then-else over the file's bytes at every address the path allows. None when
        the address may lie elsewhere (it is memory then)"""
        ro = self.w.ro + ([self.w.b_range] if st.side == "B" and self.w.b_range else [])  # B's own tables too
        if not any(lo <= c < hi for c in numerals(a) for lo, hi in ro):
            return None
        inside = z3.Or(*[z3.And(z3.UGE(a, S.bv(lo, 32)), z3.ULE(a + n, S.bv(hi, 32))) for lo, hi in ro])
        r = self.sat(list(self.assume_) + st.pc + [z3.Not(inside)])
        if r is None or r:
            return None
        vals = self.values(st, a, 64, f"a table read at 0x{st.addr:08x}")
        out = S.bv(0, 8 * n)
        for v in vals:
            out = z3.If(a == S.bv(v, 32), S.bv(int.from_bytes(bytes(self.w.const_byte(st.side, v + i)
                                                                   for i in range(n)), "little"), 8 * n), out)
        return out

    def go(self, st, target):
        """a jump to target: inside the side's code it is the next instruction; to another function it is a tail
        call (the callee returns to our caller)"""
        w = self.w
        own = w.in_body(target) or st.side == "B" and (w.own_b(target) or target in w.patch)
        if own or target in w.inline or st.inline_stack and w.orig.contains(target) and w.contract(target) is None:
            st.addr = target  # the side's code; an inlined callee's entry or, inside one, its own blocks
            if target in w.inline and not own:
                esp = S.conc(st.reg("ESP"))
                st.inline_stack.append((S.conc(st.load(S.bv(esp, 32), 4)), esp))
            return
        c = self.contract_of(st, target)
        if c is None:
            raise OutOfScope(f"a jump to 0x{target:08x} without a prototype ({st.side})")
        esp = S.conc(st.reg("ESP"))
        ret = st.load(S.bv(esp, 32), 4)
        st.call_out(S.bv(target, 32), c, esp)
        r = S.conc(ret)
        if r is None:
            raise OutOfScope("a tail call with a symbolic return address")
        if r == S.RET_ADDR:
            st.done = True
        else:
            st.addr = r

    def contract_of(self, st, target):
        return self.w.contract(target)

    def do_call(self, st, target, site, nxt):
        """a CALL: the return address is pushed already; the callee is a contract (a function of the journal, an
        import's stub, the site's override for an indirect call) or, in B, its own helper to be run as code"""
        w = self.w
        esp = S.conc(st.reg("ESP"))
        if esp is None:
            raise OutOfScope("a symbolic ESP")
        t = S.conc(target)
        k = len(st.calls) + 1
        if t is not None:
            if st.side == "B" and w.own_b(t):
                st.inline_stack.append((nxt, esp))  # B's own code: run it; its return slot is a frame top
                st.addr = t
                return
            if t in w.inline:
                st.inline_stack.append((nxt, esp))  # the callee's code, the original's, run here on both sides
                st.addr = t
                return
            c = w.contract(t)
            if c is None:
                raise OutOfScope(f"call to 0x{t:08x} without a prototype ({st.side})")
        else:
            c = w.site_contract(site) if st.side == "A" else None
            if c is None and st.side == "B":
                shapes = self.a_shapes.get(k, set())
                if len(shapes) == 1:
                    c = self.a_contracts[k]
            if c is None:
                raise OutOfScope(f"an indirect call at 0x{site:08x} without a prototype ({st.side})")
        st.call_out(target, c, esp)
        if st.side == "A":
            self.a_shapes.setdefault(k, set()).add(c.shape())
            self.a_contracts[k] = c
        st.addr = nxt

    # ------------------------------------------------------------ the difference between two paths
    def difference(self, pa, pb, spec, final=True, faults=True):
        """Z3 conditions under which the two finished paths differ (any one), and a reason for each. Not final
        (symex_loops: the paths stopped at a loop header): the calls out only, what is left is the invariant's to
        relate; faults False: B's accesses outside the domain are left to the caller (carried as obligations)"""
        conds = []
        if len(pa.calls) != len(pb.calls):
            return [(z3.BoolVal(True), f"{len(pa.calls)} calls out, the new code {len(pb.calls)}")]
        for ca, cb in zip(pa.calls, pb.calls):
            ta, tb = S.conc(ca.target), S.conc(cb.target)
            if ta is not None and tb is not None:
                if ta != tb:
                    return [(z3.BoolVal(True), f"call {ca.k}: 0x{ta:08x}, the new code 0x{tb:08x}")]
            else:
                conds.append((ca.target != cb.target, f"call {ca.k}: another target"))
            if ca.contract.shape() != cb.contract.shape():
                return [(z3.BoolVal(True), f"call {ca.k}: another contract ({ca.contract.name}, "
                                           f"the new code {cb.contract.name})")]
            for i, (x, y) in enumerate(zip(ca.args, cb.args)):
                if i in ca.frame_args and i in cb.frame_args:
                    continue
                lit = self.w.literal_arg(tb, cb.contract, i, y, cb.args)  # literal_pair: the original's copy
                y = y if lit is None else lit
                w = ca.contract.widths.get(i)
                if w is not None and w == cb.contract.widths.get(i):  # a char's word: its low byte the callee takes
                    x, y = z3.Extract(8 * w - 1, 0, x), z3.Extract(8 * w - 1, 0, y)
                conds.append((x != y, f"call {ca.k} ({ca.contract.name}): argument {i + 1}"))
            conds += self.mem_diff(pa, pb, ca.layer, pa.layer_ends[ca.layer], pb.layer_ends[cb.layer],
                                   f"memory given to call {ca.k}")
        if not final:
            if faults:
                conds += [(z3.Not(v), f"the new code {why}") for v, why in pb.valid]
            return [(z3.simplify(c), why) for c, why in conds if not z3.is_false(z3.simplify(c))]
        if spec.result == "st0":
            conds.append((pa.reg("ST0") != pb.reg("ST0"), "ST0"))
        elif spec.result:
            for r in (("edx", "eax") if spec.result == "edx:eax" else (spec.result,)):
                va, vb = pa.reg(r.upper()), pb.reg(r.upper())
                if spec.width == "high":
                    va, vb = z3.Extract(15, 8, va), z3.Extract(15, 8, vb)
                elif spec.width in (1, 2) and r == spec.result:
                    va, vb = z3.Extract(8 * spec.width - 1, 0, va), z3.Extract(8 * spec.width - 1, 0, vb)
                conds.append((va != vb, f"the result in {r}"))
        for r in spec.keep + ("esp",):
            if r != spec.result:
                conds.append((pa.reg(r.upper()) != pb.reg(r.upper()), f"{r} kept"))
        conds += self.contract_diff(pa, pb, spec)
        conds += self.mem_diff(pa, pb, pa.layer, pa.mem, pb.mem, "memory left")
        if faults:
            conds += [(z3.Not(v), f"the new code {why}") for v, why in pb.valid]
        return [(z3.simplify(c), why) for c, why in conds if not z3.is_false(z3.simplify(c))]

    @staticmethod
    def contract_diff(pa, pb, spec):
        """what the program's callers may read beyond the prototype (spec.contract: equiv_contract.Contract): the
        bytes of EAX ECX EDX the result and the kept registers are not, the flags"""
        c = getattr(spec, "contract", None)
        if c is None:
            return []
        out = []
        res = {"edx:eax": {"eax": set(range(4)), "edx": set(range(4))}}.get(spec.result) or \
            ({spec.result: {1} if spec.width == "high" else set(range(spec.width if spec.width in (1, 2) else 4))}
             if spec.result and spec.result != "st0" else {})
        for r, b in c.read.items():
            rl = r.lower()
            if rl in spec.keep:
                continue
            b = sorted(set(b) - res.get(rl, set()))
            if b:
                va, vb = pa.reg(r), pb.reg(r)
                lo, hi = b[0], b[-1]
                out.append((z3.Extract(8 * hi + 7, 8 * lo, va) != z3.Extract(8 * hi + 7, 8 * lo, vb),
                            f"{r} bytes {lo}-{hi}, which a caller may read"))
        for f in sorted(c.flags):
            out.append((pa.reg(f) != pb.reg(f), f"{f}, which a caller may test"))
        return out

    @staticmethod
    def mem_diff(pa, pb, layer, ma, mb, why):
        out, seen = [], set()
        for st in (pa, pb):
            for a, l in st.stores:
                if l != layer:
                    continue
                k = a.get_id()
                if k in seen:
                    continue
                seen.add(k)
                out.append((z3.Select(ma, a) != z3.Select(mb, a), why))
        return out


# ---------------------------------------------------------------- a model as a concrete run
def model_bytes(model, state_pairs):
    """({layer: {address: byte}}, {side: {layer: {address: byte}}}) of every byte the paths read from a layer's
    array, as the model has them: the memory both sides share, and the bytes a callee left in one side's own frame
    (its havoc there: the other side's frame lies elsewhere and must not get them)"""
    out, own = {}, {}
    for st in state_pairs:
        for k, a in st.reads:
            ac = model.eval(a, model_completion=True).as_long()
            v = model.eval(z3.Select(st.layers[k], S.bv(ac, 32)), model_completion=True).as_long()
            if k and S.State.in_frame(ac):
                own.setdefault(st.side, {}).setdefault(k, {})[ac] = v
            else:
                out.setdefault(k, {})[ac] = v
    return out, own


def model_regs(model, world):
    regs = {}
    for r in REG_NAMES:
        o, n = world.regs[r.upper()]
        v = 0
        for i in range(n):
            v |= model.eval(z3.BitVec(f"r{o + i}", 8), model_completion=True).as_long() << (8 * i)
        regs[r] = v
    regs["esp"], regs["eip"], regs["eflags"] = S.ESP0, world.entry, 0x202
    return regs


def replay(world, spec, model, pa, pb, blocks):
    """the model laid out as a snapshot and run as A and B in the sandbox; (Verdict, the state as reported)"""
    mem, own = model_bytes(model, (pa, pb))
    regs = model_regs(model, world)
    pages = {}

    def poke(a, b):
        p = a & ~(PAGE - 1)
        if p not in pages:
            own = world.orig.page(p) if world.orig.contains(p) else None
            pages[p] = bytearray(own) if own else bytearray(PAGE)
        pages[p][a - p] = b

    for k, layer in mem.items():  # a page read in any layer is in the snapshot: a callee's bytes are put there
        for a, b in layer.items():
            if S.NULL_PAGE <= a < S.TOP_USER:  # the null page and the top stay unmapped: a read there is the fault it is
                poke(a, b if k == 0 else pages.get(a & ~(PAGE - 1), bytearray(PAGE))[a & (PAGE - 1)])
    for i, b in enumerate(S.RET_ADDR.to_bytes(4, "little")):
        poke(S.ESP0 + i, b)
    poke(S.RET_ADDR, 0xC3)
    teb = E.Frame.TEB
    for i, b in enumerate(struct.pack("<7I", 0xFFFFFFFF, S.ESP0 + 0x1000, S.ESP0 - 0x10000, 0, 0, 0, teb)):
        poke(teb + i, b)
    for i, b in enumerate(struct.pack("<II", 0x1234, 0x5678)):
        poke(teb + 0x20 + i, b)
    for p in range(S.ESP0 & ~(PAGE - 1), (S.ESP0 & ~(PAGE - 1)) + 2 * PAGE, PAGE):
        pages.setdefault(p, bytearray(PAGE))
    snap = E.Snapshot(regs, teb, E.DEFAULT_FXSAVE, {a: bytes(p) for a, p in pages.items()})

    # the callees: at each target's entry the k-th call is answered as the model says
    calls = {}
    for st in (pa, pb):
        for c in st.calls:
            t = S.conc(c.target)
            if t is None:
                t = model.eval(c.target, model_completion=True).as_long()
            calls.setdefault(t, c.contract)
    results = {}
    for k in range(1, max(len(pa.calls), len(pb.calls)) + 1):
        results[k] = tuple(model.eval(z3.BitVec(f"{r}{k}", 32), model_completion=True).as_long()
                           for r in ("res", "edx", "ecx"))
    if any(c.float_ret for c in calls.values()):
        return None, "a callee returning a float cannot be answered in the replay yet"
    if any(t in world.stub_name for t in calls):
        return None, "an import as a callee cannot be answered in the replay yet"

    def setup_for(side):
        return lambda uc, run, live: setup(uc, run, live, own.get(side, {}))

    def setup(uc, run, live, own_frame):  # own_frame: see at_callee
        from unicorn import UC_HOOK_CODE
        from unicorn.x86_const import UC_X86_REG_ESP, UC_X86_REG_EAX, UC_X86_REG_EDX, UC_X86_REG_EIP, UC_X86_REG_ECX
        count = [0]

        def at_callee(uc_, addr, size, _):
            if not live[0]:
                return
            c = calls[addr]
            count[0] += 1
            k = count[0]
            esp = uc.reg_read(UC_X86_REG_ESP)
            ret = struct.unpack("<I", uc.mem_read(esp, 4))[0]
            words = tuple(struct.unpack("<I", uc.mem_read(esp + 4 + 4 * i, 4))[0] for i in range(c.stack_bytes // 4))
            words += tuple(uc.reg_read(E.UC_REG[r]) for r in c.regs)  # its register arguments, compared too
            eax, edx, ecx = results.get(k, (0, 0, 0))
            # what the model has the callee leaving in the side's own frame (through an escaped pointer) is not put
            # there: the model's havoc of the frame is an assumption, which a real callee rarely acts on; a
            # difference that needs it stays unconfirmed, and says so
            for a, b in mem.get(k, {}).items():
                if S.NULL_PAGE <= a < S.TOP_USER:
                    run.fetch(a & ~(PAGE - 1))
                    uc.mem_write(a, bytes([b]))
            for r, reg, v in (("eax", UC_X86_REG_EAX, eax), ("edx", UC_X86_REG_EDX, edx), ("ecx", UC_X86_REG_ECX, ecx)):
                if r not in c.keep:  # the contract: the callee's to clobber (EAX its result), unless it keeps them
                    uc.reg_write(reg, v)
            uc.reg_write(UC_X86_REG_ESP, esp + 4 + c.purge)
            uc.reg_write(UC_X86_REG_EIP, ret)
            run.calls.append((addr, c.name, words, eax))

        for t in calls:
            uc.hook_add(UC_HOOK_CODE, at_callee, begin=t, end=t)

    ra = E.Emulator(world.orig, [E.ImageSource(world.orig)], None).run(snap, watch=blocks, setup=setup_for("A"))
    if world.new is not None:
        src = E.ReplacedSource(world.orig, world.new, world.entry, world.end)
        rb = E.Emulator(world.new, [src], None).run(snap, setup=setup_for("B"))
    else:
        src = E.OverlaySource(world.orig, world.code)
        rb = E.Emulator(world.orig, [src], None, inside=[world.own] if world.own else ()).run(snap,
                                                                                               setup=setup_for("B"))
    v = E.compare(ra, rb, spec, S.ESP0)
    state = {"regs": {r: hex(regs[r]) for r in REG_NAMES if r != "esp"},
             "memory": {hex(a): b for a, b in sorted(mem.get(0, {}).items())},
             "callee_frame_writes": sum(len(v) for s in own.values() for v in s.values()),
             "callee_results": {k: hex(v_[0]) for k, v_ in results.items()},
             "A": ra.summary(), "B": rb.summary()}
    return v, state


# ---------------------------------------------------------------- the check
def callee_protos(bridge, entry):
    """{address: (prototype, stack purge)} of the function's direct callees from the database: Ghidra's signature
    with its convention (for the ones the journal has no prototype of - the library's _malloc, _free, _rand) and
    the stack purge of the function's own RET (rt abi), which the prototype's convention need not tell (a
    __usercall that purges)"""
    out = {}
    for c in bridge.call("summary", at=hex(entry)).get("callees", ()):
        try:
            a = int(c.rsplit("@", 1)[1], 16)
            s = bridge.call("abi", at=hex(a))
        except Exception:  # a callee that is no function (a data reference the database lists)
            continue
        sig = s.get("signature") or ""
        if sig and "(" in sig:
            conv = s.get("convention") or ""
            if "__" not in sig and conv.startswith("__"):
                sig = sig.replace(" ", f" {conv} ", 1)
        out[a] = (sig if sig and "(" in sig else None, s.get("stack_purge"))
    return out


def check(entry, blocks, orig_path, new_path, project_dir, bound=0, seconds=120, max_paths=2000, name="",
          code=None, own=None, extra_protos=None, contract=None, induct=True, footprint=None):
    """the verdict on one function: a dict with symex (the verdict), why, bound (the one used), paths_a, pairs,
    cut, approx, state (a counterexample's), seconds. B: the solution's exe new_path, or linked code {address:
    bytes} with `own` its range outside the image. A bound whose paths exceed max_paths is lowered (to 0: one pass
    through each loop body) before giving up. contract (equiv_contract.Contract): what the program's callers may read
    beyond the prototype, compared too"""
    t0 = time.time()
    out = {"addr": f"0x{entry:08x}", "name": name, "bound": bound}
    _NUMS.clear()
    try:
        world = W.World(orig_path, new_path, project_dir, entry, blocks, code=code, own=own,
                        extra_protos=extra_protos)
        world.footprint = footprint  # (callee, its parameter's place) -> the bytes it reaches through it, None not known
        spec = world.spec()
        spec.contract = contract
        first = None  # the confirmed counterexample of the first pass, when the calls out differ in structure

        def one_pass(bound):
            while True:
                ex = Explorer(world, bound=bound, seconds=seconds - (time.time() - t0), max_paths=max_paths)
                try:
                    pa_all = ex.explore("A")
                    break
                except Budget as e:
                    if str(e) == "time" or bound == 0:
                        raise
                    bound -= 1
                    out["bound"] = bound
                    out["lowered"] = str(e)
            return (ex, pa_all) + pair_up(world, spec, ex, pa_all, blocks)

        ex, pa_all, pairs, candidates, unconfirmed, approx = one_pass(bound)
        if candidates and candidates[0].get("inline"):
            # the two sides' calls out differ in structure (one side calls a helper the other has inline: __alldiv,
            # a game function LTCG inlined into the replacement): once, those callees are run as code on both
            # sides and the check made again. Settled (proven, another counterexample) it stands; otherwise the
            # first pass's counterexample is reported with what the second pass came to
            first = candidates[0]
            world.inline |= first["inline"]
            out["inlined"] = [f"0x{t:08x}" for t in sorted(first["inline"])]
            try:
                ex, pa_all, pairs, candidates, unconfirmed, approx = one_pass(out["bound"])
                second = None if candidates else "proven" if not (ex.cut or approx or unconfirmed) else "bounded"
            except (Budget, OutOfScope) as e:
                second = f"{type(e).__name__}: {e}"
                candidates = []
            if second and second != "proven":
                candidates = [first | {"why": first["why"] + f" (the calls' structure; with the callees "
                                                             f"inlined: {second})"}]
            elif second == "proven":
                out["structure_only"] = first["why"]
        out.update(paths_a=len(pa_all), pairs=pairs, cut=sorted(set(ex.cut)), approx=sorted(approx))
        if candidates:
            out.update(symex="counterexample", why=candidates[0]["why"], concrete=candidates[0]["concrete"],
                       state=candidates[0]["state"])
        elif unconfirmed:
            out.update(symex="unconfirmed", why=unconfirmed[0]["why"], unconfirmed=unconfirmed[:3],
                       unconfirmed_brief=[brief(u) for u in unconfirmed])
        elif ex.cut or approx:
            out.update(symex="bounded", why="; ".join(sorted(set(ex.cut)) + sorted(approx))[:400])
            if induct and not approx and all(c.startswith("loop ") for c in ex.cut):
                # the loops cut: proven without a bound when an inductive relation between the two sides at
                # every pair of loop headers carries the equality to the return (symex_loops)
                import symex_loops
                ind = symex_loops.prove(world, spec, ex.heads, seconds - (time.time() - t0), max_paths)
                out["induction"] = ind
                if ind["proven"]:
                    out.update(symex="proven", why="by induction over the loops", cut=[])
                else:
                    out["why"] = (out["why"] + "; induction: " + ind["why"])[:600]
        else:
            out.update(symex="proven", why="")
    except Budget as e:
        out.update(symex="bounded", why=f"budget: {e}")
    except OutOfScope as e:
        out.update(symex="out of scope", why=str(e))
    except (MemoryError, z3.Z3Exception) as e:  # the terms outgrew the machine: a budget, not a verdict
        out.update(symex="bounded", why=f"budget: memory ({type(e).__name__}: {str(e)[:60]})")
    except Exception as e:  # a fault of the tool's own: never a verdict on the function
        import traceback
        out.update(symex="error", why=f"{type(e).__name__}: {e}", traceback=traceback.format_exc()[-1500:])
    out["seconds"] = round(time.time() - t0, 2)
    return out


def pair_up(world, spec, ex, pa_all, blocks):
    """every path of B under each path of A, the difference asked of the solver, a model run concretely:
    (pairs, candidates, unconfirmed, approx). The first confirmed candidate ends it"""
    pairs = 0
    candidates, unconfirmed, approx = [], [], set()
    for pa in pa_all:
        approx.update(pa.approx)
        for pb in ex.explore("B", assume=pa.pc):
            approx.update(pb.approx)
            pairs += 1
            conds = ex.difference(pa, pb, spec)
            if not conds:
                continue
            # a difference the replay can confirm is asked for first: a read of the null page (unmapped there; a
            # read of the top or of the stack lands on mapped pages and stays unconfirmed), then any
            r = None
            for group in ([c for c, w in conds if "null page" in w], [c for c, _ in conds]):
                if group:
                    r = ex.sat(pa.pc + pb.pc + [z3.Or(*group)])
                    if r:
                        break
            if not r:  # unsat, or unknown (noted as cut)
                continue
            m = ex.solver.model()
            why = next(w for c, w in conds if z3.is_true(m.eval(c, model_completion=True)))
            # a difference that needs a callee to have changed memory or ECX/EDX (the contract lets it; most do
            # not): said so, for whoever weighs it
            same = [z3.Select(st.layers[k], a) == z3.Select(st.layer_ends[k - 1], a)
                    for st in (pa, pb) for k, a in st.reads if k > 0]
            same += [z3.BitVec(f"{st.tag}{r}{c.k}", 32) == v for st in (pa, pb) for c in st.calls
                     for r, v in zip(("ecx", "edx"), c.before) if r not in c.contract.keep]
            through_callee = bool(same) and ex.sat(pa.pc + pb.pc + [z3.Or(*[c for c, _ in conds])] + same) is False
            if through_callee:
                why += " (only through memory or ECX/EDX a callee may have changed)"
            v, state = replay(world, spec, m, pa, pb, blocks)
            if isinstance(state, dict):
                state["through_callee"] = through_callee
            if v is None:
                unconfirmed.append({"why": why, "replay": state})
            elif v.verdict == "inconclusive" and state["A"]["reason"] == "return" and state["B"]["missing"]:
                # the sandbox calls a read of a page it does not hold inconclusive; here every page the paths read
                # is in the snapshot but the null page and the top (outside the input's domain): a read of one
                # where the original returned is a fault of the new code
                candidates.append({"why": why, "concrete": f"the new code reads {state['B']['missing'][-1]}, outside "
                                                           f"the input's domain, where the original returns",
                                   "state": state, "inline": set()})
                return pairs, candidates, unconfirmed, approx
            elif v.verdict == "differs":
                candidates.append({"why": why, "concrete": v.why, "state": state,
                                   "inline": inline_targets(world, pa, pb)})
                return pairs, candidates, unconfirmed, approx
            else:
                if state.get("callee_frame_writes"):
                    why += " (the model has a callee writing the frame through an escaped pointer: not replayed)"
                unconfirmed.append({"why": why, "replay": v.verdict + " " + v.why, "state": state})
    return pairs, candidates, unconfirmed, approx


def inline_targets(world, pa, pb):
    """callees of the original's image one side calls more often than the other on the pair: to be run as code"""
    counts = {}
    for sign, st in ((1, pa), (-1, pb)):
        for c in st.calls:
            t = S.conc(c.target)
            if t is not None:
                counts[t] = counts.get(t, 0) + sign
    return {t for t, n in counts.items() if n and world.orig.contains(t) and t != world.entry
            and t not in world.stub_name}


def brief(u):
    """an unconfirmed candidate as a record keeps it: why, through_callee (the solver's difference needs a callee to
    have changed memory or ECX/EDX, or the model has a callee writing the frame through an escaped pointer - its replay
    is not the model's), replay ("equivalent", "inconclusive", ...: the sandbox's verdict on the model's input; "not
    replayed")"""
    state = u.get("state") if isinstance(u.get("state"), dict) else u.get("replay") if isinstance(u.get("replay"),
                                                                                                  dict) else {}
    replay = u["replay"].split(" ", 1)[0] if isinstance(u.get("replay"), str) else "not replayed"
    return {"why": u.get("why"), "through_callee": bool(state.get("through_callee") or state.get("callee_frame_writes")),
            "replay": replay}


def check_linked(code, own, entry, blocks, orig_path, project_dir, bound=0, seconds=120, name="", bridge=None,
                 contract=None, footprint=None):
    """the verdict on a source compiled and linked as B (equiv_source.code_of): for verify_equiv.py - with the
    rules it was made by (symex_rules: SYMEX_RULES) and the seconds it had"""
    r = check(entry, blocks, orig_path, None, project_dir, bound=bound, seconds=seconds, name=name, code=code,
              own=own, extra_protos=callee_protos(bridge, entry) if bridge else None, contract=contract,
              footprint=footprint)
    return r | {"symex_rules": SYMEX_RULES, "seconds_given": seconds}


def _job(j):
    return check(j["entry"], j["blocks"], j["orig"], j["new"], j["project"], bound=j["bound"], seconds=j["seconds"],
                 max_paths=j["max_paths"], name=j["name"], extra_protos=j.get("protos"))


def main(argv=None):
    import argparse
    import rt
    ap = argparse.ArgumentParser(description="symbolic equivalence of the original and the replacement")
    ap.add_argument("addr", nargs="*")
    ap.add_argument("-p", "--project", default=None, help="the project (default: rt use / RT_PROJECT)")
    ap.add_argument("--exe", help="the solution's exe (default: the project's <binary>_vs.exe)")
    ap.add_argument("--bound", type=int, default=0, help="back edges per loop edge on a path (0: one pass through the body, the default; 1: two)")
    ap.add_argument("--seconds", type=float, default=120, help="per function")
    ap.add_argument("--max-paths", type=int, default=2000)
    ap.add_argument("--list", help="a file whose lines start with an address (coverage.tsv): every one of them")
    ap.add_argument("--out", help="with --list: a jsonl of the verdicts")
    ap.add_argument("--workers", type=int, default=0, help="with --list: processes (0: every core)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    a.project = a.project or rt.default_project()
    cfg = rt.load_project(a.project)
    b = rt.connect(a.project)
    new = a.exe or E.default_exe(cfg)
    addrs = [int(s, 16) for s in a.addr]
    if a.list:
        for ln in Path(a.list).read_text(encoding="utf-8").splitlines():
            if ln.strip() and not ln.startswith("#"):
                addrs.append(int(ln.split()[0], 16))
    jobs = []
    for entry in addrs:
        jobs.append({"entry": entry, "blocks": E.function_blocks(b, entry), "orig": cfg["binary"], "new": new,
                     "project": str(rt.project_dir(a.project)), "bound": a.bound, "seconds": a.seconds,
                     "max_paths": a.max_paths, "name": b.call("summary", at=hex(entry)).get("name", ""),
                     "protos": callee_protos(b, entry)})
    if a.list:
        import multiprocessing
        out = open(a.out, "w", encoding="utf-8") if a.out else None
        counts = {}
        with multiprocessing.Pool(a.workers or None) as pool:
            for r in pool.imap_unordered(_job, jobs):
                counts[r["symex"]] = counts.get(r["symex"], 0) + 1
                print(f"{r['addr']} {r['name']}: {r['symex']} {r.get('why', '')[:160]} ({r['seconds']} s)",
                      flush=True)
                if out:
                    out.write(json.dumps(r) + "\n")
                    out.flush()
        print(json.dumps(counts))
        return
    for j in jobs:
        r = _job(j)
        if a.json:
            print(json.dumps(r))
        else:
            print(f"{r['addr']} {r['name']}: {r['symex']} {r.get('why', '')} (paths {r.get('paths_a')}, pairs "
                  f"{r.get('pairs')}, {r['seconds']} s)")
            if r.get("state"):
                print(json.dumps(r["state"], indent=1))


if __name__ == "__main__":
    main()
