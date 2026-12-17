"""symex_state.py: the symbolic state of one side on one path, and the meaning of p-code in Z3 (equiv_symex.py).

Registers and SLEIGH's uniques are maps of bytes (a register read before it is written is a symbol r<offset>, the
same on both sides: the input). Memory is one Z3 array of bytes shared by both sides at the entry (M0); a store is a
Store on it; after a call out the array is a fresh one H<k> (the callee's writes: anything) except the caller's own
frame above the callee's arguments, which the callee cannot reach unless a pointer to it escaped (then from that
pointer up). The frame itself - the stack around the entry ESP, which is a constant here - is kept by concrete
address: a byte read there before it is written is garbage, a per-side symbol; above the entry ESP it is the input.
Floating point (x87 in 80 bits, SSE in 32/64) is uninterpreted: an operation is a function of its operands and the
control word (x87) or MXCSR (SSE), equal on both sides only when built the same way. Integer p-code is exact."""
import z3


class OutOfScope(Exception):
    """the function does something the method does not model"""


ESP0 = 0x0019F000  # the entry ESP: a constant, so the frames are concrete addresses (B's frame differs from A's)
RET_ADDR = 0x0DEAD000  # the return address at [ESP0]: a path ends when it is reached
FRAME = (ESP0 - 0x10000, ESP0 + 0x10000)  # the stack: kept by concrete address, no input pointer leads here
NULL_PAGE = 0x10000  # an access below is a fault: assumed not to happen in A, a difference in B
MARGIN = 0x10000  # the input's pointers keep this clear of the stack window and the top (an object's extent)
ESCAPED_BASE, ESCAPED_STEP = 0x7f000000, 0x100000  # of a layer's array: the locals callees were given (_frame_byte)
TEB = 0x10100000  # FS base (rt_equiv.Frame.TEB): what is written there (an SEH frame) is not compared
TOP_USER = 0xFFFF0000  # the emulator's own pages above

BV8, BV32 = z3.BitVecSort(8), z3.BitVecSort(32)
M0 = z3.Array("M0", BV32, BV8)


def bv(v, bits):
    return z3.BitVecVal(v & ((1 << bits) - 1), bits)


def conc(e):
    """the value of a constant term, else None"""
    if isinstance(e, int):
        return e
    e = z3.simplify(e)
    return e.as_long() if z3.is_bv_value(e) else None


def to_bool(b):
    """a p-code boolean (a 1-byte varnode) as a Z3 Bool"""
    return b != bv(0, b.size())


def of_bool(c, bits=8):
    return z3.If(c, bv(1, bits), bv(0, bits))


_UF = {}


def uf(name, args, out):
    """an uninterpreted function of bit-vectors; out: a width, or 'bool'"""
    key = (name, tuple(a.size() for a in args), out)
    f = _UF.get(key)
    if f is None:
        f = z3.Function(f"{name}_" + "_".join(str(a.size()) for a in args) + f"_{out}",
                        *[a.sort() for a in args], z3.BoolSort() if out == "bool" else z3.BitVecSort(out))
        _UF[key] = f
    return f(*args)


class Call:
    """a call out on the path: its ordinal, target (a term; constant for direct calls), contract, arguments (stack
    words then register arguments, 32-bit terms), the memory layer before it, the ESP at the call"""
    __slots__ = ("k", "target", "contract", "args", "layer", "esp", "frame_args", "before")

    def __init__(self, k, target, contract, args, layer, esp, frame_args, before):
        self.k, self.target, self.contract, self.args, self.layer, self.esp, self.frame_args, self.before = \
            k, target, contract, args, layer, esp, frame_args, before


class State:
    def __init__(self, world, side):
        self.w, self.side = world, side
        self.regs, self.whole = {}, {}
        self.uniq, self.uwhole = {}, {}
        self.cmem = {}  # frame bytes by concrete address
        self.mem = M0  # memory outside the frame: the array now
        self.layers = [M0]  # the array at the start of each layer (after each call out's havoc)
        self.layer_ends = []  # the array at the end of each closed layer: what the k-th callee was given
        self.stores = []  # (address term, layer) of every byte stored outside the frame
        self.havoc = []  # (k, lo, hi): frame ranges the k-th callee may have written (its own area, escaped locals)
        self.escaped = set()  # constant frame addresses a callee may know
        self.escape_order = []  # those, in the order they escaped
        self.extent = {}  # those a callee's code says how far it reaches from (world.footprint): address -> bytes
        self.unbounded = set()  # those given to a callee whose reach is not known
        self.frame_ptr_stores = []  # (address term, size) of a frame pointer stored outside the frame
        self.pc = []  # the path condition (what the input must satisfy for this path)
        self.pc_ids = set()  # of its terms: a condition is added once
        self.valid = []  # B only: what its accesses need not to fault (a difference when violated)
        self.calls = []
        self.reads = []  # (layer, address term) of every byte read from a layer's array: the counterexample's memory
        self.visits = {}
        self.approx = []  # why this path is not exact
        self.addr = world.entry
        self.steps = 0
        self.done = False
        self.cut = None  # why the path was given up (a loop past the bound)
        self.opi = 1  # the p-code op to resume at (past 1 after a fork inside an instruction)
        self.inline_stack = []  # (return address, its slot's address) of the inlined callees being run as code
        self.resolver = None  # the explorer's reader of tables (loads at symbolic addresses in read-only data)
        self.seen = set()  # the addresses of the instructions run on this path (segment): a jump back to one is a cycle
        self.stops = None  # symex_loops: addresses (loop headers) the path stops at, `at` the one it stopped at
        self.at = None
        self.tag = ""  # a prefix of the symbols of the calls out (results, havoc): per segment in symex_loops
        self.garbage = z3.Array(f"G{side}", BV32, BV8)
        self.set_reg("ESP", bv(ESP0, 32))
        self.entry_regs = {r: self.reg(r) for r in ("EBX", "ESI", "EDI", "EBP")}
        self.set_reg("DF", bv(0, 8))
        self.set_reg("FS_OFFSET", bv(TEB, 32))  # FS:[x] is the TEB at a constant address (as the replay lays it)
        self.cmem.update({ESP0 + i: bv(b, 8) for i, b in enumerate(RET_ADDR.to_bytes(4, "little"))})

    def fork(self):
        s = State.__new__(State)
        s.__dict__.update(self.__dict__)
        for k in ("regs", "whole", "uniq", "uwhole", "cmem", "visits"):
            setattr(s, k, dict(getattr(self, k)))
        for k in ("layers", "layer_ends", "stores", "havoc", "frame_ptr_stores", "pc", "valid", "calls", "reads",
                  "approx", "inline_stack"):
            setattr(s, k, list(getattr(self, k)))
        s.escaped = set(self.escaped)
        s.escape_order = list(self.escape_order)
        s.extent = dict(self.extent)
        s.unbounded = set(self.unbounded)
        s.pc_ids = set(self.pc_ids)
        s.seen = set(self.seen)
        return s

    def assume(self, cond):
        """a condition of the path (an A-side domain condition, a branch taken): once"""
        cond = z3.simplify(cond)
        if z3.is_true(cond):
            return
        k = cond.get_id()
        if k not in self.pc_ids:
            self.pc_ids.add(k)
            self.pc.append(cond)

    def require(self, cond, why="faults"):
        """what the side's access needs: assumed of the input for A, a difference for B when violated (why says
        which: the null page, the top, the stack, a division)"""
        if self.side == "A":
            self.assume(cond)
        else:
            cond = z3.simplify(cond)
            if not z3.is_true(cond):
                self.valid.append((cond, f"{why} at 0x{self.addr:08x}"))

    @property
    def layer(self):
        return len(self.layers) - 1

    # ------------------------------------------------------------ registers and uniques: maps of bytes
    def _get(self, space, whole, off, size, shared):
        k = (off, size)
        if k in whole:
            return whole[k]
        parts = []
        for i in reversed(range(size)):
            b = space.get(off + i)
            if b is None:
                b = z3.BitVec(f"r{off + i}", 8) if shared else z3.BitVec(f"u{off + i}_{self.side}", 8)
                if not shared:
                    self.approx.append(f"a unique read before written at 0x{self.addr:08x}")
                space[off + i] = b
            parts.append(b)
        v = z3.simplify(z3.Concat(*parts)) if len(parts) > 1 else parts[0]
        whole[k] = v
        return v

    def _set(self, space, whole, off, size, v):
        assert v.size() == 8 * size, (v.size(), size)
        for k in [k for k in whole if k[0] < off + size and off < k[0] + k[1]]:
            del whole[k]
        if size == 1:
            space[off] = v
        else:
            for i in range(size):
                space[off + i] = z3.simplify(z3.Extract(8 * i + 7, 8 * i, v))
        whole[(off, size)] = v

    def reg(self, name):
        o, n = self.w.regs[name]
        return self._get(self.regs, self.whole, o, n, True)

    def set_reg(self, name, v):
        o, n = self.w.regs[name]
        self._set(self.regs, self.whole, o, n, v)

    def read_vn(self, vn):
        sp = vn.space.name
        if sp == "const":
            return bv(vn.offset, 8 * vn.size)
        if sp == "register":
            return self._get(self.regs, self.whole, vn.offset, vn.size, True)
        if sp == "unique":
            return self._get(self.uniq, self.uwhole, vn.offset, vn.size, False)
        if sp == "ram":
            return self.load(bv(vn.offset, 32), vn.size)
        raise OutOfScope(f"varnode space {sp}")

    def write_vn(self, vn, v):
        sp = vn.space.name
        if sp == "register":
            self._set(self.regs, self.whole, vn.offset, vn.size, v)
        elif sp == "unique":
            self._set(self.uniq, self.uwhole, vn.offset, vn.size, v)
        elif sp == "ram":
            self.store(bv(vn.offset, 32), vn.size, v)
        else:
            raise OutOfScope(f"varnode space {sp}")

    # ------------------------------------------------------------ memory
    @staticmethod
    def in_frame(c):
        return FRAME[0] <= c < FRAME[1]

    def _domain(self, a, n):
        """a symbolic address: not the null page, not the emulator's pages, not the stack (the input holds no
        pointer into the frame: the frames of A and B differ), not B's own section. Assumed of the input for A
        (its accesses are valid); for B every one of them is required - an access of B outside is a difference,
        never a narrowing of the inputs"""
        c = conc(a)
        if c is not None:
            if c < NULL_PAGE or c >= TOP_USER:
                if self.side == "A":
                    raise OutOfScope(f"the original accesses 0x{c:08x}")
                self.valid.append((z3.BoolVal(False), "reads the null page" if c < NULL_PAGE else "reads the top"))
            return
        self.require(z3.UGE(a, bv(NULL_PAGE, 32)), "reads the null page")
        # the stack and the top: what A's input is assumed to keep clear of by a margin (an object A reads one
        # field of lies whole outside: B reading another field of it is no fault), what B's access must not touch
        m = MARGIN if self.side == "A" else 0
        self.require(z3.ULE(a, bv(TOP_USER - n - m, 32)), "reads the top")
        self.require(z3.Or(z3.ULT(a + n, bv(FRAME[0] - m, 32)), z3.UGE(a, bv(FRAME[1] + m, 32))),
                     "reaches the stack through a pointer")
        # nor the TEB (a constant address of the replay's): no object of the game's lies there, the original's SEH frame
        # writes FS:[0] and a pointer of the model landing on it is no input
        self.require(z3.Or(z3.ULT(a + n, bv(TEB - m, 32)), z3.UGE(a, bv(TEB + 0x1000 + m, 32))),
                     "reaches the TEB through a pointer")
        if self.side == "A" and self.w.b_range:  # nor B's own section, which the original's input cannot know
            self.assume(z3.Or(z3.ULT(a + n, bv(self.w.b_range[0], 32)), z3.UGE(a, bv(self.w.b_range[1], 32))))

    def _frame_byte(self, c):
        v = self.cmem.get(c)
        if v is not None:
            return v
        for k, lo, hi in reversed(self.havoc):
            if lo <= c < hi:
                # what a callee wrote into a local it was given: by the object (the order it escaped in) and the offset
                # in it - A's and B's locals lie at other addresses and must read the same callee's bytes
                own = [i for i, p in enumerate(self.escape_order) if p <= c]
                p = max(own, key=lambda i: self.escape_order[i]) if own and lo != FRAME[0] else None
                if p is not None and c >= ESP0 and c >= self.escape_order[p] + self.extent.get(self.escape_order[p], 0):
                    p = None  # (the caller's frame, no object known there: one address on both sides)
                a = bv(c if p is None else ESCAPED_BASE + p * ESCAPED_STEP + c - self.escape_order[p], 32)
                self.reads.append((k, a))
                return z3.Select(self.layers[k], a)
        a = bv(c, 32)
        if c >= ESP0:  # the caller's frame: the input
            self.reads.append((0, a))
            return z3.Select(M0, a)
        return z3.Select(self.garbage, a)  # the function's own frame, never written on this path: garbage

    def load(self, a, n):
        c = conc(a)
        if c is not None:
            if self.in_frame(c):
                parts = [self._frame_byte(c + i) for i in reversed(range(n))]
                return z3.simplify(z3.Concat(*parts)) if n > 1 else parts[0]
            cs = [self.w.const_byte(self.side, c + i) for i in range(n)]
            if all(b is not None for b in cs):
                return bv(int.from_bytes(bytes(cs), "little"), 8 * n)
            a = bv(c, 32)
        elif self.resolver is not None:
            r = self.resolver(self, a, n)
            if r is not None:
                return r
        self._domain(a, n)
        parts = []
        for i in reversed(range(n)):
            ai = z3.simplify(a + i) if i else a
            self.reads.append((self.layer, ai))
            parts.append(z3.Select(self.mem, ai))
        return z3.simplify(z3.Concat(*parts)) if n > 1 else parts[0]

    def peek(self, a, n):
        """the n bytes at the symbolic address a in the memory array now: a pure read (nothing assumed, nothing
        recorded; symex_loops' memory candidates)"""
        parts = [z3.Select(self.mem, z3.simplify(a + i) if i else a) for i in reversed(range(n))]
        return z3.simplify(z3.Concat(*parts)) if n > 1 else parts[0]

    def store(self, a, n, v):
        assert v.size() == 8 * n
        cv = conc(v) if n == 4 else None
        c = conc(a)
        if c is not None:
            if self.in_frame(c):  # a saved EBP, a local's address in a local: a callee reaches it only through
                for i in range(n):  # a pointer that escapes (then escape() follows it)
                    self.cmem[c + i] = z3.simplify(z3.Extract(8 * i + 7, 8 * i, v)) if n > 1 else v
                return
            if self.w.read_only(c):
                raise OutOfScope(f"writes the read-only 0x{c:08x}")
            a = bv(c, 32)
        teb = c is not None and TEB <= c < TEB + 0x1000  # an SEH frame registered: the address of the frame,
        if teb:  # taken back before the return; the handler is no path of this function
            self.approx.append(f"FS:[0x{c - TEB:x}] written at 0x{self.addr:08x} (not compared)")
        elif cv is not None and self.in_frame(cv):
            self.escape(cv)  # a pointer into the frame, stored outside it: a callee may be given it
        frame_ptr = teb or cv is not None and self.in_frame(cv) and cv < ESP0
        if frame_ptr and not teb:  # the address of a local, which differs between A and B: not compared
            self.frame_ptr_stores.append((a, n))
            self.approx.append(f"a pointer into the frame stored at 0x{self.addr:08x} (not compared)")
        self._domain(a, n)
        for i in range(n):
            ai = z3.simplify(a + i) if i else a
            if not frame_ptr:
                self.stores.append((ai, self.layer))
            self.mem = z3.Store(self.mem, ai, z3.simplify(z3.Extract(8 * i + 7, 8 * i, v)) if n > 1 else v)

    def escape(self, p):
        """a callee may know the frame from p up: so may it know every frame pointer stored there (a struct on the
        stack holding the address of another local)"""
        if p in self.escaped:
            return
        self.escaped.add(p)
        self.escape_order.append(p)
        for c in sorted(self.cmem):
            if c >= p and c % 4 == 0 and all(c + i in self.cmem for i in range(4)):
                v = conc(z3.Concat(*[self.cmem[c + i] for i in reversed(range(4))]))
                if v is not None and self.in_frame(v):
                    self.escape(v)

    def saved_words(self):
        """the frame's bytes that hold a register a callee must keep, as it was at the entry: the prologue's PUSHes"""
        got, c = set(), ESP0 - 4
        while c not in self.escaped and all(c + i in self.cmem for i in range(4)):  # (PUSH EBX; PUSH ESI..: the run below
            # the return address, down to a local given to a callee)
            w = z3.simplify(z3.Concat(*[self.cmem[c + i] for i in reversed(range(4))]))
            if not any(w.eq(v) for v in self.entry_regs.values()):
                break
            got.update(c + i for i in range(4))
            c -= 4
        return got

    def call_out(self, target, contract, esp):
        """the callee's effect: arguments read (stack words at esp+4.., then its registers), result EAX (EDX,
        ST0) a shared symbol by ordinal, ECX EDX and the flags fresh, memory a fresh array except the frame above
        the arguments that no escaped pointer reaches, ESP past the return address and the purge"""
        k = len(self.calls) + 1
        words = contract.stack_bytes // 4
        args = [self.load(bv(esp + 4 + 4 * i, 32), 4) for i in range(words)]
        args += [self.reg(r.upper()) for r in contract.regs]
        frame_args = [i for i, v in enumerate(args) if (c := conc(v)) is not None and self.in_frame(c)]
        reach = getattr(self.w, "footprint", None)
        for i in frame_args:
            self.escape(conc(args[i]))
            if reach is not None and conc(target) is not None:
                loc = ("stk", 4 + 4 * i) if i < words else contract.regs[i - words].upper()
                try:
                    n = reach(conc(target), loc)
                except Exception:
                    n = None
                at = conc(args[i])
                if not n or at in self.unbounded:
                    self.unbounded.add(at)
                    self.extent.pop(at, None)
                else:
                    self.extent[at] = max(n, self.extent.get(at, 0))  # (the farthest any callee given it reaches)
            elif reach is not None:
                self.unbounded.add(conc(args[i]))
                self.extent.pop(conc(args[i]), None)
            self.approx.append(f"call {k}: a pointer into the frame passed to {contract.name} (its contents are "
                               f"not compared)")
        self.calls.append(Call(k, target, contract, args, self.layer, esp, frame_args,
                               (self.reg("ECX"), self.reg("EDX"))))
        # memory: a fresh array; of the frame, what lies above the callee's arguments is kept (the callee cannot
        # reach it) up to the lowest escaped pointer, from which on the callee may have written
        lo = esp + 4 + contract.stack_bytes
        ranges = [(FRAME[0], lo)]  # the callee's own area, its arguments and return address
        known = [p for p in self.escaped if lo <= p and p in self.extent]  # what the callee's code says it reaches
        ranges += [(p, p + self.extent[p]) for p in known]
        own = [p for p in self.escaped if lo <= p < ESP0 and p not in known]  # a local it was given: that local and those above it
        if own:  # (its size is not known) - up to the nearest return address above (an inlined callee's, the
            p = min(own)  # function's own): never that and the arguments
            ranges.append((p, min(t for t in [ESP0] + [slot for _, slot in self.inline_stack] if t > p)))
        above = [p for p in self.escaped if p >= ESP0 and p not in known]  # an argument of the function's own it was given
        if above:
            ranges.append((min(above), FRAME[1]))
        saved = self.saved_words()  # a callee stays in the object it was given: not in the saved registers above it
        for c in [c for c in self.cmem if c not in saved and any(lo_ <= c < hi_ for lo_, hi_ in ranges)]:
            del self.cmem[c]
        for lo_, hi_ in ranges:
            self.havoc.append((k, lo_, hi_))
        h = z3.Array(f"{self.tag}H{k}", BV32, BV8)
        # outside the frame everything the callee may write: H<k>. (The frame is kept by concrete address; the
        # array is never read at a frame address, so no preserved range is needed in it)
        self.layer_ends.append(self.mem)
        self.mem = h
        self.layers.append(h)
        # registers
        # EAX ECX EDX are the callee's to clobber (EAX its result) unless its contract keeps them (keepregs)
        t = self.tag
        for r in ("EAX", "ECX", "EDX"):
            if r.lower() not in contract.keep:
                self.set_reg(r, z3.BitVec(f"{t}{'res' if r == 'EAX' else r.lower()}{k}", 32))
        for f in ("CF", "PF", "AF", "ZF", "SF", "OF"):
            self.set_reg(f, z3.BitVec(f"{t}{f}{k}", 8))
        self.set_reg("DF", bv(0, 8))
        if contract.float_ret:
            self.push_st(z3.BitVec(f"{t}fres{k}", 80))
        self.set_reg("FPUStatusWord", z3.BitVec(f"{t}fsw{k}", 16))
        for r in ("XMM0", "XMM1", "XMM2", "XMM3", "XMM4", "XMM5", "XMM6", "XMM7"):
            self.set_reg(r, z3.BitVec(f"{t}{r.lower()}{k}", 128))
        self.set_reg("ESP", bv(esp + 4 + contract.purge, 32))

    def push_st(self, v):
        for i in reversed(range(7)):
            self.set_reg(f"ST{i + 1}", self.reg(f"ST{i}"))
        self.set_reg("ST0", v)

    # ------------------------------------------------------------ p-code
    def exec_op(self, op):
        """one p-code op. Returns None to go on, ("rel", n) / ("abs", a) for a branch, ("cbranch", cond, target)
        with cond a Z3 Bool and target ("rel", n) | ("abs", a), ("call", target term), ("ret", target term)"""
        name = op.opcode.name
        ins = op.inputs
        if name == "IMARK":
            return None
        if name in ("BRANCH", "CALL"):
            t = ins[0]
            if t.space.name == "const":
                return ("rel", t.offset if t.offset < 1 << 63 else t.offset - (1 << 64))
            return ("abs", t.offset) if name == "BRANCH" else ("call", bv(t.offset, 32))
        if name == "CBRANCH":
            t = ins[0]
            cond = to_bool(self.read_vn(ins[1]))
            tgt = ("rel", t.offset if t.offset < 1 << 63 else t.offset - (1 << 64)) if t.space.name == "const" \
                else ("abs", t.offset)
            return ("cbranch", cond, tgt)
        if name in ("BRANCHIND", "CALLIND", "RETURN"):
            v = self.read_vn(ins[0])
            return ("call" if name == "CALLIND" else "ret" if name == "RETURN" else "jmp", v)
        if name == "CALLOTHER":
            what = ins[0].getUserDefinedOpName()
            if what in ("LOCK", "UNLOCK"):
                return None
            raise OutOfScope(f"{what} at 0x{self.addr:08x}")
        if name == "LOAD":
            a = self.read_vn(ins[1])
            self.write_vn(op.output, self.load(a, op.output.size))
            return None
        if name == "STORE":
            a = self.read_vn(ins[1])
            self.store(a, ins[2].size, self.read_vn(ins[2]))
            return None
        out = op.output
        r = self.compute(name, [self.read_vn(v) for v in ins], out.size if out else None)
        if out is not None:
            self.write_vn(out, z3.simplify(r))
        return None

    def compute(self, name, a, osz):
        bits = 8 * osz if osz else None
        if name == "COPY":
            return a[0]
        if name == "INT_ZEXT":
            return z3.ZeroExt(bits - a[0].size(), a[0])
        if name == "INT_SEXT":
            return z3.SignExt(bits - a[0].size(), a[0])
        if name == "INT_ADD":
            return a[0] + a[1]
        if name == "INT_SUB":
            return a[0] - a[1]
        if name == "INT_MULT":
            return a[0] * a[1]
        if name == "INT_AND":
            return a[0] & a[1]
        if name == "INT_OR":
            return a[0] | a[1]
        if name == "INT_XOR":
            return a[0] ^ a[1]
        if name == "INT_2COMP":
            return -a[0]
        if name == "INT_NEGATE":
            return ~a[0]
        if name in ("INT_LEFT", "INT_RIGHT", "INT_SRIGHT"):
            x, s = a
            n = x.size()
            s = z3.ZeroExt(n - s.size(), s) if s.size() < n else z3.Extract(n - 1, 0, s) if s.size() > n else s
            big = z3.UGE(s, bv(n, n))
            if name == "INT_LEFT":
                return z3.If(big, bv(0, n), x << s)
            if name == "INT_RIGHT":
                return z3.If(big, bv(0, n), z3.LShR(x, s))
            return z3.If(big, z3.If(x < 0, bv(-1, n), bv(0, n)), x >> s)
        if name in ("INT_DIV", "INT_REM", "INT_SDIV", "INT_SREM"):
            d = a[1]
            nz = z3.simplify(d != bv(0, d.size()))
            if not z3.is_true(nz):
                self.require(nz, "divides by zero")
            if name == "INT_DIV":
                return z3.UDiv(a[0], d)
            if name == "INT_REM":
                return z3.URem(a[0], d)
            if name == "INT_SDIV":  # overflow (MIN / -1) is a fault too
                ov = z3.simplify(z3.Not(z3.And(a[0] == bv(1 << (a[0].size() - 1), a[0].size()), d == bv(-1, d.size()))))
                if not z3.is_true(ov):
                    self.require(ov, "overflows a division")
                return a[0] / d
            return z3.SRem(a[0], d)
        if name == "INT_EQUAL":
            return of_bool(a[0] == a[1], bits)
        if name == "INT_NOTEQUAL":
            return of_bool(a[0] != a[1], bits)
        if name == "INT_LESS":
            return of_bool(z3.ULT(a[0], a[1]), bits)
        if name == "INT_LESSEQUAL":
            return of_bool(z3.ULE(a[0], a[1]), bits)
        if name == "INT_SLESS":
            return of_bool(a[0] < a[1], bits)
        if name == "INT_SLESSEQUAL":
            return of_bool(a[0] <= a[1], bits)
        if name == "INT_CARRY":
            n = a[0].size()
            s = z3.ZeroExt(1, a[0]) + z3.ZeroExt(1, a[1])
            return of_bool(z3.Extract(n, n, s) == bv(1, 1), bits)
        if name == "INT_SCARRY":
            n = a[0].size()
            s = z3.SignExt(1, a[0]) + z3.SignExt(1, a[1])
            return of_bool(z3.Extract(n, n, s) != z3.Extract(n - 1, n - 1, s), bits)
        if name == "INT_SBORROW":
            n = a[0].size()
            s = z3.SignExt(1, a[0]) - z3.SignExt(1, a[1])
            return of_bool(z3.Extract(n, n, s) != z3.Extract(n - 1, n - 1, s), bits)
        if name == "BOOL_NEGATE":
            return of_bool(z3.Not(to_bool(a[0])), bits)
        if name == "BOOL_AND":
            return of_bool(z3.And(to_bool(a[0]), to_bool(a[1])), bits)
        if name == "BOOL_OR":
            return of_bool(z3.Or(to_bool(a[0]), to_bool(a[1])), bits)
        if name == "BOOL_XOR":
            return of_bool(z3.Xor(to_bool(a[0]), to_bool(a[1])), bits)
        if name == "PIECE":
            return z3.Concat(a[0], a[1])
        if name == "SUBPIECE":
            lo = 8 * conc(a[1])
            return z3.Extract(min(lo + bits, a[0].size()) - 1, lo, a[0]) if lo + bits <= a[0].size() \
                else z3.ZeroExt(lo + bits - a[0].size(), z3.Extract(a[0].size() - 1, lo, a[0]))
        if name == "POPCOUNT":
            x = a[0]
            s = sum((z3.ZeroExt(bits - 1, z3.Extract(i, i, x)) for i in range(x.size())), bv(0, bits))
            return s
        if name == "LZCOUNT":
            x = a[0]
            n = x.size()
            r = bv(n, bits)
            for i in range(n):  # the highest set bit wins
                r = z3.If(z3.Extract(i, i, x) == bv(1, 1), bv(n - 1 - i, bits), r)
            return r
        if name.startswith("FLOAT_") or name in ("INT2FLOAT", "FLOAT2FLOAT", "TRUNC"):
            return self.float_op(name, a, bits)
        raise OutOfScope(f"p-code {name} at 0x{self.addr:08x}")

    def float_op(self, name, a, bits):
        """uninterpreted, with the rounding control appended: x87 (an 80-bit operand or result) takes the FPU
        control word, SSE (32/64) MXCSR. The same operation on the same operands under the same control gives the
        same value; nothing else is known of it"""
        x87 = any(v.size() == 80 for v in a) or bits == 80
        ctl = self.reg("FPUControlWord") if x87 else self.reg("MXCSR")
        if name in ("FLOAT_EQUAL", "FLOAT_NOTEQUAL", "FLOAT_LESS", "FLOAT_LESSEQUAL", "FLOAT_NAN"):
            if name == "FLOAT_NAN":
                return of_bool(uf("fnan", a, "bool"), bits)
            if name == "FLOAT_EQUAL":
                return of_bool(uf("feq", a, "bool"), bits)
            if name == "FLOAT_NOTEQUAL":
                return of_bool(z3.Not(uf("feq", a, "bool")), bits)
            return of_bool(uf("flt" if name == "FLOAT_LESS" else "fle", a, "bool"), bits)
        return uf(name.lower(), a + [ctl], bits)
