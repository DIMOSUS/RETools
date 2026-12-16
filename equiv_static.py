"""rt equiv static: translation validation of a replacement against the original, without running anything.

Both functions - the original x86 of the program and the replacement as the solution's exe has it (its entry's
JMP [rt_r_<addr>] followed into the hook, the impl, the _call adapters) - are lifted by Ghidra's SLEIGH (pypcode,
the same x86:LE:32:default specification the database uses) and executed symbolically into one value graph: terms
hash-consed bottom up and normalised as they are made (constants folded, sums and scaled terms in one linear form, so
x*8 = x<<3, lea arithmetic and add -imm = sub imm meet; commutative operands ordered; extracts and concatenations of
the same value, loads through stores to provably other addresses, stores to provably other addresses in one order).
Registers and stack slots disappear (a stack slot is a location like a register, addressed by its offset from the
entry ESP); memory is a chain of stores and calls; a call is a term of its target, its arguments (the database's
prototype of the callee) and the memory before it; a branch joins as if-then-else terms; loops are cut at one point
each and the two programs are walked as a product from cut pair to cut pair, with an inductive invariant at each
pair (locations that keep one value, classes of locations equal across the two sides, found by refinement). What does
not merge by structure goes to Z3 (bit-vectors, arrays for memory, uninterpreted functions for calls and floating
point). Equivalent = for every pair of paths the two sides can take together they reach the same next cut pair or
both return, with equal return value (the database's storage), stack purge and final memory (calls included).

Verdicts: "proven" / "not proven" (the first differing subterms) / "out of scope" (why). The modelling assumptions are
in README.md, "Static equivalence"; a false "proven" is the one bad result - everything not modelled exactly is
either uninterpreted (equal only when built the same way on both sides) or out of scope."""
import hashlib
import json
import re
import struct
import sys
import time
from pathlib import Path

from retools.core import abi
import equiv_rules

HERE = Path(__file__).resolve().parent


class OutOfScope(Exception):
    """the function uses something the method does not model"""


class NotProven(Exception):
    def __init__(self, why, diff=None, nodes=None):
        super().__init__(why)
        self.why, self.diff = why, diff
        self.nodes = nodes or {"A": [], "B": []}  # the cut nodes involved: where another cut choice may help


def mask(n):
    return (1 << n) - 1


# ================================================================ terms: hash-consed, normalised as they are made
class T:
    """a node of the value graph. bits: width (1 = a condition, MEM = a memory state). op: c (constant, val), s
    (symbol, val = name), add (val = (constant, coefficients of args)), mul, and, or, xor, shl, lshr, ashr, udiv,
    sdiv, urem, srem, ext (val = low bit), cat, zext, sext, eq, ult, ule, slt, sle, ite, load (mem, addr), msym,
    mstore (mem, addr, value), mite, mcall (mem, target, args; val = signature), callr (the same; val = (signature,
    which)), uf (val = name), popcount. esp: depends on the entry stack pointer; pm: bit mask of the cut pairs whose
    symbols it uses; gen: uses an invariant's symbol that may be a stack address (Product.template)"""
    __slots__ = ("op", "bits", "args", "val", "id", "esp", "pm", "undef", "gen")

    def __repr__(self):
        return show(self)


MEM = -1
TAB = {}
LOADC = {}  # load from a joined memory: memo
BITS = {}  # bits_of: memo
ASSUME = [False]  # stack objects' extents taken from the frames' use (Side.extent, check): no proof then
DERIVEQ = {}  # Product.same: (condition, value, hypothesis's value) term ids -> Z3's answer
ICALL = {}  # a target of indirect calls (term id) -> (the term, the prototype its original's call site has)
FIRED = set()  # the proof rules of term building that made a term of this check (check_linked notes them)
SPENT = {}  # the seconds of a check (check_linked: "spent", a record's timing): "z3" its queries, "contract" the callers' scan
GARBAGE = {}  # frame_garbage: {0: {byte of A's unwritten stack: the value it was given}} - one value in a whole check


def reset():
    FIRED.clear()
    TAB.clear()
    LOADC.clear()
    BITS.clear()
    ICALL.clear()
    DERIVEQ.clear()
    Z3C.clear()
    GARBAGE.clear()


def mk(op, bits, args=(), val=None):
    key = (op, bits, tuple(a.id for a in args), val)
    t = TAB.get(key)
    if t is None:
        t = T()
        t.op, t.bits, t.args, t.val, t.id = op, bits, tuple(args), val, len(TAB)
        t.esp = (op == "s" and val == "ESP0") or any(a.esp for a in args)
        t.pm = 0
        t.undef = op == "s" and isinstance(val, str) and val.startswith("undef.")
        t.gen = op == "s" and isinstance(val, str) and val.endswith(".stk")
        for a in args:
            t.pm |= a.pm
            t.undef = t.undef or a.undef
            t.gen = t.gen or a.gen
        if op in ("s", "msym") and isinstance(val, str) and val.startswith("p") and "." in val:
            pid = val[1:val.index(".")]
            if pid.isdigit():
                t.pm |= 1 << int(pid)
        TAB[key] = t
    return t


def const(bits, v):
    return mk("c", bits, (), v & mask(bits))


PART = [None]  # proof by parts: (the input word's symbol, its value in this part: an int, or "rest" with the count)


def sym(bits, name):
    p = PART[0]
    if p is not None and name == p[0] and bits == 32:
        return part_value(name, p[1], p[2])
    return mk("s", bits, (), name)


def part_value(name, k, count):
    """the word's value in part k of count + 1: the constant k, or for "rest" any word from count up - every word of 32
    bits is in exactly one part"""
    if k != "rest":
        return const(32, k)
    free, n = mk("s", 32, (), name + ".rest"), const(32, count)
    return ite(ult(free, n), n, free)


def is_c(t, v=None):
    return t.op == "c" and (v is None or t.val == (v & mask(t.bits)))


def signed(v, bits):
    v &= mask(bits)
    return v - (1 << bits) if v >> (bits - 1) else v


# ---------------------------------------------------------------- linear forms
def linv(t):
    if t.op == "c":
        return t.val, {}
    if t.op == "add":
        return t.val[0], dict(zip(t.args, t.val[1]))
    return 0, {t: 1}


def mklin(bits, c, d):
    m = mask(bits)
    if any(a.op == "zext" for a in d) and equiv_rules.on("shift_mask"):  # (x >> s) * (k << s): (x & -2^s) * k
        d2 = {}
        for a, k in d.items():
            s = a.args[0].val if a.op == "zext" and a.args[0].op == "ext" else 0
            got = equiv_rules.shift_mask(a, s) if s and (k & m) % (1 << s) == 0 else None
            if got is not None:
                FIRED.add("shift_mask")
                a, k = band(got[0], const(bits, got[1])), (k & m) >> s
            d2[a] = d2.get(a, 0) + k
        d = d2
    items = sorted(((a, k & m) for a, k in d.items() if k & m), key=lambda x: x[0].id)
    c &= m
    if not items:
        return const(bits, c)
    if len(items) == 1 and c == 0 and items[0][1] == 1:
        return items[0][0]
    return mk("add", bits, tuple(a for a, _ in items), (c, tuple(k for _, k in items)))


def add(a, b):
    c1, d1 = linv(a)
    c2, d2 = linv(b)
    d = dict(d1)
    for x, k in d2.items():
        d[x] = d.get(x, 0) + k
    return mklin(a.bits, c1 + c2, d)


def scale(a, k):
    c, d = linv(a)
    return mklin(a.bits, c * k, {x: v * k for x, v in d.items()})


def neg(a):
    return scale(a, -1)


def sub(a, b):
    return add(a, neg(b))


def offset_of(a, b):
    """a - b as a signed constant, or None"""
    d = sub(a, b)
    return signed(d.val, d.bits) if d.op == "c" else None


def mul(a, b):
    if a.op == "c":
        return scale(b, a.val)
    if b.op == "c":
        return scale(a, b.val)
    return mk("mul", a.bits, tuple(sorted((a, b), key=lambda x: x.id)))


# ---------------------------------------------------------------- bitwise
def _flat(op, args):
    out = []
    for a in args:
        if a.op == op:
            out.extend(a.args)
        else:
            out.append(a)
    return out


def _is_not(x):
    """x = y ^ all-ones: y, else None"""
    if x.op == "xor" and len(x.args) == 2 and is_c(x.args[1], -1):
        return x.args[0]
    return None


def band(*args):
    bits = args[0].bits
    m = mask(bits)
    c, rest = m, []
    for a in _flat("and", args):
        if a.op == "c":
            c &= a.val
        elif a not in rest:
            rest.append(a)
    if c == 0:
        return const(bits, 0)
    for a in rest:
        n = _is_not(a)
        if n is not None and n in rest:
            return const(bits, 0)
    if c != m and len(rest) == 1 and rest[0].op == "zext" and c & mask(rest[0].args[0].bits) == mask(rest[0].args[0].bits):
        c = m  # zext(x) & (a mask keeping all of x): zext(x)
    if FLOAT_MODE[0] and len(rest) == 1 and bits in (32, 64) and c == mask(bits - 1):  # ANDPS [abs mask]: |x|
        return fop_real("abs", bits, (rest[0],))
    if len(rest) == 1 and c != m and c & (c + 1) == 0:  # x & 0xffff: zext(x[0:16]) - AND and MOVZX meet
        return zext(ext(rest[0], 0, c.bit_length()), bits)
    rest.sort(key=lambda x: x.id)
    if c != m:
        rest.append(const(bits, c))
    if not rest:
        return const(bits, m)
    if len(rest) == 1:
        return rest[0]
    return mk("and", bits, tuple(rest))


def bor(*args):
    bits = args[0].bits
    m = mask(bits)
    c, rest = 0, []
    for a in _flat("or", args):
        if a.op == "c":
            c |= a.val
        elif a not in rest:
            rest.append(a)
    if c == m:
        return const(bits, m)
    for a in rest:
        n = _is_not(a)
        if n is not None and n in rest:
            return const(bits, m)
    if bits == 1 and len(rest) == 2 and c == 0:  # (p & l) | (p & ~l) = p: an if and its else joining again
        x, y = rest
        sx = set(_flat("and", [x]))
        sy = set(_flat("and", [y]))
        dx, dy = sx - sy, sy - sx
        if len(dx) == 1 and len(dy) == 1:
            (lx,), (ly,) = dx, dy
            if _is_not(lx) is ly or _is_not(ly) is lx:
                common = sorted(sx & sy, key=lambda t: t.id)
                return band(*common) if common else const(1, 1)
    rest.sort(key=lambda x: x.id)
    if c:
        rest.append(const(bits, c))
    if not rest:
        return const(bits, 0)
    if len(rest) == 1:
        return rest[0]
    return mk("or", bits, tuple(rest))


def bxor(*args):
    bits = args[0].bits
    c, cnt = 0, {}
    for a in _flat("xor", args):
        if a.op == "c":
            c ^= a.val
        else:
            cnt[a] = cnt.get(a, 0) ^ 1
    rest = sorted((a for a, k in cnt.items() if k), key=lambda x: x.id)
    if FLOAT_MODE[0] and len(rest) == 1 and bits in (32, 64) and c == 1 << (bits - 1):  # XORPS [sign mask]: -x
        return fop_real("neg", bits, (rest[0],))
    if len(rest) == 1 and c == mask(bits):  # ~~x
        n = _is_not(rest[0])
        if n is not None:
            return n
    if c:
        rest.append(const(bits, c))
    if not rest:
        return const(bits, 0)
    if len(rest) == 1:
        return rest[0]
    if len(rest) == 2 and rest[0].op == "xor" and is_c(rest[1], -1):
        pass
    return mk("xor", bits, tuple(rest))


def bnot(a):
    if a.op == "eq" or a.op in ("ult", "ule", "slt", "sle"):
        pass
    return bxor(a, const(a.bits, -1))


# ---------------------------------------------------------------- widths
def ext(x, lo, n):
    """bits lo .. lo+n-1 of x"""
    if lo == 0 and n == x.bits:
        return x
    if lo + n > x.bits:
        x = zext(x, lo + n)
    if x.op == "c":
        return const(n, x.val >> lo)
    if x.op == "ext":
        return ext(x.args[0], x.val + lo, n)
    if x.op == "cat":
        hi, low = x.args
        if lo + n <= low.bits:
            return ext(low, lo, n)
        if lo >= low.bits:
            return ext(hi, lo - low.bits, n)
    if x.op in ("zext", "sext"):
        y = x.args[0]
        if lo + n <= y.bits:
            return ext(y, lo, n)
        if x.op == "zext" and lo >= y.bits:
            return const(n, 0)
        if lo == 0:  # a narrower extension
            return zext(y, n) if x.op == "zext" else sext(y, n)
    if x.op in ("and", "or", "xor"):
        f = {"and": band, "or": bor, "xor": bxor}[x.op]
        return f(*(ext(a, lo, n) for a in x.args))
    if x.op == "ite":  # along the else chain without recursion (a table read: an ite per entry)
        chain = []
        while x.op == "ite":
            chain.append((x.args[0], x.args[1]))
            x = x.args[2]
        r = ext(x, lo, n)
        for c, a in reversed(chain):
            r = ite(c, ext(a, lo, n), r)
        return r
    if x.op == "popcount" and lo == 0 and n == 1:  # the parity of single bits: their xor
        bs = bits_of(x.args[0])
        if bs is not None:
            return bxor(*bs)
    if lo == 0 and x.op == "add":
        return mklin(n, x.val[0], {ext(a, 0, n): k for a, k in zip(x.args, x.val[1])}) if _distinct_low(x, n) else \
            mk("ext", n, (x,), lo)
    if lo == 0 and x.op == "mul":
        return mul(ext(x.args[0], 0, n), ext(x.args[1], 0, n))
    if x.op == "load" and lo % 8 == 0 and n % 8 == 0:
        m, a = x.args
        return load(m, add(a, const(32, lo // 8)), n // 8)
    return mk("ext", n, (x,), lo)


def _distinct_low(x, n):
    lows = [ext(a, 0, n) for a in x.args]
    return len({t.id for t in lows}) == len(lows)


def cat(hi, lo):
    if hi.op == "c" and lo.op == "c":
        return const(hi.bits + lo.bits, (hi.val << lo.bits) | lo.val)
    if is_c(hi, 0):
        return zext(lo, hi.bits + lo.bits)
    if hi.op == "ext" and lo.op == "ext" and hi.args[0] is lo.args[0] and hi.val == lo.val + lo.bits:
        return ext(lo.args[0], lo.val, hi.bits + lo.bits)
    if hi.op == "load" and lo.op == "load" and hi.args[0] is lo.args[0] and \
            offset_of(hi.args[1], lo.args[1]) == lo.bits // 8:
        return load(lo.args[0], lo.args[1], (hi.bits + lo.bits) // 8)
    if hi.op == "ite" and lo.op == "ite" and hi.args[0] is lo.args[0]:  # the pieces of one read of joined memory
        return ite(hi.args[0], cat(hi.args[1], lo.args[1]), cat(hi.args[2], lo.args[2]))
    if hi.op == "cat":  # right-nested: cat(a, cat(b, c)) - so that adjacent pieces meet
        return cat(hi.args[0], cat(hi.args[1], lo))
    if lo.op == "cat":
        j = cat(hi, lo.args[0])
        if j.op != "cat" or j.args[0] is not hi:
            return cat(j, lo.args[1])
    return mk("cat", hi.bits + lo.bits, (hi, lo))


def zext(x, bits):
    if x.bits == bits:
        return x
    if x.bits > bits:
        return ext(x, 0, bits)
    if x.op == "c":
        return const(bits, x.val)
    if x.op == "zext":
        return zext(x.args[0], bits)
    return mk("zext", bits, (x,))


def sext(x, bits):
    if x.bits == bits:
        return x
    if x.bits > bits:
        return ext(x, 0, bits)
    if x.op == "c":
        return const(bits, signed(x.val, x.bits))
    if x.op == "sext":
        return sext(x.args[0], bits)
    return mk("sext", bits, (x,))


# ---------------------------------------------------------------- comparisons and choice (1-bit results)
def eq(a, b):
    if a is b:
        return const(1, 1)
    if a.op == "zext" and b.op == "zext" and a.args[0].bits == b.args[0].bits:  # SF == OF of the flag bytes: of the
        return eq(a.args[0], b.args[0])                                          # bits themselves
    if a.bits == 1 and a.op != "c" and b.op != "c":
        return bnot(bxor(a, b))
    if a.bits == 1 and b.op == "c":
        return a if b.val else bnot(a)
    if b.bits == 1 and a.op == "c":
        return b if a.val else bnot(b)
    d = sub(a, b)
    if d.op == "c":
        return const(1, d.val == 0)
    c, dd = linv(d)
    first = min(dd, key=lambda t: t.id)
    if dd[first] > (1 << (a.bits - 1)):
        c, dd = -c, {x: -k for x, k in dd.items()}
    x = mklin(a.bits, 0, dd)
    rhs = const(a.bits, -c)
    if x.op == "zext":
        y = x.args[0]
        return eq(y, ext(rhs, 0, y.bits)) if rhs.val >> y.bits == 0 else const(1, 0)
    if x.bits == 1:
        return x if rhs.val else bnot(x)
    if x.op == "and" and len(x.args) == 2 and x.args[1].op == "c" and x.args[1].val & (x.args[1].val - 1) == 0:
        k = x.args[1].val.bit_length() - 1  # x & bit == 0 / == bit: that bit
        if rhs.val in (0, x.args[1].val):
            b = ext(x.args[0], k, 1)
            return b if rhs.val else bnot(b)
        return const(1, 0)
    if x.op == "ite" and x.args[1].op == "c" and x.args[2].op == "c":
        return bor(band(x.args[0], eq(x.args[1], rhs)), band(bnot(x.args[0]), eq(x.args[2], rhs)))
    bs = bits_of(x)
    if bs is not None and any(b.op not in ("c", "ext") for b in bs):  # a word of single bits (FNSTSW AX;
        # TEST AH,0x41): each bit as the constant has it
        return band(*[b if rhs.val >> i & 1 else bnot(b) for i, b in enumerate(bs)])
    return mk("eq", 1, (x, rhs))


def bits_of(t):
    """t's bits one by one as 1-bit terms when t is put together - placed (a zero extension, times 2^k), combined
    by and/or/xor, cut (ext, cat) - of single bits, constants and other words (bit i of x: x[i]); else None. The x87
    status word's C0 C2 C3 tested with masks and the parity flag read as the conditions they are"""
    if t.bits > 32 or t.op not in ("or", "and", "xor", "ext", "cat", "add", "zext"):
        return None
    if t.id in BITS:
        return BITS[t.id]
    BITS[t.id] = None  # a cycle cannot be; a failure is kept
    r = _bits_of(t)
    BITS[t.id] = r
    return r


def _bits_of(t):
    def of(x):
        if x.op == "c":
            return tuple(const(1, x.val >> i) for i in range(x.bits))
        if x.bits == 1:
            return (x,)
        b = bits_of(x)
        return tuple(ext(x, i, 1) for i in range(x.bits)) if b is None and x.bits <= 32 and x.op != "ite" else b
    n = t.bits
    if t.op == "zext":
        b = of(t.args[0])
        return None if b is None else b + (const(1, 0),) * (n - len(b))
    if t.op == "add":
        if t.val[0] or len(t.args) != 1 or t.val[1][0] & (t.val[1][0] - 1):
            return None
        k = t.val[1][0].bit_length() - 1
        b = of(t.args[0])
        return None if b is None else ((const(1, 0),) * k + b)[:n]
    if t.op == "ext":
        b = of(t.args[0])
        return None if b is None else b[t.val:t.val + n]
    if t.op == "cat":
        hi, lo = of(t.args[0]), of(t.args[1])
        return None if hi is None or lo is None else lo + hi
    bs = [of(a) for a in t.args]
    if any(b is None for b in bs):
        return None
    f = {"and": band, "or": bor, "xor": bxor}[t.op]
    return tuple(f(*(b[i] for b in bs)) for i in range(n))


def ne(a, b):
    return bnot(eq(a, b))


def _cmp(op, a, b, f):
    if a.op == "c" and b.op == "c":
        return const(1, f(a.val, b.val))
    if a is b:
        return const(1, op in ("ule", "sle"))
    if op == "ult" and is_c(b, 0):
        return const(1, 0)
    if op == "ule" and is_c(a, 0):
        return const(1, 1)
    return mk(op, 1, (a, b))


# one form whatever operand order the code has, in a < b and a == b with a before b (by id): b < a is
# !(a < b | a == b), a <= b is a < b | a == b, b <= a is !(a < b) - so CMP a,b; JBE and CMP b,a; JAE meet
def ult(a, b):
    if a.op == "c" and b.op == "c" or a is b or is_c(b, 0):
        return _cmp("ult", a, b, lambda x, y: x < y)
    if b.id < a.id:
        return bnot(bor(ult(b, a), eq(a, b)))
    return _cmp("ult", a, b, lambda x, y: x < y)


def ule(a, b):
    if a.op == "c" and b.op == "c" or a is b or is_c(a, 0):
        return _cmp("ule", a, b, lambda x, y: x <= y)
    return bnot(ult(b, a)) if b.id < a.id else bor(ult(a, b), eq(a, b))


def slt(a, b):
    n = a.bits
    if is_c(b, 0):  # the sign bit
        return ext(a, n - 1, 1)
    if a.op == "c" and b.op == "c" or a is b:
        return _cmp("slt", a, b, lambda x, y: signed(x, n) < signed(y, n))
    if b.id < a.id:
        return bnot(bor(slt(b, a), eq(a, b)))
    return _cmp("slt", a, b, lambda x, y: signed(x, n) < signed(y, n))


def sle(a, b):
    n = a.bits
    if a.op == "c" and b.op == "c" or a is b:
        return _cmp("sle", a, b, lambda x, y: signed(x, n) <= signed(y, n))
    return bnot(slt(b, a)) if b.id < a.id else bor(slt(a, b), eq(a, b))


def ite(c, a, b):
    if c.op == "c":
        return a if c.val else b
    if a is b:
        return a
    n = _is_not(c)
    if n is not None:
        return ite(n, b, a)
    if a.bits != MEM and a.op != "c" and c.op in ("eq", "and") and equiv_rules.on("ite_eq_const"):
        k = equiv_rules.ite_eq_const(c, a)
        if k is not None:
            FIRED.add("ite_eq_const")
            return ite(c, k, b)
    op = "mite" if a.bits == MEM else "ite"
    if a.bits == 1 and a.op == "c" and b.op == "c":
        return c if a.val else bnot(c)
    if a.op == op and a.args[0] is c:  # ite(c, ite(c, x, y), z) = ite(c, x, z)
        return ite(c, a.args[1], b)
    if b.op == op and b.args[0] is c:
        return ite(c, a, b.args[2])
    return mk(op, a.bits, (c, a, b))


# ---------------------------------------------------------------- shifts, division
def shl(x, s):
    s = _amount(s, x.bits)
    if s.op == "c":
        return const(x.bits, 0) if s.val >= x.bits else scale(x, 1 << s.val)
    return mk("shl", x.bits, (x, s))


def lshr(x, s):
    s = _amount(s, x.bits)
    if s.op == "c":
        k = s.val
        if k >= x.bits:
            return const(x.bits, 0)
        return zext(ext(x, k, x.bits - k), x.bits) if k else x
    return mk("lshr", x.bits, (x, s))


def ashr(x, s):
    s = _amount(s, x.bits)
    if s.op == "c":
        k = min(s.val, x.bits - 1)
        return sext(ext(x, k, x.bits - k), x.bits) if k else x
    return mk("ashr", x.bits, (x, s))


def _amount(s, bits):
    if s.bits == bits:
        return s
    if s.bits < bits:
        return zext(s, bits)
    big = ule(const(s.bits, bits), s)  # an amount past the width: as the width itself (all bits out)
    return ite(big, const(bits, bits), ext(s, 0, bits))


def arith(op, a, b):
    """udiv sdiv urem srem mul - generic, constants folded (x86 traps on a zero divisor; folding never meets one: a
    constant zero divisor is left as a term)"""
    if a.op == "c" and b.op == "c" and b.val:
        n = a.bits
        x, y = a.val, b.val
        if op == "udiv":
            return const(n, x // y)
        if op == "urem":
            return const(n, x % y)
        sx, sy = signed(x, n), signed(y, n)
        q = abs(sx) // abs(sy) * (1 if (sx < 0) == (sy < 0) else -1)
        return const(n, q if op == "sdiv" else sx - q * sy)
    if op in ("udiv", "sdiv") and is_c(b, 1):
        return a
    return mk(op, a.bits, (a, b))


def uf(name, bits, args, commutative=False):
    if commutative:
        args = tuple(sorted(args, key=lambda x: x.id))
    return mk("uf", bits, tuple(args), name)


# ---------------------------------------------------------------- memory: a chain of stores and calls
def msym(name):
    return mk("msym", MEM, (), name)


def _base(a):
    c, d = linv(a)
    return tuple(sorted(((x.id, k) for x, k in d.items()))), signed(c, 32)


def is_stack_object(a):
    """a is an address in an escaped stack object: its base + a constant"""
    c, d = linv(a)
    if len(d) != 1:
        return False
    (x, k), = d.items()
    return k == 1 and x.op == "s" and isinstance(x.val, str) and x.val.startswith("stk.")


def from_outside(a):
    """a was made of what the function was given (its registers and arguments, the words memory held at the entry,
    constants), before its frame was: never an address in that frame"""
    if a.op == "c":
        return True
    if a.op == "s":
        return isinstance(a.val, str) and (a.val.startswith("in.") or a.val.startswith("arg."))
    if a.op == "add":
        return all(from_outside(x) for x in a.args)
    if a.op == "mul":
        return all(from_outside(x) for x in a.args)
    return a.op == "load" and a.args[0] is msym("M0") and from_outside(a.args[1])


def apart(a, b):
    """a in a stack object, b from outside the frame (or the other way round): they never meet"""
    return (is_stack_object(a) and from_outside(b)) or (is_stack_object(b) and from_outside(a))


def mstore(m, addr, val):
    n = val.bits // 8
    if m.op == "mstore":
        pm, pa, pv = m.args
        if is_stack_object(addr) and from_outside(pa):  # one order: what goes to the stack object deeper
            return mstore(mstore(pm, addr, val), pa, pv)
        d = offset_of(addr, pa)
        if d is not None:
            pn = pv.bits // 8
            if d == 0 and pn == n:  # the earlier store is overwritten
                return mstore(pm, addr, val)
            if d + n <= 0 or d >= pn:  # disjoint, same base: one order (lower offset deeper)
                if d < 0:
                    return mstore(mstore(pm, addr, val), pa, pv)
    if val.op == "load" and val.args[0] is m and val.args[1] is addr:
        return m  # stores what is there
    return mk("mstore", MEM, (m, addr, val))


def load(m, addr, n, depth=16):
    while True:
        if m.op == "mstore":
            pm, pa, pv = m.args
            d = offset_of(addr, pa)
            pn = pv.bits // 8
            if d is None:
                if apart(addr, pa):
                    m = pm
                    continue
                break
            if 0 <= d and d + n <= pn:
                return ext(pv, 8 * d, 8 * n)
            if d + n <= 0 or d >= pn:
                m = pm
                continue
            break
        break
    if m.op == "mite" and depth:  # a read of joined memories: the read of each (the same where the paths stored
        key = (m.id, addr.id, n, depth)  # elsewhere) - so paths joined in another shape read the same; depth joins
        r = LOADC.get(key)               # deep (a switch's cases)
        if r is None:
            r = LOADC[key] = ite(m.args[0], load(m.args[1], addr, n, depth - 1), load(m.args[2], addr, n, depth - 1))
        return r
    return mk("load", 8 * n, (m, addr))


# ---------------------------------------------------------------- printing, first difference
def show(t, depth=4):
    if t.op == "c":
        return hex(t.val) if t.bits > 1 else str(t.val)
    if t.op in ("s", "msym"):
        return str(t.val)
    if depth <= 0:
        return "..."
    a = [show(x, depth - 1) for x in t.args]
    if t.op == "add":
        parts = [(x if k == 1 else f"{x}*{hex(k)}") for x, k in zip(a, t.val[1])]
        if t.val[0]:
            parts.append(hex(t.val[0]))
        return "(" + " + ".join(parts) + ")"
    if t.op == "load":
        return f"[{a[1]}]{t.bits // 8}"
    if t.op == "ext":
        return f"{a[0]}[{t.val}:{t.val + t.bits}]"
    if t.op == "mstore":
        return f"{a[0]} ; [{a[1]}]={a[2]}"
    if t.op in ("mcall", "callr"):
        what = t.val if t.op == "mcall" else f"{t.val[0]}.{t.val[1]}"
        return f"call {what}({', '.join(a[2:])}) @({a[0]})"
    if t.op == "uf":
        return f"{t.val}({', '.join(a)})"
    return f"{t.op}({', '.join(a)})"


def first_diff(a, b, seen=None):
    """the first pair of subterms where a and b part"""
    if seen is None:
        seen = set()
    while a is not b:
        if (a.id, b.id) in seen:
            return None
        seen.add((a.id, b.id))
        if a.op != b.op or a.bits != b.bits or a.val != b.val or len(a.args) != len(b.args):
            return a, b
        pairs = [(x, y) for x, y in zip(a.args, b.args) if x is not y]
        if len(pairs) != 1:
            for x, y in pairs:
                r = first_diff(x, y, seen)
                if r:
                    return r
            return a, b
        a, b = pairs[0]
    return None


# ================================================================ Z3
Z3C = {}


def z3mod():
    import z3
    return z3


def z(t):
    """the Z3 term of t (memo)"""
    r = Z3C.get(t.id)
    if r is not None:
        return r
    z3 = z3mod()
    stack = [t]
    while stack:  # children first, without recursion (deep chains)
        x = stack[-1]
        todo = [a for a in x.args if a.id not in Z3C]
        if todo:
            stack.extend(todo)
            continue
        stack.pop()
        if x.id not in Z3C:
            Z3C[x.id] = _z1(z3, x)
    return Z3C[t.id]


ARR = None


def _sort(z3, t):
    return z3.ArraySort(z3.BitVecSort(32), z3.BitVecSort(8)) if t.bits == MEM else z3.BitVecSort(t.bits)


def _z1(z3, t):
    a = [Z3C[x.id] for x in t.args]
    op, n = t.op, t.bits
    if op == "c":
        return z3.BitVecVal(t.val, n)
    if op == "s":
        return z3.BitVec(t.val, n)
    if op == "add":
        r = z3.BitVecVal(t.val[0], n)
        for x, k in zip(a, t.val[1]):
            r = r + (x if k == 1 else x * z3.BitVecVal(k, n))
        return r
    if op == "mul":
        return a[0] * a[1]
    if op in ("and", "or", "xor"):
        r = a[0]
        for x in a[1:]:
            r = (r & x) if op == "and" else (r | x) if op == "or" else (r ^ x)
        return r
    if op == "shl":
        return a[0] << a[1]
    if op == "lshr":
        return z3.LShR(a[0], a[1])
    if op == "ashr":
        return a[0] >> a[1]
    if op == "udiv":
        return z3.UDiv(a[0], a[1])
    if op == "sdiv":
        return a[0] / a[1]
    if op == "urem":
        return z3.URem(a[0], a[1])
    if op == "srem":
        return z3.SRem(a[0], a[1])
    if op == "ext":
        return z3.Extract(t.val + n - 1, t.val, a[0])
    if op == "cat":
        return z3.Concat(a[0], a[1])
    if op == "zext":
        return z3.ZeroExt(n - t.args[0].bits, a[0])
    if op == "sext":
        return z3.SignExt(n - t.args[0].bits, a[0])
    if op in ("eq", "ult", "ule", "slt", "sle"):
        f = {"eq": lambda x, y: x == y, "ult": z3.ULT, "ule": z3.ULE, "slt": lambda x, y: x < y,
             "sle": lambda x, y: x <= y}[op]
        return z3.If(f(a[0], a[1]), z3.BitVecVal(1, 1), z3.BitVecVal(0, 1))
    if op in ("ite", "mite"):
        return z3.If(a[0] == 1, a[1], a[2])
    if op == "load":
        m, addr = a
        k = n // 8
        parts = [z3.Select(m, addr + i) for i in range(k - 1, -1, -1)]
        return parts[0] if k == 1 else z3.Concat(*parts)
    if op == "msym":
        return z3.Array(t.val, z3.BitVecSort(32), z3.BitVecSort(8))
    if op == "mstore":
        m, addr, v = a
        k = t.args[2].bits // 8
        for i in range(k):
            m = z3.Store(m, addr + i, z3.Extract(8 * i + 7, 8 * i, v))
        return m
    if op == "uf" and t.val in FCMP_ATOMS:  # a float comparison by the order of the values compared: each value a
        # real number val(x) or a NaN (any execution is a model of it - transitivity, trichotomy hold)
        def val(i):
            w = t.args[i].bits
            return z3.Function(f"fval.{w}", z3.BitVecSort(w), z3.RealSort())(a[i])

        def nan(i):
            w = t.args[i].bits
            return z3.Function(f"fnan.{w}", z3.BitVecSort(w), z3.BoolSort())(a[i])
        kind = FCMP_ATOMS[t.val]
        r = nan(0) if kind == "nan" else z3.And(z3.Not(nan(0)), z3.Not(nan(1)),
                                                val(0) < val(1) if kind == "less" else val(0) == val(1))
        return z3.If(r, z3.BitVecVal(1, 1), z3.BitVecVal(0, 1))
    if op in ("mcall", "callr", "uf"):
        name = (f"mc.{t.val}" if op == "mcall" else f"cr.{t.val[0]}.{t.val[1]}" if op == "callr" else f"uf.{t.val}")
        sorts = [_sort(z3, x) for x in t.args] + [_sort(z3, t)]
        name += "." + "_".join("m" if x.bits == MEM else str(x.bits) for x in t.args) + f"_{n}"
        return z3.Function(name, *sorts)(*a) if a else z3.Const(name, sorts[-1])
    if op == "popcount":
        x = a[0]
        w = t.args[0].bits
        return sum(z3.ZeroExt(n - 1, z3.Extract(i, i, x)) for i in range(w))
    raise OutOfScope(f"no Z3 form for {op}")


class Euf:
    """a term as EUF + bit-vectors (euf_tier): memory an uninterpreted sort, a load the bytes of a function of (memory,
    address), a store, a call and whatever else is not arithmetic functions of their operands - weaker than the
    checker's own reading, so an unsat holds for it"""

    def __init__(self):
        self.z3 = z3mod()
        self.M = self.z3.DeclareSort("Mem")
        self.memo, self.funcs = {}, {}

    def func(self, name, *sorts):
        k = (name,) + tuple(str(s) for s in sorts)
        f = self.funcs.get(k)
        if f is None:
            f = self.funcs[k] = self.z3.Function(f"{name}.{len(self.funcs)}", *sorts)
        return f

    def sort(self, t):
        return self.M if t.bits == MEM else self.z3.BitVecSort(t.bits)

    def e(self, t):
        memo, st = self.memo, [t]  # (a term by its id and itself: the table of terms is emptied between checks)
        ok = lambda x: x.id in memo and memo[x.id][0] is x
        while st:
            x = st[-1]
            if ok(x):
                st.pop()
                continue
            todo = [a for a in x.args if not ok(a)]
            if todo:
                st.extend(todo)
                continue
            memo[x.id] = (x, self.one(x, [memo[a.id][1] for a in x.args]))
            st.pop()
        return memo[t.id][1]

    def one(self, t, a):
        z3, op = self.z3, t.op
        b1 = lambda c: z3.If(c, z3.BitVecVal(1, 1), z3.BitVecVal(0, 1))
        if op == "c":
            return z3.BitVecVal(t.val, t.bits)
        if op == "add":
            c, ks = t.val
            r = z3.BitVecVal(c, t.bits)
            for x, k in zip(a, ks):
                r = r + x * z3.BitVecVal(k & mask(t.bits), t.bits)
            return r
        if op in ("and", "or", "xor"):
            r = a[0]
            for y in a[1:]:
                r = (r & y) if op == "and" else (r | y) if op == "or" else (r ^ y)
            return r
        if op == "ext":
            return z3.Extract(t.val + t.bits - 1, t.val, a[0])
        if op == "zext":
            return z3.ZeroExt(t.bits - t.args[0].bits, a[0])
        if op == "sext":
            return z3.SignExt(t.bits - t.args[0].bits, a[0])
        if op == "cat":
            return z3.Concat(a[0], a[1])
        if op == "eq":
            return b1(a[0] == a[1])
        if op == "ult":
            return b1(z3.ULT(a[0], a[1]))
        if op == "ule":
            return b1(z3.ULE(a[0], a[1]))
        if op == "slt":
            return b1(a[0] < a[1])
        if op == "sle":
            return b1(a[0] <= a[1])
        if op in ("ite", "mite"):
            return z3.If(a[0] == 1, a[1], a[2])
        if op == "load":  # (bytes: a wider load is the bytes' concatenation)
            f = self.func("byte", self.M, z3.BitVecSort(32), z3.BitVecSort(8))
            r = None
            for i in range(t.bits // 8):
                x = f(a[0], a[1] + z3.BitVecVal(i, 32))
                r = x if r is None else z3.Concat(x, r)
            return r
        if not t.args:
            return z3.Const(f"s{t.id}", self.M) if t.bits == MEM else z3.BitVec(f"s{t.id}", t.bits)
        return self.func(f"{op}.{t.val!r}", *[self.sort(x) for x in t.args], self.sort(t))(*a)

    def check(self, c, a, b, ms):
        s = self.z3.Solver()
        s.set("timeout", ms)
        s.add(self.e(c) == 1)
        if a is not None:
            s.add(self.e(a) != self.e(b))
        return str(s.check())


DEADLINE = [None]  # time.time() past which the check in progress gives up (check's budget_s), None: no limit


def tick():
    """raises OutOfScope once the check's wall-clock budget is spent (check(..., budget_s))"""
    if DEADLINE[0] is not None and time.time() > DEADLINE[0]:
        raise OutOfScope("the check's time budget is spent (budget_s)")


class Solver:
    """Z3 with a time limit per query; answers True / False / None (unknown)"""

    RETRY_MS, RETRIES = 60000, 2  # a query whose unknown decides the verdict: once more with a longer limit, this
    # many times per check

    def __init__(self, timeout_ms=10000):
        self.timeout = timeout_ms
        self.queries = 0
        self.seconds = 0.0
        self.retries = self.RETRIES

    def check(self, *facts, decisive=False, ms=None):
        z3 = z3mod()
        s = z3.Solver()
        s.set("timeout", min(ms, self.timeout) if ms else self.timeout)
        for f in facts:
            s.add(f)
        tick()
        t0 = time.time()
        r = s.check()
        self.queries += 1
        if str(r) == "unknown" and decisive and self.retries > 0 and self.RETRY_MS > self.timeout:
            self.retries -= 1
            s.set("timeout", self.RETRY_MS)
            r = s.check()
        self.seconds += time.time() - t0
        return r, s

    def sat(self, c, decisive=False):
        """c (1-bit) can hold: True / False / None (decisive: an unknown would decide the verdict)"""
        if c.op == "c":
            return bool(c.val)
        if self.prop_unsat(c):
            return False
        r, _ = self.check(z(c) == 1, decisive=decisive)
        if str(r) not in ("sat", "unsat") and decisive and self.euf_unsat(c):
            return False
        return True if str(r) == "sat" else False if str(r) == "unsat" else None

    EUF_MS = 15000

    def euf_unsat(self, c, a=None, b=None, ms=None):
        """euf_tier: c and (a, b given) a != b have no model even with memory uninterpreted"""
        if not equiv_rules.on("euf_tier"):
            return False
        if getattr(self, "_euf", None) is None:
            self._euf = Euf()
        try:
            got = equiv_rules.euf_tier(self._euf.check(c, a, b, ms or self.EUF_MS))
        except (RecursionError, self._euf.z3.Z3Exception):  # (no answer)
            return False
        if got:
            equiv_rules.used(RULE_LOG[0], "euf_tier")
        return got

    def equal(self, c, a, b, decisive=True, ms=None):
        """under c, a == b always: True / False / None"""
        got = self.equal_arrays(c, a, b, decisive, ms)
        if got is None and decisive and self.euf_unsat(c, a, b):
            return True
        return got

    def equal_arrays(self, c, a, b, decisive=True, ms=None):
        if a is b or (c.op == "c" and not c.val):
            return True
        if a.bits == 1 and self.prop_unsat(band(c, bxor(a, b))):
            return True
        if ms is None and a.op == b.op and a.args and equiv_rules.on("congruence"):
            r, _ = self.check(z(c) == 1, z(a) != z(b))  # (a first try alone: the whole query, as without the rule)
            if str(r) == "unknown" and self.congruent(c, a, b):
                equiv_rules.used(RULE_LOG[0], "congruence")
                return True
            if str(r) != "unknown" or not decisive:
                return True if str(r) == "unsat" else False if str(r) == "sat" else None
        r, _ = self.check(z(c) == 1, z(a) != z(b), decisive=decisive, ms=ms)
        return True if str(r) == "unsat" else False if str(r) == "sat" else None

    CONG_MS, CONG_QUERIES = 2000, 60  # a pair's query in congruent; such queries of a check

    def congruent(self, c, a, b):
        """congruence: a and b equal under c because their heads are one function and their arguments pair up equal -
        by structure down to pairs Z3 settles in a short query each, where the whole query over the two terms' memories
        gives up. Sufficient only: a pair not settled is no answer"""
        memo = {}

        def eq_(c, x, y, depth):
            if x is y or (c.op == "c" and not c.val):
                return True
            if x.bits != y.bits:
                return False
            key = (c.id, x.id, y.id)
            if key in memo:
                return memo[key]
            memo[key] = False  # (no answer yet)
            pairs = equiv_rules.congruence(x, y) if depth < 60 else None
            ok = False
            if pairs:
                if x.op in ("ite", "mite"):
                    k = x.args[0]
                    ok = eq_(c, k, y.args[0], depth + 1) and eq_(band(c, k), x.args[1], y.args[1], depth + 1) and \
                        eq_(band(c, bnot(k)), x.args[2], y.args[2], depth + 1)
                else:
                    ok = all(eq_(c, u, v, depth + 1) for u, v in pairs)
            if not ok and depth and self.cong_left() > 0:
                self.cong_used += 1
                r, _ = self.check(z(c) == 1, z(x) != z(y), ms=self.CONG_MS)
                ok = str(r) == "unsat"
            memo[key] = ok
            return ok
        return eq_(c, a, b, 0)

    cong_used = 0

    def cong_left(self):
        return self.CONG_QUERIES - self.cong_used

    def prop_unsat(self, c):
        """c (1-bit) cannot hold already by its boolean structure: every 1-bit term that is not an and/or/xor/ite of
        others a variable of its own (the same term the same variable), and x == k, x == k' (k != k') exclusive.
        Sound: a weaker formula - unsat here is unsat for Z3 too. Path conditions the two sides build differently
        out of the same atoms (another branch layout, another order of the tests) meet here in milliseconds where
        the array theory times out"""
        z3 = z3mod()
        memo, atoms = {}, {}
        stack = [c]
        while stack:
            x = stack[-1]
            if x.id in memo:
                stack.pop()
                continue
            if x.op in ("and", "or", "xor") or (x.op == "ite" and x.bits == 1):
                todo = [a for a in x.args if a.id not in memo]
                if todo:
                    stack.extend(todo)
                    continue
                a = [memo[y.id] for y in x.args]
                if x.op == "and":
                    memo[x.id] = z3.And(*a)
                elif x.op == "or":
                    memo[x.id] = z3.Or(*a)
                elif x.op == "xor":
                    r = a[0]
                    for y in a[1:]:
                        r = z3.Xor(r, y)
                    memo[x.id] = r
                else:
                    memo[x.id] = z3.If(a[0], a[1], a[2])
            elif x.op == "c":
                memo[x.id] = z3.BoolVal(bool(x.val))
            else:
                memo[x.id] = z3.Bool(f"a{x.id}")
                atoms[x.id] = x
            stack.pop()
        if not atoms:
            return False
        facts = [memo[c.id]]
        by = {}
        for t in atoms.values():
            if t.op == "eq" and t.args[1].op == "c":
                by.setdefault(t.args[0].id, []).append(t)
        for ts in by.values():
            if len(ts) > 1:
                facts.append(z3.AtMost(*(memo[x.id] for x in ts), 1))
        s = z3.Solver()
        s.set("timeout", min(self.timeout, 2000))
        s.add(*facts)
        t0 = time.time()
        r = s.check()
        self.seconds += time.time() - t0
        return str(r) == "unsat"


# ================================================================ images
SOLUTION_SECTION = ".rt"  # the section the hand-linked C++ is placed in (with_code): its name is the checker's own


class Image:
    """a PE image as loaded at its base (pefile's mapped image). const_word(addr) folds a read of the image's
    read-only data: a non-writable section, outside the import address table (the loader fills it); in a writable
    section (the solution's own, code and data merged) only a word whose address appears nowhere in the image but as
    the memory operand of reading instructions (JMP/CALL/PUSH/MOV r,/FLD/x87 arithmetic [addr])"""

    def __init__(self, path):
        import hashlib
        import pefile
        self.path = self.origin = str(path)  # origin: the exe the image is (with_code: the one it patches)
        pe = pefile.PE(self.path, fast_load=True)
        self.base = pe.OPTIONAL_HEADER.ImageBase
        self.img = pe.get_memory_mapped_image()
        self.sections = []
        for s in pe.sections:
            lo = self.base + s.VirtualAddress
            self.sections.append((s.Name.rstrip(b"\0").decode("latin-1"), lo, lo + max(s.Misc_VirtualSize, 1),
                                  s.Characteristics))
        d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[12]
        self.iat = (self.base + d.VirtualAddress, self.base + d.VirtualAddress + d.Size)
        self.sha = hashlib.sha256(Path(self.path).read_bytes()).hexdigest()
        self._ro = {}
        self.extra = []  # [(address, bytes)] beyond the image: code linked by hand (with_code)
        self.placed, self.patched = None, []  # with_code: the linked code's own range, the image's bytes it wrote
        self.orig = None  # --exe: the original's image the solution was built from (own_range)
        self.literal_map = []  # literal_pair: [(B's literal lo, hi, the original's copy)] (check_linked)
        self.literals_used = False  # a constant of B was taken for the original's copy: the guard is on
        self.rule_log = None  # the check's FactLog: a proof rule used here notes itself (check_linked)

    @classmethod
    def with_code(cls, path, code, placed):
        """the image with a hand-linked replacement ({address: bytes}: equiv_mutate.link) - its bytes inside the
        image patched in (the entry's jump), the placed range (lo, hi) as a writable section SOLUTION_SECTION"""
        img = cls(path)
        buf = bytearray(img.img)
        lo, hi = placed
        ext_ = bytearray(hi - lo)
        for a, b in code.items():
            if img.base <= a < img.base + len(buf):
                buf[a - img.base:a - img.base + len(b)] = b
                img.patched.append((a, a + len(b)))
            elif lo <= a and a + len(b) <= hi:
                ext_[a - lo:a - lo + len(b)] = b
            else:
                raise OutOfScope(f"linked code at 0x{a:08x} outside the placed range")
        img.img = buf
        img.extra = [(lo, ext_)]
        img.placed = (lo, hi)
        img.sections.append((SOLUTION_SECTION, lo, hi, 0xE0000060))
        import hashlib
        img.sha = hashlib.sha256(bytes(buf) + bytes(ext_)).hexdigest()
        img.path = f"{path} + linked code at 0x{lo:08x}"
        return img

    def chunks(self):
        return [(self.base, self.img)] + self.extra

    def jump_table_bases(self):
        """the displacements of every JMP [reg*4+disp32] (FF 24 SIB) in the executable sections: where a jump table
        starts - a false one (bytes that only look so) ends another table's read early, and an index past the end
        read must then be unreachable (PASTTABLE): fewer edges, never a wrong one"""
        got = getattr(self, "_jump_tables", None)
        if got is None:
            got = set()
            for _, lo, hi, ch in self.sections:
                if ch & 0x20000000:
                    data = self.read(lo, hi - lo)
                    i = data.find(b"\xff\x24")
                    while i >= 0:
                        if i + 7 <= len(data) and data[i + 2] in (0x85, 0x8d, 0x95, 0x9d, 0xad, 0xb5, 0xbd):
                            got.add(int.from_bytes(data[i + 3:i + 7], "little"))
                        i = data.find(b"\xff\x24", i + 1)
            self._jump_tables = got
        return got

    def section(self, addr):
        for s in self.sections:
            if s[1] <= addr < s[2]:
                return s
        return None

    def read(self, addr, n):
        for lo, buf in self.chunks():
            o = addr - lo
            if 0 <= o and o + n <= len(buf):
                return bytes(buf[o:o + n])
        raise OutOfScope(f"read outside the image at 0x{addr:08x}")

    def read_upto(self, addr, n):
        """up to n bytes from addr, fewer where the image (or the linked code) ends - an instruction to decode"""
        for lo, buf in self.chunks():
            o = addr - lo
            if 0 <= o < len(buf):
                return bytes(buf[o:o + n])
        raise OutOfScope(f"read outside the image at 0x{addr:08x}")

    def occurrences(self, pat):
        for lo, buf in self.chunks():
            i = 0
            while True:
                i = buf.find(pat, i)
                if i < 0:
                    break
                yield buf, i, lo + i
                i += 1

    def solution(self):
        """the section of the solution's C++: the hand-linked code's (with_code); in a solution's exe built from a
        known original (--exe: orig), the last section that is executable and writable and that the original has
        not (its C++ merged after the program's sections); else None - an original's own sections never are"""
        own = next((s for s in self.sections if s[0] == SOLUTION_SECTION), None)
        if own is not None or self.orig is None:
            return own
        theirs = {s[0] for s in self.orig.sections}
        return next((s for s in reversed(self.sections)
                     if s[3] & 0x20000000 and s[3] & 0x80000000 and s[0] not in theirs), None)

    READS = {bytes([0xFF, r]) for r in (0x15, 0x25, 0x35)} | {bytes([0x8B, r]) for r in range(0x05, 0x40, 8)} | \
        {bytes([0xD9, 0x05]), bytes([0xDD, 0x05]), bytes([0xDB, 0x05]), bytes([0xDF, 0x2D])} | \
        {bytes([o, r]) for o in (0xD8, 0xDC) for r in range(0x05, 0x40, 8)}

    def const_word(self, addr, n):
        s = self.section(addr)
        if s is None or self.section(addr + n - 1) is not s:
            return None
        if self.iat[0] <= addr < self.iat[1] or self.iat[0] < addr + n <= self.iat[1]:
            return None
        if not s[3] & 0x80000000:  # not writable
            return int.from_bytes(self.read(addr, n), "little")
        if s != self.solution() or n not in (4, 8):
            return None
        for w in range(0, n, 4):
            ok = self._ro.get(addr + w)
            if ok is None:
                ok = self._ro[addr + w] = self._read_only(addr + w, addr)
            if not ok:
                return None
        return int.from_bytes(self.read(addr, n), "little")

    def _read_only(self, addr, first):
        """every occurrence of the address's bytes in the image is the operand of a reading instruction (for the
        second word of a qword: no occurrence at all - the qword is read through its first word's address)"""
        seen = 0
        for buf, i, va in self.occurrences(struct.pack("<I", addr)):
            if not self.reads_at(buf, i, va):
                if equiv_rules.on("linked_slot_ro") and equiv_rules.linked_slot_ro(self, addr, va):
                    equiv_rules.used(self.rule_log, "linked_slot_ro")
                    continue
                if equiv_rules.on("own_range") and equiv_rules.own_range(self, addr, va):
                    equiv_rules.used(self.rule_log, "own_range")
                    continue
                return False
            seen += 1
        return seen > 0 or addr != first

    def reads_at(self, img, i, va):
        """the 4 bytes at image offset i are the displacement of an instruction that only reads its operand, or
        bytes of data that cannot be a pointer (not 4-aligned, outside the code sections: .text, the solution's)"""
        sec = self.section(va)
        if sec is not None and sec[0] != ".text" and sec != self.solution() and va % 4:
            return True
        if i < 4:
            return False
        b1, b2, b3 = img[i - 1], img[i - 2], img[i - 3]
        if bytes(img[i - 2:i]) in self.READS or b1 == 0xA1:
            return True
        if b3 == 0xFF and b2 in (0x14, 0x24) and b1 & 7 == 5:  # CALL/JMP [idx*s + disp]
            return True
        if b3 == 0x8B and b2 & 0xC7 == 0x04 and b1 & 7 == 5:  # MOV r, [idx*s + disp]
            return True
        if b2 in (0x8A, 0x8B) and b1 & 0xC0 == 0x80 and b1 & 7 != 4:  # MOV r, [r + disp32]
            return True
        if b3 == 0x0F and b2 in (0xB6, 0xB7, 0xBE, 0xBF) and b1 & 0xC0 == 0x80 and b1 & 7 != 4:  # MOVZX/SX [r+d]
            return True
        if img[i - 4] == 0x0F and b3 in (0xB6, 0xB7, 0xBE, 0xBF) and b2 & 0xC7 == 0x04 and b1 & 7 == 5:
            return True
        return False

    def read_only_prefix(self, lo, n):
        """how many bytes from lo on are no address but of reads in the image"""
        for k in range(n):
            if not self.range_read_only(lo + k, 1):
                return k
        return n

    def range_read_only(self, lo, n):
        """no byte of [lo, lo+n) is the address of anything but a read in the image"""
        for a in range(lo, lo + n):
            for buf, i, va in self.occurrences(struct.pack("<I", a)):
                if not self.reads_at(buf, i, va):
                    if equiv_rules.on("own_range") and equiv_rules.own_range(self, a, va):
                        equiv_rules.used(self.rule_log, "own_range")
                        continue
                    return False
        return True


# ================================================================ prototypes (the database's journal)
REG_OF = {"al": ("AL", 1), "ah": ("AH", 1), "ax": ("AX", 2), "eax": ("EAX", 4), "cl": ("CL", 1), "ch": ("CH", 1),
          "cx": ("CX", 2), "ecx": ("ECX", 4), "dl": ("DL", 1), "dh": ("DH", 1), "dx": ("DX", 2), "edx": ("EDX", 4),
          "bl": ("BL", 1), "bh": ("BH", 1), "bx": ("BX", 2), "ebx": ("EBX", 4), "si": ("SI", 2), "esi": ("ESI", 4),
          "di": ("DI", 2), "edi": ("EDI", 4), "bp": ("BP", 2), "ebp": ("EBP", 4), "st0": ("ST0", 10)}
SIZE1 = {"char", "bool", "uchar", "byte", "undefined1", "unsigned char", "BYTE", "BOOLEAN", "int8_t", "uint8_t"}
SIZE2 = {"short", "ushort", "word", "undefined2", "wchar_t", "unsigned short", "WORD", "int16_t", "uint16_t"}
SIZE4 = {"int", "uint", "unsigned int", "unsigned", "long", "ulong", "unsigned long", "undefined4", "dword", "DWORD",
         "BOOL", "HRESULT", "size_t", "float", "LONG", "ULONG", "UINT", "int32_t", "uint32_t", "HWND", "HANDLE",
         "HMODULE", "HINSTANCE", "LPARAM", "WPARAM", "LRESULT", "intptr_t", "uintptr_t", "time_t", "__time32_t",
         "D3DCOLOR", "D3DFORMAT", "D3DPOOL", "errno_t", "rsize_t"}
SIZE8 = {"longlong", "ulonglong", "__int64", "unsigned __int64", "double", "undefined8", "LARGE_INTEGER",
         "ULARGE_INTEGER", "uint64_t", "int64_t", "long long", "unsigned long long", "qword", "__time64_t"}
FLOATS = {"float", "double", "float10", "longdouble", "long double"}


REG_NAMES = {name for name, _ in REG_OF.values()}


def type_size(t, what, size_of=None):
    """the bytes of a type (the ABI model's sizes; size_of: of a name it does not know); OutOfScope when not known"""
    n = abi.type_size(t, size_of)
    if n is None:
        t = re.sub(r"\s+", " ", re.sub(r"\b(const|volatile|struct|enum|union)\b", " ", t)).strip()
        raise OutOfScope(f"{what}: a type of unknown size ({t})")
    return n
def _split(params):
    out, depth, cur = [], 0, ""
    for ch in params:
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
            continue
        depth += 1 if ch in "(<[" else -1 if ch in ")>]" else 0
        cur += ch
    return out + [cur]


class Proto:
    """a function's contract from its prototype (IDA notation, as `rt sig` writes it), its places the ABI model's
    (retools.core.abi): args [(location, size)] - a register name or ("stk", offset from the callee's entry ESP); ret
    [(register, size)]; purge: the argument bytes it removes; keep: registers it keeps besides EBX ESI EDI EBP
    (keepregs); noreturn. Refused (OutOfScope): a convention, register or type of a stack argument the method does
    not model"""

    def __init__(self, text, keep=(), size_of=None):
        self.text = text
        self.noreturn = bool(re.match(r"\s*noreturn\b", text))
        self.facts = ()  # facts its making read (Protos: va_list_size), noted again wherever it is taken
        text = re.sub(r"^\s*noreturn\s+", "", text)
        try:
            a = abi.from_prototype(text, keep, size_of=size_of)
        except ValueError as e:
            m = re.search(r"unknown calling convention (\S+)", str(e))
            raise OutOfScope(f"calling convention {m.group(1)}" if m else f"a prototype not read: {text}") from e
        except KeyError as e:
            raise OutOfScope(f"a register not modelled: {text}") from e
        self.convention = a.convention
        if self.convention not in ("__cdecl", "__stdcall", "__thiscall", "__fastcall", "__usercall", "__userpurge"):
            raise OutOfScope(f"calling convention {self.convention}")
        if not a.result:
            self.ret = []
        elif len(a.result) == 2:  # EDX:EAX
            self.ret = [("EAX", 4), ("EDX", 4)]
        elif a.result_type.strip() == "undefined":  # a CRT function the database has no type for: the word in EAX, whole
            self.ret = [("EAX", 4)]
        else:
            r = a.result[0]
            if r.kind == "reg" and r.bits is None:  # a type the model does not know the size of
                size = type_size(a.result_type, "return", size_of)
                raise OutOfScope(f"a return of {size} bytes")
            if r.kind == "st" and r.reg != "ST0" or r.kind == "reg" and str(r) not in REG_NAMES:
                raise OutOfScope(f"return register {r}")
            self.ret = [("ST0", 10)] if r.kind == "st" else [(str(r), r.bits // 8)]
        self.args, self.arg_types, self.arg_names = [], [], []  # (location, size); the C type and name of each
        self.variadic = a.variadic
        if a.variadic and self.convention not in ("__cdecl", "__usercall"):
            raise OutOfScope(f"variadic {self.convention}")
        if a.implicit_this:  # Ghidra's own this of a __thiscall whose first parameter is not named so
            self.args.append(("ECX", 4))
            self.arg_types.append("void *")
            self.arg_names.append("this")
        for p in a.params:
            self.arg_types.append(p.type)
            self.arg_names.append(p.name or None)
            loc = p.locs[0]
            if loc.kind == "st":
                self.args.append((loc.reg, 10))
            elif loc.kind == "reg":
                if str(loc) not in REG_NAMES:
                    raise OutOfScope(f"argument register {loc}")
                self.args.append((str(loc), loc.bits // 8))
            else:
                size = type_size(p.type, "argument", size_of)
                if size == 10:
                    raise OutOfScope("a long double argument")
                self.args.append((("stk", loc.stack), size))
        st = sorted(x for x, _ in self.args if isinstance(x, str) and re.fullmatch(r"ST\d", x))
        if st != [f"ST{i}" for i in range(len(st))]:  # the callee pops them from the top: none skipped, none twice
            raise OutOfScope(f"x87 arguments {st}")
        self.x87_args = len(st)
        self.stack_bytes = a.stack_bytes()
        self.purge = self.stack_bytes if self.convention in abi.PURGING else 0
        self.purge_convention = self.purge  # (Protos.get puts the RET's in purge)
        self.keep = set(a.keep)
    def key(self):
        """what a call by this prototype takes and leaves: arguments, results, purge, keepregs, noreturn"""
        return (tuple(self.args), tuple(self.ret), self.purge, tuple(sorted(self.keep)), self.noreturn, self.variadic)


CLEANUP_WALK = 48  # instructions


def cleanup_steps(side, at):
    """deferred_cleanup's steps from the address at: the straight run (a JMP followed), until anything but a PUSH, a call
    of a function with a prototype, an instruction leaving ESP alone"""
    for _ in range(CLEANUP_WALK):
        ins = side.lift(at)
        mnem = ins.mnem.replace(" ", "")
        m = re.match(r"ADDESP,(0x[0-9a-fA-F]+|\d+)$", mnem)
        if m:
            yield "add", int(m.group(1), 0)
            return
        word = ins.mnem.split()[0]
        if word == "PUSH":
            yield "push", 4
        elif word == "CALL":
            t = ins.target if ins.ctl == "CALL" else ins.static if ins.ctl == "CALLIND" else None
            if t is None:
                return
            if side.internal(t):  # (the program header's adapter _call: __cdecl, the caller removes its words)
                yield "call", 0
                at += ins.length
                continue
            try:
                q = side.protos.get(t)
            except OutOfScope:
                return
            if q.noreturn or (q.variadic and q.purge):
                return
            yield "call", q.purge
        elif word == "JMP" and ins.ctl == "BRANCH":
            at = ins.target
            continue
        elif getattr(ins, "ctl", None) is not None or re.match(r"[A-Z]+ESP,", mnem) or word in ("POP", "POPAD", "POPFD", "PUSHAD", "PUSHFD",
                                                                                "LEAVE", "ENTER", "RET", "INT3", "HLT"):
            return
        at += ins.length


def at_site(p, side, after, word=None):
    """a variadic prototype as one call site uses it: the caller's removal right after the call - ADD ESP,N and POP
    ECX/EDX (MSVC's way of removing one word), every one in a row (ADD ESP,4; POP ECX: 8, review 349baac F-11; a
    word more than the arguments is only one more compared) - removes the fixed arguments and those more, a word each.
    But a POP ECX right before a RET after an ADD ESP that pops the entry's ECX untouched (word(n): the word n bytes
    past the call's return address, as it stands at the call) is the epilogue's - MSVC's slot of a local made by PUSH
    ECX at the entry (ADD ESP,0x18; POP ECX; RET). Any other word popped there is an
    argument (review c2fd657 #1: PUSH 2; PUSH 1; CALL V; ADD ESP,4; POP ECX; RET passes two); were in.ECX itself an
    argument, it is the same word on a side that counts it or not"""
    if not p.variadic:
        return p
    n, at, first = 0, after, None
    while True:
        ins = side.lift(at)
        first = first or ins
        mnem = ins.mnem.replace(" ", "")
        m = re.match(r"ADDESP,(0x[0-9a-fA-F]+|\d+)$", mnem)
        k = int(m.group(1), 0) if m else 4 if re.match(r"POPE(CX|DX)$", mnem) else None
        if k == 4 and n and mnem == "POPECX" and side.lift(at + ins.length).mnem.replace(" ", "").startswith("RET") \
                and word is not None and word(n) is sym(32, "in.ECX"):
            break
        if k is None:
            break
        n += k
        at += ins.length
    if not n and equiv_rules.on("deferred_cleanup"):
        n = equiv_rules.deferred_cleanup(cleanup_steps(side, after)) or 0
        if n:
            equiv_rules.used(RULE_LOG[0], "deferred_cleanup")
    if not n or n < p.stack_bytes or (n - p.stack_bytes) % 4:
        raise OutOfScope(f"a variadic call returning to 0x{after:08x} ({first.mnem}): its arguments not counted")
    import copy
    q = copy.copy(p)
    q.args = p.args + [(("stk", 4 + p.stack_bytes + 4 * i), 4) for i in range((n - p.stack_bytes) // 4)]
    q.arg_types = p.arg_types + [None] * (len(q.args) - len(p.args))
    q.arg_names = p.arg_names + [None] * (len(q.args) - len(p.args))
    return q


BUFFERS = "equiv_buffers.csv"  # address,pointer,bytes,why: a callee reaching that many bytes through that parameter


def with_convention(t, conv):
    """the prototype text t with the calling convention conv written in (the bridge gives it apart)"""
    if conv and conv != "unknown" and conv not in t:
        t = re.sub(r"^(.*?)\s*(\b[^\s(]+\s*\()", lambda mm: f"{mm.group(1)} {conv} {mm.group(2)}", t, 1)
    return t


RULES = 4  # the checker's rule version a verdict is made with (raised when a hole is found in a rule)
# 3: B5 drops only values made of unwritten stack bytes alone (garbage_only); the B5 filter of a24389f..39c2fc3 (still
# rule 2) dropped any value with one such byte - the verdicts made with those tools are refused (UNSOUND_TOOLS), not
# all of rule 2
# 4: a fault only B makes (TRAPS: a zero divisor, INT_MIN / -1, a NULL pointer's field) is a difference - rules 2 and
# 3 proved a dropped check of a divisor or a pointer by the values alone (review 349baac P1-3)
UNSOUND_RULES = frozenset({1, 2, 3})  # rule versions found unsound: their verdicts are checked again, no other
# (rule version, tool_sha256) of checkers found unsound within a rule version: a24389f..39c2fc3 (one checker, its
# TOOL_FILES as a checkout with CRLF and with LF) - review c9790a8; the development branch's literal_pair@1 (eb2ed28,
# 842ea8b, 41fd244, 19461ab: one checker, LF and CRLF), whose id main's squash took for another rule - review 09f60da #4
UNSOUND_TOOLS = frozenset({
    (2, "8711482f5b00b79efb60260a23497d92f4d8089326d9a39091721f83dda08f7a"),
    (2, "9c754ba7d0ae06605ad0978afd60f63f2cccc98be0ea82850fda691f0b6d0c9a"),
    (3, "2ab8435b19c36b4619d18a5a52a9f05725a8798ac6c12d93066c1f3989440cfe"),
    (3, "bee161dfb112f5ed319a4094128a94931735569351eb7709cd9e910489aa407a"),
    # rule 4 of b860ab3 (LF, CRLF): it skipped comparing B's values where A's TRAP_TBL said "faults" - an address
    # past the image, which may be mapped (review of 0613592 #1)
    (4, "e3495f4fcf8b6f563d2ce2cd7eb6a9f2895f7cc3d032f71cf854b2ba138f345a"),
    (4, "1fd247e37b12414eedab647095d260a2d1e8f85c7aad9846deff5b24fb72dc6c"),
})


def unsound(r):
    """why a verdict record (proven_static.jsonl) is made by a rule found unsound - no rule version, one of
    UNSOUND_RULES, a checker of UNSOUND_TOOLS, a proof rule it used that is in equiv_rules.UNSOUND - else None; every
    admission asks this"""
    v = r.get("rule_version")
    if not v or v in UNSOUND_RULES:
        return f"a rule version found unsound ({v})"
    if (v, r.get("tool_sha256")) in UNSOUND_TOOLS:
        return f"a checker found unsound (rule {v}, tool {str(r.get('tool_sha256'))[:12]})"
    return equiv_rules.revoked(r.get("facts"))


class FactLog:
    """the database's facts a check read (prototypes and ABI of callees, call sites, imports, types, buffers, kills,
    code units): their keys, noted at every read - a cached answer too; frames collect a part's own keys (a contract
    memoised replays them)"""

    def __init__(self):
        self.frames = [set()]

    def reset(self):
        self.frames = [set()]

    def note(self, *key):
        for f in self.frames:
            f.add(key)

    def push(self):
        self.frames.append(set())

    def pop(self):
        got = self.frames.pop()
        for f in self.frames:
            f |= got
        return got

    def keys(self):
        return sorted(self.frames[0], key=lambda k: json.dumps(k))


def _noted(obj, *key):
    log = getattr(obj, "log", None)
    if log is not None:
        log.note(*key)


def _contracts_of(protos, bridge):
    c = getattr(protos, "contracts", None)
    if c is None and getattr(protos, "original", None) and bridge is not None:
        import equiv_contract
        c = protos.contracts = equiv_contract.Contracts(Image(protos.original), protos,
                                                        {int(e[0], 16) for e in bridge.call("funclist")}, bridge)
        c.warm_load()
    return c


def fact_value(protos, bridge, key):
    """a fact's value as the database gives it now (the journal's lines, the bridge's answers) - what facts_sha256
    is over"""
    kind, x = key[0], key[1]
    if kind == "rule":  # a proof rule the check used: its version, or "revoked" (equiv_rules)
        return equiv_rules.fact_value(x, key[2])
    res = (lambda a: bridge.call("resolve", at=hex(a)) if bridge is not None else {})
    if kind == "proto":
        r = res(x)
        return [protos.text.get(x), protos.keep.get(x), r.get("signature"), r.get("convention"), r.get("storage"),
                r.get("stack_purge"), (r.get("function") or {}).get("entry")]
    if kind == "site":
        return protos.callsites.get(x)
    if kind == "buffer":
        rows = protos.buffers.get(x)  # (one row: the value it always was - facts of the rest do not move)
        return None if not rows else list(next(iter(rows.items()))) if len(rows) == 1 else \
            sorted([k, v] for k, v in rows.items())
    if kind == "import_buffer":  # equiv_buffers.csv's rows of an import by its name (import_buffers)
        return sorted([k, v] for k, v in (getattr(protos, "import_buffers", {}).get(x) or {}).items()) or None
    if kind == "out":  # the parameters equiv_out.csv says the callee (or the call at a site) reads none of the bytes of
        return sorted([p, n] for p, n in (getattr(protos, "outs", {}).get(x) or {}).items()) or None
    if kind == "cstr":  # the parameters equiv_cstr.csv says the callee only reads a string through, and how much
        return sorted([p, n] for p, n in (getattr(protos, "cstr", {}).get(x) or {}).items()) or None
    if kind == "import":
        name = res(x).get("name")
        m = re.fullmatch(r"PTR_(.+)_[0-9a-fA-F]{8}", name or "")
        ext = [e for e in (bridge.call("externals") if bridge is not None else []) if m and e.get("name") == m.group(1)]
        return [name, ext]
    if kind == "type":
        return bridge.call("type", name=x).get("size") if bridge is not None else None
    if kind == "kills":
        return [e for e in (bridge.call("kills") if bridge is not None else []) if int(e["entry"], 16) == x]
    if kind == "abi":
        return (bridge.call("abi", at=hex(x)) if bridge is not None else {}).get("input_registers")
    if kind == "unit":
        return res(x).get("code_unit")
    if kind == "closed_world":  # what the whole program's calls through a pointer do with the register; "EDX-in":
        c = _contracts_of(protos, bridge)  # whether a function whose address is taken reads EDX at its entry
        if c is None:
            return None
        return [c.edx_in()] if x == "EDX-in" else [sorted(c.pointer_reads(x))]
    if kind in ("function", "purge"):
        r = res(x)
        return r.get("function") if kind == "function" else [r.get("stack_purge"), (r.get("function") or {}).get("entry")]
    if kind == "slot_sites":  # the calls that can call the function through its slots (Contracts.slot_sites)
        c = _contracts_of(protos, bridge)
        if c is None:
            return None
        taken = [va for _, _, va in c.image.occurrences(struct.pack("<I", x))]
        got = c.slot_sites(x, [va for va in taken if not equiv_rules.rsrc_no_address(c._section_name(va))])
        return None if got is None else [list(s) for s in got]
    raise ValueError(f"no such fact: {key}")


# facts whose value is an obligation, not an assumption: a proof made with a larger one holds with a smaller one.
# closed_world - the bytes of a register the program's calls through a pointer may read after the callee - goes only
# into what a contract compares (Contract.read -> the outputs; pointer_reads is called from _readers alone, a test
# keeps it so): fewer readers, fewer bytes to be equal. A value of one made a premise of a proof would end this
MONOTONE = {"closed_world": "subset"}


def monotone_values(protos, bridge, keys):
    """{json of the key: its value now} of the MONOTONE facts among keys: a record keeps them (facts_values) - one
    that cannot be read now a value of its own, as facts_sha256 has it"""
    out = {}
    for k in keys:
        if k[0] in MONOTONE:
            try:
                out[json.dumps(list(k))] = fact_value(protos, bridge, tuple(k))
            except Exception as e:
                out[json.dumps(list(k))] = f"<{type(e).__name__}>"
    return out


def _within(now, made):
    """a closed_world value now ([bytes]) within the one a proof was made with"""
    try:
        return set(now[0]) <= set(made[0])
    except (TypeError, IndexError):
        return False


def facts_sha256(protos, bridge, keys, made=None):
    """sha256 of the facts' keys and their values now. made: a record's facts_values - a MONOTONE fact whose value now
    is within the one recorded counts as the recorded one (the proof holds with fewer readers), any other as it is"""
    rows = []
    for k in keys:
        try:
            v = fact_value(protos, bridge, tuple(k))
        except Exception as e:  # a fact that cannot be read now is a value of its own
            v = f"<{type(e).__name__}>"
        was = (made or {}).get(json.dumps(list(k)))
        if k[0] in MONOTONE and was is not None and _within(v, was):
            v = was
        rows.append([list(k), v])
    return hashlib.sha256(json.dumps(rows, sort_keys=True, default=str).encode()).hexdigest()


def import_param_names(text, parsed=None):
    """the names of an import's parameters for equiv_buffers.csv's rows (import_buffers): Proto's when the prototype
    parsed (parsed: its arg_names), else the last word of each parameter's text; "" for one that is no identifier
    (char buf[260]) or not one parameter's alone (unnamed LPDWORD, LPDWORD) - no row names it"""
    pm = re.search(r"\((.*)\)\s*$", text)
    words = [(re.findall(r"\w+", x) or [""])[-1] for x in _split(pm.group(1) if pm else "")
             if x.strip() and x.strip() != "void"]
    if parsed is not None and len(parsed) == len(words):
        words = [n or "" for n in parsed]
    return [n if re.fullmatch(r"[A-Za-z_]\w*", n) and words.count(n) == 1 else "" for n in words]


def stdcall_decorated(name):
    """the prototype an import's decorated __stdcall name states - _BinkOpen@8: two argument words, the callee taking
    them off - for a DLL the database has no externals of (its words only: int each, the result EAX); None when the
    name is not of that form"""
    m = re.fullmatch(r"_([A-Za-z_]\w*)@(\d+)", name)
    if m is None or int(m.group(2)) % 4:
        return None
    args = ", ".join(f"int a{i}" for i in range(int(m.group(2)) // 4))
    p = Proto(f"int __stdcall {m.group(1)}({args or 'void'})")
    p.import_name = m.group(1)
    p.import_params = [f"a{i}" for i in range(int(m.group(2)) // 4)]
    return p


class Protos:
    """prototypes by entry: the journal's last one (names_signatures.csv); the bridge's signature for the rest"""

    def __init__(self, project_dir, bridge=None):
        """project_dir: the project's folder (the default layout) or its ProjectResources"""
        import csv
        from retools.core import resources
        res = resources.of(project_dir)
        self.project_dir = res.project_dir  # (equiv_contract.Contracts: the project's CRT names)
        self.text, self.keep, self.bridge, self.cache = {}, {}, bridge, {}
        self.log = None  # a FactLog: the facts a check reads (Program's)
        self.buffers = {}  # callee -> {pointer parameter: its bytes, names of parameters multiplied and constants}
        self.import_buffers = {}  # import's name -> {pointer parameter: its bytes, [p] the word at p}
        b = res.path("buffers")
        if b.exists():
            with open(b, encoding="utf-8", newline="") as f:
                for row in csv.DictReader(ln for ln in f if not ln.startswith("#")):
                    terms = [x.strip() for x in row["bytes"].split("*")]
                    at = row["address"].strip()
                    if re.fullmatch(r"0x[0-9a-fA-F]+", at):
                        self.buffers.setdefault(int(at, 16), {})[row["pointer"].strip()] = terms
                    else:  # an import by its name: a row per pointer parameter (import_buffers)
                        self.import_buffers.setdefault(at, {})[row["pointer"].strip()] = terms
        # callee entry or call site -> {pointer parameter: how many bytes the callee does not read of what it is
        # given there - it may write them} (equiv_out.csv: out_params)
        self.outs = {}
        o = res.path("outs")
        if o.exists():
            with open(o, encoding="utf-8", newline="") as f:
                for row in csv.DictReader(ln for ln in f if not ln.startswith("#")):
                    self.outs.setdefault(int(row["address"], 16), {})[row["pointer"].strip()] = int(row["bytes"], 0)
        # callee -> {parameter it only reads a string through: the parameter giving how many bytes (None: up to its
        # NUL)} (equiv_cstr.csv: literal_pair)
        self.cstr = {}
        c = res.path("cstr")
        if c.exists():
            with open(c, encoding="utf-8", newline="") as f:
                for row in csv.DictReader(ln for ln in f if not ln.startswith("#")):
                    self.cstr.setdefault(int(row["address"], 16), {})[row["pointer"].strip()] = \
                        (row.get("bytes") or "").strip() or None
        self.callsites = {}  # call site -> its prototype (names_callsites.csv: Ghidra's Override Signature)
        cs = res.path("callsites")
        if cs.exists():
            with open(cs, encoding="utf-8", newline="") as f:
                for row in csv.reader(ln for ln in f if not ln.startswith("#")):
                    if len(row) >= 2 and row[0].startswith("0x"):
                        self.callsites[int(row[0], 16)] = row[1] or None  # an empty one: cleared
        self.imports = None
        with open(res.path("signatures"), encoding="utf-8", newline="") as f:
            for row in csv.reader(ln for ln in f if not ln.startswith("#")):
                if len(row) < 3 or not row[0].startswith("0x"):
                    continue
                a = int(row[0], 16)
                if row[1] == "keepregs":
                    self.keep[a] = row[2].split()
                else:
                    self.text[a] = row[2]

    def type_size(self, name):
        """the size of a type of the database (the bridge), None when not known (or a placeholder of one byte)"""
        if self.bridge is None:
            return None
        _noted(self, "type", name)
        key = ("type", name)
        if key not in self.cache:
            try:
                n = self.bridge.call("type", name=name).get("size")
            except Exception:
                n = None
            self.cache[key] = n if isinstance(n, int) and n > 1 else None
        return self.cache[key]

    def proto(self, text, keep=()):
        """Proto(text, keep) - a type the ABI model does not size taken by va_list_size (the database's, a fact) -
        the facts that read kept on it (Proto.facts)"""
        facts = []

        def size_of(name):
            if not equiv_rules.on("va_list_size"):
                return None
            n = equiv_rules.va_list_size(name, self.type_size)
            if n is not None:
                facts.extend([("type", name), ("rule", "va_list_size", equiv_rules.RULESET["va_list_size"].version)])
            return n
        p = Proto(text, keep, size_of)
        p.facts = tuple(facts)
        self.replay(p)
        return p

    def replay(self, p):
        """the facts a prototype's making read, noted for the check taking it (a cached one too)"""
        for k in getattr(p, "facts", ()):
            _noted(self, *k)
        return p

    def at_callsite(self, site):
        """the prototype the journal gives the call at site, None when it gives none"""
        _noted(self, "site", site)
        _noted(self, "out", site)
        t = self.callsites.get(site)
        if t is None:
            return None
        key = ("site", site)
        if key not in self.cache:
            try:
                self.cache[key] = self.proto(t)
                if site in self.outs:  # (its own copy: the call's out_params rows go with it to B's call of the target)
                    import copy
                    self.cache[key] = copy.copy(self.cache[key])
                    self.cache[key].outs = dict(self.outs[site])
            except (ValueError, OutOfScope, KeyError, IndexError) as e:
                self.cache[key] = OutOfScope(f"the call site 0x{site:08x}'s prototype: {e}")
        if isinstance(self.cache[key], OutOfScope):
            raise self.cache[key]
        return self.replay(self.cache[key])

    def of_import(self, slot):
        """the prototype of the import whose IAT word is at slot (the bridge's externals, by the slot's name
        PTR_<name>_<slot>; its stack bytes the DLL's own count), None when not known"""
        if self.bridge is None:
            return None
        _noted(self, "import", slot)
        if self.imports is None:
            self.imports = {}
            for e in self.bridge.call("externals"):
                if e.get("typed") and e.get("prototype"):
                    self.imports[e["name"]] = (with_convention(e["prototype"], e.get("convention")),
                                               e.get("stack_bytes"))
        key = ("import", slot)
        if key not in self.cache:
            name = self.bridge.call("resolve", at=hex(slot)).get("name") or ""
            m = re.fullmatch(r"PTR_(.+)_([0-9a-fA-F]{8})", name)
            got = self.imports.get(m.group(1)) if m and int(m.group(2), 16) == slot else None
            p, parsed = None, False
            if got is not None:
                try:
                    p, parsed = Proto(got[0]), True
                except (ValueError, OutOfScope, KeyError, IndexError):
                    p = self._import_words(got[0], got[1])
                # the DLL's own count of argument bytes is what a __stdcall import takes off the stack; a __cdecl one
                # (libxml2, zlib) takes off none
                cdecl = "__cdecl" in got[0].split("(")[0]
                if p is not None and (not isinstance(got[1], int) or got[1] != p.purge) and not (cdecl and p.purge == 0):
                    p = None
                if p is not None:  # its name and its parameters' names as the DLL's prototype has them (the words
                    p.import_name = m.group(1)  # of _import_words are a0, a1...): equiv_buffers.csv's rows of it
                    p.import_params = import_param_names(got[0], p.arg_names if parsed else None)
            elif m and int(m.group(2), 16) == slot:
                p = stdcall_decorated(m.group(1))
            self.cache[key] = p
        return self.cache[key]

    def _import_words(self, text, stack_bytes):
        """an import's prototype in the DLL's own types (HKEY, LSTATUS): its words - the database's size of the
        result's type (4: EAX; void: none), a word per parameter when the DLL's stack bytes are 4 per parameter"""
        m = re.match(r"\s*(.+?)\s*(__\w+)\s+(\w+)\s*\((.*)\)\s*$", text)
        if m is None or not isinstance(stack_bytes, int):
            return None
        rt, conv, name, params = m.groups()
        params = [x for x in _split(params) if x.strip() and x.strip() != "void"]
        if any("..." in x for x in params) or stack_bytes != 4 * len(params):
            return None
        rt = rt.strip()
        if rt != "void" and not rt.endswith("*") and self.type_size(rt) != 4:
            return None
        args = ", ".join(f"int a{i}" for i in range(len(params)))
        try:
            return Proto(f"{'void' if rt == 'void' else 'int'} {conv} {name}({args or 'void'})")
        except (ValueError, OutOfScope, KeyError, IndexError):
            return None

    def get(self, addr):
        _noted(self, "proto", addr)
        p = self.cache.get(addr)
        if p is None:
            try:
                t = self.text.get(addr)
                if t is None and self.bridge is not None:
                    r = self.bridge.call("resolve", at=hex(addr))
                    f = r.get("function") or {}
                    if f.get("entry") and int(f["entry"], 16) == addr and r.get("signature"):
                        t = r["signature"]
                        if r.get("storage") is not None:
                            raise OutOfScope("custom storage without a journal prototype")
                        t = with_convention(t, r.get("convention"))
                if t is None:
                    raise OutOfScope("no prototype")
                p = self.proto(t, self.keep.get(addr, ()))
                if self.bridge is not None:  # the purge as the database has it (from the function's RET)
                    r = self.bridge.call("resolve", at=hex(addr))
                    if isinstance(r.get("stack_purge"), int) and 0 <= r["stack_purge"] < 0x10000 and \
                            int((r.get("function") or {}).get("entry", "0"), 16) == addr:
                        p.purge = r["stack_purge"]  # (Ghidra's 0x7fffffff, UNKNOWN_STACK_DEPTH_CHANGE - no RET,
                        # a tail JMP: the prototype's convention)
            except OutOfScope as e:
                p = OutOfScope(f"callee 0x{addr:08x}: {e}")
            self.cache[addr] = p
        if isinstance(p, OutOfScope):
            raise p
        return self.replay(p)


# ================================================================ machine state
_PCTX = None


def pctx():
    global _PCTX
    if _PCTX is None:
        import pypcode
        _PCTX = pypcode.Context("x86:LE:32:default")
    return _PCTX


GPR = ["EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"]
FLAGS = ["CF", "PF", "AF", "ZF", "SF", "TF", "IF", "DF", "OF", "NT"]
X87 = [f"ST{i}" for i in range(8)] + ["FPUControlWord", "FPUStatusWord", "FPUTagWord", "C0", "C1", "C2", "C3"]
SSE = [f"XMM{i}" for i in range(8)] + ["MXCSR"]
CANON = GPR + FLAGS + X87 + SSE + ["FS_OFFSET", "GS_OFFSET", "DS", "ES", "SS", "CS", "FS", "GS"]
IGNORED = {"FPUInstructionPointer", "FPUDataPointer", "FPULastInstructionOpcode", "EIP"}  # written, never read back
FDEPTH = 0x7FF000  # a pseudo register past SLEIGH's: x87 pushes minus pops (SLEIGH shifts ST0..ST7, it has no TOP)
# pseudo registers past SLEIGH's, a byte each, 0 at the entry: 1 where the side may have faulted on its way - a load
# and a store do not fault and a division yields a value in the model, so a fault only B makes (a NULL check or a
# zero divisor's check it dropped) would be proven equal by the values alone (review 349baac P1-3). Compared at every
# exit: B may fault only where A may (B faulting less is no difference: the game does not crash there)
TRAPS = {"TRAP_DIV": 0x7FF010,  # #DE: a zero divisor, or a quotient past its register (INT_MIN / -1)
         "TRAP_NULL": 0x7FF011,  # a load or store through a NULL pointer: its address's non-constant part 0, the
         #                         constant a field's offset (|k| < NULL_PAGE)
         "TRAP_NULL0": 0x7FF012,  # the same of a pointer the entry gives (in.*, arg.*: one value the whole run) - kept
         #                          apart: the same on every arrival at a loop's cut, so carried over it (materialize)
         "TRAP_TBL": 0x7FF013}  # an element of a global (writable data, or outside the image) at an index faults
#                                 where its address leaves the image's mapped sections (review of ddaeaba #3: B reading
#                                 tbl[i] before the bounds check A makes) - inside them it reads, it does not fault
TRAP_WHAT = {"TRAP_DIV": "a division by zero or past its register (#DE)",
             "TRAP_NULL": "a load or store through a NULL pointer",
             "TRAP_NULL0": "a load or store through a NULL pointer",
             "TRAP_TBL": "a load or store of a global's element outside the image"}
NULL_PAGE = 0x10000
CALLEE_SAVED = ["EBX", "ESI", "EDI", "EBP"]
KEPT = ["DF", "FPUControlWord", "MXCSR"]  # the convention: DF clear, the rounding modes as they were - at every call
ESP0 = None                               # and at the return
RETURNS = ["EAX", "ECX", "EDX"]  # the scratch registers: the bytes a caller in the program may read after the call
# (equiv_contract) compared whatever the prototype says - the database's void or char may be wrong (a function
# void there returned its out in EAX, and a caller read it), so may a register it keeps without keepregs


def regs():
    """name -> (offset, size) of CANON; byte -> (name, offset, size) of the canonical register holding it"""
    if not hasattr(regs, "m"):
        R = pctx().registers
        regs.m = {n: (R[n].offset, R[n].size) for n in CANON + sorted(IGNORED) + ["AX", "AL", "AH", "CX", "CL", "DX",
                                                                              "DL", "BX", "BL", "SI", "DI", "BP"]}
        assert all(not (r.offset <= x < r.offset + r.size) for r in R.values() for x in [FDEPTH, *TRAPS.values()])
        regs.m["FDEPTH"] = (FDEPTH, 4)
        regs.m.update({n: (o, 1) for n, o in TRAPS.items()})
        regs.byte = {}
        for n in CANON + sorted(IGNORED) + ["FDEPTH", *TRAPS]:
            o, s = regs.m[n]
            for i in range(s):
                regs.byte[o + i] = (n, o, s)
    return regs.m


def esp0():
    return sym(32, "ESP0")


class State:
    """registers and stack slots as byte maps (byte -> (term, which byte of it)), memory as a term"""
    __slots__ = ("regs", "slots", "mem", "side", "esc", "seh")

    def __init__(self, side):
        self.regs, self.slots, self.mem, self.side = {}, {}, msym("M0"), side
        self.esc = ()  # the stack objects whose address escaped: (slot key, size, base term, (callee, argument))
        self.seh = None  # the frame's SEH record while it heads the chain (FS:[0] = a stack address), else None

    def copy(self):
        s = State.__new__(State)
        s.regs, s.slots, s.mem, s.side, s.esc = dict(self.regs), dict(self.slots), self.mem, self.side, self.esc
        s.seh = self.seh
        return s


def fs0():
    """FS:[0], the head of the thread's SEH chain"""
    return sym(32, "in.FS_OFFSET")


def assemble(parts):
    """[(term, byte index)] low byte first -> one term"""
    t0, i0 = parts[0]
    if i0 == 0 and t0.bits == 8 * len(parts) and all(t is t0 and i == k for k, (t, i) in enumerate(parts)):
        return t0
    pieces, k = [], 0
    while k < len(parts):
        t, i = parts[k]
        j = k + 1
        while j < len(parts) and parts[j][0] is t and parts[j][1] == i + (j - k):
            j += 1
        pieces.append(ext(t, 8 * i, 8 * (j - k)))
        k = j
    r = pieces[-1]
    for p in reversed(pieces[:-1]):
        r = cat(r, p)
    return r


def initial_reg_byte(b):
    h = regs() and regs.byte.get(b)
    if h is None:
        return sym(8, f"in.r{b:x}"), 0
    n, o, s = h
    if n == "ESP":
        return esp0(), b - o
    if n == "DF" or n in TRAPS:  # the convention: clear at every call; no fault before the entry
        return const(8, 0), 0
    return sym(8 * s, f"in.{n}"), b - o


def read_reg(S, off, size):
    return assemble([S.regs.get(off + i) or initial_reg_byte(off + i) for i in range(size)])


def write_reg(S, off, size, t):
    for i in range(size):
        S.regs[off + i] = (t, i)


def reg(S, name):
    o, s = regs()[name]
    return read_reg(S, o, s)


def set_reg(S, name, t):
    o, s = regs()[name]
    if t.bits != 8 * s:
        raise AssertionError(f"{name} {t.bits}")
    write_reg(S, o, s, t)


def trap(S, name, cond):
    """the side may fault here when cond (1 bit): into its TRAPS register name"""
    if not is_c(cond, 0):
        set_reg(S, name, bor(reg(S, name), zext(cond, 8)))


def null_trap(S, addr):
    """a load or store at addr (not the frame's) faults when it is a field of a NULL pointer: the address's
    non-constant part is 0 and its constant within NULL_PAGE - a global's address, an import, the TEB (FS) are no
    pointer of the function's; a constant address in the NULL page faults whatever the way (a NULL the code made
    itself: MOV EAX,[8] on a way where the compiler knows p is NULL - review of ddaeaba #1)"""
    k, d = linv(addr)
    if not d and 0 <= k < NULL_PAGE:
        trap(S, "TRAP_NULL0", const(1, 1))
        return
    if not d or not -NULL_PAGE < signed(k, 32) < NULL_PAGE or fs0() in d:
        return
    if any(x.op == "s" and isinstance(x.val, str) and x.val.startswith("stk.") for x in d):
        return  # an escaped stack object's base (object_name): the frame, never NULL (a local's &count)
    if any(k_ == 1 and all(c >= NULL_PAGE for c in _const_leaves(x) or [0]) for x, k_ in d.items()):
        return  # a global's address chosen on the way (ite of constants: one of two tables), indexed
    # a field's offset chosen on the way (ite of small constants: a switch's case) is the constant's part
    d = {x: k_ for x, k_ in d.items() if not all(signed(c * k_, 32) in range(-NULL_PAGE + 1, NULL_PAGE)
                                                 for c in _const_leaves(x) or [NULL_PAGE])}
    if d:
        base = mklin(32, 0, d)
        trap(S, "TRAP_NULL0" if _of_entry(base) else "TRAP_NULL", eq(base, const(32, 0)))


def _of_entry(t, seen=None):
    """t is made of what the entry gives (in.*, arg.* symbols, constants) alone: one value the whole run"""
    if t.op == "c":
        return True
    if t.op == "s":
        return isinstance(t.val, str) and t.val.startswith(("in.", "arg."))
    if t.op in ("load", "mcall", "callr", "uf") or t.bits == MEM:
        return False
    return all(_of_entry(a) for a in t.args)


def _const_leaves(t, depth=8):
    """the constants an if-then-else tree of constants may be, None when a leaf is no constant"""
    if t.op == "c":
        return [t.val]
    if t.op == "ite" and depth:
        a, b = _const_leaves(t.args[1], depth - 1), _const_leaves(t.args[2], depth - 1)
        return None if a is None or b is None else a + b
    return None


def div_trap(S, op, a, b, q):
    """x86 DIV/IDIV (p-code: a 2N-bit dividend EDX:EAX by the N-bit divisor extended) faults on a zero divisor and on a
    quotient past N bits: unsigned when the dividend's high half is not below the divisor; signed for a dividend that
    is its low half sign-extended (CDQ) only at INT_MIN / -1, else by the quotient itself. The divisor's N bits: an
    extension of N bits or fewer (MOVSX of a short folds into one sext), a constant that fits; another shape - by the
    quotient itself (review of ddaeaba #2)"""
    cond = eq(b, const(b.bits, 0))
    h = a.bits // 2
    if op in ("udiv", "sdiv") and h in (8, 16, 32):
        d = None
        if b.op in ("zext", "sext") and b.args[0].bits <= h and (b.op == "zext") == (op == "udiv"):
            d = ext(b, 0, h)
        elif b.op == "c" and (b.val >> h == 0 if op == "udiv" else sext(ext(b, 0, h), a.bits) is b):
            d = ext(b, 0, h)
        lo, hi = ext(a, 0, h), ext(a, h, h)
        past = bnot(eq(ext(q, h, h), const(h, 0))) if op == "udiv" else bnot(eq(sext(ext(q, 0, h), a.bits), q))
        if d is None:
            cond = bor(cond, past)
        elif op == "udiv":
            cond = bor(cond, ule(d, hi))
        else:
            cdq = eq(hi, ashr(lo, const(h, h - 1)))
            cond = bor(cond, ite(cdq, band(eq(lo, const(h, 1 << (h - 1))), eq(d, const(h, -1))), past))
    trap(S, "TRAP_DIV", cond)


class Frame:
    """what the stack holds at the entry: the return address at ESP0, the arguments above it up to argend"""
    UNDEF = [0]

    def __init__(self, argend):
        self.argend = argend

    def byte(self, S, off):
        if 0 <= off < 4:
            return sym(32, "RET0"), off
        if 4 <= off < self.argend:
            return sym(32, f"arg.{off & ~3:x}"), off & 3
        if off < 0:
            Frame.UNDEF[0] += 1
            t = sym(8, f"undef.{S.side}.{Frame.UNDEF[0]}")
            S.slots[off] = (t, 0)
            return t, 0
        raise OutOfScope(f"a stack access above the arguments (ESP0+0x{off:x})")


ALIGNED = 1 << 28  # the stack slots of an aligned frame (AND ESP,-16): keys -k*ALIGNED + their offset from its base
ALIGNED_TOP = 8  # the bytes of it at and above the base: MSVC's PUSH EBX; MOV EBX,ESP; SUB ESP,8; AND ESP,-16; ADD ESP,4;
# PUSH EBP, and a copy of the return address above that - in the gap the SUB keeps, which the code does not use through
# ESP0 (frame_key: only where such a gap can be, the bytes ANDed that far below the saved word)


def aligned_rel(key):
    """the offset from its aligned frame's base of a slot key past ALIGNED, else None"""
    if key > -ALIGNED // 2:
        return None
    return (key + ALIGNED // 2) % ALIGNED - ALIGNED // 2


def read_slot(S, F, off, n):
    rel = aligned_rel(off)
    if rel is not None:
        if rel + n > ALIGNED_TOP or rel < -0x40000:
            raise OutOfScope(f"a stack access outside the aligned frame (its base{rel:+#x}, {n} bytes)")
        return assemble([S.slots.get(off + i) or slot_byte0(S, off + i) for i in range(n)])
    if off + n > F.argend or off < -0x40000:
        raise OutOfScope(f"a stack access outside the frame and the arguments (ESP0{off:+#x}, {n} bytes)")
    return assemble([S.slots.get(off + i) or F.byte(S, off + i) for i in range(n)])


def write_slot(S, F, off, t):
    n = t.bits // 8
    rel = aligned_rel(off)
    if rel is not None:
        if rel + n > ALIGNED_TOP or rel < -0x40000:
            raise OutOfScope(f"a stack store outside the aligned frame (its base{rel:+#x})")
        for i in range(n):
            S.slots[off + i] = (t, i)
        return
    if off + n > F.argend or off < -0x40000:
        raise OutOfScope(f"a stack store outside the frame and the arguments (ESP0{off:+#x})")
    for i in range(n):
        S.slots[off + i] = (t, i)


# ================================================================ lifting: SLEIGH p-code per instruction
class Insn:
    __slots__ = ("addr", "length", "next", "mnem", "ops", "ctl", "target", "static", "table")


CTL = {"BRANCH", "CBRANCH", "BRANCHIND", "CALL", "CALLIND", "RETURN"}


def vn(v):
    return (v.space.name, v.offset, v.size)


class Side:
    """one program to lift: its image; A (the original: calls are calls, a JMP to another function's entry is a tail
    call) or B (the replacement: code in the solution's section is followed into - CALL pushes, RET pops its own
    return address - and anything outside it is the program's, called)"""

    def __init__(self, name, image, protos, entries, own_entry, frame, inline_range=None):
        self.name, self.image, self.protos, self.entries = name, image, protos, entries
        self.imports = False  # its IAT words are the original's imports (check)
        self.own, self.frame, self.inline = own_entry, frame, inline_range
        self.cache = {}
        self.ftol = set()  # the CRT's _ftol/_ftol2_sse (Program.ftol)
        self.contracts = None  # the program's (Program.contracts): a callee's footprint through a pointer
        self.aligns = {}  # an aligned frame's base term (AND ESP,-2^k) -> (its key index, the ESP0 offset ANDed)
        self.scan_failed = None  # why a way of the frame's walk was left
        self.scan = None  # the frame as its code uses it (scan_frame): where extents are assumed (ASSUME), else None
        self.over = {}  # a stack object's name -> the bytes the other side's frame gives it (check)
        self.asked = {}  # a stack object's name -> the bytes it was given
        self.assumed = {}  # the same, of the ones whose bytes only the frames' use says
        self.recursion = None  # the replacement calling itself (self_entry): (its function, the hook's call, prototype)
        self.rep_rounds = {}  # a REPE/REPNE CMPS/SCAS of a count set just before it -> that count (Cfg._rep_known)
        self.follow = frozenset()  # functions of the program followed into as its own code (wrapper_follow)

    def extent(self, key, top):
        """the bytes from key on of the object there as the frame's use says (scan_frame) - no proof of it: a byte the
        function only writes is read through a pointer, or the compiler would not have kept the store, and a byte it
        only reads is written through one: such bytes belong to the object below them, up to the next object that
        escapes or the SEH record; a byte both written and read is the function's own unless such a byte lies above
        it. Then the bytes nothing touches, up to the next touched one: what only a callee can be using"""
        R, W = self.scan[:2]
        b = self.next_object(key, top)
        evidence = [x for x in range(key, b) if (x in W) != (x in R)] if self.scan_failed is None else []
        end = max(max(evidence) + 1 if evidence else key, min(key + 4, b))  # (a word at least)
        return next((x for x in range(end, b) if x in W or x in R), b) - key

    def next_object(self, key, top):
        """the key above key where another object that escapes, or the SEH record, starts; top without one"""
        E, stop = self.scan[2:4]
        return min([k for k in E if key < k < top] + [k for k in stop if key < k < top] + [top])

    def canon(self, key, tag):
        """under ASSUME the name of the object at key whichever call on whichever path it escapes by first: its
        least way out on this side's walk (scan_frame) - one object, one name, on all paths and on both sides"""
        if self.scan is None or key not in self.scan[4]:
            return tag
        return min(self.scan[4][key], key=str)

    def lift(self, addr):
        ins = self.cache.get(addr)
        if ins is not None:
            return ins
        code = self.image.read_upto(addr, 16)
        try:
            tr = pctx().translate(code, addr, max_instructions=1)
            dis = pctx().disassemble(code, addr, max_instructions=1).instructions
        except Exception as e:
            raise OutOfScope(f"cannot lift 0x{addr:08x}: {e}")
        if not dis:
            raise OutOfScope(f"cannot decode 0x{addr:08x}")
        ins = Insn()
        ins.addr, ins.length = addr, dis[0].length
        ins.next = addr + ins.length
        ins.mnem = f"{dis[0].mnem} {dis[0].body}".strip()
        ops = []
        for op in tr.ops:
            name = op.opcode.name
            if name == "IMARK":
                continue
            ops.append((name, vn(op.output) if op.output is not None else None, [vn(v) for v in op.inputs]))
        ins.ops = ops
        ins.ctl = ops[-1][0] if ops and ops[-1][0] in CTL else None
        for k, (name, out, ins_) in enumerate(ops[:-1] if ins.ctl else ops):
            if name in CTL and not (name == "CBRANCH" and ins_[0][0] == "ram" and ins_[0][1] == ins.next):
                raise OutOfScope(f"control flow inside an instruction at 0x{addr:08x} ({ins.mnem})")
        ins.target = None
        ins.static = None
        ins.table = None
        if ins.ctl in ("BRANCH", "CBRANCH", "CALL"):
            t = ops[-1][2][0]
            if t[0] != "ram":
                raise OutOfScope(f"a p-code relative branch at 0x{addr:08x} ({ins.mnem}: a rep prefix)")
            ins.target = t[1]
        elif ins.ctl in ("CALLIND", "BRANCHIND"):  # through a constant slot: CALL/JMP dword ptr [addr]
            t = ops[-1][2][0]
            src = t if t[0] == "ram" else None
            for name, out, ins_ in ops[:-1]:
                if out == t and name in ("COPY", "LOAD"):
                    src = ins_[0] if name == "COPY" else ins_[1]
            if src is not None and src[0] == "ram" and src[2] == 4:
                ins.static = self.image.const_word(src[1], 4)
            elif src is not None and src[0] == "unique" and ins.ctl == "BRANCHIND":
                for name, out, ins_ in ops[:-1]:  # JMP [idx*4 + table]: a switch
                    if out == src and name == "INT_ADD":
                        k = [v for v in ins_ if v[0] == "const"]
                        if len(k) == 1:
                            ins.table = k[0][1]
        self.cache[addr] = ins
        return ins

    def table_entries(self, base, at):
        """a jump table's targets: the words from its base while each is code of the jump's own function (its
        entry to the next function's for the original, the solution's section near the jump for the replacement). Reading on past the
        table's real end only adds targets: at a switch, the index's condition says which are reached"""
        key = ("table", base)
        if key in self.cache:
            return self.cache[key]
        if self.inline is not None:
            lo, hi = max(self.inline[0], at - 0x10000), min(self.inline[1], at + 0x10000)
        else:
            es_ = sorted(self.entries)
            import bisect
            i = bisect.bisect_right(es_, at)
            lo = es_[i - 1] if i else self.image.base
            hi = es_[i] if i < len(es_) else lo + 0x10000
        out = []
        writable = (self.image.section(base) or ("", 0, 0, 0x80000000))[3] & 0x80000000
        others = self.image.jump_table_bases() - {base}
        for i in range(1024):
            if base + 4 * i in others:  # the next switch's table: an index past this one must be unreachable (PASTTABLE)
                break
            if writable:  # the replacement's section: code and data in one writable section
                b = base + 4 * i
                v = int.from_bytes(self.image.read(b, 4), "little") if self.image.section(b) else None
            else:
                v = self.image.const_word(base + 4 * i, 4)
            if v is None or not lo <= v < hi:
                break
            out.append(v)
        if writable and out and not self.image.range_read_only(base, 4 * len(out)):
            out = []
        if writable and out:
            self.cache[("ro", base)] = True
        self.cache[key] = out
        return out

    def internal(self, t):
        return self.inline is not None and self.inline[0] <= t < self.inline[1] or t in self.follow

    def calls(self, cfg):
        """the functions of the program the code of cfg calls: CALL, CALL through a constant slot (an adapter's
        _target), and any whose entry it moves into a register (MOV EAX,f; CALL EAX - a source calling a cast address)"""
        out = set()
        for n in cfg.succ:
            if isinstance(n, str):
                continue
            ins = self.lift(n[1])
            t = ins.target if ins.ctl == "CALL" else ins.static if ins.ctl == "CALLIND" else None
            if t is None and ins.ctl is None and len(ins.ops) == 1:
                name, out_, args = ins.ops[0]
                if name == "COPY" and out_[0] == "register" and out_[2] == 4 and args[0][0] == "const" and \
                        args[0][1] in self.entries:
                    t = args[0][1]
            if t is not None and not self.internal(t):
                out.add(t)
        return out

    def is_recursion(self, a, t):
        """the call at a is the replacement calling itself: a call of the function being checked, as the original's"""
        r = self.recursion
        return r is not None and t == r[0] and a != r[1]

    def is_tail(self, t):
        """a jump that leaves the function"""
        if self.inline is not None:
            return not self.internal(t)
        return t in self.entries and t != self.own

    def succ(self, node):
        """static successors: nodes (ctx, addr) and the markers EXIT / NORET"""
        ctx, a = node
        ins = self.lift(a)
        c = ins.ctl
        if c is None:
            return [(ctx, ins.next)]
        if c == "CBRANCH":
            return [(ctx, ins.target), (ctx, ins.next)]
        if any(op[0] == "CBRANCH" for op in ins.ops[:-1]):  # REP: on to the next instruction, or the control op's
            return list(dict.fromkeys([(ctx, ins.next)] + self._succ_ctl(node, ins)))
        return self._succ_ctl(node, ins)

    def _succ_ctl(self, node, ins):
        ctx, a = node
        c = ins.ctl
        if c in ("CALL", "CALLIND"):
            t = ins.target if c == "CALL" else ins.static
            if self.is_recursion(a, t):
                return [(ctx, ins.next)]
            if t is not None and self.internal(t):
                if len(ctx) >= 12:
                    raise OutOfScope("calls nested too deep (recursion?)")
                return [(ctx + (ins.next,), t)]
            if t is not None and self.protos.get(t).noreturn:
                return ["NORET"]
            return [(ctx, ins.next)]
        if c == "RETURN" or (c == "BRANCHIND" and ins.mnem.startswith("RET")):
            return self.pop(ctx)
        t = ins.target if c == "BRANCH" else ins.static
        if t is None and ins.table is not None:
            ts = self.table_entries(ins.table, a)
            if not ts:
                raise OutOfScope(f"a jump table not read at 0x{a:08x} ({ins.mnem})")
            return [(ctx, x) for x in dict.fromkeys(ts)]
        if t is None:
            if equiv_rules.on("tail_pointer"):
                return self.pop(ctx)
            raise OutOfScope(f"an indirect jump at 0x{a:08x} ({ins.mnem})")
        if self.is_tail(t):
            if self.protos.get(t).noreturn:
                return ["NORET"]
            return self.pop(ctx)
        return [(ctx, t)]

    @staticmethod
    def pop(ctx):
        return ["EXIT"] if not ctx else [(ctx[:-1], ctx[-1])]


# ---------------------------------------------------------------- p-code semantics
def b8(c):
    return zext(c, 8)


def ne0(x):
    return bnot(eq(x, const(x.bits, 0)))


X87_SIZES = (10,)


FCMP_ATOMS = {"FLOAT_LESS": "less", "FLOAT_EQUAL": "equal", "FLOAT_NAN": "nan", "f.less": "less", "f.equal": "equal",
              "f.nan": "nan"}  # fcmp's atoms: Z3 gives them the order of real numbers (_z1)


def fcmp(kind, a, b, pre):
    """a float comparison (kind: equal, notequal, less, lessequal) in one form whatever operand order the code has -
    IEEE 754: exactly one of a < b, a == b, b < a, unordered holds. In less(a, b), equal(a, b), nan with a before b
    (by id): notequal = !equal, less(b, a) = !(less(a, b) | equal | nan(a) | nan(b)), lessequal(a, b) = less(a, b) |
    equal, lessequal(b, a) = !(less(a, b) | nan(a) | nan(b)); x == x is !nan(x), x < x never. pre: the atoms' names (FLOAT_ exactly, f. by formula)"""
    nan = lambda x: uf(pre + ("NAN" if pre == "FLOAT_" else "nan"), 1, (x,))
    name = lambda k: pre + (k.upper() if pre == "FLOAT_" else k)
    equal = lambda x, y: bnot(nan(x)) if x is y else uf(name("equal"), 1, (x, y), commutative=True)
    if kind == "equal":
        return equal(a, b)
    if kind == "notequal":
        return bnot(equal(a, b))
    if a is b:
        return const(1, 0) if kind == "less" else bnot(nan(a))
    if kind == "lessequal":
        if b.id < a.id:
            return bnot(bor(uf(name("less"), 1, (b, a)), nan(a), nan(b)))
        return bor(fcmp("less", a, b, pre), equal(a, b))
    if b.id < a.id:
        return bnot(bor(uf(name("less"), 1, (b, a)), equal(a, b), nan(a), nan(b)))
    return uf(name("less"), 1, (a, b))


def fop(name, out_bits, args, S, commutative=False):
    """floating point: uninterpreted, rounded under the control word of its unit (x87 when an operand or the result
    is 80-bit, SSE otherwise)"""
    x87 = out_bits == 80 or any(a.bits == 80 for a in args)
    cw = reg(S, "FPUControlWord") if x87 else reg(S, "MXCSR")
    sizes = ".".join(str(a.bits) for a in args)
    if commutative:
        args = sorted(args, key=lambda x: x.id)
    return uf(f"{name}.{sizes}", out_bits, (cw,) + tuple(args))


# ---------------------------------------------------------------- floating point by formula (check(floats=True))
FLOAT_MODE = [False]  # the mode: a float value is the real number it holds, whatever its width
FLOAT_SEEN = [0]   # floating-point operations met (a proof with any is "proven-float")


def _fvalue(t):
    """the exact value of a float constant (32, 64 or 80 bits): a Fraction, "-0" for negative zero, None for an
    infinity or a NaN"""
    from fractions import Fraction
    w, v = t.bits, t.val
    if w in (32, 64):
        x = struct.unpack("<f" if w == 32 else "<d", v.to_bytes(w // 8, "little"))[0]
        if x != x or x in (float("inf"), float("-inf")):
            return None
        return "-0" if x == 0 and v >> (w - 1) else Fraction(x)
    if w == 80:
        sign, e, m = v >> 79, (v >> 64) & 0x7FFF, v & mask(64)
        if e == 0x7FFF:
            return None
        if m == 0:
            return "-0" if sign else Fraction(0)
        f = Fraction(m) * Fraction(2) ** ((e or 1) - 16383 - 63)
        return -f if sign else f
    return None


def _fbits(v, w):
    """the bits of the value v (_fvalue's) in a float of w bits, None where it has none exactly (80) or overflows"""
    from fractions import Fraction
    if v == "-0":
        return 1 << (w - 1)
    if w in (32, 64):
        try:
            return int.from_bytes(struct.pack("<f" if w == 32 else "<d", float(v)), "little")
        except (OverflowError, struct.error):
            return None
    if w == 80:
        if v == 0:
            return 0
        sign, a = (1, -v) if v < 0 else (0, v)
        e = a.numerator.bit_length() - a.denominator.bit_length()
        while Fraction(2) ** e > a:
            e -= 1
        while Fraction(2) ** (e + 1) <= a:
            e += 1
        m = a / Fraction(2) ** (e - 63)
        if m.denominator != 1 or not 0 < e + 16383 < 0x7FFF:
            return None
        return sign << 79 | (e + 16383) << 64 | m.numerator
    return None


def fconvert(name, x, w):
    """the constant x (an integer: FLOAT_INT2FLOAT, a float: FLOAT_FLOAT2FLOAT) as a float of w bits where it is one
    exactly, whatever the control word - FLD1, a float's and a double's 1.0 are one number; else None"""
    from fractions import Fraction
    v = Fraction(signed(x.val, x.bits)) if name == "FLOAT_INT2FLOAT" else _fvalue(x)
    b = None if v is None else _fbits(v, w)
    return const(w, b) if b is not None and _fvalue(const(w, b)) == v else None


def freal(x):
    """the real number a float term holds (an 80-bit term of no width of its own)"""
    w = x.bits
    if x.op == "uf" and x.val == f"fbits.{w}":
        return x.args[0]
    if x.op == "c":
        v = _fvalue(x)
        if v is not None:
            return uf(f"fconst.{v}", 80, ())
    return uf(f"freal.{w}", 80, (x,))


def ffloat(r, w):
    """the real number r in a float of w bits: rounding is the identity (FLOAT_MODE)"""
    if r.op == "uf" and r.val == f"freal.{w}":
        return r.args[0]
    if r.op == "uf" and r.val.startswith("fconst.") and not r.args:
        from fractions import Fraction
        k = r.val[7:]
        b = _fbits(k if k == "-0" else Fraction(k), w)
        if b is not None:
            return const(w, b)
    return uf(f"fbits.{w}", w, (r,))


def freal_neg(r):
    """-r of a real term: a constant's sign changed in place, a double negation gone"""
    if r.op == "uf" and r.val.startswith("fconst."):
        k = r.val[7:]
        return uf("fconst." + ("0" if k == "-0" else "-0" if k == "0" else k[1:] if k[0] == "-" else "-" + k), 80, ())
    if r.op == "uf" and r.val == "f.neg":
        return r.args[0]
    return uf("f.neg", 80, (r,))


def fop_real(name, w, args, commutative=False):
    """a floating-point operation as a function of the real numbers it takes (no control word, no width), its
    result in a float of w bits; a difference is the sum with the second operand's sign changed, and a product's or
    quotient's sign is outside it (both exact in IEEE arithmetic, a NaN's sign apart)"""
    FLOAT_SEEN[0] += 1
    xs = tuple(freal(a) for a in args)
    if name == "sub":
        name, commutative, xs = "add", True, (xs[0], freal_neg(xs[1]))
    minus = False
    if name in ("mult", "div"):
        bare = tuple(x.args[0] if x.op == "uf" and x.val == "f.neg" else x for x in xs)
        minus = sum(a is not b for a, b in zip(xs, bare)) % 2 == 1
        xs = bare
    flat = equiv_rules.float_assoc(name, xs) if equiv_rules.on("float_assoc") else None
    if flat is not None:
        FIRED.add("float_assoc")
        xs = flat
    if name == "neg":
        return ffloat(freal_neg(xs[0]), w)
    r = uf("f." + name, 80, xs, commutative)
    return ffloat(freal_neg(r) if minus else r, w)


class Exec:
    """one side's instruction semantics over a State"""

    def __init__(self, side, solver=None):
        self.side = side
        self.F = side.frame
        self.solver = solver
        self.reach = None  # the reach condition of the node being run (explore)
        self.disps = []  # the constants of the instruction being run (step)
        self._lit = {}  # literal_pair's guard: term id -> it holds an address of a literal taken for the original's
        # the frame's slots a literal's address was stored to (their keys, frame_key; None: one not known) - a stack
        # object over one of them goes to no callee (escape)
        self._lit_slots = set()
        self.fs0_other = False  # a store to FS:[0] of something else than a record of the frame or a read of FS:[0]
        self.fs0_why = None  # why, when it is the unlink of a record whose function has try blocks (check_exits)

    def literal(self, off, size):
        """off as B's code means it: a word of B's own string literal is the literal's base symbol plus its offset
        (literal_pair) - a term that stays one through any arithmetic; else None"""
        img = self.side.image
        if size != 4 or self.side.name != "B" or not img.literal_map or not equiv_rules.on("literal_pair"):
            return None
        got = equiv_rules.literal_pair(img.literal_map, off)
        if got is None:
            return None
        img.literals_used = True
        equiv_rules.used(img.rule_log, "literal_pair")
        return add(sym(32, equiv_rules.literal_sym(got[0])), const(32, got[1]))

    def read(self, S, U, v):
        sp, off, size = v
        if sp == "const":
            return self.literal(off, size) or const(8 * size, off)
        if sp == "register":
            if regs() and regs.byte.get(off, ("",))[0] in IGNORED:  # EIP and the x87 pointers: this instruction's
                return assemble([U.get(("r", off + i)) or initial_reg_byte(off + i) for i in range(size)])
            return read_reg(S, off, size)
        if sp == "unique":
            return assemble([U[off + i] for i in range(size)])
        if sp == "ram":
            return self.mem_read(S, self.literal(off, 4) or const(32, off), size)
        raise OutOfScope(f"space {sp}")

    def write(self, S, U, v, t):
        sp, off, size = v
        if t.bits != 8 * size:
            t = zext(t, 8 * size) if t.bits < 8 * size else ext(t, 0, 8 * size)
        if sp == "register":
            if regs() and regs.byte.get(off, ("",))[0] in IGNORED:
                for i in range(size):
                    U[("r", off + i)] = (t, i)
            else:
                write_reg(S, off, size, t)
        elif sp == "unique":
            for i in range(size):
                U[off + i] = (t, i)
        elif sp == "ram":
            self.mem_write(S, self.literal(off, 4) or const(32, off), t)
        else:
            raise OutOfScope(f"write to space {sp}")

    @staticmethod
    def float_op(name, ob, xs):
        """FLOAT_MODE: a p-code float operation on the real numbers its operands hold - the same formula on x87 and SSE"""
        n = name[6:].lower()
        if n == "nan":
            FLOAT_SEEN[0] += 1
            return b8(uf("f.nan", 1, (freal(xs[0]),)))
        if n in ("equal", "notequal", "less", "lessequal"):
            FLOAT_SEEN[0] += 1
            return b8(fcmp(n, freal(xs[0]), freal(xs[1]), "f."))
        if n == "int2float":
            FLOAT_SEEN[0] += 1
            x = xs[0]
            if x.op == "c":
                from fractions import Fraction
                return ffloat(uf(f"fconst.{Fraction(signed(x.val, x.bits))}", 80, ()), ob)
            return ffloat(uf("f.i2f", 80, (sext(x, 64),)), ob)
        if n == "trunc":
            FLOAT_SEEN[0] += 1
            x = freal(xs[0])
            if x.op == "uf" and x.val == "f.chop" and ob == 64:  # FISTP m64 rounding toward zero: _ftol's
                x = x.args[0]  # truncation, out of range too (_ftol is that FISTP); m32/m16 give their own
                # integer indefinite past their range, not _ftol's low bits
            return ext(uf("f.trunc", 64, (x,)), 0, ob) if ob <= 64 else uf("f.trunc", ob, (x,))
        if n == "float2float":
            FLOAT_SEEN[0] += 1
            return ffloat(freal(xs[0]), ob)
        return fop_real(n, ob, xs, commutative=n in ("add", "mult"))

    def frame_key(self, addr, what="access"):
        """the stack slot key of an address on the stack: its offset from ESP0, or in an aligned frame (the
        prologue's AND ESP,-2^k of ESP0+c: the frame below that base is a stack of its own, the bytes between it and
        ESP0+c unused) -k*ALIGNED + its offset from that base. Through ESP0 below c once a frame is aligned: out of
        scope (it may be the aligned frame's)"""
        off = offset_of(addr, esp0())
        if off is not None:
            lows = [c for _, c in self.side.aligns.values()]
            if lows and off < min(lows):
                raise OutOfScope(f"a stack {what} through ESP0 ({off:+#x}) below an aligned frame's start")
            return off
        c, d = linv(addr)
        if len(d) == 1:
            (t, k), = d.items()
            if k == 1 and t.op == "and" and len(t.args) == 2 and t.args[1].op == "c" and \
                    t.args[1].val in (0xFFFFFFFC, 0xFFFFFFF8, 0xFFFFFFF0, 0xFFFFFFE0, 0xFFFFFFC0):
                base = offset_of(t.args[0], esp0())
                if base is not None:
                    if t not in self.side.aligns:
                        self.side.aligns[t] = (len(self.side.aligns) + 1, base)
                    idx, low = self.side.aligns[t]
                    rel = signed(c, 32)
                    if not -0x40000 <= rel < (ALIGNED_TOP if low + ALIGNED_TOP <= -4 else 0):
                        raise OutOfScope(f"a stack {what} at its aligned frame's base{rel:+#x}")
                    return -idx * ALIGNED + rel
        raise OutOfScope(f"a stack {what} at a variable offset ({show(addr)})")

    @staticmethod
    def escaped(S, key, n):
        """the address in memory of n bytes at a stack slot key inside an escaped object, None outside them"""
        for k0, size, base, _ in S.esc:
            if k0 <= key and key + n <= k0 + size:
                return add(base, const(32, key - k0))
            if key < k0 + size and k0 < key + n:
                raise OutOfScope("a stack access across an escaped object's edge")
        return None

    def frame_top(self, key):
        """the key past the last byte of the frame a slot key is in: an aligned frame's base, or for ESP0's the return
        address (or an aligned frame's start)"""
        rel = aligned_rel(key)
        if rel is not None:
            return key - rel + (ALIGNED_TOP if rel >= 0 else 0)
        if key >= 4:  # an argument of the function: the arguments' end
            return self.F.argend
        return min([0] + [c for _, c in self.side.aligns.values()])

    def escape(self, S, key, t, i, p, args=(), sig=None):
        """the stack object at key passed to t (None: through a pointer of signature sig) as argument i: its bytes
        moved into memory at a base both sides name alike (stk.<callee>.<argument>.<how many such before>) - what the
        callee is given and leaves there is memory then. Its size: equiv_buffers.csv's bytes for that parameter (a
        claim, like a prototype), else the bytes the callee's code reaches through it (equiv_contract.footprint -
        whatever the parameter's type: int, int*, void*), or the prototype's structure T* when that is larger (only
        cautious: every byte goes into the call); a footprint not known is out of scope - under ASSUME, what the
        frames' use says (extent: no proof then, check)"""
        ty = p.arg_types[i] if i < len(p.arg_types) else None
        size = None
        spec = None
        name = p.arg_names[i] if i < len(p.arg_names) else None
        names = p.arg_names
        if t is not None:
            _noted(self.side.protos, "buffer", t)
            spec = (self.side.protos.buffers.get(t) or {}).get(name)
            spec = None if spec is None else (name, spec)
        elif getattr(p, "import_name", None) and equiv_rules.on("import_buffers"):  # an import: its rows by name
            _noted(self.side.protos, "import_buffer", p.import_name)
            got = equiv_rules.import_buffers(self.side.protos.import_buffers.get(p.import_name), p.import_params, i)
            if got is not None:
                names, name, spec = p.import_params, p.import_params[i], (p.import_params[i], got)
                equiv_rules.used(self.side.protos.log if getattr(self.side.protos, "log", None) is not None else None,
                                 "import_buffers")
        what = f"0x{t:08x}" if t is not None else (p.import_name if getattr(p, "import_name", None) else "a pointer")
        if t is not None:
            _noted(self.side.protos, "out", t)
        outs = (getattr(self.side.protos, "outs", {}).get(t) if t is not None else getattr(p, "outs", None)) or {}
        n = equiv_rules.out_params(outs, name) if equiv_rules.on("out_params") else None
        if n is not None:
            if spec is not None:
                raise OutOfScope(f"a stack object passed to {what} ({name}): rows of equiv_buffers.csv and equiv_out.csv")
            top = self.frame_top(key)
            if key + n > top:
                raise NotProven(f"a stack object of {n} bytes passed to {what} past its frame (side {self.side.name}: "
                                f"{top - key} bytes to its top)")
            equiv_rules.used(getattr(self.side.protos, "log", None), "out_params")
            tag = (t if t is not None else sig, i)
            return self.object_at(S, key, n, tag, out=True)
        if spec is not None and name == spec[0]:  # a buffer: the project's equiv_buffers.csv says how many bytes
            size = 1
            for k in spec[1]:
                if k.isdigit():
                    size *= int(k)
                    continue
                deref = t is None and k.startswith("[") and k.endswith("]")  # an import's [p]: the word p points
                k = k[1:-1] if deref else k                                    # to at the call
                v = args[names.index(k)] if k in names else None
                if deref and v is not None:
                    v = self.mem_read(S, v, 4)
                if v is None or v.op != "c":
                    if ASSUME[0]:
                        size = None
                        break
                    raise OutOfScope(f"a stack buffer passed to {what} ({name}): its bytes ({'*'.join(spec[1])}) "
                                     f"not a constant here")
                size *= v.val
            if size is not None and size <= 0:
                raise OutOfScope(f"a stack buffer passed to {what} ({name}) of {size} bytes")
        if size is None and t is not None and i > 0 and equiv_rules.on("va_format_size"):
            size = equiv_rules.va_format_size(ty, p.text, self.formats(args[i - 1]))
            if size is not None:
                equiv_rules.used(self.side.protos.log if getattr(self.side.protos, "log", None) is not None else None,
                                 "va_format_size")
        pointee = None
        if ty and ty.rstrip().endswith("*") and ty.count("*") == 1:
            pointee = re.sub(r"\b(const|volatile|struct|class|union)\b", " ", ty.rstrip()[:-1]).strip()
            if not pointee or pointee in SIZE1 | SIZE2 | SIZE4 | SIZE8 | FLOATS | {"void", "undefined"}:
                pointee = None
        if size is None and t is not None:  # what the callee's code reaches through it: the object, whatever the
            import equiv_contract              # parameter's type
            loc = p.args[i][0]
            loc = loc if isinstance(loc, tuple) else equiv_contract.regs_of(loc)
            fp = self.side.contracts.footprint(t, loc) if loc is not None and self.side.contracts is not None \
                else None
            if fp is None and not ASSUME[0]:
                raise OutOfScope(f"a stack address passed to 0x{t:08x} as {ty or 'a word'}: what the callee's code "
                                 f"reaches through it not known (equiv_buffers.csv can say)")
            if fp is not None:
                size = fp
                if pointee:  # a structure's size, when larger: cautious
                    size = max(size, self.side.protos.type_size(pointee) or 0)
        tag = (t if t is not None else sig, i)
        if ASSUME[0]:
            if t is None and getattr(p, "import_name", None):  # a row can name an import: icall_extents is not for it
                self.side.assumed[f"import.{p.import_name}"] = 0
            tag = self.side.canon(key, tag)
        if self._lit_slots and (None in self._lit_slots or any(key <= s and (size is None or s < key + size)
                                                                for s in self._lit_slots)):
            raise OutOfScope(f"a stack object holding a string literal's address passed to {what} (literal_pair: "
                             f"B's copy is another)")
        if size is None:
            if not ASSUME[0]:
                raise OutOfScope(f"a stack address passed to {what}: what the callee reaches not known")
            return self.assumed_object(S, key, tag, self.side.protos.type_size(pointee) or 0 if pointee else 0)
        top = self.frame_top(key)
        if key + size > top:
            raise NotProven(f"a stack object of {size} bytes passed to {what} past its frame (side {self.side.name}: "
                            f"{top - key} bytes to its top)")
        return self.object_at(S, key, size, tag)

    def formats(self, t, depth=4):
        """the C strings of read-only data of the image the term t may point to (a constant, a choice of constants),
        each its bytes without the NUL - None among them for one that is not such a string"""
        if t.op == "ite" and depth:
            return self.formats(t.args[1], depth - 1) + self.formats(t.args[2], depth - 1)
        if t.op != "c":
            return [None]
        s = self.side.image.section(t.val)
        if s is None or s[3] & 0x80000000:
            return [None]
        try:
            got = self.side.image.read_upto(t.val, 512)
        except OutOfScope:
            return [None]
        if b"\0" not in got:
            return [None]
        got = got[:got.index(b"\0")]
        lo, hi = self.side.image.iat
        if t.val < hi and lo < t.val + len(got) + 1:  # the IAT: the loader writes it (its bytes on disk are not these)
            return [None]
        return [got]

    @staticmethod
    def object_name(S, tag):
        n = sum(1 for o in S.esc if o[3] == tag)
        return f"stk.{tag[0]:08x}.{tag[1]}.{n}" if isinstance(tag[0], int) else f"stk.{tag[0]}.{tag[1]}.{n}"

    def object_at(self, S, key, size, tag, out=False):
        """the object (key, size) of the frame into memory, its base. What its words hold that points into the frame
        goes as the address in memory: into itself, into an object escaped, or under ASSUME one escaping now (the
        callee reaches it through this one). out (out_params): the callee reads none of its bytes and keeps no
        address of them - they are not given to it; what it holds before is kept aside, and after the call the object
        is the frame's again (Exec.call: OUTS)"""
        base = sym(32, self.object_name(S, tag))
        if any(key < o[0] + o[1] and o[0] < key + size for o in S.esc):
            raise OutOfScope(f"a stack object at {key:+#x} of {size} bytes overlaps one escaped")
        if out:
            before = []
            for j in range(size):
                sl = S.slots.pop(key + j, None)
                if sl is None:
                    sl = self.F.byte(S, key + j) if key + j >= 4 else None
                    S.slots.pop(key + j, None)
                if sl is None:
                    Frame.UNDEF[0] += 1
                    sl = (sym(8, f"undef.{S.side}.{Frame.UNDEF[0]}"), 0)
                if sl[0].esp:
                    raise OutOfScope(f"a stack object holding a stack address ({show(sl[0])}) passed as out")
                before.append(ext(sl[0], 8 * sl[1], 8))
            S.esc = S.esc + ((key, size, base, tag),)
            OUTS[0].append((key, base, before))
            return base
        if key >= 4:  # an argument's bytes: the entry's value, in the frame until now only if written
            for j in range(size):
                if key + j not in S.slots:
                    S.slots[key + j] = self.F.byte(S, key + j)
        obj = (key, size, base, tag)
        S.esc = S.esc + (obj,)
        for w in range(key, key + size - 3):
            sl = [S.slots.get(w + j) for j in range(4)]
            if sl[0] is None or sl[0][1] != 0 or not sl[0][0].esp or sl[0][0].bits != 32 or \
                    any(sl[j] != (sl[0][0], j) for j in range(4)):
                continue
            v = self.unstack(S, sl[0][0])
            if v.esp and ASSUME[0]:
                for leaf in stack_leaves(v):
                    k = self.frame_key(leaf, "pointer in an object")
                    if self.escaped(S, k, 1) is None:
                        self.assumed_object(S, k, (f"ref.{base.val[4:]}", w - key))
                v = self.unstack(S, v)
            if v.esp:
                continue
            for j in range(4):
                S.slots[w + j] = (v, j)
        to_memory(S, obj)
        return base

    def assumed_object(self, S, key, tag, at_least=0):
        """an object whose bytes nothing says but the frames' use (extent), the largest of what the two sides' frames
        give it (Side.over: check runs again until they agree)"""
        tag = self.side.canon(key, tag)
        name = self.object_name(S, tag)
        top = min([self.frame_top(key)] + [k for k in self.side.scan[3] if k > key])  # (a frame's end: the SEH record,
        natural = self.side.extent(key, top)                                       # a followed call's return address)
        size = max(natural, at_least, self.side.over.get(name, 0))
        if key + size > top:
            if self.side.name == "B":
                raise NotProven(f"{name}: {size} bytes in the original, the frame here has {top - key} from there")
            size = top - key
        self.side.asked[name] = self.side.assumed[name] = size
        if size > natural:  # not over the next object here: what the other side has past that is bytes nothing touches
            room = self.side.next_object(key, top) - key
            if room < size and self.side.name == "B":  # (no proof by icall_extents: a callee reaching as far as on A's
                self.side.assumed["short." + name] = room  # side would write over that object here)
            size = min(size, room)
        if self.side.name == "A" and not at_least:
            # the extent is no upper bound while a byte the function touches lies between it and the next object: a field
            # it set before the call and reads after it (D3DDEVICE_CREATION_PARAMETERS' flags) looks like a
            # local of its own, its value stays what was stored, a branch on it is dead on both sides. No proof
            # by icall_extents then, unless the prototype's structure says the size
            R, W = self.side.scan[:2]
            past = next((x for x in range(key + size, self.side.next_object(key, top)) if x in W or x in R), None)
            if self.side.scan_failed is not None or past is not None:
                self.side.assumed["touched." + name] = 0 if past is None else past - key
        return self.object_at(S, key, size, tag)

    def unstack(self, S, t):
        """t with the stack addresses inside escaped objects as their addresses in memory, through if-then-else (a
        std::string's characters: its buffer, or the pointer at +4)"""
        if not t.esp or t.bits != 32:
            return t
        if t.op == "ite":
            return ite(t.args[0], self.unstack(S, t.args[1]), self.unstack(S, t.args[2]))
        c, d = linv(t)
        if len(d) == 1:
            (x, k), = d.items()
            if k == 1 and x.op == "ite":
                return ite(x.args[0], self.unstack(S, add(x.args[1], const(32, c))),
                           self.unstack(S, add(x.args[2], const(32, c))))
        try:
            a = self.escaped(S, self.frame_key(t), 1)
        except OutOfScope:
            return t
        return a if a is not None else t

    @staticmethod
    def no_gen(t, what):
        if t.gen:
            raise OutOfScope(f"{what} through a value that is a stack address on some way round a loop ({show(t)})")

    def literals(self):
        """the image of B when it took a literal for the original's copy (literal_pair): its guards are on; else None"""
        img = getattr(self.side, "image", None)
        return img if getattr(self.side, "name", None) == "B" and getattr(img, "literals_used", False) else None

    def literal_guard(self, where, t, **kw):
        """literal_pair: t holding the address of one of B's literals (its base symbol) may go where it goes - then
        the term to go on with: for a read or a call, the original's copy's address (the literal's bytes there the
        same) - or out of scope (equiv_rules.literal_read, literal_escape). None when t holds none"""
        img = self.literals()
        if img is None or not equiv_rules.holds_literal(t, img.literal_map, self._lit):
            return None
        if where == "read":
            why, at = equiv_rules.literal_read(t, kw["size"], img.literal_map)
        else:
            if where == "call" and kw.get("callee_at") is not None:  # the project's word on the callee (a fact)
                _noted(self.side.protos, "cstr", kw["callee_at"])
                kw["reads"] = getattr(self.side.protos, "cstr", {}).get(kw["callee_at"]) or {}
            kw.pop("callee_at", None)
            why = equiv_rules.literal_escape(where, t, pairs=img.literal_map, **kw)
            base = equiv_rules.literal_base(t, img.literal_map) if not why else None
            at = base[2] + base[3] if base else None
        if why:
            raise OutOfScope(f"{why} (literal_pair: B's copy is another)")
        return const(32, at) if at is not None else None

    def stack_word(self, S):
        """word(n) of at_site: the word n bytes past the return address a call pushed (ESP at it), as it stands now -
        None when the frame does not give it plainly"""
        esp = reg(S, "ESP")

        def word(n):
            try:
                return self.mem_read(S, add(esp, const(32, 4 + n)), 4)
            except (OutOfScope, NotProven):
                return None
        return word

    def mem_read(self, S, addr, n):
        self.no_gen(addr, "a load")
        addr = self.literal_guard("read", addr, size=n) or addr
        addr = self.unstack(S, addr)
        if addr.esp and addr.op == "ite":
            return ite(addr.args[0], self.mem_read(S, addr.args[1], n), self.mem_read(S, addr.args[2], n))
        if addr.esp:
            key = self.frame_key(addr)
            a = self.escaped(S, key, n)
            if a is not None:
                return load(S.mem, a, n)
            return read_slot(S, self.F, key, n)
        if S.seh is not None and addr is fs0():
            if n != 4:
                raise OutOfScope("a part of FS:[0] read while the frame's SEH record heads the chain")
            return S.seh
        null_trap(S, addr)
        self.table_trap(S, addr)
        if addr.op == "c":
            iat = self.side.image.iat
            if self.side.imports and n == 4 and iat[0] <= addr.val < iat[1] and addr.val % 4 == 0:  # an import: never
                return sym(32, f"import.{addr.val:08x}")                       # written after (assumed)
            v = self.side.image.const_word(addr.val, n) if n <= 8 else None
            if v is not None:
                return const(8 * n, v)
        if addr.op == "c" and n == 4 and equiv_rules.on("table_word"):  # (a part's constant index: a word of the table)
            c = self.side.cache
            for k, vals in list(c.items()):
                if isinstance(k, tuple) and k[0] == "table" and ("ro", k[1]) in c and vals and \
                        equiv_rules.table_word(addr.val, k[1], len(vals)):
                    equiv_rules.used(RULE_LOG[0], "table_word")
                    return const(32, vals[(addr.val - k[1]) // 4])
        if addr.op == "add" and len(addr.args) == 1 and addr.val[1][0] == n and n in (1, 4):
            t = self.table(S, addr, n)
            if t is not None:
                return t
        return load(S.mem, addr, n)

    def table_trap(self, S, addr):
        """an element of a global at an index (a constant base past the NULL page, a non-constant part) faults where
        its address leaves the image's mapped sections (TRAP_TBL) - an index past the object inside them reads another
        object, no fault (an uninterpreted oob(address) of ddaeaba refused B's g_Counts[cls] that A reads at a
        constant address per case). Not a read-only section's (the image's own tables: jump and byte
        tables, literals) nor B's own code and data"""
        k, d = linv(addr)
        if not d or fs0() in d or -NULL_PAGE < signed(k, 32) < NULL_PAGE:
            return
        img = self.side.image
        sec = img.section(k)
        if sec is not None and (not sec[3] & 0x80000000 or sec[3] & 0x20000000) or \
                img.placed and img.placed[0] <= k < img.placed[1]:
            return  # (an executable section: the solution's holds its code's own jump and byte tables)
        inside = bor(*(band(ule(const(32, x[1]), addr), ult(addr, const(32, (x[2] + 0xFFF) & ~0xFFF)))
                       for x in img.sections))  # (the union, not the hull: a gap between them is not mapped)
        # oob(address), uninterpreted: an A fault outside them excuses B's at that very address only (another
        # address past the image may be mapped on one side and not the other)
        trap(S, "TRAP_TBL", band(bnot(inside), uf("oob", 1, (addr,))))

    def table(self, S, addr, n):
        """table[x] of a read-only table: if-then-else over the entries (a jump table's as its jump reads them, a
        byte table's up to 256), the memory's load past them"""
        c = addr.val[0]
        img = self.side.image
        whole = False
        if n == 4:  # a jump table the static graph read, its base near the constant part (idx - k folded in)
            near = [k[1] for k in self.side.cache if isinstance(k, tuple) and k[0] == "table"
                    and (k[1] - c) % 4 == 0 and abs(signed(k[1] - c, 32)) <= 0x1000]
            own = [k[1] for k in self.side.cache if isinstance(k, tuple) and k[0] == "table" and k[1] in self.disps
                   and (k[1] - c) % 4 == 0]  # (the instruction's own table: a switch on x - 0x4b1 folds far from it)
            if not near and not own:
                return None
            base = own[0] if own else min(near, key=lambda t: abs(signed(t - c, 32)))
            vals = self.side.cache[("table", base)]
        else:  # a byte table: the index's constant part may be folded into the address either way
            s = img.section(c)
            if s is None:
                return None
            if s[3] & 0x80000000:  # the solution's section: the bytes from the instruction's displacement (or the constant) on,
                anchors = [d for d in self.disps if s[1] <= d < s[2]] + [c]  # if nothing in the image writes them
                base = anchors[0]
                key = ("robytes", base)
                if key not in self.side.cache:  # the longest run of bytes nothing writes
                    self.side.cache[key] = img.read_only_prefix(base, min(256, s[2] - base))
                hi = base + self.side.cache[key]
                if hi == base:
                    return None
                self.side.cache[("ro", base)] = True
                r = self.bounds(addr)  # (as below)
                if r is not None and r[0] < hi and base < r[1]:
                    lo_, hi = max(base, r[0]), min(hi, r[1])
                    vals = list(img.read(lo_, hi - lo_))
                    rr = load(S.mem, addr, n)
                    if n == 1 and equiv_rules.on("bounded_table") and equiv_rules.bounded_table((lo_, hi), r):
                        equiv_rules.used(self.side.protos.log if getattr(self.side.protos, "log", None) is not None
                                         else None, "bounded_table")
                        rr = const(8, vals.pop())
                    for i in range(len(vals) - 1, -1, -1):
                        rr = ite(eq(addr, const(32, lo_ + i)), const(8, vals[i]), rr)
                    return rr
            else:
                d = next((d for d in self.disps if s[1] <= d < s[2]), c)
                base, hi = max(s[1], min(c, d) - 512), min(s[2], max(c, d) + 1024)
                r = self.bounds(addr)  # the index's bounds where the path tests them: those bytes alone (the rest
                if r is not None:      # of the window only makes the terms long - an address past it reads memory)
                    base, hi = max(base, r[0]), min(hi, r[1])
                    if hi <= base:
                        return None
                    whole = n == 1 and equiv_rules.on("bounded_table") and equiv_rules.bounded_table((base, hi), r)
            vals = list(img.read(base, hi - base))
        s = img.section(base)
        if s is None or (s[3] & 0x80000000 and ("ro", base) not in self.side.cache):
            return None  # only a section nothing writes, or a jump table nothing in the image writes
        r = load(S.mem, addr, n)
        if whole:
            equiv_rules.used(self.side.protos.log if getattr(self.side.protos, "log", None) is not None else None,
                             "bounded_table")
            r = const(8, vals.pop())
        for i in range(len(vals) - 1, -1, -1):
            r = ite(eq(addr, const(32, base + n * i)), const(8 * n, vals[i]), r)
        return r

    def bounds(self, addr):
        """[lo, hi) of addr where the reach condition of the node being run (explore: Exec.reach) bounds it: a
        conjunct u < K or u <= K (ult; or(ult, eq)) of a u that addr is a constant from; None when none does"""
        reach = self.reach
        if reach is None:
            return None
        out = None
        for x in reach.args if reach.op == "and" else (reach,):
            k = None
            if x.op == "ult" and x.args[1].op == "c":
                u, k = x.args[0], x.args[1].val
            elif x.op == "or" and len(x.args) == 2 and {y.op for y in x.args} == {"ult", "eq"}:
                lt, e = sorted(x.args, key=lambda y: y.op != "ult")
                dd = sub(lt.args[0], e.args[0]) if e.args[1].op == "c" and e.args[0].bits == lt.args[0].bits \
                    else None  # (u == K normalised: v == K - (u - v))
                if lt.args[1].op == "c" and dd is not None and dd.op == "c" and \
                        (e.args[1].val + dd.val) & mask(dd.bits) == lt.args[1].val:
                    u, k = lt.args[0], lt.args[1].val + 1
            elif x.op == "xor" and len(x.args) == 2 and is_c(x.args[1], 1) and x.args[0].op == "ult" and \
                    x.args[0].args[0].op == "c" and x.args[0].args[1].bits == addr.bits:  # not(K < u): u <= K
                u, k = x.args[0].args[1], x.args[0].args[0].val + 1
            elif x.op == "or" and len(x.args) == 2 and {y.op for y in x.args} == {"eq", "xor"}:  # u == K or not(K < u or
                e, nt = sorted(x.args, key=lambda y: y.op != "eq")                               # u == K): u <= K
                if e.args[1].op == "c" and is_c(nt.args[1], 1) and nt.args[0].op == "or" and e in nt.args[0].args and \
                        len(nt.args[0].args) == 2:
                    lt = next((y for y in nt.args[0].args if y is not e), None)
                    if lt is not None and lt.op == "ult" and lt.args[0].op == "c" and \
                            lt.args[1].bits == addr.bits == e.args[0].bits:
                        dd = sub(e.args[0], lt.args[1])  # (e: u + d == K', the same u; K' - d <= K)
                        if dd.op == "c" and (e.args[1].val - dd.val) & mask(32) <= lt.args[0].val:
                            u, k = lt.args[1], lt.args[0].val + 1
            if k is None:
                continue
            d = sub(addr, u)
            if d.op != "c":
                continue
            lo, hi = d.val, d.val + k
            if hi > mask(32):  # (wrapping round: not a range)
                continue
            out = (lo, hi) if out is None else (max(out[0], lo), min(out[1], hi))
        return out

    def mem_write(self, S, addr, t):
        self.no_gen(addr, "a store")
        self.no_gen(t, "a store of a stack address")
        img = self.literals()
        if img is not None and equiv_rules.holds_literal(addr, img.literal_map, self._lit):
            raise OutOfScope("a store into a string literal (literal_pair: B's copy is another)")
        if addr.esp:  # a slot of the frame (an argument pushed, a local): read back, it is guarded again - unless
            if img is not None and equiv_rules.holds_literal(t, img.literal_map, self._lit):  # a stack object over
                try:                                                                     # it goes on (escape)
                    key = self.frame_key(addr)
                except OutOfScope:
                    key = None
                if key is None or any(o[0] <= key < o[0] + o[1] for o in S.esc):  # (in memory already)
                    raise OutOfScope("a string literal's address stored into a stack object a callee was given "
                                     "(literal_pair: B's copy is another)")
                self._lit_slots.add(key)
        else:
            self.literal_guard("store", t)
        addr = self.unstack(S, addr)  # a pointer into an escaped object: its address in memory
        t = self.unstack(S, t)
        if addr.op == "c" and self.side.image.iat[0] - 8 < addr.val < self.side.image.iat[1]:
            raise OutOfScope(f"a store into the import table (0x{addr.val:08x})")
        if addr.esp:
            key = self.frame_key(addr, "store")
            a = self.escaped(S, key, t.bits // 8)
            if a is not None:
                S.mem = mstore(S.mem, a, t)
                return
            write_slot(S, self.F, key, t)
            return
        k, d = linv(addr)
        if d == {fs0(): 1} and -(t.bits // 8) < signed(k, 32) < 4 and not (k == 0 and t.bits == 32):
            self.fs0_other = True  # a part of FS:[0] written (seh_unlink)
        if addr is fs0() and t.bits == 32:
            # the SEH prologue links the frame's record into the chain (FS:[0] = &record), the epilogue puts the
            # previous head back. Kept apart from memory: exceptions are not modelled, and the record's handler is
            # each side's own (the solution's compiler emits its own EH tables); the chain must be restored by the
            # return (check_exits)
            if t.esp:
                self.frame_key(t, "SEH record")
                S.seh = t
                return
            tries = self.seh_try_blocks(S) if S.seh is not None else None
            S.seh = None
            if not equiv_rules.seh_unlink(addr, t, fs0(), tries):
                self.fs0_other = True
                if tries and equiv_rules.seh_unlink(addr, t, fs0()):
                    # the unlink itself is in order: what keeps FS:[0] compared is the frame's try blocks - a catch
                    # this side has and the other may not (the memory's first difference alone would not say so)
                    self.fs0_why = (f"{getattr(self.side, 'name', 'a side')}'s SEH frame has {tries} try block(s) (a catch); "
                                    "its unlink at the return is compared, not dropped")
        elif t.esp:
            if ASSUME[0] and t.bits == 32:  # the address goes on to whatever reads that memory
                for leaf in stack_leaves(t):
                    k = self.frame_key(leaf, "pointer stored")
                    if self.escaped(S, k, 1) is None:
                        self.assumed_object(S, k, ("st", 0))
                t = self.unstack(S, t)
            if t.esp:
                raise OutOfScope(f"a stack address stored to memory ([{show(addr)}] = {show(t)})")
        if addr.op == "c":
            s = self.side.image.section(addr.val)
            if s is not None and not s[3] & 0x80000000:
                raise OutOfScope(f"a store to read-only data at 0x{addr.val:08x}")
        null_trap(S, addr)
        self.table_trap(S, addr)
        S.mem = mstore(S.mem, addr, t)

    def seh_try_blocks(self, S):
        """nTryBlocks of the FuncInfo of the record heading the chain (its handler, the record's second word: MOV
        EAX,FuncInfo; JMP ___CxxFrameHandler*), None when it is not that shape (seh_unlink)"""
        h = self.mem_read(S, add(S.seh, const(32, 4)), 4)
        if h.op != "c":
            return None
        stub = self.side.image.read_upto(h.val, 5)
        if len(stub) < 5 or stub[0] != 0xB8:
            return None
        fi = int.from_bytes(stub[1:5], "little")
        info = self.side.image.read_upto(fi, 16)
        if len(info) < 16 or int.from_bytes(info[:4], "little") not in (0x19930520, 0x19930521, 0x19930522):
            return None
        return int.from_bytes(info[12:16], "little")

    @staticmethod
    def fdepth(S, ops, a, ins):
        """the x87 pushes minus pops of these p-code ops (SLEIGH's ST7 <- ST6 shift and back) into FDEPTH"""
        depth = 0
        for name, out, args in ops:
            if out is not None and out[0] == "register" and regs.byte.get(out[1], ("",))[0] == "FPUTagWord":
                raise OutOfScope(f"the x87 tags written at 0x{a:08x} ({ins.mnem}): the stack depth is not modelled then")
            if name == "COPY" and out[0] == "register" and args[0][0] == "register":
                pair = (out[1], args[0][1])
                depth += (pair == (regs()["ST7"][0], regs()["ST6"][0])) - (pair == (regs()["ST6"][0], regs()["ST7"][0]))
        if depth:
            set_reg(S, "FDEPTH", add(reg(S, "FDEPTH"), const(32, depth)))

    def data(self, S, U, ops, nxt):
        """straight-line p-code; a CBRANCH to the next instruction (CMOVcc and the like) skips the rest"""
        for k, (name, out, ins) in enumerate(ops):
            if name == "CBRANCH":
                c = ne0(self.read(S, U, ins[1]))
                skip = S.copy()
                rest = self.data(S, dict(U), ops[k + 1:], nxt)
                return join([(c, skip), (bnot(c), rest)])
            self.op(S, U, name, out, ins)
        return S

    def op(self, S, U, name, out, ins):
        rd = lambda i: self.read(S, U, ins[i])
        ob = 8 * out[2] if out else 0
        if name in equiv_rules.LITERAL_GUARDED and self.literals() is not None and \
                any(equiv_rules.holds_literal(rd(i), self.side.image.literal_map, self._lit) for i in range(len(ins))):
            raise OutOfScope("a string literal's address compared, subtracted or masked (literal_pair: B's copy is "
                             "another)")
        if name.startswith("FLOAT_"):
            FLOAT_SEEN[0] += 1
        if name == "COPY":
            r = rd(0)
        elif name == "LOAD":
            r = self.mem_read(S, rd(1), out[2])
        elif name == "STORE":
            self.mem_write(S, rd(1), rd(2))
            return
        elif name == "INT_ADD":
            r = add(rd(0), rd(1))
        elif name == "INT_SUB":
            r = sub(rd(0), rd(1))
        elif name == "INT_MULT":
            r = mul(rd(0), rd(1))
        elif name in ("INT_DIV", "INT_SDIV", "INT_REM", "INT_SREM"):
            a_, b_ = rd(0), rd(1)
            r = arith({"INT_DIV": "udiv", "INT_SDIV": "sdiv", "INT_REM": "urem", "INT_SREM": "srem"}[name], a_, b_)
            div_trap(S, {"INT_DIV": "udiv", "INT_SDIV": "sdiv"}.get(name, "rem"), a_, b_, r)
        elif name == "INT_2COMP":
            r = neg(rd(0))
        elif name == "INT_NEGATE":
            r = bnot(rd(0))
        elif name == "INT_AND":
            r = band(rd(0), rd(1))
        elif name == "INT_OR":
            r = bor(rd(0), rd(1))
        elif name == "INT_XOR":
            r = bxor(rd(0), rd(1))
        elif name == "INT_LEFT":
            r = shl(rd(0), rd(1))
        elif name == "INT_RIGHT":
            r = lshr(rd(0), rd(1))
        elif name == "INT_SRIGHT":
            r = ashr(rd(0), rd(1))
        elif name == "INT_ZEXT":
            r = zext(rd(0), ob)
        elif name == "INT_SEXT":
            r = sext(rd(0), ob)
        elif name == "INT_EQUAL":
            r = b8(eq(rd(0), rd(1)))
        elif name == "INT_NOTEQUAL":
            r = b8(ne(rd(0), rd(1)))
        elif name == "INT_LESS":
            r = b8(ult(rd(0), rd(1)))
        elif name == "INT_LESSEQUAL":
            r = b8(ule(rd(0), rd(1)))
        elif name == "INT_SLESS":
            r = b8(slt(rd(0), rd(1)))
        elif name == "INT_SLESSEQUAL":
            r = b8(sle(rd(0), rd(1)))
        elif name == "INT_CARRY":
            a, b = rd(0), rd(1)
            n = a.bits
            r = b8(ext(add(zext(a, n + 1), zext(b, n + 1)), n, 1))
        elif name == "INT_SCARRY":
            a, b = rd(0), rd(1)
            s = add(a, b)
            r = b8(ext(band(bxor(a, s), bxor(b, s)), a.bits - 1, 1))
        elif name == "INT_SBORROW":
            a, b = rd(0), rd(1)
            s = sub(a, b)
            r = b8(ext(band(bxor(a, b), bxor(a, s)), a.bits - 1, 1))
        elif name == "BOOL_NEGATE":
            r = b8(eq(rd(0), const(8, 0)))
        elif name == "BOOL_AND":
            r = b8(band(ne0(rd(0)), ne0(rd(1))))
        elif name == "BOOL_OR":
            r = b8(bor(ne0(rd(0)), ne0(rd(1))))
        elif name == "BOOL_XOR":
            r = b8(bxor(ne0(rd(0)), ne0(rd(1))))
        elif name == "PIECE":
            r = cat(rd(0), rd(1))
        elif name == "SUBPIECE":
            r = ext(rd(0), 8 * ins[1][1], ob)
        elif name == "POPCOUNT":
            r = zext(mk("popcount", 8, (rd(0),)), ob) if ob >= 8 else mk("popcount", ob, (rd(0),))
        elif name == "LZCOUNT":
            r = uf("lzcount", ob, (rd(0),))
        elif FLOAT_MODE[0] and name == "FLOAT_ROUND":  # by the rounding control of its unit: x87's (CW bits
            FLOAT_SEEN[0] += 1                       # 10-11) for an 80-bit operand, else MXCSR's (bits 13-14)
            x = rd(0)
            rc = ext(reg(S, "FPUControlWord"), 10, 2) if x.bits == 80 else ext(reg(S, "MXCSR"), 13, 2)
            if x.bits == 80 and is_c(rc, 3):  # toward zero (FLDCW of CW | 0xC00): its integer part
                r = ffloat(uf("f.chop", 80, (freal(x),)), ob)
            else:
                r = ffloat(uf("f.round", 80, (freal(x), rc)), ob)
        elif FLOAT_MODE[0] and name.startswith("FLOAT_"):
            r = self.float_op(name, ob, [rd(i) for i in range(len(ins))])
        elif name == "FLOAT_NEG":
            x = rd(0)
            r = bxor(x, const(x.bits, 1 << (x.bits - 1)))
        elif name == "FLOAT_ABS":
            x = rd(0)
            r = band(x, const(x.bits, mask(x.bits - 1)))
        elif name in ("FLOAT_EQUAL", "FLOAT_NOTEQUAL", "FLOAT_LESS", "FLOAT_LESSEQUAL"):
            r = b8(fcmp(name[6:].lower(), rd(0), rd(1), "FLOAT_"))
        elif name == "FLOAT_NAN":
            r = b8(uf(name, 1, (rd(0),)))
        elif name in ("FLOAT_ADD", "FLOAT_MULT"):
            r = fop(name, ob, (rd(0), rd(1)), S, commutative=True)
        elif name in ("FLOAT_SUB", "FLOAT_DIV"):
            r = fop(name, ob, (rd(0), rd(1)), S)
        elif name in ("FLOAT_SQRT", "FLOAT_INT2FLOAT", "FLOAT_FLOAT2FLOAT", "FLOAT_TRUNC", "FLOAT_CEIL", "FLOAT_FLOOR",
                      "FLOAT_ROUND"):
            x = rd(0)
            exact = fconvert(name, x, ob) if x.op == "c" and name in ("FLOAT_INT2FLOAT", "FLOAT_FLOAT2FLOAT") else None
            back = equiv_rules.float_widen_back(x, ob) if name == "FLOAT_FLOAT2FLOAT" and x.op == "uf" and \
                equiv_rules.on("float_widen_back") else None
            if name == "FLOAT_FLOAT2FLOAT" and x.bits == ob:
                r = x
            elif exact is not None:
                r = exact
            elif back is not None:
                FIRED.add("float_widen_back")
                r = back
            elif name == "FLOAT_FLOAT2FLOAT" and ob >= 64 and x.op == "uf" and x.bits >= 64 and \
                    re.fullmatch(r"FLOAT_INT2FLOAT\.(8|16|32)", x.val):
                r = uf(x.val, ob, x.args)  # an integer of 32 bits or less is exact in a double and in 80 bits: FILD;
                # FSTP QWORD; FLD QWORD is FILD (a newer compiler's way) - whatever the control word
            else:
                r = fop(name, ob, (x,), S)
        elif name == "CALLOTHER":
            idx = ins[0][1]
            if out is None:
                if idx in (0x11, 0x12):  # LOCK / UNLOCK: one thread
                    return
                raise OutOfScope(f"a user operation without a result (CALLOTHER 0x{idx:x})")
            r = uf(f"callother.{idx:x}", ob, tuple(rd(i) for i in range(1, len(ins))))
        else:
            raise OutOfScope(f"p-code {name}")
        if out is not None:
            self.write(S, U, out, r)

    def rep_rounds(self, ctx, a, ins, body, S, U):
        """REPE/REPNE CMPS/SCAS of a count known here (Cfg._rep_known): round by round, each CBRANCH to the next
        instruction a way out under its condition (ECX 0; the compare's ZF), the rest on to the next round - every
        way out a successor at the next instruction, joined there. ECX must be a constant at each round's test"""
        n = self.side.rep_rounds[a]
        first = next(i for i, op in enumerate(body) if op[0] == "CBRANCH")
        out, live = [], [(const(1, 1), S, U)]
        for _ in range(n + 1):
            nxt = []
            for cond, S1, U1 in live:
                S1, U1, j = S1.copy(), dict(U1), 0
                for i, (name, o, args) in enumerate(body):
                    if name != "CBRANCH":
                        continue
                    S1 = self.data(S1, U1, body[j:i], ins.next)
                    j = i + 1
                    stop = ne0(self.read(S1, U1, args[1]))
                    if i == first and not is_c(stop):
                        raise OutOfScope(f"{ins.mnem} at 0x{a:08x}: ECX not a constant at a round")
                    if not is_c(stop, 0):
                        out.append(((ctx, ins.next), cond if is_c(stop, 1) else band(cond, stop), S1.copy()))
                    if is_c(stop, 1):
                        break
                    cond = cond if is_c(stop, 0) else band(cond, bnot(stop))
                else:
                    S1 = self.data(S1, U1, body[j:], ins.next)
                    nxt.append((cond, S1, {}))
            live = nxt
            if not live:
                return out
        raise OutOfScope(f"{ins.mnem} at 0x{a:08x}: more rounds than its count {n}")

    # ------------------------------------------------------------ one instruction: [(successor, condition, state)]
    def step(self, node, S, ins=None, U=None):
        tick()
        """_step, with the place of a stack access out of the frame added to its refusal: the side and the
        instruction (the message's start stays what selectors and records match)"""
        try:
            return self._step(node, S, ins, U)
        except OutOfScope as e:
            msg = str(e)
            if msg.startswith("a stack access outside") and " at 0x" not in msg:
                a = node[1]
                mnem = (ins or self.side.lift(a)).mnem
                raise OutOfScope(f"{msg} at 0x{a:08x} of {self.side.name} ({mnem})") from None
            raise

    def _step(self, node, S, ins=None, U=None):
        side = self.side
        ctx, a = node
        whole = ins is None
        ins = side.lift(a) if whole else ins
        if ins.mnem.startswith("FXAM"):  # SLEIGH's is not the hardware's (C1 the sign bit, C3 C2 C0 the class)
            raise OutOfScope(f"FXAM at 0x{a:08x}: its condition codes are not modelled faithfully")
        U = {} if U is None else U
        c = ins.ctl
        if whole:
            self.disps = [v[1] for op in ins.ops for v in op[2] if v[0] == "const" and v[2] == 4 and v[1] > 0xFFFF]
        body = ins.ops[:-1] if c else ins.ops
        k = next((i for i, op in enumerate(body) if op[0] == "CBRANCH"), None)
        if whole and c == "BRANCH" and k is not None and a in side.rep_rounds:
            return self.rep_rounds(ctx, a, ins, body, S, U)
        if c is not None and k is not None:
            # a CBRANCH to the next instruction before the instruction's own control op (REP MOVS/STOS: ECX 0 ends
            # it, else one more round and a branch back to itself): two ways on, not one state - joined, the end of
            # the repetition would be lost and nothing after the loop compared (a false proof once)
            import copy
            more = body[k + 1:]
            if whole and c == "BRANCH" and ins.target == a and not any(op[0] == "CBRANCH" for op in more):
                # REP MOVS/STOS with a count known here: run round by round in this one step, no loop to cut
                S2, U2 = S.copy(), dict(U)
                for _ in range(4097):
                    S2 = self.data(S2, U2, body[:k], ins.next)
                    stop = ne0(self.read(S2, U2, body[k][2][1]))
                    if is_c(stop, 1):
                        return [((ctx, ins.next), const(1, 1), S2)]
                    if not is_c(stop, 0):
                        break
                    S2 = self.data(S2, U2, more, ins.next)
                    U2 = {}
            S = self.data(S, U, body[:k], ins.next)
            self.fdepth(S, body[:k], a, ins)
            cond = ne0(self.read(S, U, body[k][2][1]))
            rest = copy.copy(ins)
            rest.ops = body[k + 1:] + [ins.ops[-1]]
            out = [((ctx, ins.next), cond, S.copy())]
            for t, c2, S2 in self.step(node, S, rest, dict(U)):
                out.append((t, band(bnot(cond), c2), S2))
            return out
        S = self.data(S, U, body, ins.next)
        self.fdepth(S, ins.ops, a, ins)
        if c is None:
            return [((ctx, ins.next), const(1, 1), S)]
        name, out, args = ins.ops[-1]
        if c == "CBRANCH":
            cond = ne0(self.read(S, U, args[1]))
            dead = self.part_rest_dead(cond)  # (the "rest" part of a proof by parts: a way its word cannot take)
            if dead is not None:
                return [((ctx, ins.next if dead else ins.target), bnot(cond) if dead else cond, S)]
            return [((ctx, ins.target), cond, S), ((ctx, ins.next), bnot(cond), S.copy())]
        if c in ("CALL", "CALLIND"):
            t = ins.target if c == "CALL" else ins.static
            tt = const(32, t) if t is not None else self.read(S, U, args[0])
            if tt.op == "c":
                t = tt.val
            if side.is_recursion(a, t):
                self.call(S, side.own, side.recursion[2], pushed=True)
                return [((ctx, ins.next), const(1, 1), S)]
            if t is not None and side.internal(t):
                if ins.static is None and c == "CALLIND":
                    raise OutOfScope(f"a computed call into the solution's code at 0x{a:08x}")
                return [((ctx + (ins.next,), t), const(1, 1), S)]
            if t is None:  # through a pointer: the prototype of the site (the import's, the journal's callsite
                p, sig = self.indirect(tt, a, ins)  # one, the original's site of the same target)
                p = at_site(p, side, ins.next, self.stack_word(S))
                self.call(S, None, p, pushed=True, target=tt, sig=sig)
                if p.noreturn:
                    return [("NORET", const(1, 1), S)]
                return [((ctx, ins.next), const(1, 1), S)]
            p = at_site(side.protos.get(t), side, ins.next, self.stack_word(S))
            self.call(S, t, p, pushed=True)
            if p.noreturn:
                return [("NORET", const(1, 1), S)]
            return [((ctx, ins.next), const(1, 1), S)]
        if c == "RETURN" or (c == "BRANCHIND" and ins.mnem.startswith("RET")):
            return self.ret(ctx, S, self.read(S, U, args[0]), a)
        t = ins.target if c == "BRANCH" else ins.static
        if t is None and ins.table is not None:
            tt = self.read(S, U, args[0])
            edges, rest = {}, const(1, 1)
            while tt.op == "ite" and tt.args[1].op == "c":
                c1 = band(rest, tt.args[0])
                edges[tt.args[1].val] = bor(edges[tt.args[1].val], c1) if tt.args[1].val in edges else c1
                rest = band(rest, bnot(tt.args[0]))
                tt = tt.args[2]
            if tt.op == "c":
                edges[tt.val] = bor(edges[tt.val], rest) if tt.val in edges else rest
                rest = const(1, 0)
            out = [((ctx, v), c1, S.copy()) for v, c1 in edges.items()]
            if not is_c(rest, 0):
                out.append(("PASTTABLE", rest, S))
            return out
        if t is None:
            own = side.protos.get(side.own) if side.own is not None else None
            if not equiv_rules.on("tail_pointer") or own is None or not equiv_rules.tail_pointer(own.variadic):
                raise OutOfScope(f"an indirect jump at 0x{a:08x} ({ins.mnem})")
            tt = self.read(S, U, args[0])
            if tt.esp or tt.gen:
                raise OutOfScope(f"a jump through a stack address at 0x{a:08x} ({ins.mnem})")
            equiv_rules.used(RULE_LOG[0], "tail_pointer")
            try:
                p, sig = self.indirect(tt, a, ins)
            except (OutOfScope, NotProven):
                p, sig = __import__("copy").copy(own), "tail." + hashlib.sha256(repr(own.key()).encode()).hexdigest()[:12]
                if equiv_rules.on("tail_com") and tt.op == "load" and equiv_rules.tail_com(
                        offset_of(tt.args[1], load(S.mem, self.mem_read(S, add(reg(S, "ESP"), const(32, 4)), 4), 4))):
                    equiv_rules.used(RULE_LOG[0], "tail_com")
                elif not any(loc == "ECX" for loc, _ in p.args):  # (a __thiscall target takes it: what a stub sets there)
                    p.args = p.args + [("ECX", 4)]
            back = self.mem_read(S, reg(S, "ESP"), 4)  # (before the call: a __stdcall target's purge passes it)
            self.call(S, None, p, pushed=False, target=tt, sig=sig)
            if p.noreturn:
                return [("NORET", const(1, 1), S)]
            esp = reg(S, "ESP")
            set_reg(S, "ESP", add(esp, const(32, 4)))
            return self.ret(ctx, S, back, a)
        if side.is_tail(t):
            p = side.protos.get(t)
            if p.variadic:
                raise OutOfScope(f"a tail jump to the variadic 0x{t:08x}")
            self.call(S, t, p, pushed=False)
            if p.noreturn:
                return [("NORET", const(1, 1), S)]
            esp = reg(S, "ESP")
            back = self.mem_read(S, esp, 4)
            set_reg(S, "ESP", add(esp, const(32, 4)))
            return self.ret(ctx, S, back, a)
        return [((ctx, t), const(1, 1), S)]

    def part_rest_dead(self, cond):
        """in the "rest" part of a proof by parts, at a branch on its word: True when cond cannot hold there, False when its
        negation cannot, else None - the walk of the whole switch otherwise costs every case's code for nothing. Only what
        Z3 shows empty is dropped"""
        p = PART[0]
        if p is None or p[1] != "rest" or isinstance(self.solver, _NoSolver):
            return None
        name, seen, stack = p[0] + ".rest", set(), [cond]
        hit = False
        while stack and not hit and len(seen) < 4000:
            x = stack.pop()
            if x.id not in seen:
                seen.add(x.id)
                hit = x.op == "s" and x.val == name
                stack.extend(x.args)
        if not hit:
            return None
        reach = self.reach if self.reach is not None else const(1, 1)
        if self.solver.sat(band(reach, cond)) is False:
            return True
        if self.solver.sat(band(reach, bnot(cond))) is False:
            return False
        return None

    def indirect(self, tt, a, ins):
        """(prototype, signature) of a call through the pointer tt at a: an import's (the IAT word, import.<slot>:
        the bridge's externals), the journal's at a call site (names_callsites.csv: Ghidra's Override Signature), or
        the one the original's call site of this very target had (the same term: the same function) - else out of
        scope. The signature names the prototype: calls of other prototypes never meet"""
        if tt.esp or tt.gen:
            raise OutOfScope(f"a call through a stack address at 0x{a:08x} ({ins.mnem})")
        protos = self.side.protos
        p = None
        if tt.op == "s" and isinstance(tt.val, str) and tt.val.startswith("import."):
            p = protos.of_import(int(tt.val[7:], 16))
        elif self.side.name == "A":
            p = protos.at_callsite(a)
        if p is None and tt.id in ICALL:
            p = ICALL[tt.id][1]
        if p is None and self.solver is not None:  # the original's target of another shape (its memory joined
            c = self.reach if self.reach is not None else const(1, 1)  # otherwise): the same value whatever the
            for t, q in list(ICALL.values())[-8:]:                      # inputs that reach the call
                if t.bits == tt.bits and self.solver.equal(c, t, tt, decisive=False, ms=3000) is True:
                    p = q
                    break
        if p is None and self.side.name == "B" and self.solver is not None and hasattr(self.solver, "euf_unsat"):
            c = self.reach if self.reach is not None else const(1, 1)
            for t, q in list(ICALL.values())[-12:]:  # (the shape below names one prototype; this one its very target)
                if t.bits == tt.bits and t.pm == tt.pm and self.solver.euf_unsat(c, t, tt, ms=8000):
                    p = q
                    break
        if p is None and self.side.name == "B" and equiv_rules.on("icall_shape"):
            p = equiv_rules.icall_shape(target_shapes(tt), [(target_shapes(t), q) for t, q in ICALL.values()])
            if p is not None:
                equiv_rules.used(RULE_LOG[0], "icall_shape")
        if p is None:
            if ASSUME[0] and self.side.name == "B":  # (none of the original's calls has this target)
                raise NotProven(f"an indirect call at 0x{a:08x} ({ins.mnem}) of a target no call of the original has: "
                                f"{show(tt, 5)}")
            raise OutOfScope(f"an indirect call at 0x{a:08x} ({ins.mnem}): no prototype for its target {show(tt, 5)}")
        ICALL.setdefault(tt.id, (tt, p))
        if ICALL[tt.id][1].key() != p.key():
            raise OutOfScope(f"an indirect call at 0x{a:08x} ({ins.mnem}): two prototypes for one target")
        return p, "icall." + hashlib.sha256(repr(p.key()).encode()).hexdigest()[:12]

    def ret(self, ctx, S, target, a):
        want = sym(32, "RET0") if not ctx else const(32, ctx[-1])
        if target is not want:
            raise OutOfScope(f"a return to {show(target)} at 0x{a:08x}, not to {show(want)}")
        if ctx and S.esc:  # (a function of the solution followed into: the objects of its frame are gone)
            esp = self.frame_key(reg(S, "ESP"), "pointer at a return")
            S.esc = tuple(o for o in S.esc if o[0] >= esp)
        return [(Side.pop(ctx)[0], const(1, 1), S)]

    def pass_pointer(self, S, x, t, i, p, args, sig, what):
        """what a callee gets for the stack address x: the address of an object in memory - or, under va_area, the
        variadic function's argument end as it is"""
        if t is not None and getattr(self.side, "variadic", False) and equiv_rules.on("va_area"):
            try:
                key = self.frame_key(x, "pointer passed")
            except OutOfScope:
                key = None
            if equiv_rules.va_area(key, self.F.argend, p.arg_types[i] if i < len(p.arg_types) else None, p.text):
                equiv_rules.used(self.side.protos.log if getattr(self.side.protos, "log", None) is not None
                                 else None, "va_area")
                return x
        v = self.unstack(S, x)
        if v.esp and ASSUME[0]:
            for leaf in stack_leaves(v):
                k = self.frame_key(leaf, "pointer passed")
                if self.escaped(S, k, 1) is None:
                    self.escape(S, k, t, i, p, args, sig)
            return self.unstack(S, v)
        if not v.esp:
            return v
        if t is None and not (getattr(p, "import_name", None) and equiv_rules.on("import_buffers")):
            raise OutOfScope(f"a stack address passed to {what}: what the callee reaches not known")
        return self.escape(S, self.frame_key(v, "pointer passed"), t, i, p, args, sig)

    def hidden_inputs(self, t, p):
        """the registers the program's function t reads at its entry by its code that its prototype p does not pass
        (equiv_contract.Contracts.hidden_inputs): a call's inputs as its arguments are - a prototype that misses one
        hides no argument (review 349baac P2-1)"""
        c = getattr(self.side, "contracts", None)
        if t is None or c is None:
            return []
        try:
            got = c.hidden_inputs(t)
        except Exception as e:  # (the bridge did not answer: the call's inputs are not known)
            raise OutOfScope(f"the abi of 0x{t:08x} (the registers it reads at its entry) not known: {e}")
        if not got:
            return []
        # (the database's prototype of t too: B's call of the function itself through its hook passes its register
        # arguments on the stack - the same arguments, keyed as the original's)
        db = self.side.protos.get(t) if hasattr(self.side.protos, "get") else None
        passed = {regs.byte[regs()[loc][0]][0] for q in (p, db) if q is not None for loc, _ in q.args
                  if not isinstance(loc, tuple)}
        return sorted(got - passed)

    def call(self, S, t, p, pushed, target=None, sig=None):
        """a call of the program's function t (prototype p): a term of its arguments and the memory; ESP at the
        return address (pushed) or at the caller's return address (a tail jump). The CRT's float to integer
        conversions (_ftol, _ftol2, _ftol2_sse: Side.ftol) are the truncation of ST0 they compute, popped, the result
        in EDX:EAX, whatever the rounding control - the original calls one, a newer compiler the other; ECX and the
        flags are what that one leaves. No memory of the caller's is read or written"""
        esp = reg(S, "ESP")
        if t in self.side.ftol:
            FLOAT_SEEN[0] += 1
            x = reg(S, "ST0")
            x = freal(x) if FLOAT_MODE[0] else x
            v = uf("f.trunc", 64, (x,))
            set_reg(S, "EAX", ext(v, 0, 32))
            set_reg(S, "EDX", ext(v, 32, 32))
            set_reg(S, "ECX", uf(f"ftol.{t:08x}.ECX", 32, (x, reg(S, "ECX"))))
            for r in [f for f in FLAGS if f != "DF"] + ["FPUStatusWord", "C0", "C1", "C2", "C3"]:
                o, n = regs()[r]
                write_reg(S, o, n, uf(f"ftol.{t:08x}.{r}", 8 * n, (x,)))
            for i in range(7):
                set_reg(S, f"ST{i}", reg(S, f"ST{i + 1}"))
            set_reg(S, "FDEPTH", add(reg(S, "FDEPTH"), const(32, -1)))
            if pushed:
                set_reg(S, "ESP", add(esp, const(32, 4)))
            return
        if not pushed:
            pass
        OUTS[0] = []
        args = []
        for loc, size in p.args:
            if isinstance(loc, tuple):
                args.append(self.mem_read(S, add(esp, const(32, loc[1])), size))
            else:
                args.append(reg(S, loc) if regs()[loc][1] == size else read_reg(S, regs()[loc][0], size))
        what = f"0x{t:08x}" if t is not None else f"the pointer {show(target)}"
        for i, x in enumerate(args):
            self.no_gen(x, f"a call of {what} given an argument")
            args[i] = x = self.literal_guard("call", x, callee=p.text if t is not None else None, index=i,
                                             callee_at=t, name=p.arg_names[i] if i < len(p.arg_names) else None,
                                             named=dict(zip(p.arg_names, args))) or x
            if x.esp:
                if x.bits != 32:
                    raise OutOfScope(f"a part of a stack address passed to {what} ({show(x)})")
                args[i] = self.pass_pointer(S, x, t, i, p, args, sig, what)
        if t is not None:
            sig, target = f"{t:08x}", const(32, t)
        key = (S.mem, target) + tuple(args) + tuple(reg(S, r) for r in KEPT + ["FDEPTH"]) + \
            tuple(reg(S, r) for r in self.hidden_inputs(t, p))
        S.mem = mk("mcall", MEM, key, sig)
        for key0, base, before in OUTS[0]:  # out_params: the object only lent to the call - back in the frame, each
            for j, b in enumerate(before):    # byte what the call left there or (not written) the one before
                S.slots[key0 + j] = (uf("out.kept", 8, (load(S.mem, add(base, const(32, j)), 1), b)), 0)
            S.esc = tuple(o for o in S.esc if o[2] is not base)
        OUTS[0] = []
        clob = lambda tag, bits: mk("callr", bits, key, (sig, tag))
        for _ in range(p.x87_args):  # (the CRT's _CIpow, _CIacos, _ftol... take their arguments off the x87 stack)
            for i in range(7):
                set_reg(S, f"ST{i}", reg(S, f"ST{i + 1}"))
            set_reg(S, "FDEPTH", add(reg(S, "FDEPTH"), const(32, -1)))
        for r in ("EAX", "ECX", "EDX"):
            if r not in p.keep:
                set_reg(S, r, clob(r, 32))
        for r in [f for f in FLAGS if f != "DF"] + ["FPUStatusWord", "C0", "C1", "C2", "C3"]:
            o, s = regs()[r]
            write_reg(S, o, s, clob(r, 8 * s))
        for r, size in p.ret:
            if r == "ST0":
                for i in range(7, 0, -1):
                    set_reg(S, f"ST{i}", reg(S, f"ST{i - 1}"))
                set_reg(S, "ST0", clob("ret.ST0", 80))
                set_reg(S, "FDEPTH", add(reg(S, "FDEPTH"), const(32, 1)))
            else:
                o, s = regs()[r]
                write_reg(S, o, s, clob("ret." + r, 8 * s))
        off = self.frame_key(esp, "pointer at a call")
        for loc, size in p.args:  # the callee may change its arguments
            if isinstance(loc, tuple):
                for i in range(size):
                    S.slots.pop(off + loc[1] + i, None)
                    Frame.UNDEF[0] += 1
                    S.slots[off + loc[1] + i] = (sym(8, f"undef.{S.side}.{Frame.UNDEF[0]}"), 0)
        new = off + (4 if pushed else 0) + p.purge
        set_reg(S, "ESP", add(esp, const(32, new - off)))
        for k in [k for k in S.slots if k < new and k >= off]:  # what was below the callee's return address is gone
            del S.slots[k]
        for k in [k for k in S.slots if k < off]:
            del S.slots[k]


def target_shapes(t, cap=64):
    """a call target's shapes: its values through if-then-else, printed (icall_shape)"""
    out, work = set(), [t]
    while work and len(out) < cap:
        x = work.pop()
        if x.op == "ite":
            work += [x.args[1], x.args[2]]
        else:
            out.add(show(x, 6))
    return out


def stack_leaves(t):
    """the stack addresses t may be, through if-then-else"""
    if not t.esp:
        return []
    if t.op == "ite":
        return stack_leaves(t.args[1]) + stack_leaves(t.args[2])
    c, d = linv(t)
    if len(d) == 1:
        (x, k), = d.items()
        if k == 1 and x.op == "ite":
            return stack_leaves(add(x.args[1], const(32, c))) + stack_leaves(add(x.args[2], const(32, c)))
    return [t]


class _NoSolver:
    """a scan decides nothing: every way is walked"""

    def sat(self, c, decisive=False):
        return False

    def equal(self, c, a, b, decisive=True, ms=None):
        return None


class Scanner(Exec):
    """one side's walk for its frame's use (scan_frame): the bytes read and written directly, the keys that escape;
    nothing moves into memory"""

    def __init__(self, side, icalls):
        super().__init__(side, _NoSolver())
        self.R, self.W, self.E, self.stop = set(), set(), set(), set()
        self.refs = []  # (the slot, the key its word points at)
        self.tags = {}  # a key that escapes -> its ways out: (callee or signature, argument)
        self.level = self.at_call = None  # ESP's key after the last call, and before the instruction being run
        self.icalls = icalls  # A's calls through pointers: their targets as printed -> prototype (B's have no journal)

    def keys(self, t):
        out = []
        for leaf in stack_leaves(t):
            try:
                out.append(self.frame_key(leaf))
            except OutOfScope:
                pass
        return out

    def mem_read(self, S, addr, n):
        if addr.esp:
            ks = self.keys(addr)
            for k in ks:
                self.R.update(range(k, k + n))
            if len(ks) != 1 or addr.op == "ite":
                return sym(8 * n, f"scan.r.{addr.id}.{n}")
        return super().mem_read(S, addr, n)

    def mem_write(self, S, addr, t):
        n = t.bits // 8
        if addr.esp:
            ks = self.keys(addr)
            for k in ks:
                self.W.update(range(k, k + n))
                if t.op == "c" and n == 4 and self.side.internal(t.val):
                    self.stop.add(k)  # a return address into the solution's code: a followed call's frame ends here
                if t is reg(S, "ESP"):
                    self.stop.add(k)  # the stack pointer kept for the handlers (below the SEH record)
            if len(ks) == 1 and addr.op != "ite":
                if t.esp and t.bits == 32:
                    self.refs.extend((ks[0], k) for k in self.keys(t))
                write_slot(S, self.F, ks[0], t)
            return
        if addr is fs0() and t.esp and t.bits == 32:
            self.stop.update(self.keys(t))
            return
        if t.esp:
            if t.bits == 32:
                for k in self.keys(t):
                    self.E.add(k)
                    self.tags.setdefault(k, set()).add(("st", 0))
            t = const(t.bits, 0)
        super().mem_write(S, addr, t)

    def pass_pointer(self, S, x, t, i, p, args, sig, what):
        for k in self.keys(x):
            self.E.add(k)
            self.tags.setdefault(k, set()).add((t if t is not None else sig, i))
        return sym(32, "scan.pointer")

    def indirect(self, tt, a, ins):
        if self.side.name == "A":
            r = super().indirect(tt, a, ins)
            self.icalls.setdefault(show(tt, 8), r)
            return r
        try:
            return super().indirect(tt, a, ins)
        except (OutOfScope, NotProven):
            r = self.icalls.get(show(tt, 8))
            if r is None:  # the ones of the original with as many bytes as pushed since the last call came back
                now = self.pushed
                r = next((q for q in self.icalls.values() if q[0].stack_bytes == now), None)
            if r is None:
                raise OutOfScope(f"a call through a pointer of no prototype at 0x{a:08x}")
            return r

    def call(self, S, t, p, pushed, target=None, sig=None):
        super().call(S, t, p, pushed, target, sig)
        try:
            self.level = self.frame_key(reg(S, "ESP"))
        except OutOfScope:
            self.level = None

    @property
    def pushed(self):
        return self.level - self.at_call if self.level is not None and self.at_call is not None else None

    def step(self, node, S, ins=None, U=None):
        tick()
        if ins is None:
            try:
                self.at_call = self.frame_key(reg(S, "ESP"))
            except OutOfScope:
                self.at_call = None
        return super().step(node, S, ins, U)


def scan_frame(side, cfg, icalls):
    """(read, written, escaped, stops) of a side's frame: its code walked once, a cut's first arrival standing for all
    (a stack address varying round a loop is out of scope anyway). A way that cannot be walked is left: what it does
    is not counted"""
    sc = Scanner(side, icalls)
    seen = {cfg.entry}
    work = [(cfg.entry, State(side.name))]
    while work and len(seen) < 400:
        n, S = work.pop()
        try:
            T = explore(sc, cfg, n, S)
        except (OutOfScope, NotProven) as e:
            side.scan_failed = str(e)
            continue
        for tgt, (_, s2) in T.items():
            if not isinstance(tgt, str) and tgt not in seen:
                seen.add(tgt)
                work.append((tgt, s2))
    side.scan = sc.R, sc.W, sc.E, sc.stop, sc.tags
    changed = True
    while changed:  # a pointer held in an object that escapes: what it points at escapes with it
        changed = False
        for slot, k in sc.refs:
            if k in sc.E:
                continue
            below = [e for e in sc.E if e <= slot]
            if below and slot < max(below) + side.extent(max(below), 1 << 62 if slot >= 0 else 0):
                sc.E.add(k)
                changed = True


def join(ins):
    """[(condition, state)] of exclusive paths into one state: if-then-else per location that differs"""
    ins = [(c, s) for c, s in ins if not is_c(c, 0)]
    if len(ins) == 1:
        return ins[0][1]
    if any(s.esc != ins[0][1].esc for _, s in ins):
        ins = [(c, s.copy()) for c, s in ins]
        same_objects([s for _, s in ins])
    S0 = ins[0][1]
    R = State(S0.side)
    R.esc = S0.esc
    if any(s.seh is not S0.seh for _, s in ins):
        raise OutOfScope("the SEH chain's head differs between the paths that meet")
    R.seh = S0.seh
    R.mem = _ite_chain([(c, s.mem) for c, s in ins])
    keys = set()
    for _, s in ins:
        keys.update(s.regs)
    done = set()
    for b in sorted(keys):
        if b in done:
            continue
        h = regs.byte.get(b)
        o, size = (h[1], h[2]) if h else (b, 1)
        vals = [read_reg(s, o, size) for _, s in ins]
        done.update(range(o, o + size))
        if all(v is vals[0] for v in vals):
            if all(s.regs.get(o + i) == S0.regs.get(o + i) for _, s in ins for i in range(size)):
                for i in range(size):
                    if o + i in S0.regs:
                        R.regs[o + i] = S0.regs[o + i]
                continue
        write_reg(R, o, size, _ite_chain([(c, v) for (c, _), v in zip(ins, vals)]))
    skeys = set()
    for _, s in ins:
        skeys.update(k & ~3 for k in s.slots)
    for w in sorted(skeys):
        if all(all(s.slots.get(w + i) == S0.slots.get(w + i) for i in range(4)) for _, s in ins):
            for i in range(4):
                if w + i in S0.slots:
                    R.slots[w + i] = S0.slots[w + i]
            continue
        vals = [assemble([s.slots.get(w + i) or slot_byte0(s, w + i) for i in range(4)]) for _, s in ins]
        v = _ite_chain([(c, x) for (c, _), x in zip(ins, vals)])
        for i in range(4):
            R.slots[w + i] = (v, i)
    return R


def slot_byte0(S, off):
    """a stack byte no path wrote: the entry's (the return address, an argument), or undefined below ESP0"""
    if 0 <= off < 4:
        return sym(32, "RET0"), off
    if off >= 4:
        return sym(32, f"arg.{off & ~3:x}"), off & 3
    Frame.UNDEF[0] += 1
    t = sym(8, f"undef.{S.side}.{Frame.UNDEF[0]}")
    S.slots[off] = (t, 0)
    return t, 0


def _ite_chain(cv):
    r = cv[-1][1]
    for c, v in reversed(cv[:-1]):
        r = ite(c, v, r)
    return r


def self_entry(side, addr, proto):
    """(the replacement's own function, the hook's call of it or None, the prototype a recursive call of it has) - its
    entry's JMPs followed. A hook (RT_HOOK_: PUSHes, a CALL, ADD ESP, POPs, RET and nothing else) calling a function
    with every argument of the prototype as one word it pushes: that function, cdecl, the arguments where the hook
    puts them. Else the code the JMPs reach, with the prototype's own storage. A recursive call clobbers EAX ECX EDX
    (what a hook keeps it keeps from its own frame); the rest of the convention is the compiler's: the replacement's
    callee-saved registers as the hook's own POPs cannot show them. None when a hook's arguments do not fit"""
    import copy
    ex = Exec(side, _NoSolver())
    S = State(side.name)
    S0 = S.copy()
    esp0 = reg(S0, "ESP")
    n, first = ((), addr), None
    plain = copy.copy(proto)
    plain.keep = set()
    try:
        for _ in range(64):
            ins = side.lift(n[1])
            m = ins.mnem.split()[0]
            if m == "JMP":
                n = ex.step(n, S)[0][0]
                if isinstance(n, str):  # a thunk: a tail jump out of the function, no entry of its own
                    return None
                continue
            first = n[1] if first is None else first
            if m == "CALL" and ins.target is not None and side.internal(ins.target):
                tail, a = [], ins.next
                while len(tail) < 16:
                    i2 = side.lift(a)
                    tail.append(i2.mnem)
                    if i2.mnem.startswith("RET"):
                        break
                    a = i2.next
                add_ = re.fullmatch(r"ADD ESP,(0x[0-9a-f]+)", tail[0])
                # (MOV EAX,EAX: a hook's "the result in EAX" for a register it returns in - no operation)
                pops = [x for x in (tail[1:-1] if add_ else tail[:-1]) if x != "MOV EAX,EAX"]
                if not tail[-1].startswith("RET") or not all(x.startswith("POP ") for x in pops):
                    break
                size = int(add_.group(1), 16) if add_ else 0
                res = ex.step(n, S)
                esp = reg(res[0][2], "ESP")
                words = [ex.mem_read(res[0][2], add(esp, const(32, 4 + k)), 4) for k in range(0, size, 4)]
                args, used = [], set()
                for loc, width in proto.args:
                    if isinstance(loc, tuple):
                        want = ex.mem_read(S0.copy(), add(esp0, const(32, loc[1])), width)
                    else:
                        want = read_reg(S0, regs()[loc][0], width)
                    k = next((k for k, w in enumerate(words) if k not in used and
                              (w is want or (width < 4 and ext(w, 0, 8 * width) is want))), None)
                    if k is None:
                        return None
                    used.add(k)
                    args.append((("stk", 4 + 4 * k), width))
                if len(used) != len(words):
                    return None
                plain.args, plain.purge = args, 0
                return ins.target, n[1], plain
            if m != "PUSH" and ins.mnem != "MOV EBP,ESP":
                break
            res = ex.step(n, S)
            if len(res) != 1:
                break
            n, _, S = res[0]
    except (OutOfScope, NotProven):
        return None
    return (first, None, plain) if first is not None else None


# ================================================================ control flow: nodes (call context, address), cuts
MAX_NODES = 30000


class Cfg:
    """the instruction graph from the entry; loops (natural, reducible only) and one cut per loop: the block where
    the loop's test has passed (the header's in-loop successor when the header tests and that successor is entered
    only from it - a while loop and its rotated do-while under a guard then cut at the same point), else the header"""

    def __init__(self, side, entry):
        self.side, self.entry = side, entry
        self.succ, self.pred = {}, {}
        work = [entry]
        self.succ[entry] = None
        while work:
            n = work.pop()
            ss = side.succ(n)
            self.succ[n] = ss
            for s in ss:
                if isinstance(s, str):
                    continue
                self.pred.setdefault(s, []).append(n)
                if s not in self.succ:
                    if len(self.succ) > MAX_NODES:
                        raise OutOfScope(f"more than {MAX_NODES} instructions")
                    self.succ[s] = None
                    work.append(s)
        self._rep_known()
        self._loops()

    REP_ROUNDS = 64

    def _rep_known(self):
        """a REPE/REPNE CMPS or SCAS whose count a MOV ECX,imm sets in the straight run just before it (a tag the
        compiler's inline memcmp compares: REPE CMPSB of 5 bytes) is no loop: step() runs its rounds, each with its
        way out (side.rep_rounds), and the other side's unrolled compare meets it at no cut. A count not known there
        keeps the loop"""
        eo = regs()["ECX"][0]
        for n, ss in list(self.succ.items()):
            if not ss or n not in ss:
                continue
            m = self.side.lift(n[1]).mnem.split()[0]
            if not (m.startswith(("CMPS", "SCAS")) and (".REPE" in m or ".REPNE" in m)):
                continue
            count, p = None, n
            for _ in range(16):
                ps = [q for q in self.pred.get(p, []) if q != n]
                if len(ps) != 1 or self.nodes_succ(ps[0]) != [p]:
                    break
                p = ps[0]
                pi = self.side.lift(p[1])
                if pi.ctl is not None:  # a call clobbers ECX; a jump joins ways
                    break
                w = [op for op in pi.ops if op[1] is not None and op[1][0] == "register" and
                     op[1][1] < eo + 4 and op[1][1] + op[1][2] > eo]
                if not w:
                    continue
                if len(w) == 1 and w[0][0] == "COPY" and w[0][1] == ("register", eo, 4) and w[0][2][0][0] == "const":
                    count = w[0][2][0][1]
                break
            if count is None or not 0 < count <= self.REP_ROUNDS:
                continue
            self.succ[n] = [s for s in ss if s != n]
            self.pred[n] = [q for q in self.pred[n] if q != n]
            self.side.rep_rounds[n[1]] = count

    def nodes_succ(self, n):
        return [s for s in self.succ[n] if not isinstance(s, str)]

    def _loops(self):
        order, color, back = [], {}, []
        stack = [(self.entry, iter(self.nodes_succ(self.entry)))]
        color[self.entry] = 1
        while stack:
            n, it = stack[-1]
            s = next(it, None)
            if s is None:
                color[n] = 2
                order.append(n)
                stack.pop()
                continue
            c = color.get(s, 0)
            if c == 0:
                color[s] = 1
                stack.append((s, iter(self.nodes_succ(s))))
            elif c == 1:
                back.append((n, s))
        rpo = list(reversed(order))
        idx = {n: i for i, n in enumerate(rpo)}
        idom = {self.entry: self.entry}
        changed = True
        while changed:  # Cooper, Harvey, Kennedy
            changed = False
            for n in rpo[1:]:
                ps = [p for p in self.pred.get(n, []) if p in idom]
                if not ps:
                    continue
                new = ps[0]
                for p in ps[1:]:
                    a, b = p, new
                    while a != b:
                        while idx[a] > idx[b]:
                            a = idom[a]
                        while idx[b] > idx[a]:
                            b = idom[b]
                    new = a
                if idom.get(n) != new:
                    idom[n] = new
                    changed = True
        self.idom, self.rpo = idom, rpo

        def dominates(h, n):
            while True:
                if n == h:
                    return True
                if n == self.entry:
                    return False
                n = idom[n]
        self.loops = {}
        for u, h in back:
            if not dominates(h, u):
                raise OutOfScope(f"irreducible control flow (0x{u[1]:08x} -> 0x{h[1]:08x})")
            body = self.loops.setdefault(h, {h})
            work = [u]
            while work:
                x = work.pop()
                if x in body:
                    continue
                body.add(x)
                work.extend(self.pred.get(x, []))
        self.cand = {}  # header -> the points a cut may take: the header, then past each exit test at the top
        for h, body in self.loops.items():
            cand = [h]
            t = h
            while True:
                while len(self.succ[t]) == 1 and not isinstance(self.succ[t][0], str) and \
                        self.pred.get(self.succ[t][0], []) == [t] and self.succ[t][0] in body and self.succ[t][0] != h:
                    t = self.succ[t][0]
                ss = self.succ[t]
                if len(ss) != 2:
                    break
                inside = [s for s in ss if not isinstance(s, str) and s in body]
                if len(inside) != 1 or self.pred.get(inside[0], []) != [t] or inside[0] == h:
                    break
                t = inside[0]
                cand.append(t)
            self.cand[h] = cand
        self.choose({})

    def choose(self, choice):
        """the cuts for a choice {header: index into its candidates} (default: past all the tests)"""
        self.choice = {h: choice.get(h, len(c) - 1) for h, c in self.cand.items()}
        self.cut_of = {}
        for h, c in self.cand.items():
            self.cut_of.setdefault(c[self.choice[h]], h)
        self.cuts = set(self.cut_of)
        self._check_cuts()

    def _check_cuts(self):
        """every cycle passes a cut"""
        color = {}
        for root in [self.entry] + sorted(self.cuts):
            if color.get(root):
                continue
            stack = [(root, iter(self.nodes_succ(root)))]
            color[root] = 1
            while stack:
                n, it = stack[-1]
                s = next(it, None)
                if s is None:
                    color[n] = 2
                    stack.pop()
                    continue
                if s in self.cuts:
                    continue
                c = color.get(s, 0)
                if c == 1:
                    raise OutOfScope(f"a cycle without a cut at 0x{s[1]:08x}")
                if c == 0:
                    color[s] = 1
                    stack.append((s, iter(self.nodes_succ(s))))


def explore(ex, cfg, start, S):
    """from a cut (or the entry) to the next cuts and the exits: {target: (reach condition, state)}; target = a
    cut node, "EXIT" or "NORET". The region is acyclic (the cuts break every cycle): nodes in topological order,
    the paths into a node joined"""
    order, seen = [], set()
    stack = [(start, iter(cfg.nodes_succ(start)))]
    seen.add(start)
    while stack:
        n, it = stack[-1]
        s = next(it, None)
        if s is None:
            order.append(n)
            stack.pop()
            continue
        if s in cfg.cuts or s in seen:
            continue
        seen.add(s)
        stack.append((s, iter(cfg.nodes_succ(s))))
    order.reverse()
    inbox = {start: [(const(1, 1), S)]}
    targets = {}
    for n in order:
        ins = inbox.pop(n, None)
        if not ins:
            continue
        reach = bor(*[c for c, _ in ins]) if len(ins) > 1 else ins[0][0]
        st = join(ins) if len(ins) > 1 else ins[0][1]
        ex.reach = reach  # (Exec.bounds)
        for s, c, s2 in ex.step(n, st.copy()):
            cc = band(reach, c)
            if is_c(cc, 0):
                continue
            if s == "PASTTABLE":  # an index past the jump table read: it must not be reached
                if ex.solver.sat(c) is not False and ex.solver.sat(cc, decisive=True) is not False:
                    raise OutOfScope(f"a jump table's index not bounded at 0x{n[1]:08x}")
                continue
            if not isinstance(s, str) and s not in cfg.succ:
                raise OutOfScope(f"a jump to 0x{s[1]:08x} the static graph does not have")
            if isinstance(s, str) or s in cfg.cuts:
                targets.setdefault(s, []).append((cc, s2))
            else:
                inbox.setdefault(s, []).append((cc, s2))
    out = {}
    for t, ins in targets.items():
        out[t] = (bor(*[c for c, _ in ins]) if len(ins) > 1 else ins[0][0], join(ins) if len(ins) > 1 else ins[0][1])
    return out


# ================================================================ the product: cut pairs with inductive invariants
def locations(states):
    """the locations of a side at a cut: the canonical registers, any other register byte written, the stack words
    written, the memory"""
    locs = [("r", n) for n in CANON]
    canon_bytes = set()
    for n in CANON:
        o, s = regs()[n]
        canon_bytes.update(range(o, o + s))
    extra, words = set(), set()
    for S in states:
        for b in S.regs:  # (TRAPS: no location - Pair.traps carries what a cut keeps of them)
            if b not in canon_bytes and (regs.byte.get(b, ("",))[0] not in IGNORED | set(TRAPS)):
                extra.add(b)
        for k in S.slots:
            words.add(k & ~3)
    return locs + [("b", b) for b in sorted(extra)] + [("w", w) for w in sorted(words)]


def loc_read(S, loc):
    k, x = loc[:2]
    if k == "r":
        return reg(S, x)
    if k == "b":
        return read_reg(S, x, 1)
    if k == "l":  # (reg_lanes: byte i of register r, loc[2])
        return ext(reg(S, x), 8 * loc[2], 8)
    return assemble([S.slots.get(x + i) or slot_byte0(S, x + i) for i in range(4)])


def loc_write(S, loc, t):
    k, x = loc
    if k == "r":
        set_reg(S, x, t)
    elif k == "b":
        write_reg(S, x, 1, t)
    else:
        for i in range(4):
            S.slots[x + i] = (t, i)


class Pair:
    def __init__(self, pid, key):
        self.id, self.key = pid, key
        self.arrivals = {}  # source pair id -> (condition, state A, state B)
        self.traps = {}  # side -> its TRAP_NULL0 carried over the cut: when both sides have one on every arrival
        self.general = set()  # (side, loc) whose value varies
        self.cls = {}  # (side, loc) -> class key (refined only)
        self.fixed = {}
        self.mem_fixed = None
        self.mem_general = False
        self.version = 0
        self.locs = {"A": [], "B": []}
        self.esc = {"A": (), "B": ()}
        self.seh = {"A": None, "B": None}
        self.stackish = set()  # (side, location) that holds a stack address on some arrival
        self.explored = None
        self.exits = []
        self.derived = {}  # (side, loc) -> its hypothesis (Product: derived locations)
        self.underived = set()  # the ones hypotheses failed for: never again
        self.refused = set()  # (location, its hypothesis) that failed on an arrival: never again
        self.hyp_ver = {}  # (side, loc) -> the version its hypothesis came in at
        self.arr_ver = {}  # source pair id -> its version when the arrival was explored
        self.tried, self.retries = -1, 0  # Product.run: the derivation epoch it failed at, how many times
        self.lanes = set()  # (side, register) held as its four bytes (reg_lanes): sticky


class Product:
    SEED_ROUNDS, SEED_TOTAL = 3, 6  # how many times attempts starts a product again with the hypotheses of the one
    # before: for one choice of cuts, in all

    def __init__(self, exA, cfgA, exB, cfgB, solver, log=None, seeds=None):
        self.ex = {"A": exA, "B": exB}
        self.cfg = {"A": cfgA, "B": cfgB}
        self.solver = solver
        self.pairs = {}
        self.by_id = {}
        self.log = log or (lambda *a: None)
        self.steps = 0
        self.adopted, self.requeue = 0, []  # derived locations handed on (adopt): how many, the pairs to explore
        self.epoch = 0  # how many times a derived location came in
        self.derive_budget = self.DERIVE_QUERIES
        self.seeds = seeds or {}  # pair's key -> (its derived locations, its lanes) of the product before this one

    def pair(self, key):
        p = self.pairs.get(key)
        if p is None:
            p = self.pairs[key] = Pair(len(self.pairs), key)
            self.by_id[p.id] = p
            if key in self.seeds:
                p.lanes |= self.seeds[key][1]
        return p

    def learned(self):
        """what the next product starts from (loop_relation): the hypotheses standing and those of the seeds not refused
        here; None when that is no more than this one started from"""
        out = {}
        for p in self.pairs.values():
            known = {k: h for k, h in (self.seeds.get(p.key) or ({}, set()))[0].items()
                     if (k, self.hkey(h)) not in p.refused}
            known.update(p.derived)
            known = {k: h for k, h in known.items() if not any(isinstance(x, T) and x.pm for x in h)}
            if known:
                out[p.key] = (known, set(p.lanes))
        same = lambda d: {k: ({x: self.hkey(h) for x, h in v[0].items()}, v[1]) for k, v in d.items()}
        return out if out and same(out) != same(self.seeds) else None

    def seed(self, p, vals):
        """the hypotheses learned for p, of the locations that vary now: taken as new ones - held against the arrivals
        as any (check_derived), a location that does not vary is its one value. The keys"""
        new = []
        for key, h in (self.seeds.get(p.key) or ({},))[0].items():
            x = self.other(h)
            if key in p.derived or (key, self.hkey(h)) in p.refused or key not in vals or \
                    (x is not None and x not in vals):
                continue
            if all(v is vals[key][0] for v in vals[key]) and key not in p.general:
                continue
            p.general.add(key)
            p.fixed.pop(key, None)
            p.cls.pop(key, None)
            p.derived[key] = h
            new.append(key)
        if new:
            self.epoch += 1
        return new

    def template(self, p):
        """the invariant at p from its arrivals: a location keeps a value (the same term on every arrival, not one
        of p's own symbols) or varies; the varying ones fall into classes of equal values (both sides together);
        memory is one class (equal on both sides at every arrival, by Z3 when not by structure). Generalisation
        and class splits are sticky: an invariant only weakens. Returns True when it changed"""
        arr = [p.arrivals[k] for k in sorted(p.arrivals)]
        before = (frozenset(p.general), frozenset(p.cls.items()), tuple(sorted((str(k), v.id) for k, v in
                                                                               p.fixed.items())),
                  p.mem_fixed, p.mem_general, tuple(sorted((str(k), self.hkey(h)) for k, h in p.derived.items())),
                  tuple(sorted((k, v.id) for k, v in p.traps.items())))
        for side, i in (("A", 1), ("B", 2)):
            if any(a[i].esc != arr[0][i].esc for a in arr):  # an object escaped on some arrivals: memory on all
                arr = [tuple(x.copy() if j == i else x for j, x in enumerate(a)) for a in arr]
                same_objects([a[i] for a in arr])
                for k, a in zip(sorted(p.arrivals), arr):
                    p.arrivals[k] = a
            p.locs[side] = locations([a[i] for a in arr])
            p.esc[side] = arr[0][i].esc
            if any(a[i].seh is not arr[0][i].seh for a in arr):
                raise OutOfScope("the SEH chain's head differs between the arrivals at a cut")
            p.seh[side] = arr[0][i].seh
        vals = {}
        for side, i in (("A", 1), ("B", 2)):
            for loc in p.locs[side]:
                vs = [loc_read(a[i].copy(), loc) for a in arr]
                vals[(side, loc)] = vs
                first = vs[0]
                if (side, loc) not in p.general and all(v is first for v in vs) and not first.pm & (1 << p.id):
                    p.fixed[(side, loc)] = first
                else:
                    if any(v.esp or v.gen for v in vs):  # a stack address varying around a loop: its symbol is
                        # marked (.stk) - an access, a call or a store through it is out of scope; as a plain symbol
                        # it would read memory, not the frame, and the frame would never be compared (a false
                        # proof once: REP MOVSD from a local)
                        p.stackish.add((side, loc))
                    p.general.add((side, loc))
                    p.fixed.pop((side, loc), None)
        keys = sorted(p.arrivals)
        self.derive_budget = self.DERIVE_QUERIES
        for side, r in p.lanes:  # (sticky: a hypothesis of a byte of it)
            for i in range(4):
                vals[(side, ("l", r, i))] = [ext(v, 8 * i, 8) for v in vals[(side, ("r", r))]]
        seeded = self.seed(p, vals) if self.seeds else []
        self.check_derived(p, vals, keys, arr)
        groups = {}  # refinement: same class before and equal values on every arrival
        for key in sorted(p.general, key=str):
            vs = vals.get(key)
            if vs is None or key in p.derived or key[1][0] == "l":  # (a byte of a register: split_lanes)
                continue
            groups.setdefault((p.cls.get(key), vs[0].bits, tuple(v.id for v in vs)), []).append(key)
        self.merge_by_value(groups, vals, arr)
        self.merge_more(groups, vals, arr)
        relations = equiv_rules.on("loop_relation")
        new = []
        if relations and equiv_rules.on("reg_lanes"):  # (a whole register first: a counter's offset is no byte's)
            bytes_cls = {k: v for k, v in p.cls.items() if k[1][0] == "l"}  # (split_lanes: sticky)
            self.class_names(p, groups)
            new = self.find_derived(p, vals, keys, arr, groups)
            p.cls.update(bytes_cls)
            for gk in list(groups):
                groups[gk] = [m for m in groups[gk] if m not in p.derived]
                if not groups[gk]:
                    del groups[gk]
        if equiv_rules.on("reg_lanes"):
            self.split_lanes(p, groups, vals)
        self.class_names(p, groups)
        if relations:
            new = new + self.find_derived(p, vals, keys, arr, groups)
        new = new + [k for k in seeded if k in p.derived]
        mA = [a[1].mem for a in arr]
        mB = [a[2].mem for a in arr]
        if not p.mem_general and all(m is mA[0] for m in mA + mB) and not mA[0].pm & (1 << p.id):
            p.mem_fixed = mA[0]
        else:
            p.mem_general, p.mem_fixed = True, None
            for (c, SA, SB) in arr:
                if SA.mem is not SB.mem:
                    ok = self.solver.equal(c, SA.mem, SB.mem)
                    if ok is not True and not garbage_free(self.solver, c, SA.mem, SB.mem):
                        d = first_diff(SA.mem, SB.mem)
                        p.version += 1  # (run may try again: what this template changed is not explored yet)
                        for key in new:
                            p.hyp_ver[key] = p.version
                        raise NotProven(f"memory differs on reaching cut pair {self.where(p)}"
                                        + ("" if ok is False else " (Z3: unknown)"), d)
        # a fault so far carried over the cut only where both sides have the same one on every arrival (a pointer
        # of the entry's checked before the loop: TRAP_NULL0); else 0 again, way by way (check_traps)
        carry = {side: {reg(a[i], "TRAP_NULL0").id: reg(a[i], "TRAP_NULL0") for a in arr}
                 for side, i in (("A", 1), ("B", 2))}
        p.traps = {side: next(iter(v.values())) for side, v in carry.items()} \
            if all(len(v) == 1 for v in carry.values()) else {}
        after = (frozenset(p.general), frozenset(p.cls.items()), tuple(sorted((str(k), v.id) for k, v in
                                                                              p.fixed.items())),
                 p.mem_fixed, p.mem_general, tuple(sorted((str(k), self.hkey(h)) for k, h in p.derived.items())),
                 tuple(sorted((k, v.id) for k, v in p.traps.items())))
        if after != before:
            p.version += 1
            for key in new:
                p.hyp_ver[key] = p.version
            return True
        return False

    @staticmethod
    def class_names(p, groups):
        p.cls = {}
        for members in groups.values():
            name = f"{members[0][0]}.{members[0][1][0]}.{members[0][1][1]}" + (
                f".{members[0][1][2]}" if len(members[0][1]) > 2 else "")
            for key in members:
                p.cls[key] = name

    # ------------------------------------------------------------ derived locations
    # A location whose value on every arrival is a function of the pair's other ones: the word of memory it was
    # loaded from (("load", wrap, address, bytes, bits): a count kept in a register on one side, read from memory again
    # on the other) or an affine one of another location's (("lin", key, k, c): a pointer stepped by k where the other
    # side multiplies the counter). Materialized as that function of the pair's symbols; a hypothesis checked on
    # every arrival made with it (structurally, else Z3 under the arrival's condition) - one that fails is dropped
    # for good (sticky, as generalisation is). An arrival from the pair itself explored before the hypothesis is not
    # held against it: the pair is explored again with it, and that arrival replaced.

    DERIVE_MS = 1000
    REFUSALS = 4  # a location's hypotheses refused before it gets no more

    @staticmethod
    def hkey(h):
        return tuple(x.id if isinstance(x, T) else x for x in h)

    def stale(self, p, key, src):
        """an arrival explored before the hypothesis it is to be held against came in: at p itself, or at the pair
        it comes from (one it was handed on to: adopt)"""
        if src == p.id:
            return p.arr_ver.get(src, -1) < p.hyp_ver.get(key, 1 << 30)
        r = self.by_id.get(src)
        return r is not None and key in r.derived and p.arr_ver.get(src, -1) < r.hyp_ver.get(key, -1)

    def handed_on(self, p, key, h, src, v, vx):
        """the hypothesis h at p as the pair src's own (its value v there, and X's vx, the steps of its class
        symbols): its hypothesis then, None when v is not such a step"""
        r = self.by_id.get(src)
        if r is None or key in r.underived or key in r.stackish or key not in r.cls:
            return None
        own = 1 << r.id
        a = self.own_part(v, own)
        if a is None or a[0].val != f"p{r.id}.{r.cls[key]}":
            return None
        if h[0] == "load":
            return h if not a[1] and not h[2].pm & own else None
        if h[0] == "at":
            return None  # (the arrival is held against h as it is)
        _, xkey, k, c0 = h
        b = self.own_part(vx, own)
        if b is None or xkey not in r.cls or b[0].val != f"p{r.id}.{r.cls[xkey]}" or xkey in r.derived:
            return None
        cr = add(sub(c0, const(32, a[1])), const(32, k * b[1]))
        return None if cr.pm & own else ("lin", xkey, k, cr)

    def adopt(self, r, key, h):
        """r takes h (handed on from a pair it reaches), if its own arrivals from elsewhere agree: explored again"""
        if key in r.derived:
            return self.hkey(r.derived[key]) == self.hkey(h)
        if self.adopted > 64:
            return False
        keys = sorted(r.arrivals)
        arr = [r.arrivals[k] for k in keys]
        side = 1 if key[0] == "A" else 2
        vals = {key: [loc_read(a[side].copy(), key[1]) for a in arr]}
        x = self.other(h)
        if x is not None:
            vals[x] = [loc_read(a[1 if x[0] == "A" else 2].copy(), x[1]) for a in arr]
        if not self.holds(r, key, h, vals, keys, arr, fresh_only=True, hand_on=False):
            return False
        self.adopted += 1
        self.epoch += 1
        r.derived[key] = h
        r.cls.pop(key, None)
        r.version += 1
        r.hyp_ver[key] = r.version
        self.requeue.append(r)
        return True

    @staticmethod
    def other(h):
        """the location a hypothesis reads, None for one that reads none"""
        return h[1] if h[0] == "lin" else h[2] if h[0] == "at" else None

    @staticmethod
    def wrapped(t, wrap, bits):
        return zext(t, bits) if wrap == "z" else sext(t, bits) if wrap == "s" else t

    def expected(self, p, h, S, vals, j):
        """the value hypothesis h gives on arrival j (state S of the location's side)"""
        if h[0] == "load":
            _, wrap, addr, n, bits = h
            return self.wrapped(load(S.mem, addr, n), wrap, bits)
        if h[0] == "at":
            _, wrap, xkey, off, n, bits = h
            return self.wrapped(load(S.mem, add(vals[xkey][j], const(32, off)), n), wrap, bits)
        _, xkey, k, c0 = h
        return add(c0, scale(vals[xkey][j], k))

    def holds(self, p, key, h, vals, keys, arr, fresh_only=False, hand_on=True, strict=False):
        """h on every arrival at p (strict: on all of them, none taken as stale); an arrival from another pair
        that is a step of that pair's own symbols hands h on to it (adopt) and waits for it to be explored again"""
        for j, src in enumerate(keys):
            if not strict and (self.stale(p, key, src) or (fresh_only and src == p.id)):
                continue
            c, SA, SB = arr[j]
            exp = self.expected(p, h, SA if key[0] == "A" else SB, vals, j)
            v = vals[key][j]
            if v is exp:
                continue
            if not strict and hand_on and src != p.id:
                hr = self.handed_on(p, key, h, src, v, vals[self.other(h)][j] if self.other(h) else None)
                if hr is not None and self.adopt(self.by_id[src], key, hr):
                    continue
            if exp.bits != v.bits or self.same(c, v, exp) is not True:
                return False
        return True

    DERIVE_QUERIES = 16  # Z3 questions per template for derived locations (past them: not known, not held)

    def same(self, c, v, exp):
        """v == exp under c by Z3 (DERIVEQ: the answers, the terms kept between attempts)"""
        k = (c.id, v.id, exp.id)
        if k not in DERIVEQ:
            if self.derive_budget <= 0:
                return None
            self.derive_budget -= 1
            DERIVEQ[k] = self.solver.equal(c, v, exp, decisive=False, ms=self.DERIVE_MS)
        return DERIVEQ[k]

    def verify_derived(self):
        """the fixpoint's derived locations on every arrival, none taken as stale: each pair's last exploration was
        with its last template, so a hypothesis that held only on arrivals since replaced fails here"""
        self.derive_budget = 1 << 30
        for p in self.pairs.values():
            if not p.derived:
                continue
            keys = sorted(p.arrivals)
            arr = [p.arrivals[k] for k in keys]
            vals = {}
            for key in set(p.derived) | {self.other(h) for h in p.derived.values() if self.other(h)}:
                vals[key] = [loc_read(a[1 if key[0] == "A" else 2].copy(), key[1]) for a in arr]
            for key, h in p.derived.items():
                if any(p.arr_ver.get(s, -1) < p.hyp_ver.get(key, 0) for s in keys if s == p.id) or \
                        not self.holds(p, key, h, vals, keys, arr, strict=True):
                    raise NotProven(f"a derived invariant at cut pair {self.where(p)} ({key[0]} {key[1]}) not "
                                    f"kept on its last arrivals")

    def check_derived(self, p, vals, keys, arr):
        for key, h in list(p.derived.items()):
            x = self.other(h)
            whole = lambda k: k[1][0] == "r" and (k[0], k[1][1]) in p.lanes
            ok = key in vals and not whole(key) and (x is None or (x in vals and x not in p.derived and
                                                                   x not in p.stackish and not whole(x)))
            if not ok or not self.holds(p, key, h, vals, keys, arr):
                del p.derived[key]
                p.refused.add((key, self.hkey(h)))
                if sum(k == key for k, _ in p.refused) >= self.REFUSALS:
                    p.underived.add(key)

    def find_derived(self, p, vals, keys, arr, groups):
        """new hypotheses for the locations alone in their class; the keys given one"""
        own = 1 << p.id
        fresh = [j for j, src in enumerate(keys) if src != p.id]
        if not fresh:
            return []
        new = []
        used = {self.other(h) for h in p.derived.values() if self.other(h)}
        for members in list(groups.values()):  # (a class: its members' values the same on every arrival)
            if any(m in p.underived or m in p.stackish or m[1][0] not in ("r", "w", "l") or m in used for m in members):
                continue
            key = members[0]
            if key[1][0] == "r" and (key[0], key[1][1]) in p.lanes:
                continue
            vs = vals[key]
            hyps = []
            v0 = vs[fresh[0]]
            t, wrap = (v0.args[0], "z") if v0.op == "zext" else (v0.args[0], "s") if v0.op == "sext" else (v0, None)
            wide = key[1][0] != "l" and v0.bits != 32  # (a flag, a segment: no such relations)
            if t.op == "load" and t.bits in (8, 16, 32) and not wide:
                hyps += self.load_through(p, key, t, wrap, v0.bits, vals, keys, fresh)
            if t.op == "load" and not t.args[1].pm & own and t.bits in (8, 16, 32):
                hyps.append(("load", wrap, t.args[1], t.bits // 8, v0.bits))
            for xkey in sorted(p.cls, key=str):
                if xkey[1][0] == "r" and (xkey[0], xkey[1][1]) in p.lanes:
                    continue
                if xkey == key or xkey in p.stackish or xkey in p.derived or vals[xkey][0].bits != v0.bits or \
                        wide or v0.bits not in (8, 32) or (xkey[1][0] == "l") != (key[1][0] == "l") or \
                        any(p.cls[xkey] == p.cls.get(m) for m in members):
                    continue
                k = self.ratio(p, vs, vals[xkey], keys, fresh, v0.bits)
                if k is None:
                    if sub(vs[fresh[0]], vals[xkey][fresh[0]]).op != "c":
                        continue
                    k = 1  # (an offset: two counters whose steps are not seen as such)
                c0 = sub(vs[fresh[0]], scale(vals[xkey][fresh[0]], k))
                if not c0.pm & own:
                    hyps.append(("lin", xkey, k, c0))
            for h in hyps:
                if (key, self.hkey(h)) in p.refused:
                    continue
                if self.lin_steps(p, h, vs, vals, keys) and \
                        all(self.holds(p, m, h, vals, keys, arr, fresh_only=True) for m in members):
                    for m in members:
                        p.derived[m] = h
                        del p.cls[m]
                        new.append(m)
                    if self.other(h):
                        used.add(self.other(h))
                    break
        if new:
            self.epoch += 1
            equiv_rules.used(getattr(self.ex["B"].side.protos, "log", None), "loop_relation")
            FIRED.add("loop_relation")
        return new

    def load_through(self, p, key, t, wrap, bits, vals, keys, fresh):
        """loop_relation: key's value on its arrivals is a load through another location of its side, at one offset (a
        byte a side read before its cut, the other reads after): the hypotheses of it"""
        out = []
        side = key[0]
        for xkey in sorted(p.cls, key=str):
            if xkey[0] != side or xkey == key or xkey in p.stackish or xkey in p.derived or vals[xkey][0].bits != 32 or \
                    (xkey[1][0] == "r" and (side, xkey[1][1]) in p.lanes):
                continue
            d = sub(t.args[1], vals[xkey][fresh[0]])
            if d.op == "c":
                out.append(("at", wrap, xkey, d.val, t.bits // 8, bits))
        return out

    @staticmethod
    def own_part(t, own):
        """t as s + d: (the symbol s of the pair's own, the constant d), None otherwise"""
        c, dd = linv(t)
        if len(dd) == 1:
            (s, k), = dd.items()
            if k == 1 and s.op == "s" and s.pm & own:
                return s, c
        return None

    def ratio(self, p, vL, vX, keys, fresh, bits=32):
        """k of L = c + k*X: from a step of both round the pair's own loop (L += k*d where X += d), from two arrivals
        whose differences are constants, or from an arrival where L's terms hold X's symbol k times its coefficient
        in X"""
        own = 1 << p.id
        for j, src in enumerate(keys):
            if src != p.id:
                continue
            a, b = self.own_part(vL[j], own), self.own_part(vX[j], own)
            if a and b and b[1]:
                dl, dx = signed(a[1], bits), signed(b[1], bits)
                if dl % dx == 0 and dl // dx:
                    return (dl // dx) & mask(bits)
        for j in range(1, len(vL)):
            dl, dx = sub(vL[j], vL[0]), sub(vX[j], vX[0])
            if dl.op == "c" and dx.op == "c" and dx.val:
                a, b = signed(dl.val, bits), signed(dx.val, bits)
                if a % b == 0 and a // b:
                    return (a // b) & mask(bits)
        for j in fresh:
            cx, dx = linv(vX[j])
            if len(dx) != 1:
                continue
            (s, a), = dx.items()
            _, dl = linv(vL[j])
            m = dl.get(s)
            if m and signed(m, bits) % signed(a, bits) == 0 and signed(m, bits) // signed(a, bits):
                return (signed(m, bits) // signed(a, bits)) & mask(bits)
        return None

    def lin_steps(self, p, h, vL, vals, keys):
        """a lin hypothesis agrees with the steps of the pair's own loop seen so far: L's step k times X's"""
        if h[0] != "lin":
            return True
        own = 1 << p.id
        _, xkey, k, _ = h
        bits = vals[xkey][0].bits
        for j, src in enumerate(keys):
            if src != p.id:
                continue
            a, b = self.own_part(vL[j], own), self.own_part(vals[xkey][j], own)
            if a and b and (a[1] - k * b[1]) & mask(bits):
                return False
        return True

    MERGE_QUERIES = 48  # Z3 questions per template for classes of one side equal to the other's

    def merge_by_value(self, groups, vals, arr):
        """a class of A's locations and one of B's (the same class before, the same width) whose values are equal on
        every arrival under its path condition - by Z3, where the terms differ (a jump table's ite over its entries
        on one side, a chain of tests on the other) - become one class: one symbol, as equal terms would"""
        only = {s: [k for k, ms in groups.items() if all(m[0] == s for m in ms)] for s in ("A", "B")}
        if not only["A"] or not only["B"]:
            return
        budget, taken = self.MERGE_QUERIES, set()
        for ka in only["A"]:
            for kb in only["B"]:
                if kb in taken or ka[:2] != kb[:2] or budget <= 0:
                    continue
                va, vb = vals[groups[ka][0]], vals[groups[kb][0]]
                ok = True
                for (c, _, _), x, y in zip(arr, va, vb):
                    if x is y:
                        continue
                    budget -= 1
                    if self.solver.equal(c, x, y, decisive=False, ms=3000) is not True:
                        ok = False
                        break
                if ok:
                    groups[ka] = sorted(groups[ka] + groups.pop(kb), key=str)
                    taken.add(kb)
                    break
        # frame_garbage: what is left - a location of A with garbage on an arrival and one of B's, equal for some value
        # of it (after the equal ones: no location of B taken from its true equal); a pairing that does not hold on
        # a later arrival is split as any class
        for ka in only["A"]:
            if ka not in groups or not equiv_rules.on("frame_garbage") or \
                    not any(x.undef for x in vals[groups[ka][0]]):
                continue
            for kb in only["B"]:
                if kb in taken or ka[:2] != kb[:2] or budget <= 0:
                    continue
                va, vb = vals[groups[ka][0]], vals[groups[kb][0]]
                ok, given = True, {k: dict(v) for k, v in GARBAGE.items()}
                for (c, _, _), x, y in zip(arr, va, vb):
                    if x is y:
                        continue
                    budget -= 1
                    if self.solver.equal(c, x, y, decisive=False, ms=3000) is not True and \
                            not garbage_free(self.solver, c, x, y, both=True):
                        ok = False
                        break
                if ok:
                    groups[ka] = sorted(groups[ka] + groups.pop(kb), key=str)
                    taken.add(kb)
                    break
                GARBAGE.clear()  # (a pairing that does not hold on every arrival gave no byte a value)
                GARBAGE.update(given)

    MERGE_MORE, MERGE_MORE_MS = 200, 1000  # Z3 questions per template of merge_more, the limit of each

    def merge_more(self, groups, vals, arr):
        """merge_more: what merge_by_value's budget left of classes of one side: the words first (the flags' classes
        eat its budget, and a class split for want of a question stays split), a location with its own name first. As
        merge_by_value: equal on every arrival under its condition, or no merge; the pass adds no other trust"""
        if not equiv_rules.on("merge_more"):
            return
        only = {s: [k for k, ms in groups.items() if all(m[0] == s for m in ms)] for s in ("A", "B")}
        name = {k: str(groups[k][0][1]) for s in only for k in only[s]}
        order = lambda k: (-k[1], name[k])
        budget, taken = self.MERGE_MORE, set()
        for ka in sorted(only["A"], key=order):
            for kb in sorted(only["B"], key=lambda k: (name[k] != name[ka], order(k))):
                if kb in taken or ka[:2] != kb[:2] or budget <= 0:
                    continue
                va, vb = vals[groups[ka][0]], vals[groups[kb][0]]
                ok = True
                for (c, _, _), x, y in zip(arr, va, vb):
                    if x is y:
                        continue
                    budget -= 1
                    if self.solver.equal(c, x, y, decisive=False, ms=self.MERGE_MORE_MS) is not True:
                        ok = False
                        break
                if ok:
                    groups[ka] = sorted(groups[ka] + groups.pop(kb), key=str)
                    taken.add(kb)
                    equiv_rules.used(getattr(self.ex["B"].side.protos, "log", None), "merge_more")
                    break

    def split_lanes(self, p, groups, vals):
        """reg_lanes: the registers no location of the other side equals (a class of one side's alone) whose byte
        equals a byte of such a register of the other side on every arrival - held as their four bytes from now on:
        each byte a location (kept, or a class with its value's equals), the register out of the classes"""
        own = 1 << p.id
        alone = {}
        xkeys = {self.other(h) for h in p.derived.values() if self.other(h)}  # (one a hypothesis reads as a whole)
        for members in groups.values():
            if len(members) == 1:  # (a class of its own: no word of the stack, no register equal to it lost)
                for m in members:
                    if m[1][0] == "r" and m[1][1] in equiv_rules.LANE_REGS and m not in p.stackish and \
                            m not in xkeys:
                        alone[m] = [tuple(ext(v, 8 * i, 8).id for v in vals[m]) for i in range(4)]
        for ka in [k for k in alone if k[0] == "A"]:
            for kb in [k for k in alone if k[0] == "B"]:
                if equiv_rules.reg_lanes(alone[ka], alone[kb]):
                    p.lanes.update({(ka[0], ka[1][1]), (kb[0], kb[1][1])})
        if not p.lanes:
            return
        FIRED.add("reg_lanes")  # (one_check_finer: a check that used it and proved nothing is made again without)
        equiv_rules.used(getattr(self.ex["B"].side.protos, "log", None), "reg_lanes")
        for gk in list(groups):
            groups[gk] = [m for m in groups[gk] if not (m[1][0] == "r" and (m[0], m[1][1]) in p.lanes)]
            if not groups[gk]:
                del groups[gk]
        for side, r in sorted(p.lanes):
            for i in range(4):
                key = (side, ("l", r, i))
                vs = vals[key] = [ext(v, 8 * i, 8) for v in vals[(side, ("r", r))]]
                if key in p.derived:
                    continue
                if (side, ("r", r)) in p.stackish or any(v.esp or v.gen for v in vals[(side, ("r", r))]):
                    p.stackish.add(key)  # (a stack address now, after the split: its bytes too - .stk)
                if key not in p.general and all(v is vs[0] for v in vs) and not vs[0].pm & own:
                    p.fixed[key] = vs[0]
                    continue
                p.general.add(key)
                p.fixed.pop(key, None)
                groups.setdefault((p.cls.get(key), 8, tuple(v.id for v in vs)), []).append(key)

    def where(self, p):
        a, b = p.key
        f = lambda n: n if isinstance(n, str) else f"0x{n[1]:08x}" + (f"<{len(n[0])}>" if n[0] else "")
        return f"(A {f(a)}, B {f(b)})"

    def materialize(self, p, side):
        S = State(side)
        if p.key == ("ENTRY", "ENTRY"):
            return S
        S.mem = p.mem_fixed if p.mem_fixed is not None else msym(f"p{p.id}.mem")
        S.esc = p.esc[side]
        S.seh = p.seh[side]
        symbol = lambda key, bits: sym(bits, f"p{p.id}.{p.cls[key]}" + (f".{key[0]}.stk" if key in p.stackish
                                                                         else ""))
        def relation(key):
            """the value of a derived location"""
            h = p.derived[key]
            if h[0] == "load":
                return self.wrapped(load(S.mem, h[2], h[3]), h[1], h[4])
            xkey = self.other(h)
            x = p.fixed[xkey] if xkey in p.fixed else symbol(xkey, 8 if xkey[1][0] == "l" else 32)
            if h[0] == "at":
                return self.wrapped(load(S.mem, add(x, const(32, h[3])), h[4]), h[1], h[5])
            return add(h[3], scale(x, h[2]))

        for loc in p.locs[side]:
            key = (side, loc)
            bits = 8 * regs()[loc[1]][1] if loc[0] == "r" else 8 if loc[0] == "b" else 32
            if loc[0] == "r" and (side, loc[1]) in p.lanes:  # (reg_lanes: its four bytes)
                bs = [p.fixed.get((side, ("l", loc[1], i))) or (
                    relation((side, ("l", loc[1], i))) if (side, ("l", loc[1], i)) in p.derived
                    else symbol((side, ("l", loc[1], i)), 8)) for i in range(4)]
                set_reg(S, loc[1], cat(bs[3], cat(bs[2], cat(bs[1], bs[0]))))
                continue
            if key in p.fixed:
                loc_write(S, loc, p.fixed[key])
            elif key in p.derived:
                loc_write(S, loc, relation(key))
            elif key in p.cls:
                loc_write(S, loc, symbol(key, bits))
        if side in p.traps:  # (the other TRAPS start at 0: way by way, check_traps)
            set_reg(S, "TRAP_NULL0", p.traps[side])
        return S

    def run(self, limit=400):
        entry = self.pair(("ENTRY", "ENTRY"))
        work = [entry]
        queued = {entry.id}
        while work:
            p = work.pop(0)
            queued.discard(p.id)
            self.steps += 1
            if self.steps > limit:
                raise OutOfScope(f"no fixpoint after {limit} explorations")
            for q in self.pairs.values():  # p's earlier arrivals are replaced
                q.arrivals.pop(p.id, None)
            nodes = {"A": self.cfg["A"].entry if p.key[0] == "ENTRY" else p.key[0],
                     "B": self.cfg["B"].entry if p.key[1] == "ENTRY" else p.key[1]}
            try:
                ver = p.version
                T = {s: explore(self.ex[s], self.cfg[s], nodes[s], self.materialize(p, s)) for s in ("A", "B")}
                p.exits = []
                touched = []
                involved = {s: [n for n in [nodes[s]] + list(T[s]) if not isinstance(n, str)] for s in ("A", "B")}
                for ta, (ca, sa) in T["A"].items():
                    for tb, (cb, sb) in T["B"].items():
                        c = band(ca, cb)
                        if is_c(c, 0):
                            continue
                        kinds = (ta if isinstance(ta, str) else "cut", tb if isinstance(tb, str) else "cut")
                        if kinds[0] == kinds[1] == "cut":
                            sat = self.solver.sat(c) if len(T["A"]) * len(T["B"]) > 1 else True
                            if sat is False:
                                continue
                            q = self.pair((ta, tb))
                            q.arrivals[p.id] = (c, sa, sb)
                            q.arr_ver[p.id] = ver
                            touched.append(q)
                            continue
                        sat = self.solver.sat(c, decisive=kinds[0] != kinds[1])
                        if sat is False:
                            continue
                        if kinds[0] != kinds[1]:
                            f = lambda t: t if isinstance(t, str) else f"cut 0x{t[1]:08x}"
                            why = f"from {self.where(p)} the two sides part: A to {f(ta)}, B to {f(tb)}" + \
                                ("" if sat else " (Z3: unknown)")
                            if sa.mem is not sb.mem:  # most often the cause: what the paths read differs
                                raise NotProven(why + "; the memory there differs", first_diff(sa.mem, sb.mem), involved)
                            raise NotProven(why, first_diff(ca, cb), involved)
                        p.exits.append((kinds[0], c, sa, sb))
                for q in touched:
                    try:
                        changed = self.template(q)
                    except NotProven as e:
                        e.nodes = {s: involved[s] + [q.key[0 if s == "A" else 1]] for s in ("A", "B")}
                        raise
                    if changed or q.explored != q.version:
                        if q.id not in queued:
                            work.append(q)
                            queued.add(q.id)
            except NotProven:
                if self.epoch <= p.tried or p.retries >= 4:
                    raise
                p.tried, p.retries = self.epoch, p.retries + 1  # hypotheses came in since p's arrivals were
                if p.id not in queued:  # made (derived locations): p again, after the pairs that take them
                    work.append(p)
                    queued.add(p.id)
            for q in self.requeue:
                if q.id not in queued:
                    work.append(q)
                    queued.add(q.id)
            self.requeue = []
            p.explored = ver
            if p.version != ver and p.id not in queued:
                work.append(p)
                queued.add(p.id)
        for q in self.pairs.values():  # (every pair's last exploration was with its last template)
            if q.explored != q.version:
                raise NotProven(f"cut pair {self.where(q)} not explored with its last invariant")
        self.verify_derived()
        return [p for p in self.pairs.values()]


# ================================================================ the check
def outputs(S, proto, contract=None):
    """what the caller sees at the return: ESP and the x87 depth (checked against the original's), the return value,
    of the contract (equiv_contract.Contract; None: all of them) the bytes of RETURNS a caller in the program may read
    that the return value is not, the flags it may test and ST0 - whatever the prototype says, the callee-saved
    registers, the prototype's keepregs (but the return value's), DF, the FPU control word, MXCSR"""
    read = None if contract is None else contract.read
    out = [("ESP", reg(S, "ESP")), ("FDEPTH", reg(S, "FDEPTH"))]
    for r, size in proto.ret:
        out.append((r, reg(S, r)))
    ret = {regs()[r][0] + i for r, _ in proto.ret for i in range(regs()[r][1])}
    for r in RETURNS:
        o = regs()[r][0]
        b = [i for i in sorted(range(4) if read is None else read.get(r, ())) if o + i not in ret]
        if b:  # (the span from the lowest byte to the highest)
            out.append((r if (b[0], b[-1]) == (0, 3) else f"{r}:{b[0]}-{b[-1]}",
                        read_reg(S, o + b[0], b[-1] - b[0] + 1)))
    import equiv_contract
    for f in equiv_contract.FLAGS:
        if contract is None or f in contract.flags:
            out.append((f, reg(S, f)))
    if (contract is None or contract.st0) and "ST0" not in [x for x, _ in out]:
        out.append(("ST0?", reg(S, "ST0")))  # compared only where the original leaves a value (its depth + 1)
    for r in CALLEE_SAVED + sorted(proto.keep) + KEPT:
        o, n = regs()[r]
        if not ret & set(range(o, o + n)) and r not in [x for x, _ in out]:
            out.append((r, reg(S, r)))
    return out


def check_coverage(prod):
    """every cut pair reached from the entry leads on to a return (or a no-return call): a pair whose paths only come
    back to cut pairs that never get out means the walk lost a way on - its outputs were never compared (REP MOVSD's
    end of the repetition, lost once, made a false proof). Out of scope then, never proven"""
    succ = {p.id: set() for p in prod.pairs.values()}
    for q in prod.pairs.values():
        for src in q.arrivals:
            succ.setdefault(src, set()).add(q.id)
    out = {p.id for p in prod.pairs.values() if p.exits}
    changed = True
    while changed:
        changed = False
        for pid, ss in succ.items():
            if pid not in out and ss & out:
                out.add(pid)
                changed = True
    stuck = [p for p in prod.pairs.values() if p.explored is not None and p.id not in out]
    if stuck:
        raise OutOfScope(f"no return reached from {len(stuck)} cut pair(s), {prod.where(stuck[0])} first: a way on "
                         f"not followed")


def to_memory(S, obj):
    """a stack object (key, size, base, callee and argument) of S's frame into memory at its base: what the frame
    holds there as stores of runs of one term's bytes; the object S's escaped one from now on"""
    key, size, base, _ = obj
    j = 0
    while j < size:
        sl = S.slots.pop(key + j, None)
        if sl is None:
            j += 1
            continue
        term, b0, k = sl[0], sl[1], 1
        if term.esp:  # a callee could go on through it into the frame, which memory does not hold
            raise OutOfScope(f"a stack object holding a stack address ({show(term)})")
        while j + k < size and S.slots.get(key + j + k) == (term, b0 + k):
            S.slots.pop(key + j + k)
            k += 1
        S.mem = mstore(S.mem, add(base, const(32, j)), ext(term, 8 * b0, 8 * k))
        j += k
    S.esc = S.esc + (obj,)


RULE_LOG = [None]  # the check's FactLog (check_linked), for a rule used where no Exec is at hand
OUTS = [[]]  # the out_params objects of the call being made: (base, the bytes each held before) - Exec.call


def same_objects(states):
    """the states (of one side) with the same escaped stack objects: one escaped on some of them is moved to memory
    on the others too (where it is in the frame - only how it is held changes); objects that overlap differently are
    out of scope"""
    union = []
    for s in states:
        for o in s.esc:
            if o not in union:
                union.append(o)
    dead = equiv_rules.merged_objects(union)
    if dead:
        if not equiv_rules.on("merged_objects"):
            raise OutOfScope("paths with different stack objects escaped at the same place")
        equiv_rules.used(RULE_LOG[0], "merged_objects")
        union = [o for o in union if o not in dead]
        for s in states:
            s.esc = tuple(o for o in s.esc if o not in dead)
            for o in dead:
                for i in range(o[1]):
                    s.slots[o[0] + i] = (sym(8, f"dead.{s.side}.{o[0] + i}"), 0)
    for s in states:
        for o in union:
            if o not in s.esc:
                to_memory(s, o)
    order = {o: k for k, o in enumerate(union)}
    for s in states:
        s.esc = tuple(sorted(s.esc, key=order.get))


def strip_stack_objects(m, merged=False):
    """the memory without the stores to escaped stack objects made after the last call (the frame is gone at the
    return; what a call was given stays in its term) - merged (stack_stores_merged): on each path of a memory
    joined over paths too"""
    keep = []
    while m.op == "mstore":
        pm, pa, pv = m.args
        if not any(x.op == "s" and isinstance(x.val, str) and x.val.startswith("stk.") for x in linv(pa)[1]):
            keep.append((pa, pv))
        m = pm
    if merged and m.op == "mite":
        m = equiv_rules.stack_stores_merged(m, lambda x: strip_stack_objects(x, True), ite)
    for pa, pv in reversed(keep):
        m = mstore(m, pa, pv)
    return m


def strip_seh_unlink(m):
    """the memory without its last stores (after the last call) that put FS:[0] back to a read of it (seh_unlink) -
    on each path of a memory joined over paths too"""
    keep = []
    while m.op == "mstore":
        pm, pa, pv = m.args
        if not equiv_rules.seh_unlink(pa, pv, fs0()):
            keep.append((pa, pv))
        m = pm
    if m.op == "mite":
        m = ite(m.args[0], strip_seh_unlink(m.args[1]), strip_seh_unlink(m.args[2]))
    for pa, pv in reversed(keep):
        m = mstore(m, pa, pv)
    return m


def garbage_only(t):
    """t is bytes of the stack nothing wrote and nothing else (their concatenation, a part of them): every bit of it
    garbage. A value with any defined bit (garbage ANDed, ORed with a constant, a byte of it with defined ones) is
    not - its defined bits must be compared, so it stays compared whole (review 39c2fc3: OR 0x01000000 over an
    unset local, a replacement leaving 0x02000000, was proven)"""
    if t.op == "s":
        return t.undef
    if t.op == "cat":
        return all(garbage_only(x) for x in t.args)
    if t.op == "ext":
        return garbage_only(t.args[0])
    return False


def drop_garbage(ma, mb):
    """B5: the original's last stores (after its last call) of a value made of bytes of its stack nothing wrote and
    nothing else (garbage_only: a matrix's or vector's fourth word copied from an unset local) are garbage it leaves -
    not compared: those stores dropped from A's memory, and B's last stores inside the same places from B's (the
    replacement writes a value of its own there on purpose). Anything else stays compared"""
    def top(m):
        st = []
        while m.op == "mstore":
            st.append(m.args[1:])
            m = m.args[0]
        return m, st
    base_a, sa = top(ma)
    junk = [(addr, val.bits) for addr, val in sa if garbage_only(val)]
    if not junk:
        return ma, mb
    base_b, sb = top(mb)

    def is_junk(addr, bits):
        return any(offset_of(addr, j) is not None and 0 <= offset_of(addr, j) and
                   offset_of(addr, j) + bits // 8 <= n // 8 for j, n in junk)

    def rebuild(base, st, keep):
        m = base
        for addr, val in reversed(st):
            if keep(addr, val):
                m = mstore(m, addr, val)
        return m
    return (rebuild(base_a, sa, lambda addr, val: not garbage_only(val)),
            rebuild(base_b, sb, lambda addr, val: not is_junk(addr, val.bits)))


def undef_syms(t, side="A"):
    """the bytes of a side's stack nothing wrote that t is made of"""
    out, seen, stack = set(), set(), [t]
    while stack:
        x = stack.pop()
        if x.id in seen or not x.undef:
            continue
        seen.add(x.id)
        if x.op == "s":
            if x.val.startswith(f"undef.{side}."):
                out.add(x)
        stack.extend(x.args)
    return out


def direct_undef(t):
    """the bytes of A's unwritten stack t computes with: a memory t reads from not counted (a store of one elsewhere
    in that memory is not what t reads, unless the two addresses are one - then the solver sees the value given)"""
    out, seen, stack = set(), set(), [t]
    while stack:
        x = stack.pop()
        if x.id in seen or not x.undef or x.bits == MEM:
            continue
        seen.add(x.id)
        if x.op == "s":
            if x.val.startswith("undef.A."):
                out.add(x)
        stack.extend(x.args)
    return out


def garbage_steers(t):
    """the bytes of A's unwritten stack something else than a value is made of in t: the condition of a join, the
    address of a load or a store (frame_garbage: such a byte decides what A does, it is not free)"""
    out, seen, stack = set(), set(), [t]
    while stack:
        x = stack.pop()
        if x.id in seen or not x.undef:
            continue
        seen.add(x.id)
        if x.op in ("ite", "mite", "load", "mstore"):
            out |= direct_undef(x.args[0 if x.op in ("ite", "mite") else 1])
        stack.extend(x.args)
    return out


def rewrite_syms(t, binds):
    """t with the symbols of binds {symbol: term} replaced, every other node as it is (the same function of its
    arguments: mk, no simplification lost or added but what the solver does)"""
    memo = {}
    stack = [t]
    while stack:
        x = stack[-1]
        if x.id in memo:
            stack.pop()
            continue
        if not x.undef:
            memo[x.id] = x
            stack.pop()
            continue
        if x.op == "s":
            memo[x.id] = binds.get(x, x)
            stack.pop()
            continue
        todo = [y for y in x.args if y.id not in memo]
        if todo:
            stack.extend(todo)
            continue
        memo[x.id] = mk(x.op, x.bits, tuple(memo[y.id] for y in x.args), x.val)
        stack.pop()
    return memo[t.id]


def garbage_bindings(a, b):
    """{byte of A's unwritten stack: the term B holds in its place}, walking a and b together: a value of a alone made
    of such bytes (garbage_only) against what stands in b there, a store of one against what B holds at its address.
    Only a candidate: the caller compares a and b again with it. A call's value arguments are walked only for what
    their terms' memories hold: GARBAGE_ARGS"""
    binds, seen = {}, set()

    def bind(x, v):
        if x.op == "s":
            binds.setdefault(x, v)
        elif x.op == "cat":
            hi, lo = x.args
            bind(lo, ext(v, 0, lo.bits))
            bind(hi, ext(v, lo.bits, hi.bits))

    stack = [(a, b)]
    while stack:
        x, y = stack.pop()
        if x is y or not x.undef or (x.id, y.id) in seen:
            continue
        seen.add((x.id, y.id))
        if x.bits != MEM and x.bits == y.bits and garbage_only(x):
            bind(x, y)
        elif x.op == "cat" and x.bits == y.bits:  # (byte by byte: B's value of another structure)
            hi, lo = x.args
            stack.extend(((lo, ext(y, 0, lo.bits)), (hi, ext(y, lo.bits, hi.bits))))
        elif x.op == "mstore" and garbage_only(x.args[2]):
            bind(x.args[2], load(y, x.args[1], x.args[2].bits // 8))
            stack.append((x.args[0], y.args[0] if y.op == "mstore" and y.args[1] is x.args[1] else y))
        elif x.op == y.op and x.val == y.val and x.bits == y.bits and len(x.args) == len(y.args):
            if x.op in ("mcall", "callr"):
                stack.extend((u, v) for u, v in zip(x.args, y.args) if u.bits == MEM)
            else:
                stack.extend(zip(x.args, y.args))
        elif x.op in ("mite", "ite"):  # (one way of A's join against B's whole: B's term is what stands there)
            stack.extend(((x.args[1], y), (x.args[2], y)))
    return binds


def garbage_free(solver, c, a, b, both=False):
    """frame_garbage: a equals b under c for some value of the bytes of A's frame nothing wrote - those a stores or
    hands on as a value (a policy decision: what the original reads from its unset frame
    is free for the replacement). One byte has one value in the whole check, whatever the way: two comparisons of ways
    one run takes (an arrival at a cut, the exit after it) must not give it two (a review's finding). A byte that
    decides anything - the way c itself, a join's condition, an address - stays as it is, and the comparison stays a
    comparison of everything else. both: only against bytes B too has nothing written in (a location of a cut pair,
    whose class symbol then hides what is done with it later: A deciding by garbage where B decides by its garbage is the
    same code, not where B holds a value). True when so shown"""
    if not equiv_rules.on("frame_garbage") or not a.undef:
        return False
    given = GARBAGE.setdefault(0, {})
    binds = dict(given)
    for k, v in garbage_bindings(rewrite_syms(a, given), b).items():
        binds[k] = v
    binds = {k: v for k, v in binds.items() if not undef_syms(v)}
    if both and not all(v.op == "s" and v.undef for v in binds.values()):
        return False
    if not binds or not equiv_rules.frame_garbage(garbage_steers(a) | direct_undef(c), set(binds)):
        return False
    if solver.equal(c, rewrite_syms(a, binds), b, decisive=False) is not True:
        return False
    given.update(binds)
    equiv_rules.used(RULE_LOG[0], "frame_garbage")
    return True


def check_traps(solver, c, sa, sb, where):
    """B faults on its way so far only where A does - checked at every arrival at a cut pair and at every exit: a
    cut keeps a side's TRAPS where they are the same on every arrival (the faults before the loop) and starts them at
    0 where not, so B faulting at all implies A faulting (both walk the same pairs, each way checked)"""
    sure = bor(*(reg(sa, t) for t in equiv_rules.trap_any(TRAPS))) if equiv_rules.on("trap_any") else None
    for t in TRAPS:
        ta, tb = reg(sa, t), reg(sb, t)
        if tb is not ta and not is_c(tb, 0):
            ok = solver.equal(c, band(tb, ta), tb)
            if ok is not True and sure is not None:
                ok = solver.equal(c, band(tb, bor(ta, sure)), tb)
                if ok is True:
                    equiv_rules.used(RULE_LOG[0], "trap_any")
            if ok is not True:
                raise NotProven(f"{TRAP_WHAT[t]} only B may make (on the way to {where})"
                                + ("" if ok is False else " (Z3: unknown)"), (ta, tb))


def check_exits(prod, protoA, solver, contract=None):
    check_values(prod, protoA, solver, contract)
    # then the faults (a difference of values is the one to show first): every way to a cut pair and to an exit
    for q in prod.pairs.values():
        for src, (c, sa, sb) in sorted(q.arrivals.items()):
            check_traps(solver, c, sa, sb, f"cut pair (A 0x{q.key[0][1]:08x}, B 0x{q.key[1][1]:08x}) from "
                                           f"{prod.where(prod.by_id[src])}")
        for kind, c, sa, sb in q.exits:
            check_traps(solver, c, sa, sb, f"{'the return' if kind == 'EXIT' else 'a no-return call'} from "
                                           f"{prod.where(q)}")


def check_values(prod, protoA, solver, contract=None):
    for p in prod.pairs.values():
        for kind, c, sa, sb in p.exits:
            where = prod.where(p)
            # where A faults on this way for sure (a NULL page access, #DE - not TRAP_TBL: past the image may be the
            # heap, a DLL; review of 0613592 #1) the game ends there: what B leaves is not compared - B adding a check
            # A lacks is no difference (review of ddaeaba #8). Only on a second try: the whole way's condition with
            # the faults' terms made Z3 give up where the values are equal anyway
            nofault = band(*(eq(reg(sa, t), const(8, 0)) for t in ("TRAP_DIV", "TRAP_NULL", "TRAP_NULL0")))

            def same(a, b, c=c, nofault=nofault):
                ok = solver.equal(c, a, b)
                if ok is not True and not is_c(nofault, 1) and solver.equal(band(c, nofault), a, b) is True:
                    return True
                return ok
            if kind == "EXIT":
                if sa.seh is not None or sb.seh is not None:
                    raise NotProven(f"the frame's SEH record still heads the chain at the return from {where} "
                                    f"(A {'yes' if sa.seh is not None else 'no'}, B "
                                    f"{'yes' if sb.seh is not None else 'no'})")
                fa = reg(sa, "FDEPTH")
                pushed = solver.equal(c, fa, add(sym(32, "in.FDEPTH"), const(32, 1)), decisive=False) is True
                for (r, va), (_, vb) in zip(outputs(sa, protoA, contract), outputs(sb, protoA, contract)):
                    prod.ex["B"].literal_guard("return", vb)
                    if r == "ST0?" and not pushed:
                        continue
                    if r == "ESP":
                        want = add(esp0(), const(32, 4 + protoA.purge))
                        if va is not want or vb is not want:
                            raise NotProven(f"stack at the return from {where}: A {show(va)}, B {show(vb)}, "
                                            f"the prototype {show(want)}")
                        continue
                    if r == "FDEPTH":  # the original's, by its code: as at the entry, or one value left (ST0)
                        oks = same(va, vb), \
                            pushed or solver.equal(c, va, sym(32, "in.FDEPTH"), decisive=False) is True
                        if oks != (True, True):
                            raise NotProven(f"the x87 stack depth at the return from {where}: A {show(va)}, "
                                            f"B {show(vb)}")
                        continue
                    if garbage_only(va):  # B5: garbage the original leaves (bytes of its stack nothing wrote, alone)
                        continue
                    ok = same(va, vb)
                    if ok is not True and not garbage_free(solver, c, va, vb):
                        what = "return value" if r in [x for x, _ in protoA.ret] else \
                            f"{r.split(':')[0].rstrip('?')}, which a caller may read (the prototype says {protoA.text}):" \
                            if r.split(":")[0].rstrip("?") in RETURNS + ["ST0", "CF", "PF", "AF", "ZF", "SF", "OF"] \
                            else \
                            "register kept for the caller"
                        raise NotProven(f"{what} {r} differs (from {where})" + ("" if ok is False else
                                                                                " (Z3: unknown)"),
                                        first_diff(va, vb))
            ma, mb = strip_stack_objects(sa.mem), strip_stack_objects(sb.mem)
            if equiv_rules.on("stack_stores_merged"):
                mam, mbm = strip_stack_objects(sa.mem, True), strip_stack_objects(sb.mem, True)
                if (mam, mbm) != (ma, mb) and solver.equal(c, ma, mb) is not True:
                    log = getattr(prod.ex["B"].side.protos, "log", None)
                    equiv_rules.used(log, "stack_stores_merged")
                    ma, mb = mam, mbm
            if equiv_rules.on("seh_unlink"):  # the epilogue's unlink of an SEH record: FS:[0] back to its head
                mas = ma if prod.ex["A"].fs0_other else strip_seh_unlink(ma)
                mbs = mb if prod.ex["B"].fs0_other else strip_seh_unlink(mb)
                if (mas, mbs) != (ma, mb) and solver.equal(c, ma, mb) is not True:
                    equiv_rules.used(getattr(prod.ex["B"].side.protos, "log", None), "seh_unlink")
                    ma, mb = mas, mbs
            ma, mb = drop_garbage(ma, mb)
            ok = same(ma, mb)
            if ok is not True and not garbage_free(solver, c, ma, mb):
                seh = [prod.ex[s].fs0_why for s in ("A", "B") if prod.ex[s].fs0_why]
                raise NotProven(f"memory at the {'return' if kind == 'EXIT' else 'no-return call'} differs (from "
                                f"{where})" + ("" if ok is False else " (Z3: unknown)") +
                                "".join(f"; {w}" for w in seh), first_diff(sa.mem, sb.mem))


def attempts(cA, cB, A, B, proto, solver, limit, res, budget=40, contract=None):
    """the product under the default cuts; when the sides part at loops, the same check again with other cut points
    for the loops involved (every attempt is a whole check: a choice can only make a proof possible)"""
    tried, first, last, reruns = set(), None, None, 0
    queue = [({}, {})]
    while queue:
        chA, chB = queue.pop(0)
        key = (tuple(sorted(chA.items())), tuple(sorted(chB.items())))
        if key in tried:
            continue
        tried.add(key)
        if len(tried) > budget:
            break
        try:
            cA.choose(chA)
            cB.choose(chB)
        except OutOfScope:
            continue
        reset_terms_keep()
        seeds = None
        for _ in range(Product.SEED_ROUNDS + 1):  # (loop_relation: again with what the last one learned, classes whole)
            if seeds is not None:
                reruns += 1
            prod = Product(Exec(A, solver), cA, Exec(B, solver), cB, solver, seeds=seeds)
            try:
                prod.run(limit)
                check_coverage(prod)
                check_exits(prod, proto, solver, contract)
                res["attempts"] = len(tried)
                return prod
            except NotProven as e:
                if first is None:
                    first = e
                last = e
                seeds = prod.learned() if equiv_rules.on("loop_relation") and reruns < Product.SEED_TOTAL else None
                if seeds is None:
                    break
        if last is not None:
            e = last
            hs = {s: sorted({c.cut_of[n] for n in e.nodes[s] if n in c.cut_of})
                  for s, c in (("A", cA), ("B", cB))}
            if not hs["A"] and not hs["B"]:
                continue
            import itertools
            axes = [("A", h, range(len(cA.cand[h]))) for h in hs["A"]] + \
                [("B", h, range(len(cB.cand[h]))) for h in hs["B"]]
            if len(axes) > 4:
                axes = axes[:4]
            for combo in itertools.product(*[a[2] for a in axes]):
                nA, nB = dict(chA), dict(chB)
                for (s, h, _), i in zip(axes, combo):
                    (nA if s == "A" else nB)[h] = i
                queue.append((nA, nB))
    res["attempts"] = len(tried)
    raise first


def reset_scan():
    """after a scan: its symbols and undefined bytes stay in the term table, unused"""
    ICALL.clear()


def reset_terms_keep():
    """between attempts: the Z3 terms stay valid (the term table is kept), the undefined counter goes on"""


class Program:
    """what the check needs of the original and the database, loaded once"""

    def __init__(self, original, project_dir, bridge=None, entries=None):
        """project_dir: the project's folder (the default layout) or its ProjectResources"""
        import bridge_cache
        from retools.core import resources, snapshot
        res = resources.of(project_dir)
        bridge = bridge_cache.wrap(bridge, res)  # each question to the bridge once, across processes and runs
        # the database the facts below and those asked during the checks come from: taken before the first one
        # (snapshot.AnalysisContext.of_run) - a check whose facts may be of another state is no verdict
        self.run = snapshot.AnalysisContext.of_run(res, bridge)
        self.image = Image(original)
        self.protos = Protos(res, bridge)
        self.facts = self.protos.log = FactLog()
        if entries is None and bridge is not None:
            entries = {int(e[0], 16) for e in bridge.call("funclist")}
        if entries is None:  # without the bridge: the journal's functions (a jump to another one is a tail call;
            import csv     # one not known is followed into - never wrong, only less often proven)
            with open(res.path("names"), encoding="utf-8", newline="") as f:
                entries = {int(r[0], 16) for r in csv.reader(ln for ln in f if not ln.startswith("#"))
                           if len(r) > 1 and r[1] == "func" and r[0].startswith("0x")}
        self.entries = set(entries)
        self.bridge = bridge
        self.ftol = set()  # the CRT's float to integer conversions by their names in the journal
        import csv
        with open(res.path("names"), encoding="utf-8", newline="") as f:
            names = {}
            for r in csv.reader(ln for ln in f if not ln.startswith("#")):
                if len(r) > 2 and r[1] == "func" and r[0].startswith("0x") and r[2]:
                    names[int(r[0], 16)] = r[2]
        from retools.core.crt import crt_names
        self.ftol = {a for a, n in names.items() if n in crt_names(res.project_dir, ("__ftol", "__ftol2", "__ftol2_sse"))}
        import equiv_contract
        self.contracts = self.protos.contracts = equiv_contract.Contracts(self.image, self.protos, self.entries, bridge)
        self.contracts.log = self.facts
        self.contracts.warm_load()  # (the closed world, when a process before this one worked it out)

    def warm(self):
        """the closed world worked out here, or loaded, for the processes after this one: kept only if the database is
        the one this Program read its files and facts from"""
        return self.contracts.warm(lambda: not database_moved(self))

    def contract(self, addr):
        """what the function owes its callers by the program's code (equiv_contract.Contract)"""
        t0 = time.time()
        got = self.contracts.of(addr)
        SPENT["contract"] = SPENT.get("contract", 0) + time.time() - t0
        return got

    def returns_read(self, addr):
        """{EAX|ECX|EDX: the bytes a caller may read after the function returns}"""
        return self.contracts.of(addr).read


def replacement_entry(imgB, addr):
    """where the built exe's entry jumps: JMP [rt_r_<addr>] or a direct JMP (a matched function)"""
    b = imgB.read(addr, 6)
    if b[:2] == b"\xff\x25":
        return "JMP [slot]"
    if b[:1] == b"\xe9":
        return "JMP rel"
    return None


STACK_SCOPE = re.compile(r"stack (address|buffer|object|pointer)|stored to memory")


def check(prog, imgB, addr, timeout_ms=10000, limit=400, floats=None, budget_s=None):
    """{"verdict": proven | proven-float | not proven | out of scope, "why", "diff", ...} for the function at addr.
    floats None: exactly, and where that is not proven and the function computes with floating point, again by
    formula (FLOAT_MODE) - "proven-float": the same operations on the same values, rounding apart; True/False: one way.
    budget_s: the wall-clock seconds the whole check may take; past it the attempt running ends out of scope"""
    if budget_s is not None:
        DEADLINE[0] = time.time() + budget_s
        try:
            return check(prog, imgB, addr, timeout_ms, limit, floats)
        finally:
            DEADLINE[0] = None
    if floats is None:
        r = check(prog, imgB, addr, timeout_ms, limit, floats=False)
        if r.get("float_ops") and not r.get("no_difference") and (
                r["verdict"] == "not proven" or r["verdict"] == "out of scope" and  # (a call
                "no prototype for its target" in r.get("why", "")):  # through floats: by formula)
            f = check(prog, imgB, addr, timeout_ms, limit, floats=True)
            if f["verdict"] == "proven-float" or f.get("no_difference"):
                f["exactly"] = r.get("why")
                return f
            r["by_formula"] = f.get("why")
        return r
    r = one_check_finer(prog, imgB, addr, timeout_ms, limit, floats)
    if r["verdict"] != "out of scope" or not STACK_SCOPE.search(r.get("why", "")):
        return r
    # out of scope for a stack address alone: compared with its objects' extents assumed - never a proof of it: a
    # function all of whose objects turn out known is proven as ever, any other is "not proven" whatever came of it
    over, seconds = {}, r.get("seconds", 0)
    for _ in range(4):
        q = one_check_finer(prog, imgB, addr, timeout_ms, limit, floats, assume=over)
        seconds += q.get("seconds", 0)
        more = q.pop("sides_differ", None)
        if not more or all(over.get(k) == v for k, v in more.items()):
            break
        over = dict(over, **more)
    q["strict"] = r.get("why")
    q["seconds"] = round(seconds, 2)
    if q["verdict"] in ("proven", "proven-float") and equiv_rules.on("icall_extents") and \
            equiv_rules.icall_extents(q.get("assumed")):
        equiv_rules.used(getattr(prog, "facts", None), "icall_extents")
        q["icall_extents"] = q.pop("assumed")
        return q
    if q["verdict"] in ("proven", "proven-float") and q.get("assumed"):
        q["why"] = "no difference, with the extents of stack objects assumed from the frames' use (no proof): " + \
            ", ".join(f"{k} {v} bytes" for k, v in sorted(q["assumed"].items()))
        q["verdict"], q["no_difference"] = "not proven", True
    return q


def one_check_finer(prog, imgB, addr, timeout_ms, limit, floats, assume=None):
    """one_check; where reg_lanes split a register and nothing was proven, again without it - the bytes' classes
    are finer than the register's, and a relation of the whole register the cut kept (a copy of it on the stack)
    is not kept by its bytes: the rule only adds. The facts and FIRED are those of the check whose result is taken"""
    log = getattr(prog, "facts", None)
    before = [set(f) for f in log.frames] if log is not None else None
    r = one_check(prog, imgB, addr, timeout_ms, limit, floats, assume)
    finer = [n for n in ("loop_relation", "reg_lanes") if n in FIRED]
    if r["verdict"] in ("proven", "proven-float") or not finer:
        return r
    after, fired = ([set(f) for f in log.frames] if log is not None else None), set(FIRED)
    for off in [(n,) for n in finer] + ([tuple(finer)] if len(finer) > 1 else []):
        if log is not None:
            log.frames = [set(f) for f in before]
        with equiv_rules.disabled(*off):
            q = one_check(prog, imgB, addr, timeout_ms, limit, floats, assume)
        if "seconds" in r or "seconds" in q:
            q["seconds"] = r["seconds"] = round(r.get("seconds", 0) + q.get("seconds", 0), 2)
        if q["verdict"] in ("proven", "proven-float"):
            return q
    if log is not None:
        log.frames = after
    FIRED.clear()
    FIRED.update(fired)
    return r


def one_check(prog, imgB, addr, timeout_ms, limit, floats, assume=None):
    """check of one way of comparing; assume: {stack object: bytes} - stack objects of a size nothing says compared
    with the extents the frames' use gives them (ASSUME), the given ones at least"""
    reset()
    ASSUME[0] = assume is not None
    FLOAT_MODE[0], FLOAT_SEEN[0] = floats, 0
    Frame.UNDEF[0] = 0
    t0 = time.time()
    solver = Solver(timeout_ms)
    res = {"addr": f"0x{addr:08x}", "exe": imgB.path}
    A = B = None
    try:
        if replacement_entry(imgB, addr) is None:
            raise OutOfScope("not replaced in this exe (no JMP at the entry)")
        proto = prog.protos.get(addr)
        frame = Frame(4 + proto.stack_bytes)
        if imgB.placed is None and imgB is not prog.image:  # --exe: the original it was built from (own_range,
            imgB.orig = prog.image                           # solution)
        own = imgB.solution()
        if own is None:
            raise OutOfScope("the exe has no section of the solution's C++ (executable, writable, not the original's)")
        A = Side("A", prog.image, prog.protos, prog.entries, addr, frame)
        B = Side("B", imgB, prog.protos, prog.entries, addr, frame, inline_range=(own[1], own[2]))
        A.ftol = B.ftol = prog.ftol
        A.variadic = B.variadic = proto.variadic  # (va_area: its argument end, what follows the caller's)
        A.imports, B.imports = True, imgB.origin == prog.image.origin  # an IAT word is an import of the original
        B.recursion = self_entry(B, addr, proto)
        A.contracts = B.contracts = prog.contracts
        cA, cB = Cfg(A, ((), addr)), Cfg(B, ((), addr))
        if equiv_rules.on("wrapper_follow"):  # the original's wrappers the replacement does not call: run in place
            def lift(a):  # (an instruction the lift refuses - REP, a jump inside one: no wrapper, not out of scope)
                try:
                    return A.lift(a)
                except OutOfScope:
                    return None
            # (the CRT's float conversions stay calls: Frame.call's abstraction of them)
            A.follow = equiv_rules.wrapper_follow(lift, A.calls(cA) - set(A.ftol), B.calls(cB), addr)
            if A.follow:
                equiv_rules.used(getattr(prog, "facts", None), "wrapper_follow")
                cA = Cfg(A, ((), addr))
        if assume is not None:
            A.over, B.over = assume, assume
            cA.choose({})
            cB.choose({})
            icalls = {}
            scan_frame(A, cA, icalls)
            scan_frame(B, cB, icalls)
            reset_scan()
        res["nodes"] = [len(cA.succ), len(cB.succ)]
        res["loops"] = [len(cA.loops), len(cB.loops)]
        contract = prog.contract(addr)
        res["contract"] = contract.to_json()
        wider = contract.wider(proto)
        if wider:
            res["contract_wider"] = wider
        prod = attempts(cA, cB, A, B, proto, solver, limit, res, contract=contract)
        res["verdict"] = "proven-float" if floats and FLOAT_SEEN[0] or "float_widen_back" in FIRED else "proven"
        res["pairs"] = len(prod.pairs)
    except NotProven as e:
        res["verdict"] = "not proven"
        res["why"] = e.why
        if e.diff:
            res["diff"] = [show(e.diff[0], 6), show(e.diff[1], 6)]
    except OutOfScope as e:
        res["verdict"] = "out of scope"
        res["why"] = str(e)
    except RecursionError:
        res["verdict"] = "out of scope"
        res["why"] = "terms too deep"
    finally:
        FLOAT_MODE[0] = False
        ASSUME[0] = False
    if assume is not None and A is not None:
        if A.assumed or B.assumed:
            res["assumed"] = {**A.assumed, **B.assumed}
        more = {k: max(v, B.asked[k]) for k, v in A.asked.items() if k in B.asked and v != B.asked[k]}
        if more:
            res["sides_differ"] = more
    if FLOAT_SEEN[0]:
        res["float_ops"] = FLOAT_SEEN[0]
    res["z3"] = {"queries": solver.queries, "seconds": round(solver.seconds, 2)}
    SPENT["z3"] = SPENT.get("z3", 0) + solver.seconds
    res["seconds"] = round(time.time() - t0, 2)
    return res


def database_moved(prog):
    """why the facts of prog (Program) may be of more than one state of the database - it was written to (by any
    client, journalled or not, undo), or its bridge restarted, since the Program asked its first fact - else None"""
    run = getattr(prog, "run", None)
    if run is not None and run.changed():
        return "the database changed since this run read its facts (its revision): run the check again"
    return None


def _extent(prog, addr):
    """(entry, size) of the original's function at addr - a fact the check reads (the bridge); None without it"""
    if getattr(prog, "bridge", None) is None:
        return None
    if getattr(prog, "facts", None) is not None:
        prog.facts.note("function", addr)
    f = prog.bridge.call("resolve", at=hex(addr)).get("function") or {}
    return (int(f["entry"], 16), int(f.get("size") or 0)) if f.get("entry") else None


def check_linked(prog, code, placed, addr, **kw):
    """the check of a source linked by hand (verify_equiv: equiv_mutate.link's {address: bytes} and placed range)
    against the original: {"verdict", "why"?, "diff"?, "seconds", "tool_sha256"} - tool_sha256 the checker's at the
    start; another one at the end (equiv_static.py edited during the check) is no verdict but an error"""
    import rt_proven
    tool = rt_proven.tool_sha256()  # equiv_static.py and equiv_contract.py
    SPENT.clear()
    log = getattr(prog, "facts", None)
    if log is not None:
        log.reset()
    RULE_LOG[0] = log
    try:
        img = Image.with_code(prog.image.path, code, placed)
        img.rule_log = log
        if getattr(code, "literals", None) and equiv_rules.on("literal_pair"):
            img.literal_map = equiv_rules.literal_pairs(prog.image, code.literals, _extent(prog, addr))
        r = check(prog, img, addr, **kw)
    except OutOfScope as e:
        r = {"verdict": "out of scope", "why": str(e)}
    except Exception as e:  # a fault of the checker is a verdict of its own, never a proof
        r = {"verdict": "error", "why": f"{type(e).__name__}: {e}"}
    out = {k: r[k] for k in ("verdict", "why", "diff", "seconds", "exactly", "by_formula", "contract_wider",
                             "no_difference", "assumed", "strict")
           if k in r}
    out["spent"] = {k: round(v, 2) for k, v in SPENT.items()}
    if rt_proven.tool_sha256() != tool:
        out = {"verdict": "error", "why": "the checker changed during the check (tool_sha256): check it again",
               "seconds": out.get("seconds")}
    out["tool_sha256"] = tool
    out["rule_version"] = RULES
    out["rules"] = equiv_rules.enabled()  # the proof rules on (which it used: its facts "rule")
    for n in sorted(FIRED):
        equiv_rules.used(log, n)
    if log is not None:  # the database's facts the verdict rests on (a record keeps them: admission reads them again)
        out["facts"] = [list(k) for k in log.keys()]
        out["facts_sha256"] = facts_sha256(prog.protos, prog.bridge, out["facts"])
        made = monotone_values(prog.protos, prog.bridge, out["facts"])
        if made:  # the obligations' values: held with any smaller one later (MONOTONE)
            out["facts_values"] = made
    if out["verdict"] != "error" and database_moved(prog):  # (after the facts' values: they are of this state too)
        out |= {"verdict": "error", "why": database_moved(prog)}
    return out


def check_part(prog, code, placed, addr, symbol, k, count):
    """check_linked with the input word symbol taken as part k's value (part_value)"""
    PART[0] = (symbol, k, count)
    try:
        r = check_linked(prog, code, placed, addr)
    finally:
        PART[0] = None
    return r


def parts_record(prog, rows, symbol, count):
    """the verdict by parts: rows {part (0..count-1, "rest"): its check_linked's answer}. proven-parts only when every word of
    the input is in a part proven: every part there and proven or proven-float. Anything else keeps the first failure's
    verdict and says K of M. The facts are all parts'"""
    parts = list(range(count)) + ["rest"]
    bad = [k for k in parts if k not in rows or rows[k].get("verdict") not in ("proven", "proven-float")]
    good = [k for k in parts if k not in bad]
    rec = {"parts": {"symbol": symbol, "count": len(parts), "proven": len(good),
                     "failed": {str(k): ((rows.get(k) or {}).get("why") or "no answer")[:90] for k in bad[:60]},
                     "float": [str(k) for k in good if rows[k]["verdict"] == "proven-float"]}}
    if bad:
        k = bad[0]
        r = rows.get(k) or {"verdict": "not proven", "why": "this part has no answer"}
        v = r["verdict"] if r["verdict"] in ("not proven", "out of scope", "error") else "not proven"
        rec |= {"verdict": v, "why": f"{len(good)} of {len(parts)} parts of {symbol}; part {k}: {r.get('why') or ''}"[:300]}
        if r.get("diff"):
            rec["diff"] = r["diff"]
    else:
        rec["verdict"] = "proven-parts"
    done = [rows[k] for k in parts if k in rows]
    for f in ("tool_sha256", "rule_version", "rules"):
        vals = {json.dumps(r.get(f), sort_keys=True) for r in done}
        if len(vals) > 1:
            return {"verdict": "error", "why": f"the parts were checked with different {f}", "parts": rec["parts"]}
        if done:
            rec[f] = done[0].get(f)
    facts = sorted({json.dumps(x) for r in done for x in r.get("facts") or []})
    rec["facts"] = [json.loads(x) for x in facts]
    rec["facts_sha256"] = facts_sha256(prog.protos, prog.bridge, rec["facts"])
    made = monotone_values(prog.protos, prog.bridge, rec["facts"])
    if made:
        rec["facts_values"] = made
    return rec


def exe_literals(img, exe):
    """{address: bytes} of the narrow string literals a built exe holds (MSVC's ??_C@_0 symbols in the map file the
    link wrote beside it: <exe>.map), each to its NUL inclusive - what link.Placed.literals is for a source linked by
    hand, so `--exe` pairs B's literals with the original's copies as check_linked does. {} without a map"""
    m = Path(exe).with_suffix(".map")
    if not m.exists():
        return {}
    out = {}
    for ln in m.read_text(encoding="latin-1", errors="replace").splitlines():
        p = ln.split()
        if len(p) >= 3 and p[1].startswith("??_C@_0") and re.fullmatch(r"[0-9a-fA-F]{8}", p[2]):
            at = int(p[2], 16)
            o = at - img.base
            if 0 <= o < len(img.img):
                end = bytes(img.img[o:o + 4096]).find(b"\0")
                if end >= 0:
                    out[at] = bytes(img.img[o:o + end + 1])
    return out


def static_cli(cfg, b, a, rt):
    """rt equiv static <addr...> [--exe NEW] [--json]: each function of the exe against the original"""
    import rt_equiv
    if not a.args:
        raise rt.RtError("equiv static <addr...> [--exe NEW] [--json]")
    exe = Path(a.exe) if a.exe else rt_equiv.default_exe(cfg)
    from retools.core import resources
    prog = Program(cfg["binary"], resources.of_config(cfg, rt.project_dir(cfg["name"])), b)
    img = Image(exe)
    lits = exe_literals(img, exe) if equiv_rules.on("literal_pair") else {}
    worst = 0
    for x in a.args:
        if lits:  # literal_pair as check_linked has it: B's literals (the exe's map) and the original's copies
            img.literal_map = equiv_rules.literal_pairs(prog.image, lits, _extent(prog, int(x, 16)))
        r = check(prog, img, int(x, 16))
        if database_moved(prog):
            r = dict(r, verdict="error", why=database_moved(prog))
        f = b.call("resolve", at=r["addr"]).get("function") or {}
        r["name"] = f.get("name")
        if a.json:
            print(json.dumps(r))
        else:
            line = f"{r['addr']} {r['name']}: {r['verdict'].upper()}" + (f" - {r['why']}" if r.get("why") else "")
            print(line)
            if r.get("diff"):
                print(f"  A: {r['diff'][0]}\n  B: {r['diff'][1]}")
        worst = max(worst, {"proven": 0, "out of scope": 2}.get(r["verdict"], 3))
    return worst
