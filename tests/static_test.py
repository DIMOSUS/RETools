"""Fast tests of rt equiv static (equiv_static.py): the value graph's normal forms, the pieces of the check (frames,
contracts, rules) on made-up states, and the whole check on made-up programs (tests/pe_fixture.py) - every changed
constant, condition or callee must leave a function not proven; what only looks different must not.

    .venv\\Scripts\\python.exe tests\\static_test.py
"""
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(Path(__file__).resolve().parent)]
import equiv_static as es  # noqa: E402


class Terms(unittest.TestCase):
    def setUp(self):
        es.reset()

    def test_lea_shift_and_scale_meet(self):
        x, y = es.sym(32, "x"), es.sym(32, "y")
        self.assertIs(es.shl(x, es.const(32, 3)), es.mul(x, es.const(32, 8)))
        self.assertIs(es.add(es.add(x, x), x), es.mul(es.const(32, 3), x))
        self.assertIs(es.sub(x, es.const(32, 4)), es.add(x, es.const(32, -4)))
        self.assertIs(es.add(x, y), es.add(y, x))
        self.assertIs(es.eq(es.add(x, es.const(32, 1)), y), es.eq(y, es.add(x, es.const(32, 1))))

    def test_ite_eq_const(self):
        """x == k ? x : y is x == k ? k : y - in a conjunction too (the divisor kept where it is 0, the constant)"""
        import equiv_rules
        x, y, d = es.sym(32, "x"), es.sym(32, "y"), es.sym(1, "d")
        zero = es.const(32, 0)
        c = es.eq(x, zero)
        self.assertIs(es.ite(c, x, y), es.ite(c, zero, y))
        self.assertIn("ite_eq_const", es.FIRED)
        self.assertIs(es.ite(es.band(d, c), x, y), es.ite(es.band(d, c), zero, y))
        self.assertIs(es.ite(es.bnot(c), y, x), es.ite(c, zero, y))  # the test negated: the sides swapped first
        sel = equiv_rules.RULESET["ite_eq_const"].selects
        for why in ("memory at the return differs (from (A ENTRY, B ENTRY))", "return value EAX differs (from x)",
                    "EAX, which a caller may read (the prototype says void f()): EAX:0-3 differs (from x)",
                    "register kept for the caller EBX differs (from x)",
                    "memory at the no-return call differs (from x) (Z3: unknown)"):
            self.assertTrue(sel({"verdict": "not proven", "why": why}), why)
        self.assertFalse(sel({"verdict": "not proven", "why": "the x87 stack depth at the return from x: A 1, B 2"}))
        with equiv_rules.disabled("ite_eq_const"):
            es.reset()
            self.assertIsNot(es.ite(c, x, y), es.ite(c, zero, y))
            self.assertEqual(es.FIRED, set())

    def test_shift_mask(self):
        """(x >> 5) << 5 is x & ~0x1f"""
        import equiv_rules
        x = es.sym(32, "x")
        k = es.const(32, 5)
        self.assertIs(es.shl(es.lshr(x, k), k), es.band(x, es.const(32, 0xffffffe0)))
        self.assertIn("shift_mask", es.FIRED)
        self.assertIs(es.mul(es.lshr(x, k), es.const(32, 32)), es.band(x, es.const(32, 0xffffffe0)))  # LEA [x*32]
        self.assertIs(es.add(es.mul(es.lshr(x, k), es.const(32, 96)), es.const(32, 0x40)),  # in a sum, by 3 * 32
                      es.add(es.mul(es.band(x, es.const(32, 0xffffffe0)), es.const(32, 3)), es.const(32, 0x40)))
        self.assertIsNot(es.shl(es.lshr(x, k), es.const(32, 4)), es.band(x, es.const(32, 0xffffffe0)))
        with equiv_rules.disabled("shift_mask"):
            self.assertIsNot(es.shl(es.lshr(x, k), k), es.band(x, es.const(32, 0xffffffe0)))

    def test_import_param_names(self):
        """identifiers each parameter's alone: not an array's size, not a type twice"""
        self.assertEqual(es.import_param_names("LSTATUS __stdcall RegOpenKeyExA(HKEY hKey, LPCSTR lpSubKey, "
                                               "DWORD ulOptions, REGSAM samDesired, PHKEY phkResult)"),
                         ["hKey", "lpSubKey", "ulOptions", "samDesired", "phkResult"])
        self.assertEqual(es.import_param_names("int __stdcall F(char buf[260], LPDWORD, LPDWORD, int n)"),
                         ["", "", "", "n"])
        self.assertEqual(es.import_param_names("int __stdcall F(char buf[260], int n)", ["buf", None]), ["buf", ""])

    def test_float_widen_back(self):
        """a float widened and narrowed back to its own width is itself; narrowed to another width it is not"""
        import equiv_rules
        cw, y = es.sym(16, "cw"), es.sym(32, "y")
        wide = es.uf("FLOAT_FLOAT2FLOAT.32", 80, (cw, y))
        self.assertIs(equiv_rules.float_widen_back(wide, 32), y)
        self.assertIsNone(equiv_rules.float_widen_back(wide, 64))
        sse = es.uf("FLOAT_FLOAT2FLOAT.32", 64, (es.sym(32, "mxcsr"), y))  # CVTSS2SD: DAZ/FTZ - not taken
        self.assertIsNone(equiv_rules.float_widen_back(sse, 32))
        self.assertIsNone(equiv_rules.float_widen_back(es.uf("FLOAT_ADD.32.32", 32, (cw, y, y)), 32))

    def test_pieces_of_one_value_join_again(self):
        x = es.sym(32, "x")
        self.assertIs(es.cat(es.ext(x, 16, 16), es.ext(x, 0, 16)), x)
        self.assertIs(es.ext(es.zext(es.ext(x, 0, 8), 32), 0, 8), es.ext(x, 0, 8))

    def test_a_load_passes_stores_to_other_addresses_only(self):
        p, v, w = es.sym(32, "p"), es.sym(32, "v"), es.sym(32, "w")
        m0 = es.msym("M0")
        m = es.mstore(m0, es.add(p, es.const(32, 0x144)), v)
        self.assertIs(es.load(m, es.add(p, es.const(32, 0x140)), 4), es.load(m0, es.add(p, es.const(32, 0x140)), 4))
        self.assertIs(es.load(m, es.add(p, es.const(32, 0x144)), 4), v)
        self.assertIs(es.load(m, es.add(p, es.const(32, 0x145)), 1), es.ext(v, 8, 8))
        q = es.sym(32, "q")  # another base: may alias, the load stays on the store
        self.assertIs(es.load(m, q, 4).args[0], m)
        # stores to other offsets of one base in one order
        a = es.mstore(es.mstore(m0, p, v), es.add(p, es.const(32, 4)), w)
        b = es.mstore(es.mstore(m0, es.add(p, es.const(32, 4)), w), p, v)
        self.assertIs(a, b)

    def test_if_and_else_joining_give_the_condition_back(self):
        p, c = es.sym(1, "p"), es.sym(1, "c")
        self.assertIs(es.bor(es.band(p, c), es.band(p, es.bnot(c))), p)

    def test_z3_decides_what_structure_does_not(self):
        x = es.sym(32, "x")
        s = es.Solver()
        a = es.band(es.add(x, x), es.const(32, 1))
        self.assertTrue(s.equal(es.const(1, 1), a, es.const(32, 0)))
        self.assertFalse(s.equal(es.const(1, 1), x, es.const(32, 0)))

    def test_comparisons_in_one_form_whatever_the_operand_order(self):
        x, y = es.sym(32, "x"), es.sym(32, "y")
        self.assertIs(es.ule(x, y), es.bnot(es.ult(y, x)))  # CMP x,y; JBE and CMP y,x; JAE
        self.assertIs(es.sle(y, x), es.bnot(es.slt(x, y)))
        self.assertIs(es.ult(y, x), es.bnot(es.bor(es.ult(x, y), es.eq(x, y))))
        import z3
        for a, b in ((x, y), (y, x)):  # the forms are the comparisons
            r = z3.Solver()
            r.add(es.z(es.ult(a, b)) != z3.If(z3.ULT(es.z(a), es.z(b)), z3.BitVecVal(1, 1), z3.BitVecVal(0, 1)))
            self.assertEqual(str(r.check()), "unsat")
            r = z3.Solver()
            r.add(es.z(es.sle(a, b)) != z3.If(es.z(a) <= es.z(b), z3.BitVecVal(1, 1), z3.BitVecVal(0, 1)))
            self.assertEqual(str(r.check()), "unsat")

    def test_float_comparisons_meet_by_trichotomy(self):
        a, b = es.sym(32, "fa"), es.sym(32, "fb")
        self.assertIs(es.fcmp("less", b, a, "FLOAT_"),
                      es.bnot(es.bor(es.fcmp("less", a, b, "FLOAT_"), es.fcmp("equal", a, b, "FLOAT_"),
                                     es.uf("FLOAT_NAN", 1, (a,)), es.uf("FLOAT_NAN", 1, (b,)))))
        self.assertIs(es.fcmp("lessequal", a, b, "f."), es.bor(es.fcmp("less", a, b, "f."), es.fcmp("equal", b, a, "f.")))
        self.assertIs(es.fcmp("notequal", a, b, "f."), es.bnot(es.fcmp("equal", b, a, "f.")))
        self.assertIs(es.fcmp("less", a, a, "f."), es.const(1, 0))
        nan = float("nan")
        vals = (0.0, -0.0, 1.0, -2.5, nan, float("inf"))
        py = {"less": lambda x, y: x < y, "lessequal": lambda x, y: x <= y, "equal": lambda x, y: x == y,
              "notequal": lambda x, y: x != y}

        def ev(t, env):  # the atoms by IEEE (Python floats), the rest as the term says
            if t.op == "c":
                return t.val
            if t.op == "uf":
                xs = [env[x.id] for x in t.args]
                return int({"f.less": lambda: xs[0] < xs[1], "f.equal": lambda: xs[0] == xs[1],
                            "f.nan": lambda: xs[0] != xs[0]}[t.val]())
            r = [ev(x, env) for x in t.args]
            if t.op == "and":
                return int(all(r))
            if t.op == "or":
                return int(any(r))
            if t.op == "xor":
                return sum(r) & 1
            raise AssertionError(t.op)
        for kind, f in py.items():
            for x in vals:
                for y in vals:
                    for p, q, vp, vq in ((a, b, x, y), (b, a, x, y)):
                        self.assertEqual(ev(es.fcmp(kind, p, q, "f."), {p.id: vp, q.id: vq}), int(f(vp, vq)),
                                         (kind, vp, vq))

    def test_the_x87_status_word_tested_with_masks_is_its_condition_bits(self):
        c0, c2, c3 = es.sym(1, "C0"), es.sym(1, "C2"), es.sym(1, "C3")
        sw = es.bor(es.scale(es.zext(c0, 16), 0x100), es.scale(es.zext(c2, 16), 0x400),
                    es.scale(es.zext(c3, 16), 0x4000), es.band(es.sym(16, "rest"), es.const(16, 0x80ff)))
        ah = es.ext(sw, 8, 8)
        self.assertIs(es.eq(es.band(ah, es.const(8, 0x41)), es.const(8, 0)), es.band(es.bnot(c0), es.bnot(c3)))  # TEST AH,41h
        self.assertIs(es.eq(es.band(ah, es.const(8, 0x05)), es.const(8, 1)), es.band(c0, es.bnot(c2)))
        pf = es.ext(es.mk("popcount", 8, (es.band(ah, es.const(8, 0x05)),)), 0, 1)  # TEST AH,5; JP
        self.assertIs(pf, es.bxor(c0, c2))

    def test_a_low_mask_is_a_zero_extension(self):
        x = es.sym(32, "x")
        self.assertIs(es.band(x, es.const(32, 0xffff)), es.zext(es.ext(x, 0, 16), 32))  # AND 0xffff and MOVZX
        self.assertIs(es.ext(es.zext(es.ext(x, 0, 8), 32), 0, 16), es.zext(es.ext(x, 0, 8), 16))

    def test_a_read_of_joined_memories_reads_each(self):
        p, q, v, w = es.sym(32, "p"), es.sym(32, "q"), es.sym(32, "v"), es.sym(32, "w")
        c = es.sym(1, "c")
        m0 = es.msym("M0")
        m1 = es.mstore(m0, es.add(p, es.const(32, 8)), v)
        m2 = es.mstore(m0, es.add(p, es.const(32, 12)), w)
        self.assertIs(es.load(es.ite(c, m1, m2), p, 4), es.load(m0, p, 4))  # neither path stored there
        self.assertIs(es.load(es.ite(c, m1, m2), es.add(p, es.const(32, 8)), 4),
                      es.ite(c, v, es.load(m0, es.add(p, es.const(32, 8)), 4)))
        self.assertIs(es.load(es.ite(c, m1, m2), q, 4).op, "ite")

    def test_path_conditions_of_another_shape_meet_without_the_arrays(self):
        m = es.msym("M0")
        a = [es.eq(es.load(m, es.sym(32, f"p{i}"), 4), es.const(32, 0)) for i in range(3)]
        c1 = es.bor(es.band(a[0], a[1]), es.band(a[0], es.bnot(a[1]), a[2]))
        c2 = es.band(a[0], es.bor(a[1], a[2]))
        s = es.Solver()
        self.assertTrue(s.prop_unsat(es.band(c1, es.bnot(c2))))
        self.assertTrue(s.equal(es.const(1, 1), c1, c2))
        x = es.load(m, es.sym(32, "p0"), 4)  # x == 1 and x == 2: exclusive
        self.assertTrue(s.prop_unsat(es.band(es.eq(x, es.const(32, 1)), es.eq(x, es.const(32, 2)))))
        self.assertFalse(s.prop_unsat(es.band(a[0], a[1])))


class Frames(unittest.TestCase):
    """an aligned frame, a stack object passed by pointer, a variadic call's arguments"""

    class Side:
        def __init__(self, sizes=None, after="ADD ESP,0xc"):
            self.aligns, self.frame = {}, es.Frame(12)
            self.protos = type("P", (), {"type_size": staticmethod(lambda n: (sizes or {}).get(n)),
                                         "buffers": {0x402000: {"buf": ["size", "count"]}}})()
            self.contracts = type("C", (), {"footprint": staticmethod(
                lambda t, loc: {0x403000: 16, 0x404000: None}.get(t, 12))})()
            self.after = after

        def lift(self, a):  # after: the instructions from address 0 on, a byte each (then a RET)
            after = [self.after] if isinstance(self.after, str) else self.after
            i = es.Insn()
            i.mnem, i.length = after[a] if a < len(after) else "RET", 1
            return i

    def setUp(self):
        es.reset()

    def test_an_aligned_frame_is_a_stack_of_its_own(self):
        side = self.Side()
        ex = es.Exec(side)
        S = es.State("A")
        base = es.band(es.add(es.esp0(), es.const(32, -4)), es.const(32, 0xFFFFFFF0))  # PUSH EBP; AND ESP,-16
        v = es.sym(32, "v")
        ex.mem_write(S, es.add(base, es.const(32, -0x18)), v)
        self.assertIs(ex.mem_read(S, es.add(base, es.const(32, -0x18)), 4), v)
        self.assertIs(ex.mem_read(S, es.add(es.esp0(), es.const(32, 8)), 4), es.sym(32, "arg.8"))  # [EBP+0xc]
        with self.assertRaises(es.OutOfScope):  # through ESP0 below the AND: it may be the aligned frame's
            ex.mem_read(S, es.add(es.esp0(), es.const(32, -0x10)), 4)
        with self.assertRaises(es.OutOfScope):  # between the aligned base and ESP0-4: not known
            ex.mem_read(S, es.add(base, es.const(32, 4)), 4)

    def test_the_top_of_an_aligned_frame_only_where_the_prologue_keeps_a_gap(self):
        ex = es.Exec(self.Side())
        S = es.State("A")
        base = es.band(es.add(es.esp0(), es.const(32, -0xc)), es.const(32, 0xFFFFFFF0))  # SUB ESP,8; AND ESP,-16
        v = es.sym(32, "v")
        ex.mem_write(S, base, v)  # ADD ESP,4; PUSH EBP
        self.assertIs(ex.mem_read(S, base, 4), v)
        with self.assertRaises(es.OutOfScope):
            ex.mem_write(S, es.add(base, es.const(32, 8)), v)

    def test_a_pointer_that_is_a_buffer_or_memory_reads_through_the_object(self):
        ex = es.Exec(self.Side())
        S = es.State("A")
        buf = es.add(es.esp0(), es.const(32, -0x20))
        obj = es.sym(32, "stk.00401000.0.0")
        es.to_memory(S, (-0x20, 16, obj, (0x401000, 0)))
        c, heap = es.sym(1, "c"), es.sym(32, "heap")
        p = es.ite(c, buf, heap)
        self.assertFalse(ex.unstack(S, p).esp)
        self.assertIs(ex.mem_read(S, p, 4), es.load(S.mem, es.ite(c, obj, heap), 4))
        q = es.ite(c, es.add(es.esp0(), es.const(32, -0x40)), heap)  # an address in the frame still: each way its own
        self.assertIs(ex.mem_read(S, q, 4).op, "ite")

    def test_a_stack_object_and_what_came_from_outside_never_meet(self):
        v, w = es.sym(32, "v"), es.sym(32, "w")
        obj = es.add(es.sym(32, "stk.00401000.0.0"), es.const(32, 4))
        out = es.add(es.sym(32, "in.EDI"), es.const(32, 0x80))
        m = es.mstore(es.msym("M0"), obj, v)
        self.assertIs(es.load(es.mstore(m, out, w), obj, 4), v)  # the store from outside passed over
        self.assertIs(es.mstore(es.mstore(es.msym("M0"), out, w), obj, v), es.mstore(m, out, w))  # one order
        other = es.load(es.msym("p1.mem"), out, 4)  # a word read in a loop may be anything: no such claim
        self.assertEqual(es.load(es.mstore(m, other, w), obj, 4).op, "load")

    def test_an_out_parameter_is_lent_to_the_call_and_what_it_held_still_counts(self):
        """out_params: the original passes a dead argument slot (its bytes the entry's), the replacement a local it
        zeroed - the call is the same call; a read of the object afterwards still tells them apart"""
        side = self.Side()
        side.name, side.ftol = "A", set()
        side.protos.outs = {0x405000: {"pOut": 4}}
        side.contracts.hidden_inputs = staticmethod(lambda t: set())
        p = es.Proto("long __stdcall F(int * pOut)")

        def run(slot, before):
            ex = es.Exec(side)
            S = es.State("A")
            if before is not None:
                ex.mem_write(S, es.add(es.esp0(), es.const(32, slot)), before)
            esp = es.add(es.esp0(), es.const(32, -0x20))
            es.set_reg(S, "ESP", esp)
            ex.mem_write(S, es.add(esp, es.const(32, 4)), es.add(es.esp0(), es.const(32, slot)))
            ex.call(S, 0x405000, p, True)
            return S, ex.mem_read(S, es.add(es.esp0(), es.const(32, slot)), 4)

        a, va = run(4, None)  # the slot of the first argument, as the entry left it
        b, vb = run(-0x10, es.const(32, 0))
        self.assertIs(a.mem, b.mem)  # the callee is given neither: one call
        self.assertIs(es.reg(a, "EAX"), es.reg(b, "EAX"))
        self.assertFalse(a.esc or b.esc)  # the object is the frame's again
        self.assertIsNot(va, vb)  # a byte the callee did not write is what was there
        c, vc = run(-0x10, es.sym(32, "arg.4"))
        self.assertIs(vc, va)  # the same bytes before: the same after
        side.protos.outs = {}
        d, _ = run(-0x10, es.sym(32, "arg.4"))
        e, _ = run(-0x10, es.const(32, 0))
        self.assertIsNot(d.mem, e.mem)  # without the row the object's bytes go into the call

    def test_either_float_conversion_of_the_crt_is_the_truncation_of_st0(self):
        """the original's _ftol and a newer compiler's _ftol2 are one function of ST0, exactly and by formula; what
        each leaves in ECX is its own"""
        side = self.Side()
        side.name, side.ftol = "A", {0x405000, 0x406000}
        p = es.Proto("void __cdecl F(void)")

        def run(t, x):
            S = es.State("A")
            es.set_reg(S, "ESP", es.add(es.esp0(), es.const(32, -0x20)))
            es.set_reg(S, "ST0", x)
            es.Exec(side).call(S, t, p, True)
            return S
        x, y = es.sym(80, "x"), es.sym(80, "y")
        for mode in (False, True):
            with self.subTest(mode):
                es.FLOAT_MODE[0] = mode
                try:
                    a, b, c = run(0x405000, x), run(0x406000, x), run(0x406000, y)
                finally:
                    es.FLOAT_MODE[0] = False
                for r in ("EAX", "EDX", "FDEPTH", "ESP", "ST0"):
                    self.assertIs(es.reg(a, r), es.reg(b, r), r)
                self.assertIs(a.mem, b.mem)
                self.assertIsNot(es.reg(b, "EAX"), es.reg(c, "EAX"))
                self.assertIsNot(es.reg(a, "ECX"), es.reg(b, "ECX"))

    def test_a_constant_converted_exactly_is_that_constant(self):
        f32, f64 = es.const(32, 0x41c80000), es.const(64, 0x4039000000000000)  # 25.0
        wide = es.fconvert("FLOAT_FLOAT2FLOAT", f32, 80)
        self.assertIs(wide, es.fconvert("FLOAT_FLOAT2FLOAT", f64, 80))
        self.assertIs(es.fconvert("FLOAT_FLOAT2FLOAT", wide, 32), f32)
        one = es.fconvert("FLOAT_INT2FLOAT", es.const(32, 1), 80)
        self.assertIs(es.fconvert("FLOAT_FLOAT2FLOAT", one, 32), es.const(32, 0x3f800000))
        self.assertIsNone(es.fconvert("FLOAT_FLOAT2FLOAT", es.const(64, 0x3fb999999999999a), 32))  # 0.1 rounds
        self.assertIsNone(es.fconvert("FLOAT_INT2FLOAT", es.const(32, 0x01000001), 32))  # 2^24 + 1 rounds
        self.assertIsNone(es.fconvert("FLOAT_FLOAT2FLOAT", es.const(32, 0x7fc00000), 64))  # a NaN
        minus = es.fconvert("FLOAT_FLOAT2FLOAT", es.const(32, 0x80000000), 64)
        self.assertIs(minus, es.const(64, 1 << 63))

    def test_a_difference_is_a_sum_with_the_sign_changed_by_formula(self):
        a, b = es.sym(32, "da"), es.sym(32, "db")
        op = lambda n, *xs: es.Exec.float_op("FLOAT_" + n, 32, list(xs))
        es.FLOAT_MODE[0] = True
        try:
            self.assertIs(op("SUB", a, b), op("ADD", op("NEG", b), a))
            self.assertIsNot(op("SUB", a, b), op("SUB", b, a))
            self.assertIs(op("NEG", op("NEG", a)), a)
            self.assertIs(op("MULT", op("NEG", a), b), op("NEG", op("MULT", a, b)))
            self.assertIs(op("DIV", op("NEG", a), op("NEG", b)), op("DIV", a, b))
            self.assertIsNot(op("DIV", a, op("NEG", b)), op("DIV", a, b))
        finally:
            es.FLOAT_MODE[0] = False

    def test_a_stack_object_holding_a_stack_address_is_not_memory(self):
        ex = es.Exec(self.Side({"Vec3": 12}))
        S = es.State("A")
        ex.mem_write(S, es.add(es.esp0(), es.const(32, -0x20)), es.add(es.esp0(), es.const(32, -0x40)))
        with self.assertRaises(es.OutOfScope):  # a callee could follow it into the frame
            ex.escape(S, -0x20, 0x401000, 0, es.Proto("void __cdecl F(Vec3 *v)"))

    def test_extents_from_the_frames_use(self):
        side = self.Side()
        side.scan_failed = None
        # the object at -0x40: bytes written only at -0x40 and -0x38; -0x30 written and read (its own); the next
        # object at -0x20
        side.scan = (set(range(-0x30, -0x2c)), set(range(-0x40, -0x3c)) | set(range(-0x38, -0x34)) |
                     set(range(-0x30, -0x2c)), {-0x40, -0x20}, set(), {})
        side.next_object = lambda key, top: es.Side.next_object(side, key, top)
        self.assertEqual(es.Side.extent(side, -0x40, 0), 0x10)  # up to the first byte touched past the evidence
        side.scan[1].update(range(-0x28, -0x24))  # a byte only written above the one both read: the object's too
        self.assertEqual(es.Side.extent(side, -0x40, 0), 0x20)  # (nothing touched after it: up to the next object)
        side.scan_failed = "a way not walked"
        self.assertEqual(es.Side.extent(side, -0x40, 0), 8)  # (no evidence: its first word, up to the next touched)

    def test_a_stack_object_passed_by_pointer_is_memory_then(self):
        side = self.Side({"Vec3": 12})
        ex = es.Exec(side)
        S = es.State("A")
        x, y = es.sym(32, "x"), es.sym(32, "y")
        ex.mem_write(S, es.add(es.esp0(), es.const(32, -0x20)), x)  # v.x
        ex.mem_write(S, es.add(es.esp0(), es.const(32, -0x1c)), y)  # v.y
        p = es.Proto("void __cdecl F(Vec3 *v)")
        base = ex.escape(S, -0x20, 0x401000, 0, p)
        self.assertEqual(base.val, "stk.00401000.0.0")
        self.assertIs(ex.mem_read(S, es.add(es.esp0(), es.const(32, -0x1c)), 4), y)  # through memory now
        self.assertIs(ex.mem_read(S, es.add(es.esp0(), es.const(32, -0x1c)), 4).op, "s")
        ex.mem_write(S, es.add(es.esp0(), es.const(32, -0x18)), x)  # v.z: a store to the object in memory
        self.assertEqual(S.mem.op, "mstore")
        ex.escape(S, -0x40, 0x401000, 0, es.Proto("void __cdecl G(int *p)"))  # an int* its code reaches 12 of
        self.assertEqual(S.esc[-1][:2], (-0x40, 12))
        ex.escape(S, -0x60, 0x403000, 0, p)  # a Vec3 the callee's code reaches 16 bytes of: the code's 16
        self.assertEqual(S.esc[-1][:2], (-0x60, 16))
        with self.assertRaises(es.OutOfScope):  # what the callee reaches not known: no bound
            ex.escape(S, -0xa0, 0x404000, 0, p)
        # a buffer equiv_buffers.csv names: its bytes the product of the named arguments, constants at the call
        r = es.Proto("int __cdecl R(int size, int count, void *buf)")
        ex.escape(S, -0x80, 0x402000, 2, r, [es.const(32, 4), es.const(32, 3), es.sym(32, "p")])
        self.assertEqual(S.esc[-1][:2], (-0x80, 12))
        with self.assertRaises(es.OutOfScope):  # a count not known here
            ex.escape(S, -0xc0, 0x402000, 2, r, [es.const(32, 4), es.sym(32, "n"), es.sym(32, "p")])

    def test_the_seh_record_heads_the_chain_apart_from_memory(self):
        ex = es.Exec(self.Side())
        S = es.State("A")
        prev = ex.mem_read(S, es.fs0(), 4)  # MOV EAX,FS:[0]: the caller's head, from memory
        rec = es.add(es.esp0(), es.const(32, -0xc))
        ex.mem_write(S, rec, prev)  # PUSH EAX: the record's link
        ex.mem_write(S, es.fs0(), rec)  # MOV FS:[0],ESP: no longer out of scope
        self.assertIs(S.seh, rec)
        self.assertIs(S.mem, es.msym("M0"))  # kept apart from memory
        self.assertIs(ex.mem_read(S, es.fs0(), 4), rec)
        with self.assertRaises(es.OutOfScope):  # a part of it
            ex.mem_read(S, es.fs0(), 2)
        T = S.copy()
        ex.mem_write(S, es.fs0(), ex.mem_read(S, rec, 4))  # the epilogue: the link back
        self.assertIsNone(S.seh)
        self.assertIs(S.mem, es.msym("M0"))  # the caller's head stored back: memory as it was
        with self.assertRaises(es.OutOfScope):  # paths that meet with and without the record linked
            es.join([(es.sym(1, "c"), S), (es.bnot(es.sym(1, "c")), T)])
        with self.assertRaises(es.OutOfScope):  # any other stack address stored to memory: as before
            ex.mem_write(S, es.sym(32, "p"), rec)

    def test_seh_unlink(self):
        """the unlink after a call stores the entry's head: dropped from the memory at the return (FS:[0] is that
        head wherever the frame's record does not head the chain); a side storing anything else there keeps it, and
        a record whose handler is no MOV EAX,FuncInfo of no try block marks the side so (the end to end:
        proven_test.SehMadeUp)"""
        import equiv_rules
        ex = es.Exec(self.Side())
        S = es.State("A")
        prev = ex.mem_read(S, es.fs0(), 4)
        rec = es.add(es.esp0(), es.const(32, -0xc))
        ex.mem_write(S, rec, prev)
        ex.mem_write(S, es.fs0(), rec)
        S.mem = es.msym("M1")  # a call
        ex.mem_write(S, es.fs0(), ex.mem_read(S, rec, 4))
        self.assertIsNot(S.mem, es.msym("M1"))  # the head stored over the callee's memory
        self.assertTrue(ex.fs0_other)  # the record's handler not read: no FuncInfo
        self.assertTrue(equiv_rules.seh_unlink(es.fs0(), prev, es.fs0(), 0))
        self.assertFalse(equiv_rules.seh_unlink(es.fs0(), prev, es.fs0(), 1))  # a try block
        self.assertFalse(equiv_rules.seh_unlink(es.fs0(), prev, es.fs0(), None))
        self.assertFalse(equiv_rules.seh_unlink(es.fs0(), es.load(es.msym("M1"), es.fs0(), 4), es.fs0(), 0))  # a
        ex2 = es.Exec(self.Side())                                                 # head read later
        ex2.mem_write(es.State("A"), es.add(es.fs0(), es.const(32, 2)), es.const(16, 0))
        self.assertTrue(ex2.fs0_other)  # a part of FS:[0] written
        self.assertIs(es.strip_seh_unlink(S.mem), es.msym("M1"))
        c = es.sym(1, "c")
        self.assertIs(es.strip_seh_unlink(es.ite(c, S.mem, es.msym("M2"))), es.ite(c, es.msym("M1"), es.msym("M2")))
        other = es.mstore(es.msym("M1"), es.fs0(), es.const(32, 0))
        self.assertIs(es.strip_seh_unlink(other), other)  # not a read of FS:[0]: kept
        ex.mem_write(S, es.fs0(), es.const(32, 0))
        self.assertTrue(ex.fs0_other)  # and then no unlink of this side is dropped
        self.assertTrue(equiv_rules.RULESET["seh_unlink"].selects(
            {"why": "memory at the return differs (from (A ENTRY, B ENTRY))", "diff": ["M0 ; [in.FS_OFFSET]=[in.FS_OFFSET]4"]}))
        self.assertIsNone(ex.fs0_why)  # no FuncInfo read: no try blocks to name

    def test_a_decorated_stdcall_import_states_its_words(self):
        """an import the database has no external of (a DLL Ghidra did not load: binkw32) is still called through its
        IAT word named PTR__BinkOpen@8_<slot>: the decoration is the __stdcall ABI's own count of argument bytes"""
        p = es.stdcall_decorated("_BinkCopyToBuffer@28")
        self.assertEqual((len(p.args), p.purge, p.import_name), (7, 28, "BinkCopyToBuffer"))
        self.assertEqual(es.stdcall_decorated("_BinkClose@4").purge, 4)
        self.assertEqual(es.stdcall_decorated("_BinkNoArgs@0").purge, 0)
        for name in ("sprintf", "_odd@3", "BinkOpen@8", "?f@@YAXH@Z"):
            self.assertIsNone(es.stdcall_decorated(name), name)

    def test_an_unlink_kept_for_try_blocks_says_so(self):
        """the unlink of a record whose FuncInfo has try blocks stays compared (a catch one side has): the side says
        why, for check_exits' message - the memory's first difference alone pointed at a store both sides make
        (a release ending in count = 0, three functions of a real program)"""
        for tries, why in ((1, True), (0, False)):
            ex = es.Exec(self.Side())
            ex.seh_try_blocks = lambda S, n=tries: n
            S = es.State("A")
            prev = ex.mem_read(S, es.fs0(), 4)
            rec = es.add(es.esp0(), es.const(32, -0xc))
            ex.mem_write(S, rec, prev)
            ex.mem_write(S, es.fs0(), rec)
            S.mem = es.msym("M1")
            ex.mem_write(S, es.fs0(), ex.mem_read(S, rec, 4))
            self.assertEqual(ex.fs0_other, why)
            self.assertEqual(ex.fs0_why is not None, why)
            if why:
                self.assertIn("1 try block", ex.fs0_why)

    def test_a_variadic_call_takes_the_words_its_caller_removes(self):
        p = es.Proto("int __cdecl Printf(char *fmt, ...)")
        self.assertTrue(p.variadic)
        q = es.at_site(p, self.Side(), 0)
        self.assertEqual(q.args, [(("stk", 4), 4), (("stk", 8), 4), (("stk", 12), 4)])
        self.assertEqual(es.at_site(p, self.Side(after="POP ECX"), 0).args, [(("stk", 4), 4)])
        with self.assertRaises(es.OutOfScope):
            es.at_site(p, self.Side(after="MOV EAX,ECX"), 0)
        # a removal in parts is all of it - POP ECX; POP ECX is two words, ADD ESP,4; ADD ESP,8 three (the first
        # alone undercounts: a word the callee reads left out of the call)
        self.assertEqual(len(es.at_site(p, self.Side(after=["POP ECX", "POP ECX", "MOV EAX,EDX"]), 0).args), 2)
        self.assertEqual(len(es.at_site(p, self.Side(after=["ADD ESP,0x4", "ADD ESP,0x8"]), 0).args), 3)
        self.assertEqual(len(es.at_site(p, self.Side(after=["ADD ESP,0x4", "POP ECX", "POP ESI"]), 0).args), 2)
        # CALL ...; ADD ESP,0x18; POP ECX; RET in a function that starts PUSH ECX: the POP is the local's
        # when the word it pops is the entry's ECX untouched; any other word is an argument (PUSH
        # 2; PUSH 1; CALL V; ADD ESP,4; POP ECX; RET passes two), and so is a word not known
        ecx = lambda n: es.sym(32, "in.ECX")  # noqa: E731
        self.assertEqual(len(es.at_site(p, self.Side(after=["ADD ESP,0x8", "POP ECX", "RET"]), 0, ecx).args), 2)
        self.assertEqual(len(es.at_site(p, self.Side(after=["ADD ESP,0x8", "POP ECX", "RET 0x4"]), 0, ecx).args), 2)
        self.assertEqual(len(es.at_site(p, self.Side(after=["ADD ESP,0x8", "POP ECX", "RET"]), 0,
                                        lambda n: es.const(32, 2)).args), 3)
        self.assertEqual(len(es.at_site(p, self.Side(after=["ADD ESP,0x8", "POP ECX", "RET"]), 0).args), 3)
        # no ADD ESP before it: the removal itself; a POP not before a RET: counted
        self.assertEqual(len(es.at_site(p, self.Side(after=["POP ECX", "RET"]), 0).args), 1)
        self.assertEqual(len(es.at_site(p, self.Side(after=["ADD ESP,0x8", "POP ECX", "MOV EAX,EDX"]), 0).args), 3)

    def test_a_variadic_call_whose_caller_removes_them_later(self):
        """deferred_cleanup: cl defers (CALL V; MOV EAX,[G]; ADD ESP,0x1c), and counts words pushed since"""
        p = es.Proto("int __cdecl Printf(char *fmt, ...)")
        self.assertEqual(len(es.at_site(p, self.Side(after=["MOV EAX,ECX", "ADD ESP,0xc"]), 0).args), 3)
        self.assertEqual(len(es.at_site(p, self.Side(after=["MOV EAX,ECX", "PUSH EAX", "ADD ESP,0xc"]), 0).args), 2)
        with self.assertRaises(es.OutOfScope):  # only the words pushed since: none of the call's
            es.at_site(p, self.Side(after=["PUSH EAX", "ADD ESP,0x4"]), 0)
        with self.assertRaises(es.OutOfScope):  # ESP changed otherwise
            es.at_site(p, self.Side(after=["POP EAX", "ADD ESP,0x4"]), 0)
        with self.assertRaises(es.OutOfScope):
            es.at_site(p, self.Side(after=["SUB ESP,0x4", "ADD ESP,0x8"]), 0)
        import equiv_rules
        self.assertIsNone(equiv_rules.deferred_cleanup(iter([("push", 4), ("call", 8), ("add", 4)])))  # more purged
        self.assertEqual(equiv_rules.deferred_cleanup(iter([("push", 8), ("call", 8), ("add", 8)])), 8)  # stdcall
        self.assertEqual(equiv_rules.deferred_cleanup(iter([("push", 8), ("call", 0), ("add", 16)])), 8)  # cdecl
        self.assertIsNone(equiv_rules.deferred_cleanup(iter([("add", 0xfffffff0)])))  # ADD ESP,-16: no removal
        self.assertEqual(equiv_rules.deferred_cleanup(iter([("push", 4), ("call", 0), ("add", 0xc)])), 8)  # an adapter

    def test_bounds_of_u_equal_k_or_not_above(self):
        """or(eq(u, K), xor(or(ult(K, u), eq(u, K)), 1)) is u <= K; another K or u: no bound"""
        u = es.sym(32, "u")
        k = es.const(32, 0x14)
        form = lambda a, b, kk: es.bor(es.eq(b, kk), es.bnot(es.bor(es.mk("ult", 1, (k, a)), es.eq(b, kk))))  # noqa: E731
        ex = es.Exec(self.Side())
        addr = es.add(u, es.const(32, 0x459600))
        ex.reach = form(u, u, k)
        self.assertEqual(ex.bounds(addr), (0x459600, 0x459615))
        ex.reach = form(es.sym(32, "v"), u, k)
        self.assertIsNone(ex.bounds(addr))
        ex.reach = form(u, u, es.const(32, 0x15))  # u == 0x15 is allowed too: past K
        self.assertIsNone(ex.bounds(addr))
        ex.reach = form(u, u, es.const(32, 0x10))  # u == 0x10 within K: the bound stands
        self.assertEqual(ex.bounds(addr), (0x459600, 0x459615))

    def test_an_escaped_stack_objects_base_is_no_null_pointer(self):
        """&count handed to a callee, read back through memory - its address is the object's base symbol (stk.*), the
        frame, never NULL"""
        S = es.State("B")
        es.null_trap(S, es.add(es.sym(32, "stk.00401000.2.0"), es.const(32, 2)))
        self.assertTrue(es.is_c(es.reg(S, "TRAP_NULL"), 0) and es.is_c(es.reg(S, "TRAP_NULL0"), 0))
        es.null_trap(S, es.add(es.sym(32, "in.ECX"), es.const(32, 2)))
        self.assertFalse(es.is_c(es.reg(S, "TRAP_NULL0"), 0))


class Contract(unittest.TestCase):
    """equiv_contract on a made-up image: what a caller's code may read after a call"""

    class Img:
        def __init__(self, code):
            self.base, self.img = 0x1000, bytearray(code)
            self.sections = [(".text", 0x1000, 0x1000 + len(code), 0x60000020)]

        def read_upto(self, a, n):
            return bytes(self.img[a - self.base:a - self.base + n])

        def occurrences(self, pat):
            return iter(())

        def chunks(self):
            return [(self.base, self.img)]

        def section(self, a):
            return self.sections[0] if 0x1000 <= a < 0x1000 + len(self.img) else None

    class Taken(Img):
        """the function at 0x1000 has its address in a table, not in the code"""

        def occurrences(self, pat):
            return iter([(self.img, 0, 0x1000)]) if pat == b"\x00\x10\x00\x00" else iter(())

    class Bridge:
        def __init__(self, inputs, indirect=()):
            self.inputs, self.indirect = inputs, indirect

        refs = {}

        def call(self, op, at=None, **kw):
            a = int(at, 16) if at else None
            if op == "xrefs" and kw.get("dir") == "to":
                return {"items": self.refs.get(a, [])}
            if op == "resolve":
                return {"function": {"entry": "0x00001010" if a and a >= 0x1010 else "0x00001000",
                                     "name": "Caller" if a and a >= 0x1010 else "F"},
                        "code_unit": "CALL 0x00001000", "stack_purge": 0}
            if op == "abi":
                return {"input_registers": self.inputs.get(a, [])}
            if op == "kills":
                return []
            if op == "insn":
                return [{"address": hex(x)} for x in self.indirect]
            raise KeyError(op)

    class Protos:
        def get(self, a):
            return es.Proto("void __cdecl G(void)")

    def contract(self, after, inputs=None):
        import equiv_contract
        f = bytes([0xB8, 1, 0, 0, 0, 0xC3]).ljust(16, b"\x90")  # F: MOV EAX,1; RET (void in the database)
        call_f = bytes([0xE8]) + ((0x1000 - 0x1015) & 0xFFFFFFFF).to_bytes(4, "little")
        img = self.Img(f + call_f + after + bytes([0xC3]))
        c = equiv_contract.Contracts(img, self.Protos(), {0x1000, 0x1010}, self.Bridge(inputs or {}))
        return c.of(0x1000).read

    def test_a_callback_through_a_register_may_take_eax(self):
        self.assertEqual(self.contract(bytes([0xFF, 0xD1]))["EAX"], {0, 1, 2, 3})  # CALL ECX: the callback's EAX

    def test_a_direct_callee_reading_eax_by_its_code(self):
        g = bytes([0xE8, 1, 0, 0, 0, 0xC3, 0x89, 0xC1, 0xC3])  # CALL +1; RET; the callee MOV ECX,EAX; RET
        self.assertEqual(self.contract(g, {0x101B: ["EAX"]})["EAX"], {0, 1, 2, 3})
        self.assertEqual(self.contract(g, {0x101B: []})["EAX"], frozenset())  # the abi does not say it: no reader

    def test_nothing_read_after_is_no_reader(self):
        self.assertEqual(self.contract(bytes([0x31, 0xC0]))["EAX"], frozenset())  # XOR EAX,EAX; RET

    def pointer(self, f, after, inputs=None):
        """F (its address taken, called by nothing else) and a call through a pointer at 0x1010 with `after` behind it"""
        import equiv_contract
        img = self.Taken(f.ljust(16, b"\x90") + bytes([0xFF, 0xD1]) + after + bytes([0xC3]) + b"\x00\x10\x00\x00")
        return equiv_contract.Contracts(img, self.Protos(), {0x1000, 0x1010}, self.Bridge(inputs or {}, [0x1010]))

    RET = bytes([0xC3])

    def test_edx_of_a_function_called_through_a_pointer(self):
        self.assertEqual(self.pointer(self.RET, b"").of(0x1000).read["EDX"], frozenset())  # no such call reads it
        self.assertEqual(self.pointer(self.RET, b"").of(0x1000).read["EAX"], {0, 1, 2, 3})  # the convention
        c = self.pointer(self.RET, bytes([0x89, 0x15, 0, 0x50, 0, 0]))  # MOV [0x5000],EDX behind a call through ECX
        self.assertEqual(c.of(0x1000).read["EDX"], {0, 1, 2, 3})
        self.assertEqual(c.pointer_found[0][0], 0x1010)

    def test_an_unknown_call_through_a_pointer_takes_no_edx(self):
        """indirect_edx (rule A, class_edx_caller.md): a call through a pointer with no prototype neither reads EDX nor
        keeps it, while no function whose address is taken reads EDX at its entry (the fact closed_world EDX-in); one
        that does - the rule off, the call takes EDX (else F's EDX: a false proof)"""
        import equiv_contract
        import equiv_rules
        self.assertEqual(self.contract(bytes([0xFF, 0xD1]))["EDX"], frozenset())
        with equiv_rules.disabled("indirect_edx"):
            self.assertEqual(self.contract(bytes([0xFF, 0xD1]))["EDX"], {0, 1, 2, 3})
        self.assertEqual(self.contract(bytes([0xFF, 0xD1]))["EAX"], {0, 1, 2, 3})  # the others: taken as ever

        def caller(f):  # F (its address taken); a caller: CALL F; CALL ECX; RET
            return self.Taken(f.ljust(16, b"\x90") + bytes([0xE8]) + ((0x1000 - 0x1015) & 0xFFFFFFFF).to_bytes(
                4, "little") + bytes([0xFF, 0xD1, 0xC3]) + b"\x00\x10\x00\x00")
        log = es.FactLog()
        c = equiv_contract.Contracts(caller(self.RET), self.Protos(), {0x1000, 0x1010}, self.Bridge({}, [0x1015]))
        c.log = log
        self.assertEqual(c.of(0x1000).read["EDX"], frozenset())
        self.assertIn(("closed_world", "EDX-in"), log.keys())
        self.assertIn(("rule", "indirect_edx", 1), log.keys())
        # F itself reads EDX at its entry and its address is taken: the world is not closed
        reader = bytes([0x89, 0x15, 0, 0x50, 0, 0, 0xC3])  # MOV [0x5000],EDX; RET
        c = equiv_contract.Contracts(caller(reader), self.Protos(), {0x1000, 0x1010}, self.Bridge({0x1000: ["EDX"]}, [0x1015]))
        self.assertEqual(c.of(0x1000).read["EDX"], {0, 1, 2, 3})
        # a walk that failed leaves no answer behind: a reader found on the next asking
        c = equiv_contract.Contracts(caller(reader), self.Protos(), {0x1000, 0x1010}, self.Bridge({0x1000: ["EDX"]}, [0x1015]))
        real, c.taken_functions = c.taken_functions, lambda: (_ for _ in ()).throw(KeyError("bridge"))
        with self.assertRaises(KeyError):
            c.edx_in()
        c.taken_functions = real
        self.assertTrue(c.edx_in())
        # the code after the call reading EDX before any call through a pointer: still read
        c = equiv_contract.Contracts(caller(self.RET), self.Protos(), {0x1000, 0x1010}, self.Bridge({}, [0x1015]))
        self.assertEqual(self.contract(bytes([0x89, 0x15, 0, 0x50, 0, 0]))["EDX"], {0, 1, 2, 3})

    def test_byte_mask(self):
        """class_eax_caller.md: AND EAX,0x3f writes bytes 1-3 whatever they held, OR AX,0xffff bytes 0-1 - not read"""
        import equiv_rules
        self.assertEqual(self.contract(bytes.fromhex("83e03f"))["EAX"], {0})  # and eax,0x3f
        self.assertEqual(self.contract(bytes.fromhex("660dffff"))["EAX"], frozenset())  # or ax,0xffff
        self.assertEqual(self.contract(bytes.fromhex("25ff010000"))["EAX"], {0, 1})  # and eax,0x1ff: byte 1 read
        self.assertEqual(self.contract(bytes.fromhex("0c0f"))["EAX"], {0})  # or al,0x0f: read
        with equiv_rules.disabled("byte_mask"):
            self.assertEqual(self.contract(bytes.fromhex("83e03f"))["EAX"], {0, 1, 2, 3})

    def test_push_slot(self):
        """PUSH ECX only reserving a float argument's slot (the shapes MSVC emits before a call taking a float) reads
        nothing; the word read or kept does"""
        import equiv_rules
        for code in ("51d91c24",                        # push ecx; fstp float [esp]
                     "518d4c2444d91c24",                # push ecx; lea ecx,[esp+0x44]; fstp float [esp]
                     "d944243851d91c24",                # fld float [esp+0x38]; push ecx; fstp float [esp]
                     "51dcc8d98424b8020000dcc8dec1d91c24",  # push ecx; fmul st0; fld float [esp+0x2b8]; ...; fstp [esp]
                     "51dd1c24",                        # push ecx; fstp double [esp]: the slot and the next word
                     "51c7042401000000"):               # push ecx; mov dword [esp],1
            with self.subTest(code):
                self.assertEqual(self.contract(bytes.fromhex(code))["ECX"], frozenset())
                with equiv_rules.disabled("push_slot"):
                    self.assertEqual(self.contract(bytes.fromhex(code))["ECX"], {0, 1, 2, 3})
        for code in ("515a",                            # push ecx; pop edx: the word read back
                     "518b0424d91c24",                  # push ecx; mov eax,[esp]: read first
                     "51d9542404",                      # push ecx; fst float [esp+4]: another word
                     "5166c7042401 00d91c24".replace(" ", ""),  # mov word [esp],1: a part, then read? not whole
                     "51d90424d91c24",                  # push ecx; fld float [esp]: read first
                     "518d0424d91c24",                  # push ecx; lea eax,[esp]: its address taken
                     "518bc48b18d91c24",                # push ecx; mov eax,esp; mov ebx,[eax]: read through it
                     "51a5d91c24",                      # push ecx; movsd (a string instruction): EDI, ESI anywhere
                     "517400d91c24",                    # push ecx; jz: another way
                     "5183c404d91c24",                  # push ecx; add esp,4: the slot gone
                     "51f3abd91c24",                    # push ecx; rep stos: EDI may be anywhere
                     "51ff742404"):                     # push ecx; push dword [esp+4]: read
            with self.subTest(code):
                self.assertEqual(self.contract(bytes.fromhex(code))["ECX"], {0, 1, 2, 3})

    def test_noreturn_readers(self):
        """a function that never returns by the database has no reader of what it leaves (the CRT's __exit: its
        callers' readers through returns were taken as its own)"""
        import equiv_contract
        import equiv_rules

        class Noreturn(self.Protos):
            def get(self, a):
                return es.Proto("noreturn void __cdecl G(void)" if a == 0x1000 else "void __cdecl G(void)")
        f = bytes([0x74, 0x01, 0xCC, 0xEB, 0xFE]).ljust(16, b"\x90")  # JZ +1; INT3; JMP $: no RET
        call_f = bytes([0xE8]) + ((0x1000 - 0x1015) & 0xFFFFFFFF).to_bytes(4, "little")
        img = self.Img(f + call_f + bytes([0x89, 0x05, 0, 0x50, 0, 0, 0xC3]))  # MOV [0x5000],EAX after the call
        c = equiv_contract.Contracts(img, Noreturn(), {0x1000, 0x1010}, self.Bridge({}))
        c.log = es.FactLog()
        self.assertEqual(c.of(0x1000).read["EAX"], frozenset())
        self.assertIn(("rule", "noreturn_readers", 2), c.log.keys())
        # the flag on a function whose code reaches a RET (JZ to it) - no premise
        ret = self.Img(bytes([0x74, 0x01, 0xCC, 0xC3]).ljust(16, b"\x90") + call_f +
                       bytes([0x89, 0x05, 0, 0x50, 0, 0, 0xC3]))
        c = equiv_contract.Contracts(ret, Noreturn(), {0x1000, 0x1010}, self.Bridge({}))
        self.assertEqual(c.of(0x1000).read["EAX"], {0, 1, 2, 3})
        with equiv_rules.disabled("noreturn_readers"):
            c = equiv_contract.Contracts(img, Noreturn(), {0x1000, 0x1010}, self.Bridge({}))
            self.assertEqual(c.of(0x1000).read["EAX"], {0, 1, 2, 3})
        c = equiv_contract.Contracts(img, self.Protos(), {0x1000, 0x1010}, self.Bridge({}))  # it returns: read
        self.assertEqual(c.of(0x1000).read["EAX"], {0, 1, 2, 3})

    def flags(self, after):
        import equiv_contract
        f = bytes([0xB8, 1, 0, 0, 0, 0xC3]).ljust(16, b"\x90")
        call_f = bytes([0xE8]) + ((0x1000 - 0x1015) & 0xFFFFFFFF).to_bytes(4, "little")
        c = equiv_contract.Contracts(self.Img(f + call_f + after + bytes([0xC3])), self.Protos(), {0x1000, 0x1010},
                                     self.Bridge({}))
        c.log = es.FactLog()
        return c.of(0x1000).flags, c.log.keys()

    def test_flags_named(self):
        """REP MOVSD reads EFLAGS for DF alone (capstone names it): no arithmetic flag read; PUSHFD names none: all"""
        import equiv_rules
        fl, keys = self.flags(bytes.fromhex("f3a5"))
        self.assertEqual(fl, frozenset())
        self.assertIn(("rule", "flags_named", 1), keys)
        with equiv_rules.disabled("flags_named"):
            self.assertEqual(self.flags(bytes.fromhex("f3a5"))[0], {"CF", "PF", "AF", "ZF", "SF", "OF"})
        self.assertEqual(self.flags(bytes.fromhex("9c58"))[0], {"CF", "PF", "AF", "ZF", "SF", "OF"})  # PUSHFD
        self.assertEqual(self.flags(bytes.fromhex("7200"))[0], {"CF"})  # JB: CF

    def test_call_flags(self):
        """a call through a pointer (CALL ECX) reads no arithmetic flag at its target's entry, as no direct call
        does; its registers still are (test_a_callback_through_a_register_may_take_eax)"""
        import equiv_rules
        fl, keys = self.flags(bytes.fromhex("ffd1"))
        self.assertEqual(fl, frozenset())
        self.assertIn(("rule", "call_flags", 1), keys)
        with equiv_rules.disabled("call_flags"):
            self.assertEqual(self.flags(bytes.fromhex("ffd1"))[0], {"CF", "PF", "AF", "ZF", "SF", "OF"})

    def test_walk_flags(self):
        """a walk past its limit: the flags by their own walk (a JC right after the call stays a read)"""
        import equiv_contract
        import equiv_rules
        # (Contracts.WALK_STEPS: 3 - the walk of everything stops at once, each register's and the flags' stop too when
        # their own runs are longer; a walk of one register ends at the first write)
        def flags(after, steps):
            c = self.Contracts = equiv_contract.Contracts(self.Img(self.head + after + bytes([0xC3])), self.Protos(),
                                                          {0x1000, 0x1010}, self.Bridge({}))
            c.WALK_STEPS = steps
            return c.of(0x1000).flags
        f = bytes([0xB8, 1, 0, 0, 0, 0xC3]).ljust(16, b"\x90")
        self.head = f + bytes([0xE8]) + ((0x1000 - 0x1015) & 0xFFFFFFFF).to_bytes(4, "little")
        kills = bytes([0x31, 0xC0, 0x31, 0xC9, 0x31, 0xD2, 0x31, 0xC0, 0x31, 0xC9, 0x31, 0xD2])  # XOR: flags gone at once
        self.assertEqual(flags(kills, 3), frozenset())
        self.assertEqual(flags(bytes([0x72, 0x00]) + kills, 3) & {"CF"}, {"CF"})  # JC +0
        with equiv_rules.disabled("walk_flags"):
            self.assertIn("CF", flags(kills, 3))

    def test_test_of_memory_ends_the_flags(self):
        """85 /r with a memory operand: no eflags from capstone; a JZ behind it reads that TEST's, not the callee's"""
        import equiv_contract
        import equiv_rules
        f = bytes([0xB8, 1, 0, 0, 0, 0xC3]).ljust(16, b"\x90")
        call_f = bytes([0xE8]) + ((0x1000 - 0x1015) & 0xFFFFFFFF).to_bytes(4, "little")
        test = bytes.fromhex("85b02c010000") + bytes([0x74, 0x00])  # TEST [EAX+0x12c],ESI; JZ +0

        def flags():
            return equiv_contract.Contracts(self.Img(f + call_f + test + bytes([0xC3])), self.Protos(), {0x1000, 0x1010},
                                            self.Bridge({})).of(0x1000).flags
        self.assertEqual(flags(), frozenset())
        with equiv_rules.disabled("test_flags"):
            self.assertIn("ZF", flags())

    def test_push_unread(self):
        """PUSH ECX; CALL of a callee with no stack word; ADD ESP,4: no read of ECX. A callee reading the stack, a
        POP after it, an ESP operand before the call: read"""
        import capstone
        import equiv_rules
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        md.detail = True

        def code(hx):
            return list(md.disasm(bytes.fromhex(hx), 0x1000))
        run = "be3d000000" "e800000000" "83c404"  # MOV ESI,k; CALL; ADD ESP,4
        self.assertTrue(equiv_rules.push_unread(code(run), lambda t: True))
        self.assertFalse(equiv_rules.push_unread(code(run), lambda t: False))
        self.assertFalse(equiv_rules.push_unread(code("be3d000000" "e800000000" "59"), lambda t: True))  # POP ECX
        self.assertFalse(equiv_rules.push_unread(code("8b0424" "e800000000" "83c404"), lambda t: True))  # MOV EAX,[ESP]
        self.assertFalse(equiv_rules.push_unread(code("ffd0" "83c404"), lambda t: True))  # CALL EAX

    def test_stack_args_read(self):
        """the callee's code by a linear walk: no operand through ESP - False; one - True; a jump out - not known"""
        import equiv_contract

        def read(code):
            c = equiv_contract.Contracts(self.Img(code.ljust(16, b"\x90")), self.Protos(), {0x1000, 0x1010}, self.Bridge({}))
            c.function_of = lambda a: {"entry": "0x1000", "size": len(code)}
            import capstone
            c._cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
            c._cs.detail = True
            return c.stack_args_read(0x1000)
        self.assertIs(read(bytes.fromhex("31c0c3")), False)  # XOR EAX,EAX; RET
        self.assertIs(read(bytes.fromhex("8b442404c3")), True)  # MOV EAX,[ESP+4]; RET
        self.assertIsNone(read(bytes.fromhex("31c0eb40c3")))  # a jump out of its code
        self.assertIsNone(read(bytes.fromhex("31c0ffd0c3")))  # CALL EAX

    def test_walk_split(self):
        """a walk past its step limit: each register alone - the same reads of the registers, flags and ST0 all"""
        import equiv_rules
        walks = {"EAX": ({"EAX": frozenset({0}), "ECX": frozenset(), "EDX": frozenset()}, frozenset(), False),
                 "ECX": ({"EAX": frozenset(), "ECX": frozenset(), "EDX": frozenset()}, frozenset(), False),
                 "EDX": ({"EAX": frozenset(), "ECX": frozenset(), "EDX": frozenset({0, 1})}, frozenset(), False)}
        self.assertEqual(equiv_rules.walk_split(walks.get, ("EAX", "ECX", "EDX")),
                         {"EAX": {0}, "ECX": frozenset(), "EDX": {0, 1}})
        walks["ECX"] = ({r: frozenset({0, 1, 2, 3}) for r in ("EAX", "ECX", "EDX")}, frozenset({"CF"}), True)
        self.assertIsNone(equiv_rules.walk_split(walks.get, ("EAX", "ECX", "EDX")))  # one past the limit too

    def switch(self, n, case2, entries=None, entered=False):
        """F, then a caller: CALL F; CMP EAX,n-1 (when n); JA end; JMP [EAX*4+table]; case 0: RET; a table of two
        entries and a word past them with case2 at the place it points to; entered: a jump to the JMP past the CMP"""
        import equiv_contract
        f = self.RET.ljust(16, b"\x90")
        call_f = bytes([0xE8]) + ((0x1000 - 0x1015) & 0xFFFFFFFF).to_bytes(4, "little")
        table = 0x1040
        head = call_f + (bytes([0x83, 0xF8, n - 1, 0x77, 0x07]) if n else b"") + bytes([0xFF, 0x24, 0x85]) + \
            table.to_bytes(4, "little")
        ret_at = 0x1010 + len(head)
        code = (f + head + bytes([0xC3])).ljust(0x40, b"\x90")
        words = [ret_at, ret_at, 0x1050]
        code += b"".join(w.to_bytes(4, "little") for w in words) + b"\xff\xff\xff\xff"
        code = code.ljust(0x50, b"\x90") + case2 + bytes([0xC3])
        bridge = self.Bridge({})
        if entered:
            bridge.refs = {0x1015 + (5 if n else 0): [{"from": "0x00001011"}]}
        c = equiv_contract.Contracts(self.Img(code), self.Protos(), {0x1000, 0x1010}, bridge)
        return c.of(0x1000).read["EDX"]

    def test_a_switch_is_followed(self):
        read = bytes([0x89, 0x15, 0, 0x50, 0, 0])  # MOV [0x5000],EDX
        self.assertEqual(self.switch(0, read), {0, 1, 2, 3})  # every word of the table that is code: read
        self.assertEqual(self.switch(0, bytes([0x31, 0xD2])), frozenset())  # XOR EDX,EDX: not read
        self.assertEqual(self.switch(2, read), frozenset())  # CMP EAX,1; JA: the third word is no case
        self.assertEqual(self.switch(2, read, entered=True), {0, 1, 2, 3})  # a path past the CMP: it bounds nothing

    class Chain(Bridge):
        """F at 0x1000, C at 0x1010 calls it, D at 0x1020 calls C: each site's code unit names what it calls"""

        def __init__(self, img):
            super().__init__({})
            self.img = img

        def call(self, op, at=None, **kw):
            if op != "resolve":
                return super().call(op, at=at, **kw)
            a = int(at, 16)
            entry = a & ~0xF
            unit = ""
            if self.img.read_upto(a, 1) == b"\xE8":
                rel = int.from_bytes(self.img.read_upto(a + 1, 4), "little", signed=True)
                unit = f"CALL 0x{a + 5 + rel:08x}"
            return {"function": {"entry": f"0x{entry:08x}", "name": f"f{entry:x}"}, "code_unit": unit,
                    "stack_purge": 0}

    def chain(self):
        import equiv_contract

        def call(at, to):
            return bytes([0xE8]) + ((to - at - 5) & 0xFFFFFFFF).to_bytes(4, "little")
        code = self.RET.ljust(16, b"\x90") + (call(0x1010, 0x1000) + self.RET).ljust(16, b"\x90") + \
            call(0x1020, 0x1010) + bytes([0x89, 0x15, 0, 0x50, 0, 0]) + self.RET  # D: MOV [0x5000],EDX after
        img = self.Img(code)
        return equiv_contract.Contracts(img, self.Protos(), {0x1000, 0x1010, 0x1020}, self.Chain(img))

    def test_the_facts_of_a_contract_whatever_was_worked_out_before(self):
        """F1 (design_additive_rules.md): C's readers, worked out for F's contract first, are taken from the memo for
        C's own - the facts they read are noted again, or C's record would lack D's call site"""
        def facts(c, *addrs):
            log = es.FactLog()
            c.log = log
            for a in addrs:
                log.reset()
                c.of(a)
            return log.keys()
        alone = facts(self.chain(), 0x1010)
        self.assertIn(("unit", 0x1020), alone)
        self.assertEqual(facts(self.chain(), 0x1000, 0x1010), alone)

    def warm_setup(self, tmp, code=None, rev=1, entries=(0x1000, 0x1010)):
        """Contracts as a pass gets them: a bridge with revisions over a project's files in tmp, its address taken and
        a call through a pointer behind which EDX is not read"""
        import equiv_contract
        from retools.core import resources

        class Served(self.Bridge):
            def answers_key(self):
                return ["start", rev]
        bridge = Served({}, [0x1010])
        bridge.resources = resources.ProjectResources(tmp)
        code = code or self.RET.ljust(16, b"\x90") + bytes([0xFF, 0xD1, 0xC3]) + b"\x00\x10\x00\x00"
        return equiv_contract.Contracts(self.Taken(code), self.Protos(), set(entries), bridge)

    def warm_files(self, tmp):
        (Path(tmp) / "bridge_cache").mkdir()
        (Path(tmp) / "names_signatures.csv").write_text("0x00001000,keepregs,EBX\n")
        (Path(tmp) / "equiv_cstr.csv").write_text("address,pointer,bytes\n")

    def test_the_closed_world_from_disk_is_the_one_worked_out(self):
        """a process that loads the warm state answers as one that worked it out: the contract and the facts the check
        records - the rules the scan used among them - and the scan does not run again"""
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            self.warm_files(tmp)
            first = self.warm_setup(tmp)
            first.log = es.FactLog()
            cold = first.of(0x1000).to_json(), first.log.keys()
            self.assertTrue(self.warm_setup(tmp).warm())
            warm = self.warm_setup(tmp)
            warm.pointer_scan = None  # (asked: a TypeError)
            self.assertTrue(warm.warm_load())
            warm.log = es.FactLog()
            self.assertEqual((warm.of(0x1000).to_json(), warm.log.keys()), cold)
            self.assertIn(("closed_world", "EDX"), cold[1])

    def test_all_it_is_made_from_turns_the_warm_state_off(self):
        """a keepregs row, a call site, the program's bytes, the entries, the database's revision, the checker, a rule
        off: another key, the state not taken. A file that cannot be read is no state"""
        import equiv_rules
        import os
        import rt_proven
        import tempfile
        from unittest import mock
        with tempfile.TemporaryDirectory() as tmp:
            self.warm_files(tmp)
            self.assertTrue(self.warm_setup(tmp).warm())
            self.assertTrue(self.warm_setup(tmp).warm_load())
            sig = Path(tmp) / "names_signatures.csv"
            was = sig.read_text()
            sig.write_text(was + "0x00001010,keepregs,ESI\n")
            self.assertFalse(self.warm_setup(tmp).warm_load(), "a keepregs row")
            sig.write_text(was)
            sites = Path(tmp) / "names_callsites.csv"
            sites.write_text("0x00001010,void __cdecl G(void)\n")
            self.assertFalse(self.warm_setup(tmp).warm_load(), "a call site's prototype")
            sites.unlink()
            self.assertFalse(self.warm_setup(tmp, rev=2).warm_load(), "a write to the database")
            self.assertFalse(self.warm_setup(tmp, code=bytes([0xC3]) + bytes(15) + bytes([0xFF, 0xD1, 0x90])).warm_load(),
                             "the program's bytes")
            self.assertFalse(self.warm_setup(tmp, entries=(0x1000,)).warm_load(), "the entries")
            with mock.patch.object(rt_proven, "tool_sha256", lambda: "another"):
                self.assertFalse(self.warm_setup(tmp).warm_load(), "the checker")
            with equiv_rules.disabled("indirect_edx"):
                self.assertFalse(self.warm_setup(tmp).warm_load(), "a rule off")
            with mock.patch.dict(os.environ, {"RT_CONTRACT_CACHE": "0"}):
                self.assertFalse(self.warm_setup(tmp).warm_load(), "turned off")
            self.assertTrue(self.warm_setup(tmp).warm_load(), "all as it was")
            c = self.warm_setup(tmp)
            c._warm_path(c.warm_key()).write_bytes(b"not a pickle")
            self.assertFalse(c.warm_load())
            self.assertEqual(c.of(0x1000).read["EAX"], {0, 1, 2, 3})  # (worked out as ever)

    def test_a_scan_that_failed_or_moved_keeps_nothing(self):
        """a failed bridge's answer lives one process; a state the database moved under is not kept; a scan that raised
        leaves no guess behind"""
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            self.warm_files(tmp)
            self.assertFalse(self.warm_setup(tmp).warm(lambda: False))
            self.assertFalse(self.warm_setup(tmp).warm_load(), "the database moved")
            c = self.warm_setup(tmp)
            real = c.pointer_scan
            c.pointer_scan = lambda reg: (c.__setattr__("_memo", c._memo | {("inputs", 0x1000): None}), real(reg))[1]
            self.assertFalse(c.warm())
            self.assertFalse(self.warm_setup(tmp).warm_load(), "an answer that failed")
        c = self.pointer(self.RET, b"")

        def fails(reg):
            raise OSError("the bridge")
        c.pointer_scan = fails
        with self.assertRaises(OSError):
            c.pointer_reads("EDX")
        self.assertNotIn("EDX", c._ptr)

    def test_an_answer_from_the_memo_notes_what_its_working_out_read(self):
        """the facts of a memo's answer at every answer, not only the first: a walk behind iat_flow, stack_args_read,
        footprint; a walk inside a scan, with the rules the scan's fact stands for"""
        c = self.pointer(self.RET, b"")
        c.log = es.FactLog()
        n = []

        def work():
            c.log.note("unit", 0x1234)
            n.append(1)
            return 7

        def twice(f):
            c.log.reset()
            first = f(), c.log.keys()
            c.log.reset()
            self.assertEqual((f(), c.log.keys()), first)
            self.assertIn(("unit", 0x1234), first[1])
        twice(lambda: c._kept(("x", 1), work))
        self.assertEqual(len(n), 1)
        c._footprint = lambda g, loc, depth: work()
        twice(lambda: c.footprint(0x1000, "ECX"))
        c.log.reset()
        c._ptr_rules["EDX"] = frozenset({("rule", "call_flags", 1)})
        c._memo[0x5000], c._memo[("rfacts", 0x5000)] = "kept", {("closed_world", "EDX")}
        self.assertEqual(c.readers(0x5000), "kept")
        self.assertEqual(set(c.log.keys()), {("closed_world", "EDX"), ("rule", "call_flags", 1)})
        c.log.reset()
        self.assertIsNone(c.stack_args_read(0x1000))
        first = c.log.keys()
        c.log.reset()
        self.assertIsNone(c.stack_args_read(0x1000))
        self.assertEqual(c.log.keys(), first)
        self.assertIn(("function", 0x1000), first)

    def test_the_bytes_a_function_reaches_through_a_pointer(self):
        import equiv_contract
        g = bytes([0x89, 0x41, 0x0C,                               # MOV [ECX+0xc],EAX
                   0x89, 0xC8, 0x83, 0xC0, 0x04,                   # MOV EAX,ECX; ADD EAX,4
                   0xC7, 0x40, 0x10, 0, 0, 0, 0,                   # MOV DWORD [EAX+0x10],0: p+0x14..0x17
                   0xC3])
        c = equiv_contract.Contracts(self.Img(g), self.Protos(), {0x1000}, self.Bridge({}))
        self.assertEqual(c.footprint(0x1000, "ECX"), 0x18)
        stored = bytes([0x89, 0x0D, 0, 0x50, 0, 0, 0xC3])  # MOV [0x5000],ECX: the pointer kept - not known
        c = equiv_contract.Contracts(self.Img(stored), self.Protos(), {0x1000}, self.Bridge({}))
        self.assertIsNone(c.footprint(0x1000, "ECX"))


class FloatRecursion(unittest.TestCase):
    """equiv_float: a call still being worked out is not a clean result, in any order of the functions"""

    def test_unfinished_recursion_is_unknown(self):
        import equiv_float
        for first, second in ((1, 2), (2, 1)):
            w = equiv_float.Walk.__new__(equiv_float.Walk)
            w.memo = {}
            other = {1: 2, 2: 1}

            def analyse(addr, args, sources, depth):
                return w.analyse(other[addr], args, sources, depth + 1)
            w._analyse = analyse
            for a in (first, second):
                sinks, tainted, note = w.analyse(a)
                self.assertTrue(tainted)
                self.assertTrue([s for s in sinks if s[0] == "unknown"], (a, sinks))
                self.assertEqual(note, "recursion")


class PartialGarbage(unittest.TestCase):
    """B5 drops a value only when all of it is unwritten stack: the original ANDs an unset local
    with 0x00ffffff and ORs 0x01000000 - its high byte is always 1; a replacement leaving 2 there differs, returned
    or stored through a pointer"""
    SOURCE = bytes.fromhex("83ec04" "8b0424" "25ffffff00" "0d00000001" "83c404" "c3")

    def check(self, source, proto, bad):
        import struct
        import tempfile
        from pe_fixture import pe32
        out = Path(tempfile.mkdtemp())
        binary = out / "original.exe"
        binary.write_bytes(pe32({".text": (source, 0x60000020)}, entry=".text"))
        (out / "names_signatures.csv").write_text(f'address,function,prototype\n0x00401000,F,"{proto}"\n')
        (out / "names.csv").write_text("address,kind,name\n0x00401000,func,F\n")
        prog = es.Program(binary, out)
        code = {0x401000: b"\xe9" + struct.pack("<i", 0x800000 - 0x401005), 0x800000: bad}
        return es.check_linked(prog, code, (0x800000, 0x800000 + len(bad)), 0x401000)["verdict"]

    def test_a_defined_byte_beside_garbage_is_compared(self):
        self.assertEqual(self.check(self.SOURCE, "unsigned int __cdecl F(void)", bytes.fromhex("b800000002c3")),
                         "not proven")
        src_mem = bytes.fromhex("8b4c2404") + self.SOURCE[:-4] + bytes.fromhex("8901") + self.SOURCE[-4:]
        self.assertEqual(self.check(src_mem, "void __cdecl F(unsigned int *dst)",
                                    bytes.fromhex("8b4c2404c70100000002c3")), "not proven")


class X87Arguments(unittest.TestCase):
    """float10 G@<ST0>(x@<ST1>, y@<ST0>), the CRT's _CIpow: both arguments off the x87 stack, the result on it"""
    G = 0x401060

    def check(self, a, b):
        import struct
        import tempfile
        from pe_fixture import pe32
        es.reset()
        out = Path(tempfile.mkdtemp())
        call = lambda at: b"\xe8" + struct.pack("<i", self.G - (at + 5))
        a, b = a.replace(b"CALL!", call(0x401000 + a.index(b"CALL!"))), b.replace(b"CALL!", call(0x800000 + b.index(b"CALL!")))
        binary = out / "original.exe"
        binary.write_bytes(pe32({".text": (a.ljust(0x60, b"\xcc") + b"\xc3", 0x60000020)}, entry=".text"))
        (out / "names_signatures.csv").write_text(
            'address,function,prototype\n0x00401000,F,"float10 __cdecl F(float a, float b, float c)"\n'
            '0x00401060,G,"float10 __usercall G@<ST0>(float10 x@<ST1>, float10 y@<ST0>)"\n')
        (out / "names.csv").write_text("address,kind,name\n0x00401000,func,F\n0x00401060,func,G\n")
        code = {0x401000: b"\xe9" + struct.pack("<i", 0x800000 - 0x401005), 0x800000: b}
        return es.check_linked(es.Program(binary, out), code, (0x800000, 0x800000 + len(b)), 0x401000)

    PUSH3 = bytes.fromhex("d9442404" "d9442408" "d944240c")  # fld a; fld b; fld c
    DROP = bytes.fromhex("ddd8")  # fstp st0

    def test_the_call_pops_them(self):
        """after the call and dropping its result, ST0 is a: the two arguments are gone"""
        a = self.PUSH3 + b"CALL!" + self.DROP + b"\xc3"
        same = self.PUSH3 + b"CALL!" + self.DROP + self.DROP + bytes.fromhex("d9442404") + b"\xc3"  # fld a again
        r = self.check(a, same)
        self.assertEqual(r["verdict"], "proven", r.get("why"))
        other = self.PUSH3 + b"CALL!" + self.DROP + self.DROP + bytes.fromhex("d9442408") + b"\xc3"  # fld b
        self.assertEqual(self.check(a, other)["verdict"], "not proven")

    def test_a_gap_is_out_of_scope(self):
        es.Proto("float10 __usercall G@<ST0>(float10 x@<ST1>, float10 y@<ST0>)")
        with self.assertRaises(es.OutOfScope):
            es.Proto("float10 __usercall G@<ST0>(float10 x@<ST2>, float10 y@<ST0>)")


class MergedObjects(unittest.TestCase):
    """F(c): one local, given to G1 (it reaches 8 bytes) or G2 (16) by c - two objects overlapping where the paths meet"""

    def code(self, at, tail):
        import struct
        head = bytes.fromhex("83ec40" "8b4c2444" "8d0424" "50" "85c9" "7407")  # sub esp; c; lea eax,[esp]; push eax; jz
        c1 = at + len(head)
        code = head + b"\xe8" + struct.pack("<i", 0x401060 - (c1 + 5)) + b"\xeb\x05" + \
            b"\xe8" + struct.pack("<i", 0x401070 - (c1 + 12)) + bytes.fromhex("83c404") + tail + bytes.fromhex("83c440c3")
        return code

    def check(self, tail_a, tail_b, disabled=()):
        import struct
        import tempfile
        import equiv_rules
        from pe_fixture import pe32
        es.reset()
        out = Path(tempfile.mkdtemp())
        a, b = self.code(0x401000, tail_a), self.code(0x800000, tail_b)
        text = a.ljust(0x60, b"\xcc") + b"\xc3".ljust(0x10, b"\xcc") + b"\xc3"
        binary = out / "original.exe"
        binary.write_bytes(pe32({".text": (text, 0x60000020)}, entry=".text"))
        (out / "names_signatures.csv").write_text(
            'address,function,prototype\n0x00401000,F,"int __cdecl F(int c)"\n'
            '0x00401060,G1,"void __cdecl G1(int *p)"\n0x00401070,G2,"void __cdecl G2(int *p)"\n')
        (out / "names.csv").write_text("address,kind,name\n0x00401000,func,F\n0x00401060,func,G1\n0x00401070,func,G2\n")
        (out / "equiv_buffers.csv").write_text('address,pointer,bytes,why\n0x00401060,p,8,"x"\n0x00401070,p,16,"y"\n')
        code = {0x401000: b"\xe9" + struct.pack("<i", 0x800000 - 0x401005), 0x800000: b}
        with equiv_rules.disabled(*disabled):
            return es.check_linked(es.Program(binary, out), code, (0x800000, 0x800000 + len(b)), 0x401000)

    ZERO = bytes.fromhex("33c0")  # xor eax,eax: the slot not read
    READ = bytes.fromhex("8b0424")  # mov eax,[esp]: the slot read

    def test_not_read_after_the_merge(self):
        r = self.check(self.ZERO, self.ZERO)
        self.assertEqual(r["verdict"], "proven", r.get("why"))
        self.assertIn(["rule", "merged_objects", 1], r["facts"])
        r = self.check(self.ZERO, self.ZERO, disabled=("merged_objects",))
        self.assertEqual(r["verdict"], "out of scope", r.get("why"))

    def test_read_after_the_merge_is_not_proven(self):
        """the same code on both sides: what the slot holds there is not known - neither "equal" nor proven"""
        self.assertEqual(self.check(self.READ, self.READ)["verdict"], "not proven")
        self.assertEqual(self.check(self.READ, self.ZERO)["verdict"], "not proven")


class GarbageOneValue(unittest.TestCase):
    def test_one_byte_has_one_value_across_ways(self):
        """an arrival at a cut gives a byte of A's unset frame 0, the exit after it 1: one run, one byte - no proof"""
        es.reset()
        s = es.Solver()
        g = es.sym(8, "undef.A.1")
        c1, c2 = es.sym(1, "c1"), es.sym(1, "c2")
        self.assertTrue(es.garbage_free(s, c1, g, es.const(8, 0)))
        self.assertFalse(es.garbage_free(s, c2, g, es.const(8, 1)))
        self.assertTrue(es.garbage_free(s, c2, g, es.const(8, 0)))


class EufTier(unittest.TestCase):
    """memory uninterpreted: the same function of the same arguments is equal; what needs an array's axioms, or differs, is
    no proof"""

    def setUp(self):
        es.reset()
        self.s = es.Solver()
        self.m, self.x, self.y = es.msym("M0"), es.sym(32, "x"), es.sym(32, "y")
        self.c = es.sym(1, "c")

    def test_a_load_of_one_memory_join(self):
        m1, m2 = es.mstore(self.m, self.x, es.const(32, 1)), es.msym("M2")
        a = es.ite(self.c, es.load(m1, self.y, 4), es.load(m2, self.y, 4))
        b = es.load(es.ite(self.c, m1, m2), self.y, 4)
        self.assertTrue(self.s.euf_unsat(es.const(1, 1), a, b))

    def test_a_difference_is_no_proof(self):
        for a, b in ((es.load(self.m, self.x, 4), es.load(self.m, self.y, 4)),
                     (es.load(self.m, self.x, 4), es.load(es.mstore(self.m, self.y, es.const(32, 1)), self.x, 4)),
                     (es.add(self.x, es.const(32, 1)), es.add(self.x, es.const(32, 2)))):
            self.assertFalse(self.s.euf_unsat(es.const(1, 1), a, b))

    def test_what_only_arrays_know_is_no_proof(self):
        """a load over a store of the same address: true with arrays, not known here - no answer, no harm"""
        a = es.mk("load", 32, (es.mk("mstore", es.MEM, (self.m, self.x, es.const(32, 1))), self.x))
        self.assertFalse(self.s.euf_unsat(es.const(1, 1), a, es.const(32, 1)))

    def test_an_unsat_condition(self):
        self.assertTrue(self.s.euf_unsat(es.band(self.c, es.bnot(self.c))))
        self.assertFalse(self.s.euf_unsat(self.c))


class ByParts(unittest.TestCase):
    """F(c): switch (c) over a table of 2 entries, default 0: A's table in read-only data, B's in its own code"""
    TBL = 0x402000

    def a(self):
        import struct
        return bytes.fromhex("8b442404" "83f801" "7713") + b"\xff\x24\x85" + struct.pack("<I", self.TBL) + \
            bytes.fromhex("b80a000000c3" "b814000000c3" "33c0c3")

    def b(self, swap=False, bad_default=False):
        import struct
        base = 0x800000
        head = bytes.fromhex("8b442404" "83f801" "7713")
        body = bytes.fromhex("b80a000000c3" "b814000000c3") + (bytes.fromhex("b801000000c3") if bad_default else bytes.fromhex("33c0c3"))
        n = len(head) + 7
        at = base + n + len(body)
        t0, t1 = base + n, base + n + 6
        if swap:
            t0, t1 = t1, t0
        return head + b"\xff\x24\x85" + struct.pack("<I", at) + body + struct.pack("<2I", t0, t1)

    def setUp(self):
        import struct
        import tempfile
        from pe_fixture import pe32
        es.reset()
        out = Path(tempfile.mkdtemp())
        a = self.a()
        t = struct.pack("<2I", 0x401000 + 16, 0x401000 + 22)
        (out / "o.exe").write_bytes(pe32({".text": (a, 0x60000020), ".rdata": (t, 0x40000040)}, entry=".text"))
        (out / "names_signatures.csv").write_text('address,function,prototype\n0x00401000,F,"int __cdecl F(int c)"\n')
        (out / "names.csv").write_text("address,kind,name\n0x00401000,func,F\n")
        self.prog = es.Program(out / "o.exe", out)

    def run_parts(self, b, skip=()):
        import struct
        code = {0x401000: b"\xe9" + struct.pack("<i", 0x800000 - 0x401005), 0x800000: b}
        rows = {}
        for k in [0, 1, "rest"]:
            if k not in skip:
                rows[k] = es.check_part(self.prog, code, (0x800000, 0x800000 + len(b)), 0x401000, "arg.4", k, 2)
        return es.parts_record(self.prog, rows, "arg.4", 2), rows

    def test_every_part_proven(self):
        r, rows = self.run_parts(self.b())
        self.assertEqual(r["verdict"], "proven-parts", r.get("why"))
        self.assertEqual((r["parts"]["proven"], r["parts"]["count"]), (3, 3))
        self.assertIn(["rule", "table_word", 1], r["facts"])

    def test_a_part_left_out_refuses(self):
        for k in (0, "rest"):
            r, _ = self.run_parts(self.b(), skip=(k,))
            self.assertEqual(r["verdict"], "not proven", k)
            self.assertIn("2 of 3 parts", r["why"])
            self.assertEqual(list(r["parts"]["failed"]), [str(k)])

    def test_a_wrong_table_entry_refuses(self):
        r, _ = self.run_parts(self.b(swap=True))
        self.assertEqual(r["verdict"], "not proven", r.get("why"))
        self.assertEqual(r["parts"]["proven"], 1)  # the default alone

    def test_a_wrong_default_refuses(self):
        r, _ = self.run_parts(self.b(bad_default=True))
        self.assertEqual(r["verdict"], "not proven")
        self.assertEqual(list(r["parts"]["failed"]), ["rest"])

    def test_a_counterexample_or_an_error_in_a_part_refuses(self):
        rows = {0: {"verdict": "proven"}, 1: {"verdict": "proven-float"}, "rest": {"verdict": "error", "why": "x"}}
        self.assertEqual(es.parts_record(self.prog, rows, "arg.4", 2)["verdict"], "error")

    def test_the_rest_is_every_word_from_the_count_up(self):
        s = es.Solver()
        v = es.part_value("arg.4", "rest", 378)
        self.assertIs(s.sat(es.ult(v, es.const(32, 378)), decisive=True), False)
        self.assertIs(s.sat(es.eq(v, es.const(32, 378))), True)
        self.assertIs(s.sat(es.eq(v, es.const(32, 0xffffffff))), True)
        self.assertEqual(es.part_value("arg.4", 7, 378).val, 7)

    def test_the_rest_walks_only_its_way(self):
        """a branch on the word that the part's values cannot take is dropped - only when Z3 shows it empty; a condition with
        a free other input stays both ways"""
        ex = es.Exec.__new__(es.Exec)
        ex.solver, ex.reach = es.Solver(), None
        es.PART[0] = ("arg.4", "rest", 2)
        try:
            v = es.sym(32, "arg.4")
            self.assertIs(ex.part_rest_dead(es.ult(v, es.const(32, 2))), True)
            self.assertIs(ex.part_rest_dead(es.ule(es.const(32, 2), v)), False)
            self.assertIsNone(ex.part_rest_dead(es.ult(v, es.const(32, 5))))
            self.assertIsNone(ex.part_rest_dead(es.sym(1, "other")))
        finally:
            es.PART[0] = None

    def test_the_gate_takes_it_held_like_any_proof(self):
        import rt_proven
        self.assertIn("proven-parts", rt_proven.PROVEN_KINDS)
        self.assertIn("proven-parts", rt_proven.PROVEN_VERDICTS)


class TailPointer(unittest.TestCase):
    """int __stdcall F(obj, a): a stub forwarding to a method - mov eax,[esp+4]; mov eax,[eax+4]; mov ecx,[eax];
    mov [esp+4],eax; mov eax,[ecx+0x10]; jmp eax"""
    STUB = bytes.fromhex("8b442404" "8b4004" "8b08" "89442404" "8b4110" "ffe0")
    OTHER = bytes.fromhex("8b442404" "8b4004" "8b08" "89442404" "8b4114" "ffe0")  # another method
    THIS = bytes.fromhex("8b442404" "8b4008" "8b08" "89442404" "8b4110" "ffe0")  # another object
    ECX = bytes.fromhex("8b442404" "8b4004" "8b08" "89442404" "8b4110" "33c9" "ffe0")  # ECX another for the target
    LEFT = bytes.fromhex("51" "8b442408" "8b4004" "8b08" "89442408" "8b4110" "ffe0")  # a word left on the stack

    def check(self, b, disabled=(), original=None):
        import struct
        import tempfile
        import equiv_rules
        from pe_fixture import pe32
        es.reset()
        out = Path(tempfile.mkdtemp())
        binary = out / "original.exe"
        binary.write_bytes(pe32({".text": (original or self.STUB, 0x60000020)}, entry=".text"))
        (out / "names_signatures.csv").write_text('address,function,prototype\n0x00401000,F,"int __stdcall F(void *obj, int a)"\n')
        (out / "names.csv").write_text("address,kind,name\n0x00401000,func,F\n")
        code = {0x401000: b"\xe9" + struct.pack("<i", 0x800000 - 0x401005), 0x800000: b}
        with equiv_rules.disabled(*disabled):
            return es.check_linked(es.Program(binary, out), code, (0x800000, 0x800000 + len(b)), 0x401000)

    def test_the_same_stub(self):
        r = self.check(self.STUB)
        self.assertEqual(r["verdict"], "proven", r.get("why"))
        self.assertIn(["rule", "tail_pointer", 1], r["facts"])
        self.assertEqual(self.check(self.STUB, disabled=("tail_pointer",))["verdict"], "out of scope")

    def test_another_method_object_or_stack_is_a_difference(self):
        for b in (self.OTHER, self.THIS, self.LEFT):
            with self.subTest(b.hex()):
                self.assertNotEqual(self.check(b)["verdict"], "proven")

    def test_a_com_method_takes_no_ecx(self):
        r = self.check(self.ECX)  # (the object in the first stack argument, the target from its vtable: tail_com)
        self.assertEqual(r["verdict"], "proven", r.get("why"))
        self.assertIn(["rule", "tail_com", 1], r["facts"])
        self.assertNotEqual(self.check(self.ECX, disabled=("tail_com",))["verdict"], "proven")

    def test_another_shape_keeps_ecx_compared(self):
        # the target from the second argument: no COM method by its form - what the stub leaves in ECX is compared
        stub = bytes.fromhex("8b442408" "8b4010" "ffe0")
        other = bytes.fromhex("8b442408" "8b4010" "33c9" "ffe0")
        self.assertEqual(self.check(stub, original=stub)["verdict"], "proven")
        self.assertNotEqual(self.check(other, original=stub)["verdict"], "proven")


class FrameGarbage(unittest.TestCase):
    """void F(int *p, int n): the original stores a word of its frame nothing wrote (frame_garbage): free for B as a
    value; where it steers, where a part of it is defined, as a call's argument, one byte with two values: compared"""
    H = "8b4c2404"  # B: mov ecx,[esp+4]
    STORE = "83ec04" "8b0424" "8b4c2408" "8901" "83c404" "c3"  # [p] = garbage
    GARB = "83ec08" "8b0424" "8b4c240c" "8901" "83c408" "c3"  # B: its own garbage
    ZERO = H + "c70100000000" "c3"  # [p] = 0
    STORE_1 = "83ec04" "8b0424" "8b4c2408" "8901" "c7410401000000" "83c404" "c3"  # [p] = garbage, [p+4] = 1
    STEER = "83ec04" "833c2400" "8b4c2408" "7508" "c70101000000" "eb06" "c70102000000" "83c404" "c3"
    OR1 = "83ec04" "8b0424" "83c801" "8b4c2408" "8901" "83c404" "c3"  # [p] = garbage | 1
    ADDR = "83ec04" "8b0424" "c70001000000" "83c404" "c3"  # [garbage] = 1
    # a loop: byte 0 of the word set before it, byte 1 of it in it; the word stored after it (bytes 2, 3 garbage)
    LOOP_A = "83ec04" "8b542408" "8b4c240c" "c6042400" "884c2401" "49" "75f9" "8b0424" "8902" "83c404" "c3"
    LOOP_B = "83ec08" "8b54240c" "8b4c2410" "c644240400" "884c2405" "49" "75f9" "8b442404" "8902" "83c408" "c3"
    LOOP_OTHER = "83ec08" "8b54240c" "8b4c2410" "c644240401" "884c2405" "49" "75f9" "8b442404" "8902" "83c408" "c3"
    LOOP_LANE = "83ec08" "8b54240c" "8b4c2410" "c644240400" "884c2406" "49" "75f9" "8b442404" "8902" "83c408" "c3"

    def check(self, a, b, disabled=(), call=False):
        import struct
        import tempfile
        import equiv_rules
        from pe_fixture import pe32
        es.reset()
        a, b = bytes.fromhex(a), bytes.fromhex(b)
        out = Path(tempfile.mkdtemp())
        binary = out / "original.exe"
        if call:  # (a function G at 0x401040 for the two sides' call)
            a = a.replace(b"GGGG", struct.pack("<i", 0x401040 - (0x401000 + a.index(b"GGGG") + 4)))
            b = b.replace(b"GGGG", struct.pack("<i", 0x401040 - (0x800000 + b.index(b"GGGG") + 4)))
        binary.write_bytes(pe32({".text": (a.ljust(0x40, b"\xcc") + b"\xc3", 0x60000020)}, entry=".text"))
        (out / "names_signatures.csv").write_text('address,function,prototype\n0x00401000,F,"void __cdecl F(int *p, int n)"\n'
                                                  '0x00401040,G,"void __cdecl G(int a)"\n')
        (out / "names.csv").write_text("address,kind,name\n0x00401000,func,F\n0x00401040,func,G\n")
        code = {0x401000: b"\xe9" + struct.pack("<i", 0x800000 - 0x401005), 0x800000: b}
        with equiv_rules.disabled(*disabled):
            return es.check_linked(es.Program(binary, out), code, (0x800000, 0x800000 + len(b)), 0x401000)

    def test_a_store_of_garbage_is_free(self):
        for b in (self.ZERO,):
            with self.subTest(b):
                r = self.check(self.STORE_1, self.H + "c70100000000c7410401000000c3")
                self.assertEqual(r["verdict"], "proven", r.get("why"))
        self.assertEqual(self.check(self.STORE, self.ZERO)["verdict"], "proven")  # (B5's drop_garbage does it too)
        self.assertEqual(self.check(self.STORE, self.GARB)["verdict"], "proven")

    def test_what_is_not_garbage_stays_compared(self):
        other = self.H + "c70100000000c7410402000000c3"  # [p+4] = 2
        self.assertEqual(self.check(self.STORE_1, other)["verdict"], "not proven")

    def test_a_byte_that_steers_is_not_free(self):
        self.assertNotEqual(self.check(self.STEER, self.H + "c70101000000c3")["verdict"], "proven")

    def test_a_defined_bit_is_compared(self):
        self.assertNotEqual(self.check(self.OR1, self.ZERO)["verdict"], "proven")

    def test_one_byte_has_one_value(self):
        # (a branch and a store after the two: not B5's drop_garbage, which takes only the last stores, each by itself)
        tail = "7407" "c7410801000000"
        a = "83ec04" "8b0424" "8b4c2408" "8901" "894104" "837c240c00" + tail + "83c404" "c3"
        same = self.H + "c70100000000" "c7410400000000" "837c240800" + tail + "c3"
        other = self.H + "c70100000000" "c7410401000000" "837c240800" + tail + "c3"
        r = self.check(a, same)
        self.assertEqual(r["verdict"], "proven", r.get("why"))
        self.assertIn(["rule", "frame_garbage", 1], r["facts"])
        self.assertNotEqual(self.check(a, same, disabled=("frame_garbage",))["verdict"], "proven")
        self.assertNotEqual(self.check(a, other)["verdict"], "proven")

    def test_an_address_is_not_free(self):
        self.assertNotEqual(self.check(self.ADDR, "8b442404c70001000000c3")["verdict"], "proven")

    def test_a_calls_argument_is_not_free(self):
        a = bytes.fromhex("83ec04" "8b0424" "50" "e8").hex() + b"GGGG".hex() + "83c408" "c3"
        b = "6a00" "e8" + b"GGGG".hex() + "83c404" "c3"
        self.assertNotEqual(self.check(a, b, call=True)["verdict"], "proven")

    def test_at_a_cut_pair(self):
        r = self.check(self.LOOP_A, self.LOOP_B)
        self.assertEqual(r["verdict"], "proven", r.get("why"))
        self.assertIn(["rule", "frame_garbage", 1], r["facts"])
        self.assertNotEqual(self.check(self.LOOP_A, self.LOOP_B, disabled=("frame_garbage",))["verdict"], "proven")

    def test_a_byte_that_steers_after_a_cut_pair_is_not_free(self):
        # A branches after the loop on a byte of a word nothing wrote; B holds 0 in it: its class symbol must not hide it
        a = "83ec04" "8b542408" "8b4c240c" "c6042400" "884c2401" "49" "75f9" "807c240200" "7506" "c70201000000" "83c404" "c3"
        b = "83ec08" "8b54240c" "8b4c2410" "c644240400" "c644240600" "884c2405" "49" "75f9" "807c240600" "7506" "c70201000000" \
            "83c408" "c3"
        self.assertNotEqual(self.check(a, b)["verdict"], "proven")

    def test_at_a_cut_pair_a_defined_byte_stays_compared(self):
        self.assertNotEqual(self.check(self.LOOP_A, self.LOOP_OTHER)["verdict"], "proven")  # byte 0: 0, 1
        self.assertNotEqual(self.check(self.LOOP_A, self.LOOP_LANE)["verdict"], "proven")  # the counter in byte 1, 2


class Congruence(unittest.TestCase):
    """Solver.equal where Z3 gives up on the whole query (made so here): by the arguments of terms of one head, each a
    short query; a real difference in any argument is no answer"""

    def equal(self, c, a, b, disabled=()):
        import equiv_rules
        solver = es.Solver()
        real = solver.check

        def check(*facts, decisive=False, ms=None):  # (the whole query: unknown; a pair's, with its ms: Z3)
            return real(*facts, decisive=decisive, ms=ms) if ms is not None else ("unknown", None)
        solver.check = check
        with equiv_rules.disabled(*disabled):
            return solver.equal(c, a, b)

    def setUp(self):
        es.reset()
        self.x, self.y, self.k = es.sym(32, "x"), es.sym(32, "y"), es.sym(1, "k")
        self.m = es.msym("M")
        self.one = es.const(1, 1)

    def call(self, arg, m=None):
        return es.mk("mcall", es.MEM, (m if m is not None else self.m, arg), "f")

    def test_equal_arguments_of_other_structure(self):
        a, b = self.call(self.x), self.call(es.mk("ite", 32, (self.k, self.x, self.x)))  # (one value, two structures)
        self.assertIsNot(a, b)
        self.assertIs(self.equal(self.one, a, b), True)
        self.assertIsNone(self.equal(self.one, a, b, disabled=("congruence", "euf_tier")))

    def test_under_the_condition(self):
        a, b = self.call(self.x), self.call(self.y)
        self.assertIs(self.equal(es.eq(self.x, self.y), a, b), True)
        self.assertIsNone(self.equal(self.one, a, b, disabled=("congruence", "euf_tier")))

    def test_another_argument_is_no_answer(self):
        self.assertIsNone(self.equal(self.one, self.call(self.x), self.call(self.y)))

    def test_another_function_is_no_answer(self):
        a = self.call(self.x)
        b = es.mk("mcall", es.MEM, (self.m, self.x), "g")
        self.assertIsNone(self.equal(self.one, a, b))

    def test_each_way_of_a_join_under_its_condition(self):
        s = es.mstore(self.m, self.x, es.const(32, 1))
        t = es.mstore(self.m, self.x, es.const(32, 2))
        a, b = es.ite(self.k, s, self.m), es.ite(self.k, t, self.m)
        self.assertIsNone(self.equal(self.one, a, b))  # (the way k: 1 and 2)
        self.assertIs(self.equal(es.bnot(self.k), a, b), True)  # (not k: both M)


class TrapAny(unittest.TestCase):
    """int F(p, d): A divides by d, then reads [p] whatever p; B returns 0 for a d of 0 (no fault there) and reads [q]"""

    def trap(self, **kw):
        s = es.State("A")
        for k, v in kw.items():
            es.set_reg(s, k, v)
        return s

    def test_b_may_fault_where_a_surely_does(self):
        solver = es.Solver()
        d, n, c = es.sym(1, "d"), es.sym(1, "n"), es.const(1, 1)
        a = self.trap(TRAP_DIV=es.zext(d, 8))
        b = es.State("B")
        es.set_reg(b, "TRAP_NULL", es.zext(d, 8))
        es.check_traps(solver, c, a, b, "x")  # where A divides by zero B reads NULL: both die

    def test_b_faulting_elsewhere_is_a_difference(self):
        import equiv_rules
        solver = es.Solver()
        d, n, c = es.sym(1, "d"), es.sym(1, "n"), es.const(1, 1)
        a = self.trap(TRAP_DIV=es.zext(d, 8))
        b = es.State("B")
        es.set_reg(b, "TRAP_NULL", es.zext(n, 8))
        with self.assertRaises(es.NotProven):
            es.check_traps(solver, c, a, b, "x")
        b2 = es.State("B")
        es.set_reg(b2, "TRAP_NULL", es.zext(d, 8))
        with equiv_rules.disabled("trap_any"):
            with self.assertRaises(es.NotProven):
                es.check_traps(solver, c, a, b2, "x")


class IcallShape(unittest.TestCase):
    """A and B call through the slot [0x402000] on memory that is another term: B stores before the call what A stores
    after (one difference), or the two stores in the other order (no difference to the callee's... memory given)"""
    CALL = bytes.fromhex("ff1500204000")  # CALL dword ptr [0x402000]: through the register in B
    BCALL = bytes.fromhex("a100204000" "ffd0")  # MOV EAX,[0x402000]; CALL EAX

    def check(self, a, b, disabled=()):
        import struct
        import tempfile
        import equiv_rules
        from pe_fixture import pe32
        es.reset()
        out = Path(tempfile.mkdtemp())
        binary = out / "original.exe"
        binary.write_bytes(pe32({".text": (a, 0x60000020), ".data": (b"\0" * 16, 0xC0000040)}, entry=".text"))
        (out / "names_signatures.csv").write_text('address,function,prototype\n0x00401000,F,"int __cdecl F(int *p)"\n')
        (out / "names.csv").write_text("address,kind,name\n0x00401000,func,F\n")
        site = 0x401000 + a.index(self.CALL)
        (out / "names_callsites.csv").write_text(f"address,prototype\n0x{site:08x},int __stdcall callsite(void)\n")
        code = {0x401000: b"\xe9" + struct.pack("<i", 0x800000 - 0x401005), 0x800000: b}
        with equiv_rules.disabled(*disabled):
            return es.check_linked(es.Program(binary, out), code, (0x800000, 0x800000 + len(b)), 0x401000)

    # mov ecx,[esp+4]; mov dword [ecx],1 ...
    STORE = bytes.fromhex("8b4c2404" "c70101000000")
    OTHER = bytes.fromhex("8b4c2404" "c70102000000")

    def test_another_store_before_the_call_is_a_difference(self):
        """the prototype comes by the shape; the memory the call is given differs: not proven, and for that reason"""
        a = self.STORE + self.CALL + b"\xc3"
        b = self.OTHER + self.BCALL + b"\xc3"
        r = self.check(a, b)
        self.assertEqual(r["verdict"], "not proven", r.get("why"))
        self.assertNotIn("no call of the original has", r.get("why") or "")
        self.assertNotIn("no prototype for its target", r.get("why") or "")

    def test_the_same_call_is_proven(self):
        r = self.check(self.STORE + self.CALL + b"\xc3", self.STORE + self.BCALL + b"\xc3")
        self.assertEqual(r["verdict"], "proven", r.get("why"))

    def test_another_slot_is_no_such_call(self):
        b = self.STORE + bytes.fromhex("a104204000" "ffd0") + b"\xc3"  # [0x402004]
        self.assertNotEqual(self.check(self.STORE + self.CALL + b"\xc3", b)["verdict"], "proven")

    def test_the_rule(self):
        import equiv_rules
        self.assertEqual(equiv_rules.icall_shape({"a", "b"}, [({"c"}, 1), ({"b"}, 2)]), 2)
        self.assertIsNone(equiv_rules.icall_shape({"a"}, [({"c"}, 1)]))
        t, c = es.sym(32, "t"), es.sym(1, "c")
        self.assertEqual(es.target_shapes(es.ite(c, t, es.sym(32, "u"))), {es.show(t, 6), es.show(es.sym(32, "u"), 6)})

    def test_errno_t_and_an_open_return_are_words(self):
        self.assertEqual(es.Proto("errno_t __cdecl F(int a)").ret, [("EAX", 4)])
        self.assertEqual(es.Proto("undefined __cdecl F(int a)").ret, [("EAX", 4)])


class IcallExtents(unittest.TestCase):
    """F(p): a local given to a method through the pointer p (CALL [EAX+8]), read back. A site prototype says the
    words; the extent comes from the frames' use alone"""
    A = bytes.fromhex("83ec14" "8b442418" "8b08" "8d542404" "52" "50" "ff5108" "8b442404" "83c414" "c3")
    B = bytes.fromhex("83ec14" "8b442418" "8b08" "8d542404" "52" "50" "ff5108" "8b442404" "83c414" "c3")
    OTHER = bytes.fromhex("83ec14" "8b442418" "8b08" "8d542404" "52" "50" "ff5108" "8b442408" "83c414" "c3")
    SMALL = bytes.fromhex("83ec08" "8b44240c" "8b08" "8d542404" "52" "50" "ff5108" "8b442404" "83c408" "c3")
    SITES = '0x0040100f,"int __stdcall callsite(void *self, int *out)"\n'

    def check(self, b, disabled=()):
        import struct
        import tempfile
        import equiv_rules
        from pe_fixture import pe32
        es.reset()
        out = Path(tempfile.mkdtemp())
        binary = out / "original.exe"
        binary.write_bytes(pe32({".text": (self.A, 0x60000020)}, entry=".text"))
        (out / "names_signatures.csv").write_text('address,function,prototype\n0x00401000,F,"int __cdecl F(void *p)"\n')
        (out / "names.csv").write_text("address,kind,name\n0x00401000,func,F\n")
        (out / "names_callsites.csv").write_text("address,prototype\n" + self.SITES)
        code = {0x401000: b"\xe9" + struct.pack("<i", 0x800000 - 0x401005), 0x800000: b}
        with equiv_rules.disabled(*disabled):
            return es.check_linked(es.Program(binary, out), code, (0x800000, 0x800000 + len(b)), 0x401000)

    def test_a_proof_under_them_stands(self):
        r = self.check(self.B)
        self.assertEqual(r["verdict"], "proven", r.get("why"))
        self.assertIn(["rule", "icall_extents", 2], r["facts"])
        r = self.check(self.B, disabled=("icall_extents",))
        self.assertEqual(r["verdict"], "not proven", r.get("why"))
        self.assertTrue(r.get("no_difference"))

    def test_a_real_difference_is_not_proven(self):
        self.assertEqual(self.check(self.OTHER)["verdict"], "not proven")

    def test_a_smaller_frame_on_b_is_not_proven(self):
        """the callee would write past B's local (0x18 less than A's room): held by the room in the frame"""
        self.assertEqual(self.check(self.SMALL)["verdict"], "not proven")

    def test_another_object_closer_on_b_is_not_proven(self):
        """x has 16 bytes of room in the original, 4 here before y, which also escapes: a method filling x as it does
        there would write over y here - the frame's end is far, the model keeps them apart"""
        y = lambda d: bytes.fromhex("83ec18" "8b44241c" "8b08" "8d542404" "52" "50" "ff5108" "8b44241c" "8b08" "8d5424") + \
            bytes([d]) + bytes.fromhex("52" "50" "ff5108" "33c0" "83c418" "c3")  # noqa: E731
        keep, self.A, sites = self.A, y(0x14), self.SITES
        self.SITES = sites + '0x0040101e,"int __stdcall callsite(void *self, int *out)"\n'
        try:
            self.assertEqual(self.check(y(0x14))["verdict"], "proven")
            r = self.check(y(0x08))
            self.assertEqual(r["verdict"], "not proven", r.get("why"))
        finally:
            self.A, self.SITES = keep, sites

    def test_a_field_set_before_the_call_is_no_end_of_the_object(self):
        """the struct at [ESP+4]: [ESP+8] set to 0 before the method fills the struct, read after it. B returns 0 instead of
        reading it: under the next touched byte taken for the object's end the field stayed 0, a proof of a wrong program
        (a field of a structure a COM method fills, a branch on it dead on both sides)"""
        head = "83ec14" "8b442418" "8b08" "c744240800000000" "8d542404" "52" "50" "ff5108"
        keep, sites = self.A, self.SITES
        self.A = bytes.fromhex(head + "8b442408" "83c414" "c3")
        self.SITES = '0x00401017,"int __stdcall callsite(void *self, int *out)"\n'
        try:
            r = self.check(bytes.fromhex(head + "33c0" "83c414" "c3"))
            self.assertEqual(r["verdict"], "not proven", r.get("why"))
            self.assertNotIn(["rule", "icall_extents", 2], r["facts"])
            r = self.check(self.A)  # the same program: compared with the extents assumed, no proof either
            self.assertEqual(r["verdict"], "not proven", r.get("why"))
            self.assertTrue(r.get("no_difference"))
        finally:
            self.A, self.SITES = keep, sites

    def test_only_an_indirect_calls_objects(self):
        import equiv_rules
        self.assertTrue(equiv_rules.icall_extents({"stk.icall.62326ec16f73.1.0": 32}))
        self.assertFalse(equiv_rules.icall_extents({"stk.icall.62326ec16f73.1.0": 32, "stk.00cfae22.1.0": 4}))
        self.assertFalse(equiv_rules.icall_extents({}))


class BoundedTable(unittest.TestCase):
    """F(x): x <= K ? table[x] : 0, the table in a section nothing writes, against the constant it holds"""
    A = bytes.fromhex("83f903" "7708" "0fb68100204000" "c3" "33c0" "c3")
    B = bytes.fromhex("83f903" "7706" "b801000000" "c3" "33c0" "c3")

    def check(self, a, b, table, disabled=()):
        import struct
        import tempfile
        import equiv_rules
        from pe_fixture import pe32
        es.reset()
        out = Path(tempfile.mkdtemp())
        binary = out / "original.exe"
        binary.write_bytes(pe32({".text": (a, 0x60000020), ".rdata": (table, 0x40000040)}, entry=".text"))
        (out / "names_signatures.csv").write_text('address,function,prototype\n0x00401000,F,"int __fastcall F(int x)"\n')
        (out / "names.csv").write_text("address,kind,name\n0x00401000,func,F\n")
        code = {0x401000: b"\xe9" + struct.pack("<i", 0x800000 - 0x401005), 0x800000: b}
        with equiv_rules.disabled(*disabled):
            return es.check_linked(es.Program(binary, out), code, (0x800000, 0x800000 + len(b)), 0x401000)

    def test_the_bytes_alone(self):
        a, b = self.A, self.B
        r = self.check(a, b, b"\1\1\1\1")
        self.assertEqual(r["verdict"], "proven", r.get("why"))
        self.assertIn(["rule", "bounded_table", 1], r["facts"])

    def test_another_byte_is_a_difference(self):
        a, b = self.A, self.B
        self.assertEqual(self.check(a, b, b"\1\1\2\1")["verdict"], "not proven")
        self.assertEqual(self.check(a, b, b"\1\1\1\2")["verdict"], "not proven")  # the last one too: it is the else

    def test_no_bound_no_elision(self):
        a = bytes.fromhex("0fb68100204000" "c3")
        b = bytes.fromhex("b801000000" "c3")
        r = self.check(a, b, b"\1" * 256)
        self.assertEqual(r["verdict"], "not proven", r.get("why"))  # (an index past the window reads memory)
        self.assertNotIn(["rule", "bounded_table", 1], r.get("facts", []))


class FarTableIndex(unittest.TestCase):
    """a switch on x - 0x4b1: the constant folded into the table's base (0x12c4 from it), no table was found, the word
    was a load - "a jump table's index not bounded" """

    def test_the_instructions_own_table(self):
        import struct
        import tempfile
        from pe_fixture import pe32
        es.reset()
        out = Path(tempfile.mkdtemp())
        t = 0x401040

        def code(table_at, targets_at):
            c = bytes.fromhex("8d81") + struct.pack("<i", -0x4b1) + bytes.fromhex("83f801" "7708")  # lea eax,[ecx-0x4b1]; cmp; ja
            c += b"\xff\x24\x85" + struct.pack("<I", table_at) + b"\x90"  # jmp [eax*4+table]
            return c
        # A: case 0 -> 1, case 1 -> 2, else 0
        head = code(t, None)
        tgt0 = len(head)
        body = bytes.fromhex("b801000000c3" "b802000000c3" "33c0c3")
        a = (head + body).ljust(0x40, b"\xcc") + struct.pack("<2I", 0x401000 + tgt0, 0x401000 + tgt0 + 6)
        ja = tgt0 + 12 - (len(head) - 8)
        a = a[:len(head) - 9] + bytes([ja]) + a[len(head) - 8:]
        b = bytes.fromhex("8d81") + struct.pack("<i", -0x4b1) + bytes.fromhex("85c0" "7406" "83f801" "740c" "33c0c3") + \
            bytes.fromhex("90" * 0) + bytes.fromhex("b801000000c3") + bytes.fromhex("90" * 0) + bytes.fromhex("b802000000c3")
        binary = out / "original.exe"
        binary.write_bytes(pe32({".text": (a, 0x60000020)}, entry=".text"))
        (out / "names_signatures.csv").write_text('address,function,prototype\n0x00401000,F,"int __fastcall F(int x)"\n')
        (out / "names.csv").write_text("address,kind,name\n0x00401000,func,F\n")
        link = {0x401000: b"\xe9" + struct.pack("<i", 0x800000 - 0x401005), 0x800000: b}
        r = es.check_linked(es.Program(binary, out), link, (0x800000, 0x800000 + len(b)), 0x401000)
        self.assertNotEqual(r["verdict"], "out of scope", r.get("why"))


class JumpTableEnd(unittest.TestCase):
    def test_the_read_stops_at_the_next_table(self):
        """two switches' tables one after the other: a table's read ran on into the next switch's table, its edges
        into a loop's body - a false "irreducible"; an index past the end read must then be unreachable (PASTTABLE)"""
        import struct
        import tempfile
        import types
        from pe_fixture import pe32
        t1, t2 = 0x402000, 0x402008
        code = b"\xff\x24\x85" + struct.pack("<I", t1) + b"\xff\x24\x8d" + struct.pack("<I", t2) + b"\xc3"
        rdata = struct.pack("<4I", 0x401000, 0x401007, 0x40100e, 0x401000) + b"\0" * 4
        out = Path(tempfile.mkdtemp()) / "a.exe"
        out.write_bytes(pe32({".text": (code, 0x60000020), ".rdata": (rdata, 0x40000040)}, entry=".text"))
        img = es.Image(out)
        self.assertEqual(img.jump_table_bases(), {t1, t2})
        side = types.SimpleNamespace(cache={}, inline=None, entries={0x401000}, image=img)
        self.assertEqual(es.Side.table_entries(side, t1, 0x401000), [0x401000, 0x401007])
        self.assertEqual(es.Side.table_entries(side, t2, 0x401007), [0x40100e, 0x401000])


class BufferRows(unittest.TestCase):
    def test_a_row_per_parameter(self):
        """equiv_static.py kept only a callee's last row (of a callee's rows for several parameters only the last
        counted)"""
        import tempfile
        d = Path(tempfile.mkdtemp())
        (d / "equiv_buffers.csv").write_text('address,pointer,bytes,why\n0x00401000,a,4,"x"\n0x00401000,b,n*2,"y"\n'
                                             '0x00401010,c,8,"z"\n')
        (d / "names_signatures.csv").write_text("address,function,prototype\n")
        (d / "names.csv").write_text("address,kind,name\n")
        p = es.Protos(d)
        self.assertEqual(p.buffers, {0x401000: {"a": ["4"], "b": ["n", "2"]}, 0x401010: {"c": ["8"]}})
        self.assertEqual(es.fact_value(p, None, ("buffer", 0x401000)), [["a", ["4"]], ["b", ["n", "2"]]])
        self.assertEqual(es.fact_value(p, None, ("buffer", 0x401010)), ["c", ["8"]])  # one row: the value it always was
        self.assertIsNone(es.fact_value(p, None, ("buffer", 0x401020)))


class RegLanes(unittest.TestCase):
    """reg_lanes on made-up loops: F(p, n) stores b = 7, 10, 13... to p[0..n) - the original keeps b in DL (EDX's
    other bytes the caller's), the replacement in CH (CL and the rest the caller's), the counters in ECX / EDX"""
    LOOP = "{set}" "85{test}" "7e09" "88{st}" "80{add}03" "40" "{dec}" "ebf3"
    A = bytes.fromhex("8b442404" "8b4c2408" + LOOP.format(set="b207", test="c9", st="10", add="c2", dec="49"))
    B = bytes.fromhex("8b442404" "8b542408" + LOOP.format(set="b507", test="d2", st="28", add="c5", dec="4a"))

    def check(self, a, b, proto, disabled=(), g=None, gproto="int __fastcall G(int a, int b)"):
        """g: G's code at 0x401060, of the prototype gproto"""
        import struct
        import tempfile
        import equiv_rules
        from pe_fixture import pe32
        es.reset()
        out = Path(tempfile.mkdtemp())
        binary = out / "original.exe"
        binary.write_bytes(pe32({".text": (a if g is None else a.ljust(0x60, b"\xcc") + g, 0x60000020)},
                                entry=".text"))
        sigs = f'0x00401000,F,"{proto}"\n' + (f'0x00401060,G,"{gproto}"\n' if g else "")
        (out / "names_signatures.csv").write_text("address,function,prototype\n" + sigs)
        (out / "names.csv").write_text("address,kind,name\n0x00401000,func,F\n" +
                                       ("0x00401060,func,G\n" if g else ""))
        prog = es.Program(binary, out)
        code = {0x401000: b"\xe9" + struct.pack("<i", 0x800000 - 0x401005), 0x800000: b}
        with equiv_rules.disabled(*disabled):
            return es.check_linked(prog, code, (0x800000, 0x800000 + len(b)), 0x401000)

    def test_a_byte_kept_in_another_register_part(self):
        proto = "void __cdecl F(unsigned char *p, int n)"
        r = self.check(self.A + b"\xc3", self.B + b"\xc3", proto)
        self.assertEqual(r["verdict"], "proven", r.get("why"))
        self.assertIn(["rule", "reg_lanes", 2], r["facts"])
        r = self.check(self.A + b"\xc3", self.B + b"\xc3", proto, disabled=("reg_lanes",))
        self.assertEqual(r["verdict"], "not proven", r.get("why"))
        import equiv_rules
        self.assertTrue(equiv_rules.RULESET["reg_lanes"].selects(r), r.get("diff"))  # (the parts in its difference)
        self.assertFalse(equiv_rules.RULESET["reg_lanes"].selects(dict(r, diff=["p1.A.r.EDX", "p1.B.r.ECX"])))

    def test_a_thunk_is_no_fault_of_the_checker(self):
        """a JMP to another function and nothing else - once a TypeError of self_entry, a verdict "error" """
        import struct
        a = b"\xe9" + struct.pack("<i", 0x401060 - 0x401005)
        b = b"\xe9" + struct.pack("<i", 0x401060 - 0x800005)
        r = self.check(a, b, "int __fastcall F(int a, int b)", g=b"\x8b\xc1\xc3")
        self.assertEqual(r["verdict"], "proven", r.get("why"))

    def test_the_other_bytes_read_after_the_loop(self):
        """the original returns all of EDX (its high bytes the caller's), the replacement CH alone: they differ"""
        proto = "int __cdecl F(unsigned char *p, int n)"
        r = self.check(self.A + bytes.fromhex("8bc2c3"), self.B + bytes.fromhex("0fb6c5c3"), proto)
        self.assertEqual(r["verdict"], "not proven", r.get("why"))
        r = self.check(self.A + bytes.fromhex("0fb6c2c3"), self.B + bytes.fromhex("0fb6c5c3"), proto)  # DL alone
        self.assertEqual(r["verdict"], "proven", r.get("why"))
        b = self.B.replace(bytes.fromhex("80c503"), bytes.fromhex("80c504"))  # b += 4 on one side
        r = self.check(self.A + b"\xc3", b + b"\xc3", "void __cdecl F(unsigned char *p, int n)")
        self.assertEqual(r["verdict"], "not proven", r.get("why"))
        # the whole register's flags; the whole register handed to a callee
        r = self.check(self.A + bytes.fromhex("85d20f94c00fb6c0c3"), self.B + bytes.fromhex("84ed0f94c00fb6c0c3"),
                       proto)  # TEST EDX,EDX; SETZ AL against TEST CH,CH; SETZ AL
        self.assertEqual(r["verdict"], "not proven", r.get("why"))
        import struct
        call = lambda at: b"\xe8" + struct.pack("<i", 0x401060 - at)
        a = self.A + bytes.fromhex("33c9") + call(0x401000 + len(self.A) + 7) + b"\xc3"  # G(0, EDX)
        b = self.B + bytes.fromhex("0fb6d5" "33c9") + call(0x800000 + len(self.B) + 10) + b"\xc3"  # G(0, CH)
        r = self.check(a, b, proto, g=bytes.fromhex("8bc2c3"))
        self.assertEqual(r["verdict"], "not proven", r.get("why"))

    @staticmethod
    def stack_copy(side):
        """F(p, n): zeros to p[0..n) - the original computes each as EDX - [ESP], EDX's copy on the stack (a byte
        counter in DL beside it); the replacement stores 0, its counter in CH"""
        b, labels, fix = bytearray(), {}, []

        def emit(s):
            b.extend(bytes.fromhex(s))

        def jump(op, n):
            fix.append((len(b) + 1, n))
            b.extend(bytes([op, 0]))
        emit("57" "83ec04" "8b7c240c")  # PUSH EDI; a word reserved; p in EDI
        emit("8b4c2410" "b207" "891424" if side == "A" else "8b542410" "b507")
        labels["loop"] = len(b)
        emit("85c9" if side == "A" else "85d2")
        jump(0x7e, "end")
        emit("8bc2" "2b0424" "8807" "80c203" "891424" if side == "A" else "c60700" "80c503")
        emit("47" + ("49" if side == "A" else "4a"))
        jump(0xeb, "loop")
        labels["end"] = len(b)
        emit("83c404" "5f" "c3")
        for pos, n in fix:
            b[pos] = (labels[n] - (pos + 1)) & 0xFF
        return bytes(b)

    def test_a_register_equal_to_a_stack_word(self):
        """the register is in a class with its copy on the stack - split, the two would be symbols apart and the
        proof made without the rule lost: not split (a class of its own only), and a check that split one and proved
        nothing is made again without it"""
        proto = "void __cdecl F(unsigned char *p, int n)"
        a, b = self.stack_copy("A"), self.stack_copy("B")
        self.assertEqual(self.check(a, b, proto, disabled=("reg_lanes",))["verdict"], "proven")
        r = self.check(a, b, proto)
        self.assertEqual(r["verdict"], "proven", r.get("why"))
        bad = b.replace(bytes.fromhex("c60700"), bytes.fromhex("c60701"))  # 1 stored, not 0
        self.assertEqual(self.check(a, bad, proto)["verdict"], "not proven")
        from unittest import mock
        split = es.Product.split_lanes

        def forced(prod, p, groups, vals):  # (EDX split out of its class with the stack word)
            if ("A", ("r", "EDX")) in p.general:
                p.lanes |= {("A", "EDX"), ("B", "ECX")}
            return split(prod, p, groups, vals)
        with mock.patch.object(es.Product, "split_lanes", forced):
            r = self.check(a, b, proto)  # not proven with the split: made again without it
        self.assertEqual(r["verdict"], "proven", r.get("why"))
        self.assertNotIn(["rule", "reg_lanes", 2], r["facts"])
        with mock.patch.object(es.Product, "split_lanes", forced), mock.patch.object(
                es, "one_check_finer", lambda *a, **kw: es.one_check(*a, **kw)):
            self.assertEqual(self.check(a, b, proto)["verdict"], "not proven")  # (the split alone: lost)

    def test_a_split_register_holding_a_stack_address(self):
        """a register held as its bytes that holds a stack address later - its bytes are
        stack addresses too (.stk): an access through it is out of scope, not plain memory"""
        import types
        ex = types.SimpleNamespace(side=types.SimpleNamespace(protos=types.SimpleNamespace(log=None)))
        prod = es.Product(ex, None, ex, None, None)
        p = es.Pair(1, ("x", "y"))
        p.lanes = {("A", "EDX")}  # (split earlier: sticky)
        stack = es.add(es.sym(32, "ESP0"), es.const(32, -16))
        vals = {("A", ("r", "EDX")): [es.sym(32, "in.EDX"), stack]}
        p.general.add(("A", ("r", "EDX")))
        groups = {}
        prod.split_lanes(p, groups, vals)
        for i in range(4):
            self.assertIn(("A", ("l", "EDX", i)), p.stackish)
        for members in groups.values():
            for m in members:
                p.cls[m] = f"{m[0]}.{m[1][0]}.{m[1][1]}.{m[1][2]}"
        p.locs = {"A": [("r", "EDX")], "B": []}
        p.esc, p.seh = {"A": (), "B": ()}, {"A": None, "B": None}
        self.assertTrue(es.reg(prod.materialize(p, "A"), "EDX").gen)
        a = self.A.replace(bytes.fromhex("40" "49"), bytes.fromhex("8d5424f0" "880a" "40" "49"))  # LEA EDX,[ESP-16];
        b = self.B.replace(bytes.fromhex("40" "4a"), bytes.fromhex("8d4c24f0" "8811" "40" "4a"))  # MOV [EDX],CL
        a = a.replace(bytes.fromhex("ebf3"), bytes.fromhex("ebed")).replace(bytes.fromhex("7e09"), bytes.fromhex("7e0f"))
        b = b.replace(bytes.fromhex("ebf3"), bytes.fromhex("ebed")).replace(bytes.fromhex("7e09"), bytes.fromhex("7e0f"))
        r = self.check(a + b"\xc3", b + b"\xc3", "void __cdecl F(unsigned char *p, int n)")
        self.assertNotIn(r["verdict"], ("proven", "proven-float"), r.get("why"))


class TrapsMadeUp(unittest.TestCase):
    """a fault only B makes: a zero divisor's or INT_MIN/-1's
    check, a NULL check, that B dropped - the values alone are equal (Z3's x/0, a load that does not fault); B faulting
    less than A is no difference"""
    U = "unsigned int __cdecl F(unsigned int a, unsigned int b)"
    S = "int __cdecl F(int a, int b)"
    P = "int __cdecl F(int * p)"

    def check(self, a, b, proto):
        return RegLanes.check(self, a, b, proto)

    def verdict(self, a, b, proto):
        r = self.check(bytes.fromhex(a), bytes.fromhex(b), proto)
        return r["verdict"], r.get("why", "")

    def test_a_zero_divisors_check_dropped(self):
        guarded_rem = "8b442404" "8b4c2408" "85c9" "7406" "33d2" "f7f1" "8bc2" "c3"  # if (b) a %= b; return a;
        rem = "8b442404" "33d2" "f7742408" "8bc2" "c3"  # return a % b;
        v, why = self.verdict(guarded_rem, rem, self.U)
        self.assertEqual(v, "not proven", why)
        self.assertIn("a division by zero or past its register (#DE) only B may make", why)
        self.assertEqual(self.verdict(rem, rem, self.U)[0], "proven")  # both divide: the same fault
        self.assertEqual(self.verdict(guarded_rem, guarded_rem, self.U)[0], "proven")
        guarded_div = "8b442404" "8b4c2408" "85c9" "7406" "33d2" "f7f1" "eb05" "b8ffffffff" "c3"  # b ? a/b : ~0
        div = "8b442404" "33d2" "f7742408" "c3"
        self.assertEqual(self.verdict(guarded_div, div, self.U)[0], "not proven")
        # B checks where A divides: B faults less (its ~0 is Z3's a/0: the values the same) - no difference
        self.assertEqual(self.verdict(div, guarded_div, self.U)[0], "proven")

    def test_int_min_by_minus_one_dropped(self):
        guarded = "8b442404" "8b4c2408" "83f9ff" "7503" "f7d8" "c3" "99" "f7f9" "c3"  # b == -1 ? -a : a / b
        idiv = "8b442404" "99" "f77c2408" "c3"  # return a / b;
        v, why = self.verdict(guarded, idiv, self.S)
        self.assertEqual(v, "not proven", why)
        self.assertIn("(#DE)", why)
        self.assertEqual(self.verdict(idiv, idiv, self.S)[0], "proven")

    def test_a_null_check_dropped(self):
        checked = "8b4c2404" "85c9" "7503" "33c0" "c3" "8b01" "c3"  # if (!p) return 0; return *p;
        early = "8b4c2404" "8b01" "85c9" "7502" "33c0" "c3"  # x = *p; if (!p) x = 0; return x;
        v, why = self.verdict(checked, early, self.P)
        self.assertEqual(v, "not proven", why)
        self.assertIn("a load or store through a NULL pointer only B may make", why)
        self.assertEqual(self.verdict(checked, checked, self.P)[0], "proven")
        # a field read the other side does not make, of a pointer both read: the same fault (a field of NULL)
        self.assertEqual(self.verdict("8b4c2404" "8b4104" "8b01" "c3", "8b4c2404" "8b01" "c3", self.P)[0], "proven")
        # a read A makes and drops, B does not: B faults less - no difference; the other way round it is
        drop = "8b4c2404" "8b01" "33c0" "c3"  # x = *p; return 0;
        none = "33c0" "c3"
        self.assertEqual(self.verdict(drop, none, self.P)[0], "proven")
        self.assertEqual(self.verdict(none, drop, self.P)[0], "not proven")
        # a global's address, a constant: no pointer of the function's
        self.assertEqual(self.verdict(none, "a100204000" "33c0" "c3", self.P)[0], "proven")
        # a NULL B makes itself - XOR ECX,ECX; MOV EAX,[ECX+8] - a constant in the NULL page
        self.assertEqual(self.verdict(none, "33c9" "8b4108" "33c0" "c3", self.P)[0], "not proven")
        # B adds the NULL check A lacks - where A faults its value is not compared: no difference
        self.assertEqual(self.verdict("8b4c2404" "8b01" "c3", "8b4c2404" "85c9" "7503" "33c0" "c3" "8b01" "c3",
                                      self.P)[0], "proven")

    def test_divisors_of_other_shapes(self):
        """a short divisor (MOVSX: sext of sext folds) at INT_MIN / -1; a
        constant divisor with EDX left - the quotient past 32 bits"""
        s16 = "int __cdecl F(int a, short b)"
        guarded = "8b442404" "0fbf4c2408" "83f9ff" "7503" "f7d8" "c3" "99" "f7f9" "c3"
        idiv = "8b442404" "0fbf4c2408" "99" "f7f9" "c3"
        self.assertEqual(self.verdict(guarded, idiv, s16)[0], "not proven")
        self.assertEqual(self.verdict(idiv, idiv, s16)[0], "proven")
        u2 = "unsigned int __cdecl F(unsigned int lo, unsigned int hi)"
        self.assertEqual(self.verdict("33c0c3", "8b442404" "8b542408" "b90a000000" "f7f1" "33c0" "c3", u2)[0],
                         "not proven")
        self.assertEqual(self.verdict("33c0c3", "8b442404" "33d2" "b90a000000" "f7f1" "33c0" "c3", u2)[0],
                         "proven")  # (EDX 0: no overflow, the divisor not 0)

    def test_a_global_tables_element_before_the_bounds_check(self):
        """A if (i < 16) return tbl[i]; B reads tbl[i] first - an element
        past the table only B reads (TRAP_TBL)"""
        u = "int __cdecl F(unsigned int i)"
        a = "8b4c2404" "83f910" "7308" "8b048d00006000" "c3" "33c0" "c3"
        b = "8b4c2404" "8b148d00006000" "33c0" "83f910" "7302" "8bc2" "c3"
        self.assertEqual(self.verdict(a, a, u)[0], "proven")
        v, why = self.verdict(a, b, u)
        self.assertEqual(v, "not proven")
        self.assertIn("a global's element outside the image", why)

    @staticmethod
    def with_data(a, b, proto, g=None, gproto=None):
        """F's A and B over an image with .data (16 bytes, writable) at 0x402000; G (gproto) at 0x401060 when given"""
        import struct
        import tempfile
        from pe_fixture import pe32
        es.reset()
        out = Path(tempfile.mkdtemp())
        text = a if g is None else a.ljust(0x60, b"\xcc") + g
        (out / "original.exe").write_bytes(pe32({".text": (text, 0x60000020), ".data": (bytes(16), 0xC0000040)},
                                                entry=".text"))
        (out / "names_signatures.csv").write_text(f'address,function,prototype\n0x00401000,F,"{proto}"\n'
                                                  + (f'0x00401060,G,"{gproto}"\n' if g else ""))
        (out / "names.csv").write_text("address,kind,name\n0x00401000,func,F\n" + ("0x00401060,func,G\n" if g else ""))
        prog = es.Program(out / "original.exe", out)
        code = {0x401000: b"\xe9" + struct.pack("<i", 0x800000 - 0x401005), 0x800000: b}
        r = es.check_linked(prog, code, (0x800000, 0x800000 + len(b)), 0x401000)
        return r["verdict"], r.get("why", "")

    def test_an_element_inside_the_image_read_by_its_index(self):
        """A reads a global table at a constant address in each case of a switch, B by the case's index - the same
        addresses, inside the image's data: no fault on either side"""
        a = bytes.fromhex("8b4c2404" "83f901" "7506" "a104204000" "c3" "83f902" "7506" "a108204000" "c3" "33c0" "c3")
        b = bytes.fromhex("8b4c2404" "8d51ff" "83fa01" "7708" "8b048d00204000" "c3" "33c0" "c3")
        self.assertEqual(self.with_data(a, b, "int __cdecl F(int i)")[0], "proven")

    def test_sections_union_image_end_and_a_shared_epilogue(self):
        """(2) an index past .data below B's .rt - the sections' union, not their hull; (3) A reading
        past the image is no sure fault (a heap, a DLL): what B returns there is compared; (4) the same epilogue on
        both sides (PUSH ECX .. ADD ESP,8; POP ECX; RET) - at_site alike on A and B"""
        import struct
        u = "int __cdecl F(unsigned int i)"
        a2 = bytes.fromhex("8b4c2404" "81e1ffff0000" "83f902" "7308" "8b048d08204000" "c3" "33c0" "c3")
        b2 = bytes.fromhex("8b4c2404" "81e1ffff0000" "8b148d08204000" "33c0" "83f902" "7302" "8bc2" "c3")
        self.assertEqual(self.with_data(a2, b2, u)[0], "not proven")
        a3 = bytes.fromhex("8b4c2404" "8b8108204000" "c3")
        b3 = bytes.fromhex("8b4c2404" "8d91000000f0" "81fa00000010" "7306" "b82a000000" "c3" "8b8108204000" "c3")
        self.assertEqual(self.with_data(a3, b3, u)[0], "not proven")
        self.assertEqual(self.with_data(a3, a3, u)[0], "proven")

        def body(at):  # push ecx; push 1; push 2; call G; add esp,8; pop ecx; ret
            return b"\x51\x6a\x01\x6a\x02\xe8" + struct.pack("<i", 0x401060 - (at + 10)) + b"\x83\xc4\x08\x59\xc3"
        self.assertEqual(self.with_data(body(0x401000), body(0x800000), "void __cdecl F(void)", g=b"\xc3",
                                        gproto="int __cdecl G(int a, ...)")[0], "proven")

        def two(at, second):  # push second; push 1; call G; add esp,4; pop ecx; ret - the POP removes an argument
            return bytes([0x6a, second, 0x6a, 0x01, 0xe8]) + struct.pack("<i", 0x401060 - (at + 9)) + \
                b"\x83\xc4\x04\x59\xc3"
        # G returns its second word; A passes 2, B 9 - no epilogue there, the word is counted
        g2 = bytes.fromhex("8b442408c3")  # mov eax,[esp+8]; ret
        self.assertEqual(self.with_data(two(0x401000, 2), two(0x800000, 9), "int __cdecl F(void)", g=g2,
                                        gproto="int __cdecl G(int a, ...)")[0], "not proven")
        self.assertEqual(self.with_data(two(0x401000, 2), two(0x800000, 2), "int __cdecl F(void)", g=g2,
                                        gproto="int __cdecl G(int a, ...)")[0], "proven")


class HiddenInputMadeUp(unittest.TestCase):
    """G is void __cdecl G(void) in the database, its code writes
    through ESI; A passes p in ESI, B calls G with ESI as it came - proven by the prototype's arguments alone. The
    bridge's abi (liveness of G's code) names ESI: a call's input"""

    def check(self, b_code, inputs):
        import struct
        import tempfile
        from pe_fixture import pe32
        es.reset()
        out = Path(tempfile.mkdtemp())
        # F: push esi; mov esi,[esp+8]; call G; pop esi; ret      G at 0x401040: mov dword [esi],0; ret
        a = bytes.fromhex("56" "8b742408") + b"\xe8" + struct.pack("<i", 0x401040 - 0x40100a) + bytes.fromhex("5ec3")
        (out / "original.exe").write_bytes(pe32({".text": (a.ljust(0x40, b"\xcc") + bytes.fromhex("c70600000000c3"),
                                                           0x60000020)}, entry=".text"))
        (out / "names_signatures.csv").write_text('address,function,prototype\n0x00401000,F,"void __cdecl F(int * p)"\n'
                                                  '0x00401040,G,"void __cdecl G(void)"\n')
        (out / "names.csv").write_text("address,kind,name\n0x00401000,func,F\n0x00401040,func,G\n")
        prog = es.Program(out / "original.exe", out)

        class Bridge:  # the abi alone (what hidden_inputs asks)
            def call(self, name, **kw):
                return {"input_registers": inputs} if name == "abi" and kw.get("at") == "0x401040" else {}
        prog.contracts.hidden_inputs = lambda g, real=prog.contracts.hidden_inputs: \
            (setattr(prog.contracts, "bridge", Bridge()), real(g), setattr(prog.contracts, "bridge", None))[1]
        code = {0x401000: b"\xe9" + struct.pack("<i", 0x800000 - 0x401005), 0x800000: b_code}
        return es.check_linked(prog, code, (0x800000, 0x800000 + len(b_code)), 0x401000)

    def test_a_register_the_callee_reads_beyond_its_prototype_is_an_argument(self):
        import struct
        no_esi = b"\xe8" + struct.pack("<i", 0x401040 - 0x800005) + b"\xc3"  # call G; ret
        r = self.check(no_esi, ["ESI"])
        self.assertEqual(r["verdict"], "not proven", r.get("why"))
        self.assertEqual(self.check(no_esi, [])["verdict"], "proven")  # (the hole: no abi input, as before)
        # B passes p in ESI too (another register order before it): the same call
        esi = bytes.fromhex("56" "8b742408") + b"\xe8" + struct.pack("<i", 0x401040 - 0x80000a) + bytes.fromhex("5ec3")
        self.assertEqual(self.check(esi, ["ESI"])["verdict"], "proven")


class Floats(unittest.TestCase):
    """the float mode (check(floats=True)): x87's 80-bit formula and SSE's 32-bit one meet, a different one does not"""

    def setUp(self):
        es.reset()
        es.FLOAT_MODE[0] = True
        self.op = es.Exec.float_op

    def tearDown(self):
        es.FLOAT_MODE[0] = False

    def test_x87_and_sse_meet(self):
        a, b, c = es.sym(32, "a"), es.sym(32, "b"), es.sym(32, "c")
        wide = lambda x: self.op("FLOAT_FLOAT2FLOAT", 80, [x])  # FLD DWORD
        x87 = self.op("FLOAT_ADD", 80, [self.op("FLOAT_MULT", 80, [wide(a), wide(b)]), wide(c)])
        stored = self.op("FLOAT_FLOAT2FLOAT", 32, [x87])  # FSTP DWORD
        sse = self.op("FLOAT_ADD", 32, [self.op("FLOAT_MULT", 32, [b, a]), c])  # MULSS, ADDSS
        self.assertIs(stored, sse)
        self.assertIs(self.op("FLOAT_FLOAT2FLOAT", 32, [wide(a)]), a)  # a float through 80 bits is itself
        cmp87 = self.op("FLOAT_LESS", 1, [wide(a), x87])
        self.assertIs(cmp87, self.op("FLOAT_LESS", 1, [a, sse]))  # FCOMP and COMISS: one condition

    def test_a_different_formula_does_not_meet(self):
        a, b, c = es.sym(32, "a"), es.sym(32, "b"), es.sym(32, "c")
        s = es.Solver()
        f = self.op("FLOAT_ADD", 32, [self.op("FLOAT_MULT", 32, [a, b]), c])
        for other in (self.op("FLOAT_SUB", 32, [self.op("FLOAT_MULT", 32, [a, b]), c]),   # + -> -
                      self.op("FLOAT_MULT", 32, [a, self.op("FLOAT_ADD", 32, [b, c])]),   # another order
                      self.op("FLOAT_ADD", 32, [self.op("FLOAT_MULT", 32, [a, c]), b]),   # another operand
                      self.op("FLOAT_ADD", 32, [self.op("FLOAT_MULT", 32, [a, b]), a])):
            self.assertIsNot(f, other)
            self.assertFalse(s.equal(es.const(1, 1), f, other) is True)
        self.assertIsNot(self.op("FLOAT_SUB", 32, [a, b]), self.op("FLOAT_SUB", 32, [b, a]))
        self.assertIsNot(self.op("FLOAT_LESS", 1, [a, b]), self.op("FLOAT_LESS", 1, [b, a]))

    def test_constants_by_value_and_signs_by_mask(self):
        one32, one64 = es.const(32, 0x3F800000), es.const(64, 0x3FF0000000000000)
        one80 = es.const(80, 0x3FFF8000000000000000)  # FLD1
        self.assertIs(es.freal(one32), es.freal(one64))
        self.assertIs(es.freal(one32), es.freal(one80))
        self.assertIs(self.op("FLOAT_FLOAT2FLOAT", 32, [one80]), one32)  # FLD1; FSTP DWORD: 1.0f
        self.assertIs(self.op("FLOAT_INT2FLOAT", 32, [es.const(32, 1)]), one32)
        self.assertIsNot(es.freal(es.const(32, 0x3DCCCCCD)), es.freal(es.const(64, 0x3FB999999999999A)))  # 0.1f, 0.1
        a = es.sym(32, "a")
        self.assertIs(es.bxor(a, es.const(32, 0x80000000)), self.op("FLOAT_NEG", 32, [a]))  # XORPS: FCHS
        self.assertIs(es.band(a, es.const(32, 0x7FFFFFFF)), self.op("FLOAT_ABS", 32, [a]))  # ANDPS: FABS
        self.assertIs(self.op("FLOAT_NEG", 32, [one32]), es.const(32, 0xBF800000))
        es.FLOAT_MODE[0] = False  # exactly: an integer XOR stays one
        self.assertEqual(es.bxor(a, es.const(32, 0x80000000)).op, "xor")


class Prototypes(unittest.TestCase):
    def test_conventions(self):
        p = es.Proto("int __thiscall M(Obj *this, char c)")
        self.assertEqual((p.args, p.ret, p.purge), ([("ECX", 4), (("stk", 4), 1)], [("EAX", 4)], 4))
        p = es.Proto("char __usercall F@<al>(void *owner@<esi>, double d)")
        self.assertEqual((p.args, p.ret, p.purge), ([("ESI", 4), (("stk", 4), 8)], [("AL", 1)], 0))
        self.assertTrue(es.Proto("noreturn void __cdecl Exit(int code)").noreturn)
        with self.assertRaises(es.OutOfScope):
            es.Proto("void __cdecl V(Vec3 v)")  # a struct by value: its size is not known here

    def test_a_purge_ghidra_does_not_know_is_the_conventions(self):
        import tempfile

        class Fake:  # a function with no RET, a tail JMP to _ftol: Ghidra's UNKNOWN_STACK_DEPTH_CHANGE
            def call(self, op, rpc_timeout=None, **a):
                return {"function": {"entry": "0x00401000"}, "stack_purge": 0x7FFFFFFF,
                        "signature": "int __stdcall Fn(int a, int b)"}
        d = Path(tempfile.mkdtemp())
        (d / "names_signatures.csv").write_text("address,function,prototype\n")
        (d / "names.csv").write_text("address,kind,name\n")
        p = es.Protos(d, None)
        p.bridge, p.text = Fake(), {}
        self.assertEqual(p.get(0x00401000).purge, 8)  # the convention's, never 2^31-1 (ESP lost after the call)


class LoopRelation(unittest.TestCase):
    """loop_relation, merge_more on made-up loops: invariants beyond classes of equal terms, each held on every arrival"""
    check = RegLanes.check
    STRLEN = "int __cdecl F(unsigned char *p)"
    FILL = "void __cdecl F(int *p, int n)"
    STEP = "void __cdecl F(int *p)"
    # the sum of a string's bytes: the original holds the byte in CL, read before its cut; the replacement reads it after
    AT_A = bytes.fromhex("8b542404" "33c0" "8a0a" "84c9" "740a" "0fb6c9" "03c1" "42" "8a0a" "ebf2" "c3")
    AT_B = bytes.fromhex("8b542404" "33c0" "803a00" "7408" "0fb60a" "03c1" "42" "ebf3" "c3")
    # zeros to p[0..n): the original steps a pointer, the replacement scales the index
    LIN_A = bytes.fromhex("8b542404" "33c9" "3b4c2408" "7d0c" "c70200000000" "83c204" "41" "ebee" "c3")
    LIN_B = bytes.fromhex("8b542404" "33c9" "3b4c2408" "7d0a" "c7048a00000000" "41" "ebf0" "c3")
    # 16, 12, 8, 4 to p[0..3]: two counters at an offset of 4
    OFF_A = bytes.fromhex("8b442404" "ba10000000" "8910" "83c004" "83ea04" "85d2" "75f4" "c3")
    OFF_B = bytes.fromhex("8b442404" "b90c000000" "8d5104" "8910" "83c004" "83e904" "83f9fc" "75f0" "c3")

    def proven(self, a, b, proto, name="loop_relation"):
        r = self.check(a, b, proto)
        self.assertEqual(r["verdict"], "proven", r.get("why"))
        self.assertIn(name, [f[1] for f in r["facts"] if f[0] == "rule"])

    def test_a_load_through_another_location(self):
        self.proven(self.AT_A, self.AT_B, self.STRLEN)
        self.assertNotEqual(self.check(self.AT_A, self.AT_B, self.STRLEN, disabled=("loop_relation",))["verdict"],
                            "proven")

    def test_a_load_through_at_another_offset_is_refused(self):
        a = bytes.fromhex("8b542404" "33c0" "8a0a" "84c9" "740b" "0fb6c9" "03c1" "42" "8a4a01" "ebf1" "c3")
        self.assertEqual(self.check(a, self.AT_B, self.STRLEN)["verdict"], "not proven")

    def test_a_step_of_two_is_refused(self):
        b = bytes.fromhex("8b542404" "33c0" "803a00" "740a" "0fb60a" "03c1" "83c202" "ebf1" "c3")
        self.assertEqual(self.check(self.AT_A, b, self.STRLEN)["verdict"], "not proven")

    def test_a_pointer_against_a_scaled_index(self):
        self.proven(self.LIN_A, self.LIN_B, self.FILL)
        self.assertNotEqual(self.check(self.LIN_A, self.LIN_B, self.FILL, disabled=("loop_relation",))["verdict"],
                            "proven")

    def test_another_scale_is_refused(self):
        b = self.LIN_B.replace(bytes.fromhex("c7048a"), bytes.fromhex("c7044a"))
        self.assertEqual(self.check(self.LIN_A, b, self.FILL)["verdict"], "not proven")

    def test_a_pointer_stepped_only_on_some_ways_is_refused(self):
        """the relation holds on the first arrivals, not on the step that skips: the fixpoint must drop it"""
        a = bytes.fromhex("8b542404" "33c9" "3b4c2408" "7d11" "c70200000000" "f6c107" "7403" "83c204" "41" "ebe9" "c3")
        self.assertEqual(self.check(a, self.LIN_B, self.FILL)["verdict"], "not proven")

    def test_two_counters_at_an_offset(self):
        self.proven(self.OFF_A, self.OFF_B, self.STEP)
        self.assertNotEqual(self.check(self.OFF_A, self.OFF_B, self.STEP, disabled=("loop_relation",))["verdict"],
                            "proven")

    def test_another_offset_is_refused(self):
        b = self.OFF_B.replace(bytes.fromhex("8d5104"), bytes.fromhex("8d5105"))
        self.assertEqual(self.check(self.OFF_A, b, self.STEP)["verdict"], "not proven")
        b = self.OFF_B.replace(bytes.fromhex("b90c000000"), bytes.fromhex("b908000000"))
        self.assertEqual(self.check(self.OFF_A, b, self.STEP)["verdict"], "not proven")

    def test_merge_more_merges_only_what_is_equal(self):
        import equiv_rules
        x, y, z = [es.sym(32, n) for n in ("x", "y", "z")]
        one = es.const(1, 1)
        arr = [(one, None, None)]
        loc = lambda s, n: (s, ("r", n))
        flags = {(i, 8, (100 + i,)): [("A", ("r", f"F{i}"))] for i in range(60)}
        flags.update({(i, 8, (200 + i,)): [("B", ("r", f"F{i}"))] for i in range(60)})
        groups = dict(flags)
        groups[(None, 32, (1,))] = [loc("A", "EAX")]
        groups[(None, 32, (2,))] = [loc("B", "ECX")]
        groups[(None, 32, (3,))] = [loc("A", "EDX")]
        groups[(None, 32, (4,))] = [loc("B", "ESI")]
        vals = {m: [es.sym(8, m[1][1] + m[0])] for ms in flags.values() for m in ms}
        vals.update({loc("A", "EAX"): [x], loc("B", "ECX"): [x], loc("A", "EDX"): [y], loc("B", "ESI"): [z]})

        class Eq:
            asked = 0

            def equal(self, c, a, b, decisive=False, ms=None):
                Eq.asked += 1
                return a is b

        class Protos:
            log = None

        class Ex:
            class side:
                protos = Protos

        prod = es.Product.__new__(es.Product)
        prod.solver, prod.ex = Eq(), {"B": Ex}
        prod.merge_more(groups, vals, arr)
        self.assertEqual(groups[(None, 32, (1,))], [loc("A", "EAX"), loc("B", "ECX")])
        self.assertNotIn((None, 32, (2,)), groups)
        self.assertEqual(groups[(None, 32, (3,))], [loc("A", "EDX")])  # y is not z
        self.assertEqual(groups[(None, 32, (4,))], [loc("B", "ESI")])
        groups2 = {(None, 32, (1,)): [loc("A", "EAX")], (None, 32, (2,)): [loc("B", "ECX")]}
        with equiv_rules.disabled("merge_more"):
            prod.merge_more(groups2, vals, arr)
        self.assertEqual(len(groups2), 2)

    def test_a_hypothesis_refused_is_no_location_refused(self):
        """the first shape of a location failing leaves it its others, and a second product starts from what stood"""
        h = ("lin", ("A", ("r", "ECX")), 1, es.const(32, 4))
        p = es.Pair(0, ("x", "y"))
        p.derived[("B", ("r", "EAX"))] = h
        prod = es.Product.__new__(es.Product)
        prod.pairs, prod.seeds = {p.key: p}, {}
        got = prod.learned()
        self.assertEqual(list(got), [p.key])
        p.refused.add((("B", ("r", "EAX")), es.Product.hkey(h)))
        del p.derived[("B", ("r", "EAX"))]
        prod.seeds = got
        self.assertIsNone(prod.learned())

    class ScriptedSolver:
        def equal(self, c, a, b, decisive=False, ms=None):
            return a is b

        def sat(self, c, decisive=False):
            return True

    class ScriptedEx:
        class side:
            class protos:
                log = None

    class ScriptedCfg:
        entry = ((), 0)

    def test_a_template_that_raised_is_explored_again(self):
        """a template raising on memory leaves no change without a new version: run's retry sees it, the pair's
        exits are not those of its earlier invariant"""
        P, Q = ((), 0x20), ((), 0x10)
        m0, m1 = es.msym("m0"), es.msym("mB")
        one = es.const(1, 1)
        seen = {"P": 0, "Q": []}

        def state(side, x, mem):
            S = es.State(side)
            es.set_reg(S, "EAX", x)
            S.mem = mem
            return S

        def scripted(ex, cfg, node, S):
            side, c1 = S.side, es.const(32, 1)
            if node == self.ScriptedCfg.entry:
                return {P: (one, state(side, c1, m0))}
            if node == Q:
                seen["Q"].append(es.reg(S, "EAX"))
                return {"EXIT": (one, S.copy())}
            if side == "A":
                seen["P"] += 1
            k, x, toq = seen["P"], es.reg(S, "EAX"), es.sym(1, f"toQ{seen['P']}")
            if k == 1:
                return {Q: (toq, state(side, c1, m0)), P: (es.bnot(toq), state(side, es.const(32, 2), m0))}
            if k == 2:
                return {Q: (toq, state(side, x, m1 if side == "B" else m0)), P: (es.bnot(toq), state(side, x, m0))}
            return {Q: (toq, state(side, x, m0)), P: (es.bnot(toq), state(side, x, m0))}

        real = es.explore
        es.explore = scripted
        try:
            es.reset()
            prod = es.Product(self.ScriptedEx, self.ScriptedCfg, self.ScriptedEx, self.ScriptedCfg, es.Solver(3000))
            prod.epoch = 1  # (run's retry: as after a hypothesis came in)
            try:
                prod.run()
            except es.NotProven:
                return  # refused: nothing stands on the old exits
            q = prod.pairs[(Q, Q)]
            self.assertEqual(q.explored, q.version)
            self.assertFalse(es.is_c(seen["Q"][-1]), "the last exploration of Q was not with its general invariant")
        finally:
            es.explore = real

    def test_no_relation_through_a_register_held_by_its_bytes(self):
        """no KeyError in materialize: no verdict "error", the proof kept"""
        es.reset()
        one, m0 = es.const(1, 1), es.msym("m0")

        def st(side, **regs):
            S = es.State(side)
            for r, v in regs.items():
                es.set_reg(S, r, v)
            S.mem = m0
            return S
        prod = es.Product(self.ScriptedEx, self.ScriptedCfg, self.ScriptedEx, self.ScriptedCfg, self.ScriptedSolver())
        p = prod.pair((((), 0x30), ((), 0x40)))
        n, q = es.sym(32, "n"), es.sym(32, "q")
        p.lanes = {("A", "ECX"), ("B", "ECX")}
        p.arrivals = {100: (one, st("A", ECX=n, EAX=es.add(n, es.const(32, 4))), st("B", ECX=q)),
                      101: (one, st("A", ECX=es.add(n, es.const(32, 1)), EAX=es.add(n, es.const(32, 5))),
                            st("B", ECX=es.add(q, es.const(32, 1))))}
        prod.by_id[100] = prod.by_id[101] = None
        prod.template(p)
        prod.materialize(p, "A")


class BridgeCache(unittest.TestCase):
    def test_an_answer_is_asked_once_and_never_from_another_database(self):
        import tempfile
        import time
        import bridge_cache

        class Fake:
            n = 0

            def __init__(self, pid=1):
                self.state = {"pid": pid, "port": 1}

            def call(self, op, rpc_timeout=None, **a):
                if op == "info":
                    return {"sha256": "x", "functions": 1}
                Fake.n += 1
                return {"op": op, "n": Fake.n}
        with tempfile.TemporaryDirectory() as d:
            j = Path(d) / "names_signatures.csv"
            j.write_bytes(b"0x1,int f()")
            c = bridge_cache.Cached(Fake(), d)
            a = c.call("abi", at="0x1")
            other = bridge_cache.Cached(Fake(), d)
            self.assertEqual(other.call("abi", at="0x1"), a)  # another process: on disk
            other.db.close()
            self.assertEqual(Fake.n, 1)
            self.assertNotEqual(c.call("abi", at="0x2"), a)
            c.call("rename", at="0x1")  # a write: never kept
            c.call("rename", at="0x1")
            self.assertEqual(Fake.n, 4)
            restarted = bridge_cache.Cached(Fake(pid=2), d)  # another bridge process: another file
            self.assertNotEqual(restarted.call("abi", at="0x1"), a)
            restarted.db.close()
            time.sleep(0.01)
            j.write_bytes(b"0x1,void f() ")  # the journal changes while c is open: c asks again
            self.assertNotEqual(c.call("abi", at="0x1"), a)
            c.db.close()


class SolutionSection(unittest.TestCase):
    """Image.solution: the solution's C++ section - never an original's own section that is executable and writable"""

    @staticmethod
    def image(sections, orig=None):
        img = es.Image.__new__(es.Image)
        img.sections, img.orig = sections, orig
        return img

    def test_which_section(self):
        text = (".text", 0x401000, 0x402000, 0x60000020)
        rsrc = (".rsrc", 0x402000, 0x403000, 0xE0000040)  # an original's RWX resources
        own = (".game", 0x403000, 0x404000, 0xE0000060)
        original = self.image([text, rsrc])
        self.assertIsNone(original.solution())  # no original known: an original itself
        self.assertEqual(self.image([text, rsrc, own], original).solution(), own)  # --exe: the section it adds
        self.assertIsNone(self.image([text, rsrc], original).solution())
        placed = (es.SOLUTION_SECTION, 0x404000, 0x405000, 0xE0000060)
        self.assertEqual(self.image([text, rsrc, placed]).solution(), placed)  # with_code


class Alignment(unittest.TestCase):
    """align_steps, align_shift on made-up loops one compiler shaped otherwise: unrolled, peeled, two bytes a round"""
    check = RegLanes.check
    # p[0..2] = 0: the original three stores, the replacement a loop of three rounds
    FILL = "void __cdecl F(int *p)"
    FILL_A = bytes.fromhex("8b442404" "c70000000000" "c7400400000000" "c7400800000000" "c3")
    FILL_B = bytes.fromhex("8b542404" "33c0" "c7048200000000" "40" "83f803" "7cf3" "c3")
    # strcmp(a, b) inlined: the original 2 bytes a round, the replacement 1
    CMP = "int __cdecl F(char *a, char *b)"
    CMP_A = bytes.fromhex("8b4c2404" "8b442408" "8a11" "3a10" "7519" "84d2" "7412" "8a5101" "3a5001" "750d" "83c102"
                          "83c002" "84d2" "75e4" "33c0" "c3" "1bc0" "83d8ff" "c3")
    CMP_B = bytes.fromhex("8b4c2404" "8b442408" "8a11" "3a10" "7509" "41" "40" "84d2" "75f4" "33c0" "c3" "1bc0" "83d8ff"
                          "c3")
    # the length of a list: the original peels the first node, the replacement walks from the head
    LIST = "int __cdecl F(void **p)"
    LIST_A = bytes.fromhex("8b4c2404" "33c0" "85c9" "7412" "b801000000" "8b09" "85c9" "7407" "40" "8b09" "85c9" "75f9"
                           "c3")
    LIST_B = bytes.fromhex("8b4c2404" "33c0" "85c9" "7407" "40" "8b09" "85c9" "75f9" "c3")

    def proven(self, a, b, proto, name):
        r = self.check(a, b, proto)
        self.assertEqual(r["verdict"], "proven", r.get("why"))
        self.assertIn(name, [f[1] for f in r["facts"] if f[0] == "rule"])
        off = self.check(a, b, proto, disabled=(name,))
        self.assertEqual(off["verdict"], "not proven")
        self.assertIn("two sides part", off["why"])
        import equiv_rules
        self.assertTrue(equiv_rules.RULESET[name].selects(off), off["why"])

    def test_a_loop_the_other_side_unrolled(self):
        self.proven(self.FILL_A, self.FILL_B, self.FILL, "align_steps")

    def test_another_trip_count_is_refused(self):
        for n in ("02", "04", "64"):  # one store short, one too many, more rounds than ALIGN_ROUNDS
            b = self.FILL_B.replace(bytes.fromhex("83f803"), bytes.fromhex("83f8" + n))
            self.assertEqual(self.check(self.FILL_A, b, self.FILL)["verdict"], "not proven", n)
        b = self.FILL_B.replace(bytes.fromhex("c7048200000000"), bytes.fromhex("c7048201000000"))  # another value
        self.assertEqual(self.check(self.FILL_A, b, self.FILL)["verdict"], "not proven")

    def test_a_string_compare_of_two_bytes_a_round(self):
        self.proven(self.CMP_A, self.CMP_B, self.CMP, "align_shift")
        self.proven(self.CMP_B, self.CMP_A, self.CMP, "align_shift")

    def test_another_compare_is_refused(self):
        swapped = self.CMP_B.replace(bytes.fromhex("8a113a10"), bytes.fromhex("8a103a11"))  # the sign the other way
        later = self.CMP_B.replace(bytes.fromhex("8b4c2404"), bytes.fromhex("8b4c2405"))  # a from its byte 1
        no_end = self.CMP_A.replace(bytes.fromhex("83c00284d275e4"), bytes.fromhex("83c00290907fe4"))  # byte 1's 0
        signed = self.CMP_B.replace(bytes.fromhex("1bc0"), bytes.fromhex("19c0"))  # SBB EAX,EAX's other encoding
        for a, b in ((self.CMP_A, swapped), (self.CMP_A, later), (no_end, self.CMP_B)):
            self.assertEqual(self.check(a, b, self.CMP)["verdict"], "not proven")
        self.assertEqual(self.check(self.CMP_A, signed, self.CMP)["verdict"], "proven")

    def test_a_peeled_first_round(self):
        self.proven(self.LIST_A, self.LIST_B, self.LIST, "align_shift")
        self.proven(self.LIST_B, self.LIST_A, self.LIST, "align_shift")

    def test_another_peel_is_refused(self):
        a = self.LIST_A.replace(bytes.fromhex("b801000000"), bytes.fromhex("b802000000"))  # the first node counted twice
        self.assertEqual(self.check(a, self.LIST_B, self.LIST)["verdict"], "not proven")
        a = self.LIST_A.replace(bytes.fromhex("85c97407"), bytes.fromhex("85c97507"))  # past the first node when none
        self.assertEqual(self.check(a, self.LIST_B, self.LIST)["verdict"], "not proven")

    def test_a_return_against_a_no_return_call(self):
        """the sides part with neither at a cut (one at a no-return call, the other at its return): not proven as
        without the alignments - no side to run on"""
        import struct
        call = lambda at: b"\xe8" + struct.pack("<i", 0x401060 - at - 5) + b"\xc3"  # noqa: E731
        for x, y in ((call(0x401000), b"\xc3"), (b"\xc3", call(0x800000))):
            r = self.check(x, y, "void __cdecl F(void)", g=b"\xcc", gproto="noreturn void __cdecl G(void)")
            self.assertEqual(r["verdict"], "not proven", r.get("why"))
            self.assertIn("two sides part", r["why"])

    def test_the_shifts_tried(self):
        import equiv_rules
        heads = {"A": ["h1"], "B": ["h2", "h3"]}
        self.assertEqual(equiv_rules.align_shift("memory at the return differs (from (A ENTRY, B ENTRY))", heads), [])
        got = equiv_rules.align_shift("from (A ENTRY, B ENTRY) the two sides part: A to EXIT, B to cut 0x0080000e", heads)
        self.assertEqual(got[:3], [("A", "h1", "peel"), ("B", "h2", "peel"), ("B", "h3", "peel")])
        self.assertLessEqual(len(got), equiv_rules.ALIGN_SHIFTS)


class Budget(unittest.TestCase):
    """check(..., budget_s): a check past its wall-clock budget ends out of scope, and the budget ends with it"""

    def test_tick(self):
        import time
        es.DEADLINE[0] = None
        es.tick()  # no budget: never
        es.DEADLINE[0] = time.time() - 1
        try:
            with self.assertRaises(es.OutOfScope):
                es.tick()
        finally:
            es.DEADLINE[0] = None

    def test_the_budget_is_cleared_after_the_check(self):
        import time
        seen = []
        real = es.one_check_finer
        es.one_check_finer = lambda *a, **k: seen.append(es.DEADLINE[0]) or {"verdict": "proven"}
        try:
            self.assertEqual(es.check(None, None, 0x401000, floats=False, budget_s=5)["verdict"], "proven")
        finally:
            es.one_check_finer = real
        self.assertTrue(seen and seen[0] > time.time())
        self.assertIsNone(es.DEADLINE[0])


if __name__ == "__main__":
    unittest.main()
