"""The ABI corpus (retools.core.abi): where a prototype places each argument and the result as the database
applies it - AL/AH, EDX:EAX, ST0, __thiscall with and without a first parameter named this, __fastcall, varargs,
keepregs, an unknown purge -, the bridge's resolve and abi answers read into the model, and one call edge checked
from both sides with the cases of a real handoff: a register passed on
unchanged into a callee's register parameter (both sides), a void function's tail jump, the width a caller gives.
No Ghidra: the answers are the bridge's as it gives them.

    .venv\\Scripts\\python.exe tests\\abi_test.py
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from retools.core import abi  # noqa: E402
from retools.core.abi import UNKNOWN, CallSite, Loc, reg  # noqa: E402


def places(a):
    return [(p.name, tuple(str(x) for x in p.locs)) for p in a.params]


class Prototypes(unittest.TestCase):
    def test_register_parts(self):
        a = abi.from_prototype("int __usercall F@<eax>(char c@<al>, char h@<ah>, short s@<dx>, int e@<esi>)")
        self.assertEqual(places(a), [("c", ("AL",)), ("h", ("AH",)), ("s", ("DX",)), ("e", ("ESI",))])
        self.assertEqual(a.register_inputs(), {"EAX": (8, 8), "EDX": (0, 16), "ESI": (0, 32)})  # AH after AL
        self.assertEqual([str(x) for x in a.result], ["EAX"])
        self.assertEqual(a.purge, 0)

    def test_results(self):
        self.assertEqual([str(x) for x in abi.from_prototype("__int64 __cdecl F(int a)").result], ["EDX", "EAX"])
        d = abi.from_prototype("double __stdcall F(double x, int k)")
        self.assertEqual(([str(x) for x in d.result], places(d), d.purge),
                         (["ST0"], [("x", ("Stack[0x4]:8",)), ("k", ("Stack[0xc]:4",))], 12))
        self.assertEqual([str(x) for x in abi.from_prototype("char __cdecl F(void)").result], ["AL"])
        self.assertEqual(abi.from_prototype("void __cdecl F(void)").result, ())
        self.assertEqual([str(x) for x in abi.from_prototype("char * __cdecl F(void)").result], ["EAX"])

    def test_thiscall_with_this_named(self):
        a = abi.from_prototype("int __thiscall Foo::Bar(Foo *this, int a)")
        self.assertEqual((places(a), a.implicit_this, a.purge), ([("this", ("ECX",)), ("a", ("Stack[0x4]:4",))],
                                                                 False, 4))

    def test_thiscall_without_this_is_ghidras_hidden_one(self):
        """int __thiscall F(char *text) - Ghidra adds its own this in ECX, text goes on the stack"""
        a = abi.from_prototype("int __thiscall F(char *text)")
        self.assertTrue(a.implicit_this)
        self.assertEqual(places(a), [("text", ("Stack[0x4]:4",))])
        self.assertEqual((a.register_inputs(), a.purge), ({"ECX": (0, 32)}, 4))

    def test_rt_equiv_spec_reads_it_so(self):
        """rt_equiv.Spec is the model's (R05c): it took the first parameter of any __thiscall for this - for
        F(char *text) no stack bytes, where the database removes 4"""
        try:
            import rt_equiv
        except ImportError:
            self.skipTest("unicorn not installed (rt_equiv)")
        self.assertEqual(rt_equiv.Spec("int __thiscall F(char *text)").stack_bytes, 4)
        self.assertEqual(rt_equiv.Spec("int __thiscall F(Foo *this, char *text)").stack_bytes, 4)
        self.assertEqual(rt_equiv.Spec("int __thiscall F(char *text)").arg_registers(), ["ecx"])

    def test_equiv_static_proto_reads_it_so(self):
        """equiv_static.Proto's places are the model's (R05c): a keepregs model read, Ghidra's hidden this"""
        import equiv_static
        p = equiv_static.Proto("char * __cdecl_rt_keep_EDX _strrchr(char * _Str, int _Ch)")
        self.assertEqual((p.convention, p.keep, p.args, p.purge), ("__cdecl", {"EDX"}, [(("stk", 4), 4),
                                                                                        (("stk", 8), 4)], 0))
        p = equiv_static.Proto("int __thiscall F(char *text)")
        self.assertEqual((p.args, p.arg_names, p.purge), ([("ECX", 4), (("stk", 4), 4)], ["this", "text"], 4))
        with self.assertRaises(equiv_static.OutOfScope):
            equiv_static.Proto("float10 __usercall F@<ST0>(float10 x@<ST1>)")

    def test_x87_arguments(self):
        """a power function takes x in ST1, y in ST0 - no stack, no integer register"""
        a = abi.from_prototype("float10 __usercall CIpow@<ST0>(float10 x@<ST1>, float10 y@<ST0>)")
        self.assertEqual((places(a), [str(x) for x in a.result], a.register_inputs(), a.stack_bytes()),
                         ([("x", ("ST1",)), ("y", ("ST0",))], ["ST0"], {}, 0))
        self.assertEqual([str(x) for x in abi.from_prototype("longlong __usercall Ftol(float10 x@<ST0>)").result],
                         ["EDX", "EAX"])

    def test_a_result_register_as_wide_as_its_type(self):
        self.assertEqual([str(x) for x in abi.from_prototype("char __usercall F@<eax>(int a@<ecx>)").result], ["AL"])
        self.assertEqual([str(x) for x in abi.from_prototype("char * __usercall F@<eax>(void)").result], ["EAX"])
        self.assertEqual([str(x) for x in abi.from_prototype("short __usercall F@<esi>(void)").result], ["SI"])

    def test_no_convention_written(self):
        """__cdecl, Ghidra's default; a return type of its own __ word (__int64) is no convention"""
        a = abi.from_prototype("unsigned __int64 F(int a)")
        self.assertEqual((a.convention, [str(x) for x in a.result], a.purge), ("__cdecl", ["EDX", "EAX"], 0))
        with self.assertRaises(ValueError):
            abi.from_prototype("int __clrcall F(int a)")

    def test_windows_types(self):
        a = abi.from_prototype("BYTE __stdcall F(LARGE_INTEGER t, BOOL b, unsigned u)")
        self.assertEqual(([str(x) for x in a.result], places(a), a.purge),
                         (["AL"], [("t", ("Stack[0x4]:8",)), ("b", ("Stack[0xc]:4",)), ("u", ("Stack[0x10]:4",))], 16))

    def test_fastcall(self):
        a = abi.from_prototype("int __fastcall F(int a, char b, int c, double d)")
        self.assertEqual(places(a), [("a", ("ECX",)), ("b", ("DL",)), ("c", ("Stack[0x4]:4",)),
                                     ("d", ("Stack[0x8]:8",))])
        self.assertEqual(a.purge, 12)

    def test_varargs_and_keep(self):
        c = abi.from_prototype("int __cdecl Printf(char *fmt, ...)")
        self.assertEqual((c.variadic, c.purge), (True, 0))
        s = abi.from_prototype("int __stdcall F(int a, ...)")
        self.assertIs(s.purge, UNKNOWN)  # what it removes depends on the call
        k = abi.from_prototype("void __usercall F(int a@<ecx>)", keep=["eax"])
        self.assertEqual(k.keep, ("EAX",))

    def test_a_byte_argument_takes_a_word(self):
        """WriteTag(BodyStream *, int, char) removes 12, not 9"""
        a = abi.from_prototype("void __stdcall WriteTag(BodyStream * stream, int tagIndex, char open)")
        self.assertEqual((places(a)[2], a.purge), (("open", ("Stack[0xc]:1",)), 12))

    def test_keepregs_in_the_convention_name(self):
        """the bridge writes keepregs as a model of their own: __stdcall_rt_keep_ECX_EDX (76 prototypes of one project)"""
        a = abi.from_prototype("int __stdcall_rt_keep_ECX_EDX KeyToEngine(int eax)")
        self.assertEqual((a.convention, a.keep, a.purge), ("__stdcall", ("ECX", "EDX"), 4))
        r = abi.from_resolve({"signature": "void __cdecl_rt_keep_EDX fastzero_I(int s04, int s08)",
                              "convention": "__cdecl_rt_keep_EDX", "stack_purge": 0})
        self.assertEqual((r.convention, r.keep, r.purge), ("__cdecl", ("EDX",), 0))

    def test_purge_unknown_is_a_state(self):
        a = abi.from_prototype("void __cdecl F(void)", purge=0x7FFFFFFF)
        self.assertIs(a.purge, UNKNOWN)
        self.assertFalse(a.purge)
        self.assertNotEqual(a.purge, 0x7FFFFFFF)

    def test_the_same_registers_in_another_order_are_another_contract(self):
        """13 prototypes re-ordered 'naturally' with the same registers broke every source written for
        the old order (Name_call / RT_HOOK pass them in the prototype's order)"""
        a = abi.from_prototype("void __usercall F(int a@<ecx>, int b@<edx>)")
        b = abi.from_prototype("void __usercall F(int b@<edx>, int a@<ecx>)")
        self.assertEqual(a.register_inputs(), b.register_inputs())
        self.assertNotEqual(a.call_order(), b.call_order())


class BridgeAnswers(unittest.TestCase):
    VSTR_RESOLVE = {"signature": "char * VFormatGrow(char * old, char * fmt, char * args)",
                    "convention": "__usercall", "stack_purge": 0,
                    "storage": ["return: EAX:4", "old: EDX:4", "fmt: Stack[0x4]:4", "args: Stack[0x8]:4"]}
    VSTR_ABI = {"entry": "0x00cee3a0", "name": "Text::VFormatGrow", "stack_purge": 0,
                "input_registers": ["EDX"], "callers_set": {"EDX": "1/2"}, "stack_inputs": ["+0x4:4", "+0x8:4"],
                "eax_after_call": {"used": 1, "unused": 0, "unclear": 1}}
    STR_ABI = {"entry": "0x00cee4c0", "name": "Text::FormatGrow", "stack_purge": 0, "input_registers": [],
               "callers_set": {}, "stack_inputs": ["+0x4:4"], "conflicts": ["EDX in the signature, not read on entry"]}

    def test_abi_call_sites(self):
        """abi with sites: true - bytes written to bits, transit, EAX, a tail jump"""
        sites = abi.sites_from_abi({"call_sites": [
            {"at": "0x00cee4ca", "caller": "0x00cee4c0", "sets": {}, "passes": ["EDX"], "eax": "used", "tail": False},
            {"at": "0x004a7000", "caller": "0x004a6f00", "sets": {"EAX": 4, "EDX": 1, "ESI": 0}, "passes": [],
             "eax": "unclear", "tail": False},
            {"at": "0x004f0010", "caller": "0x004f0000", "sets": {}, "passes": [], "eax": "passed", "tail": True}]})
        self.assertEqual([(s.at, s.sets, s.passes, s.eax_read, s.tail) for s in sites],
                         [(0x00cee4ca, {}, ("EDX",), True, False),
                          (0x004a7000, {"EAX": 32, "EDX": 8, "ESI": None}, (), None, False),
                          (0x004f0010, {}, (), True, True)])
        self.assertEqual(abi.sites_from_abi(self.VSTR_ABI), [])  # asked without sites

    def test_resolve_with_custom_storage(self):
        a = abi.from_resolve(self.VSTR_RESOLVE)
        self.assertEqual(places(a), [("old", ("EDX",)), ("fmt", ("Stack[0x4]:4",)), ("args", ("Stack[0x8]:4",))])
        self.assertEqual(a.source, "resolve storage")

    def test_resolve_with_the_convention_apart(self):
        a = abi.from_resolve({"signature": "int F(Foo * this, int a)", "convention": "__thiscall",
                              "stack_purge": 0x7FFFFFFF})
        self.assertEqual((places(a)[0], a.purge), (("this", ("ECX",)), UNKNOWN))

    def test_abi_answer(self):
        o = abi.observed_from_abi(dict(self.VSTR_ABI, input_registers=["EDX", "EAX:1"]))
        self.assertEqual(o.inputs, {"EDX": 4, "EAX": 1})
        self.assertEqual((o.stack_inputs, o.callers_set, o.purge), (((4, 4), (8, 4)), {"EDX": (1, 2)}, 0))
        self.assertIs(abi.observed_from_abi({"stack_purge": 0x7FFFFFFF}).purge, UNKNOWN)


class Edge(unittest.TestCase):
    """one call edge, both sides"""
    VSTR = abi.from_prototype("char * __usercall VFormatGrow(char *old@<edx>, char *fmt, char *args)")
    STR = abi.from_prototype("char * __usercall FormatGrow(char *old@<edx>, char *fmt, ...)")

    def kinds(self, found):
        return sorted((f.kind, f.where) for f in found if f.kind != "ok")

    def test_a_register_passed_on_into_the_callees_register_parameter_is_read(self):
        """(a) FormatGrow: EDX not read by its own code, passed unchanged to VFormatGrow(old@<edx>)"""
        seen = abi.observed_from_abi(BridgeAnswers.STR_ABI)
        found = abi.check_edge(self.STR, seen, [], passes_on=lambda r: ["0x00cee4ca VFormatGrow"] if r == "EDX"
                               else [])
        self.assertEqual([(f.kind, f.what) for f in found],
                         [("transit", "EDX passed on unchanged to 0x00cee4ca VFormatGrow")])
        found = abi.check_edge(self.STR, seen, [])  # nothing passes it on: the prototype is contradicted
        self.assertEqual(self.kinds(found), [("conflict", "callee")])

    def test_the_callers_own_parameter_passed_on(self):
        """(d) VFormatGrow 'EDX set by 1/2 callers': the other caller is FormatGrow, whose own EDX
        parameter it is"""
        sites = [CallSite(0x00cee4c0, 0x00cee4ca, passes=("EDX",)), CallSite(0x00412000, 0x00412010, sets={"EDX": 32})]
        abis = {0x00cee4c0: self.STR}
        found = abi.check_edge(self.VSTR, abi.observed_from_abi(BridgeAnswers.VSTR_ABI), sites, abi_of=abis.get)
        self.assertEqual([(f.kind, f.where) for f in found if f.kind != "ok"], [("transit", "site 0x00cee4ca")])
        abis = {}  # a caller whose prototype has no EDX: the register is its parameter all the same - weak
        found = abi.check_edge(self.VSTR, None, sites, abi_of=abis.get)
        self.assertEqual(self.kinds(found), [("weak", "caller 0x00cee4c0")])

    def test_a_tail_jump_returns_its_callers_eax(self):
        """(b) Gfx::Finish, void: the only EAX reader is a tail JMP from Gfx::Clear, void
        too - its callers read Clear' EAX, not Finish's"""
        end = abi.from_prototype("void __cdecl Finish(void)")
        clear = abi.from_prototype("void __cdecl Clear(void)")
        site = CallSite(0x00cf9720, 0x00cf9790, eax_read=True, tail=True)
        self.assertEqual(self.kinds(abi.check_edge(end, None, [site], abi_of={0x00cf9720: clear}.get)), [])
        valued = abi.from_prototype("int __cdecl Caller(void)")
        self.assertEqual(self.kinds(abi.check_edge(end, None, [site], abi_of={0x00cf9720: valued}.get)),
                         [("conflict", "site 0x00cf9790")])
        plain = CallSite(0x00401000, 0x00401010, eax_read=True)
        self.assertEqual(self.kinds(abi.check_edge(end, None, [plain])), [("conflict", "site 0x00401010")])

    def test_a_doubtful_register_passed_on_by_every_caller(self):
        """SetParamByName reads ESI (fx@<esi>); no caller writes it before the call - abi doubts it - each passes
        on its own parameter"""
        smfe = abi.from_prototype("char __usercall SetParamByName(void *fx@<esi>, char *name@<ecx>)")
        seen = abi.ObservedContract({"ECX": 4}, callers_set={"ESI": (0, 1), "ECX": (1, 1)}, doubtful=("ESI",))
        site = abi.CallSite(0x00cb9280, 0x00cb92af, {"ECX": 32}, ("ESI",))
        caller = abi.from_prototype("void __usercall ResetParam(void *fx@<esi>)")
        found = abi.check_edge(smfe, seen, [site], abi_of={0x00cb9280: caller}.get)
        self.assertEqual(self.kinds(found), [("transit", "site 0x00cb92af")])
        found = abi.check_edge(smfe, seen, [abi.CallSite(0x00cb9280, 0x00cb92af, {"ECX": 32})])
        self.assertEqual(self.kinds(found), [("weak", "site 0x00cb92af")])

    def test_the_width_a_caller_gives(self):
        """(c) a format builder: callers MOV EAX,EDI (the whole register), the callee reads bit 8 - a dword
        is right; a caller writing AL only would give 8 bits of it"""
        fmt = abi.from_prototype("void __usercall MakeFormat(uint flags@<eax>)")
        whole = CallSite(0x004a7000, 0x004a7010, sets={"EAX": 32})
        self.assertEqual(self.kinds(abi.check_edge(fmt, None, [whole])), [])
        low = CallSite(0x004a8000, 0x004a8010, sets={"EAX": 8})
        self.assertEqual(self.kinds(abi.check_edge(fmt, None, [whole, low])), [("weak", "site 0x004a8010")])

    def test_a_register_nobody_sets(self):
        found = abi.check_edge(self.VSTR, None, [CallSite(0x00401000, 0x00401010)])
        self.assertEqual(self.kinds(found), [("weak", "site 0x00401010")])

    def test_the_purge_from_both_sides(self):
        f = abi.from_prototype("void __stdcall F(int a)")
        seen = abi.ObservedContract({}, purge=0)
        self.assertEqual(self.kinds(abi.check_edge(f, seen, [])), [("conflict", "callee")])
        self.assertEqual(self.kinds(abi.check_edge(f, abi.ObservedContract({}, purge=UNKNOWN), [])), [])

    def test_loc_names(self):
        self.assertEqual([str(reg(r)) for r in ("al", "AH", "dx", "esi")], ["AL", "AH", "DX", "ESI"])
        self.assertEqual(str(Loc("stack", stack=8, size=4)), "Stack[0x8]:4")


if __name__ == "__main__":
    unittest.main(verbosity=2)
