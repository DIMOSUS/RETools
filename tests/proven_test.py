"""Tests of the admission of rt match sources proven by equiv_static (rt_proven.py, rt vsproj's src/proven): a
source shipped as the solution ships it (RT_SELF, the source, the database's register convention through the program
header's RT_HOOK, RT_REPLACE); the checker's rules on made-up programs; the gate takes a proven record of the
solution's context into src/proven, a not proven one into src/unproven/static, and refuses a record whose source,
headers, checker or program changed.

    .venv\\Scripts\\python.exe tests\\proven_test.py
"""
import hashlib
import json
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent), str(Path(__file__).resolve().parent)]
import rt_proven  # noqa: E402
import rt_vs  # noqa: E402
from retools.core.naming import Naming  # noqa: E402

rt_proven.use(Naming())  # these tests' solution has the default names (RT)
F = 0x00401ab0
SOURCE = """#include "rttypes.h"

using namespace demo;

struct ObjLocal
{
	char pad0[8];
	unsigned char kind;
};

extern "C" __declspec(noinline) void __cdecl Obj_Clear_00401ab0(ObjLocal *obj)
{
	unsigned char *cell = &obj->kind;
	if (*cell >= 8)
	{
		reinterpret_cast<Rec *>(cell)->Destroy_00ca8240();
	}
	*cell = 0;
}
"""
HEADERS = ["gen/rttypes.h", "gen/demo.h", "include/rt_replace.h"]  # a solution named demo (Naming defaults)
G_FN = "Get_00ce8750"
G_SOURCE = """#include "rttypes.h"

using namespace demo;

extern "C" __declspec(noinline) Str * __cdecl Get_00ce8750(Rec *res, Str *out)
{
	out->size = 0;
	out->capacity = 0xf;
	out->buf[0] = 0;
	return reinterpret_cast<StrObj *>(out)->Assign_00c08a80(&res->extension, 0, 0xffffffff), out;
}
"""
G_HOOK = ("G", """#define RT_HOOK_G(impl) \\
  __declspec(naked) static void G_hook() { \\
    __asm push ebp __asm mov ebp, esp \\
    __asm push eax __asm push ecx __asm push ebx __asm push esi __asm push edi \\
    __asm push esi __asm push eax __asm call impl __asm add esp, 8 \\
    __asm pop edi __asm pop esi __asm pop ebx __asm pop ecx __asm pop eax __asm pop ebp \\
    __asm ret 0 \\
  }
""")  # a void hook: what the impl returns dropped, EAX as the caller passed it
# the program header of the solution demo: Obj::Clear (F) with a register convention (the object in EAX) and its hook
DEMO_H = """// 0x00401ab0  void Obj::Clear(ObjLocal * obj@<eax>)
// register arguments (return: <VOID>, obj: EAX:4, stack purge 0): no _fn; Obj__Clear_call below (x86)
constexpr uintptr_t Obj__Clear_addr = 0x00401ab0;
#define RT_HOOK_Obj__Clear(impl) \\
  __declspec(naked) static void Obj__Clear_hook() { \\
    __asm push ebp __asm mov ebp, esp \\
    __asm push eax __asm push ecx __asm push ebx __asm push esi __asm push edi \\
    __asm push eax __asm call impl __asm add esp, 4 \\
    __asm pop edi __asm pop esi __asm pop ebx __asm pop ecx __asm pop eax __asm pop ebp \\
    __asm ret 0 \\
  }
// 0x00ca8240  void __thiscall Rec::Destroy(Rec * this)
constexpr uintptr_t Rec__Destroy_addr = 0x00ca8240;
"""


class WhyFile(unittest.TestCase):
    def test_the_file_checked_is_named_and_what_is_not_as_expected(self):
        import equiv_why
        sha = lambda t: "S" + t
        r = {"source": "D:/m/round1/src/a.cpp", "source_sha256": "Sx"}
        self.assertEqual(equiv_why.checked_file(r, "x", (0, "D:/m/round1/src/a.cpp"), sha), "D:/m/round1/src/a.cpp")
        self.assertIn("edited since", equiv_why.checked_file(r, "y", None, sha))
        self.assertIn("BUT proven_static would check D:/m/equiv_w1/src/a.cpp",
                      equiv_why.checked_file(r, "x", (0, "D:/m/equiv_w1/src/a.cpp"), sha))


class FactsReader(unittest.TestCase):
    """rt_proven.facts_reader, the one reader of a proof's facts for rt vsproj (object_holds) and import_proven: its
    Protos carry the original, or a closed_world fact reads None and every proof that read one looks changed (rt_vs's
    own reader had no original - proofs were refused as "a fact of the database it read changed")"""

    def test_closed_world_is_read_with_the_original(self):
        from unittest import mock
        import equiv_static
        seen = []
        import os
        with mock.patch.object(equiv_static, "facts_sha256", lambda protos, bridge, keys, made=None: seen.append(protos) or "S"), \
                mock.patch.dict(os.environ, {"RT_BRIDGE_CACHE": "0"}):  # a bridge of none: no cache to open
            with tempfile.TemporaryDirectory() as project:
                (Path(project) / "names_signatures.csv").write_text("", encoding="utf-8")  # a project's journal
                read =rt_proven.facts_reader({"binary": "X.exe"}, Path(project), object())
                self.assertEqual(read([["closed_world", "EDX"]]), "S")
                self.assertIsNone(rt_proven.facts_reader({"binary": "X.exe"}, Path(project), None))
        self.assertEqual(seen[0].original, "X.exe")


class Shipping(unittest.TestCase):
    def test_no_silent_default_names(self):
        text = "int F_00401ab0(int x) { return x; }\n"
        saved = rt_proven.NAMING
        try:
            rt_proven.NAMING = None
            with self.assertRaises(ValueError) as e:
                rt_proven.shipped_body(text, F, "F_00401ab0")
            self.assertIn("sol=<solution folder>", str(e.exception))
            self.assertIn("rt_proven.use(", str(e.exception))
            with self.assertRaises(ValueError):
                rt_proven.naming()
            own = text + "X3_REPLACE(0x00401ab0, F_00401ab0);\n"  # an own prefix decides without a solution
            self.assertEqual(rt_proven.shipped_body(own, F, "F_00401ab0"), "#define X3_SELF_00401ab0\n" + own)
            with tempfile.TemporaryDirectory() as d:  # sol= and use() give the solution's prefix
                (Path(d) / "gen").mkdir()
                (Path(d) / "gen" / "solution.json").write_text(json.dumps({"prefix": "X3"}),
                                                               encoding="utf-8")
                by_sol = rt_proven.shipped_body(text, F, "F_00401ab0", sol=d)
                self.assertIn("#define X3_SELF_00401ab0\n", by_sol)
                rt_proven.use(d)
                self.assertEqual(rt_proven.shipped_body(text, F, "F_00401ab0"), by_sol)
        finally:
            rt_proven.NAMING = saved

    def test_the_function_and_its_convention(self):
        self.assertEqual(rt_proven.function_of(SOURCE, F), ("Obj_Clear_00401ab0", None))
        # a member: its qualified name, the entry behind rt_replace.h's RT_MEMBER thunk (__fastcall ECX, EDX unused)
        member = "struct S { void M_00401ab0(int a); };\nvoid S::M_00401ab0(int a)\n{\n}\n"
        self.assertEqual(rt_proven.function_of(member, F), ("S::M_00401ab0", None))
        self.assertTrue(rt_proven.is_member(member, "S::M_00401ab0"))
        self.assertTrue(rt_proven.shipped_body(member, F, "S::M_00401ab0").endswith(
            "RT_REPLACE(0x00401ab0, RT_MEMBER(S_x00401ab0::M_00401ab0));\n"))  # the class renamed as its own
        self.assertIsNone(rt_proven.own_misfit(member, "S::M_00401ab0", "__thiscall"))
        # LTCG's form, the object on the stack: not a member's
        self.assertIsNotNone(rt_proven.own_misfit(member, "S::M_00401ab0", "__stdcall"))
        # a source written for the solution (an equivalence wave's): its own entry names the function, and it ships
        # as it is - no second RT_REPLACE
        own = ('#include "rt_replace.h"\n#include "demo.h"\nstatic void __cdecl Reset(void *p, int t)\n{\n}\n'
               "RT_HOOK_Obj__Reset(Reset);\nRT_REPLACE(0x00401ab0, Obj__Reset_hook);\n")
        self.assertEqual(rt_proven.function_of(own, F), ("Reset", None))
        self.assertEqual(rt_proven.shipped_body(own, F, "Reset", ("Obj__Reset", "#define RT_HOOK_x(impl) x\n")),
                         "#define RT_SELF_00401ab0\n" + own)
        # its own entry in another solution's names: shipped with that prefix
        other = own.replace("RT_REPLACE", "APP_REPLACE")
        self.assertEqual(rt_proven.shipped_body(other, F, "Reset", None), "#define APP_SELF_00401ab0\n" + other)
        plain = own.replace("RT_HOOK_Obj__Reset(Reset);\n", "").replace("Obj__Reset_hook", "Reset")
        self.assertEqual(rt_proven.function_of(plain, F), ("Reset", None))
        # a static member and a function of a namespace are plain functions: RT_REPLACE takes them as they are
        static = "struct S { static void M_00401ab0(); };\nvoid S::M_00401ab0()\n{\n}\n"
        self.assertFalse(rt_proven.is_member(static, "S::M_00401ab0"))
        self.assertTrue(rt_proven.shipped_body(static, F, "S::M_00401ab0").endswith(
            "RT_REPLACE(0x00401ab0, S_x00401ab0::M_00401ab0);\n"))
        self.assertFalse(rt_proven.is_member("namespace N { void M_00401ab0(); }\nvoid N::M_00401ab0()\n{\n}\n",
                                             "N::M_00401ab0"))
        # a register convention that is __thiscall's but for the keyword needs no hook: ECX first, the rest on the
        # stack in order, purged by the callee (or not known: noreturn); ESI or another order is a real one
        with tempfile.TemporaryDirectory() as d:
            Naming.of_dict({}, "demo").write(d)
            lines = []
            for ea, regs in ((0x00401000, "return: EAX:4, vm: ECX:4, task: Stack[0x4]:4, stack purge 4"),
                             (0x00402000, "return: <VOID>, argv: ECX:4, argc: Stack[0x4]:4, stack purge 2147483647"),
                             (0x00403000, "return: <VOID>, c: ECX:4, out: ESI:4, name: Stack[0x4]:4, stack purge 4"),
                             (0x00404000, "return: EAX:4, a: ECX:4, b: Stack[0x4]:4, stack purge 0")):
                lines += [f"// 0x{ea:08x}  int F(int a)", f"// register arguments ({regs}): no _fn; F_call below (x86)",
                          f"constexpr uintptr_t F{ea:x}_addr = 0x{ea:08x};"]
            (Path(d) / "gen" / "demo.h").write_text("\n".join(lines) + "\n", encoding="utf-8")
            self.assertEqual([rt_proven.thiscall_shaped(d, ea) for ea in (0x00401000, 0x00402000, 0x00403000,
                                                                          0x00404000, 0x00405000)],
                             [True, True, False, False, False])
        body = rt_proven.shipped_body(SOURCE, F, "Fn", ("Obj__Clear", "#define RT_HOOK_Obj__Clear(impl) x\n"))
        self.assertTrue(body.startswith("#define RT_SELF_00401ab0\n" + rt_proven.own_types(SOURCE, F)))
        # the source's own types get names of its own after its includes: two sources' ObjLocal never share an
        # inline member's COMDAT
        self.assertIn("struct ObjLocal_x00401ab0\n", rt_proven.own_types(SOURCE, F))
        self.assertNotIn("View_00c26000_x", rt_proven.own_types(
            '#include "demo.h"\nstruct View_00c26000\n{\n};\n', F))  # an address tag links to the program
        own = rt_proven.own_types('#include "demo.h"\nstruct Str\n{\n\tint Str;\n};\nclass Exception\n{\n};\n'
                                  'void f(Str *s, demo::Str *t)\n{\n\ts->Str = 0;\n\ttry\n\t{\n\t}\n'
                                  '\tcatch (Exception &)\n\t{\n\t}\n}\n', F)
        self.assertIn("void f(Str_x00401ab0 *s, demo::Str *t)", own)  # the header's keeps its name
        self.assertIn("s->Str = 0;", own)  # a member is no type
        self.assertIn("catch (Exception &)", own)  # a catch matches the thrown type by its name
        ctor = rt_proven.own_types("struct S\n{\n\tS();\n\t~S();\n};\nS::S()\n{\n}\nS::~S()\n{\n}\n", F)
        self.assertIn("S_x00401ab0::S_x00401ab0()", ctor)  # out-of-class constructor and destructor follow
        self.assertIn("S_x00401ab0::~S_x00401ab0()", ctor)
        lit = rt_proven.own_types('struct Token\n{\n\tint n;\n};\n// a Token here\nconst char *f(Token *t)\n{\n'
                                  '\tconst char *e = "\\"expected Token value";\n\tchar c = \'T\';\n'
                                  '\treturn "a \\\\" "Token";\n}\n', F)
        self.assertIn("const char *f(Token_x00401ab0 *t)", lit)
        for kept in ('"\\"expected Token value"', '"a \\\\" "Token"', "// a Token here"):  # the program's data, a comment
            self.assertIn(kept, lit)
        nest = rt_proven.own_types("struct S\n{\n\tstruct In\n\t{\n\t};\n};\nvoid f(S *p)\n{\n\tS::In i;\n"
                                   "\tp->S::S();\n}\n", F)
        self.assertIn("S_x00401ab0::In i;", nest)  # a nested type is named through the outer one
        self.assertIn("p->S_x00401ab0::S_x00401ab0();", nest)  # an explicit constructor call
        self.assertTrue(body.endswith("RT_HOOK_Obj__Clear(Fn);\nRT_REPLACE(0x00401ab0, Obj__Clear_hook);\n"))
        self.assertTrue(rt_proven.shipped_body(SOURCE, F, "Fn").endswith("RT_REPLACE(0x00401ab0, Fn);\n"))

    def test_a_hook_that_cannot_call_the_impl(self):
        """the hook pushes its slots and calls a __cdecl impl (G_HOOK: two, ADD ESP,8); an unproven impl it cannot
        call is refused - an impl declared __stdcall, called by a hook that cleans the stack itself, crashes the
        program"""
        fit = rt_proven.hook_misfit
        self.assertIsNone(fit(None, SOURCE, "Obj_Clear_00401ab0"))
        self.assertIsNone(fit(G_HOOK, G_SOURCE, G_FN))
        stdcall = G_SOURCE.replace("__cdecl", "__stdcall")
        self.assertIn("__stdcall", fit(G_HOOK, stdcall, G_FN))
        three = G_SOURCE.replace("Str *out)", "Str *out, int extra)")
        self.assertIn("3 argument slots, the hook passes 2", fit(G_HOOK, three, G_FN))
        dbl = G_SOURCE.replace("Rec *res, Str *out)", "double res)")
        self.assertIsNone(fit(G_HOOK, dbl, G_FN))  # a double takes two slots
        self.assertIn("variadic", fit(G_HOOK, G_SOURCE.replace("Str *out)", "Str *out, ...)"), G_FN))
        # __fastcall fits where the hook's first two arguments are ECX, EDX (the registers still hold them)
        fast = G_SOURCE.replace("__cdecl", "__fastcall")
        self.assertIn("not ECX, EDX", fit(G_HOOK, fast, G_FN))
        regs = (G_HOOK[0], G_HOOK[1].replace("__asm push esi __asm push eax __asm call",
                                             "__asm push edx __asm push ecx __asm call"))
        self.assertIsNone(fit(regs, fast, G_FN))

    def test_callees_declared_otherwise_than_the_database(self):
        """an unproven source's own declaration of a function of the program links straight to the original: it
        must call it the database's way - a callee declared __stdcall (register in the database) crashes the program"""
        conv = {0x00ce9210: "register", 0x00ca8240: "__thiscall", 0x00cfaee2: "__stdcall", 0x00c08a80: "__cdecl"}
        src = ('extern "C" int __stdcall Read_00ce9210(void *f, int size, int count, void *buf);\n'
               'struct S { void Destroy_00ca8240(); };\n'
               'extern "C" void *__stdcall LookAt_00cfaee2(void *m, void *e, void *a, void *u);\n'
               'extern "C" int Assign_00c08a80(void *s);\n'
               'extern "C" int __cdecl F_00401ab0(void)\n{\n\treturn Read_00ce9210(0, 1, 1, 0);\n}\n')
        self.assertEqual(rt_proven.callee_misfits(src, F, conv),
                         ["Read_00ce9210 declared __stdcall, the database's is register"])
        self.assertEqual(rt_proven.callee_misfits(src.replace("struct S { void", "void"), F, conv),
                         ["Destroy_00ca8240 declared __cdecl, the database's is __thiscall",
                          "Read_00ce9210 declared __stdcall, the database's is register"])
        self.assertEqual(rt_proven.callee_misfits(SOURCE, F, {0x00ca8240: "__thiscall"}), [])

    def test_an_outside_header_shadowed_by_a_solution_file(self):
        """a file outside the solution in the manifest (absolute path) is shadowed when a file of
        the same include name appears in a folder the solution searches first - the old proof must not hold"""
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            sol, ext = d / "sol", d / "ext" / "inc"
            (sol / "src" / "lib").mkdir(parents=True)
            (sol / "gen").mkdir()
            ext.mkdir(parents=True)
            (sol / "gen" / "demo.h").write_text("// h\n", encoding="utf-8")
            (ext / "outside.hpp").write_text("inline int Helper() { return 1; }\n", encoding="utf-8")
            deps = ["gen/demo.h", str(ext / "outside.hpp")]
            before = rt_proven.header_sha256(sol, deps)
            self.assertIsNotNone(before)
            (sol / "src" / "lib" / "outside.hpp").write_text("inline int Helper() { return 2; }\n", encoding="utf-8")
            self.assertIsNone(rt_proven.header_sha256(sol, deps))
            (sol / "src" / "lib" / "outside.hpp").unlink()
            (sol / "src" / "lib" / "inc").mkdir()
            (sol / "src" / "lib" / "inc" / "outside.hpp").write_text("x\n", encoding="utf-8")  # <inc/outside.hpp>
            self.assertIsNone(rt_proven.header_sha256(sol, deps))
            # an include name of four parts, <vendor/math/detail/outside.hpp>
            shutil.rmtree(sol / "src" / "lib" / "inc")
            deep = d / "ext" / "inc" / "vendor" / "math" / "detail"
            deep.mkdir(parents=True)
            (deep / "outside.hpp").write_text("inline int Helper() { return 1; }\n", encoding="utf-8")
            deps = ["gen/demo.h", str(deep / "outside.hpp")]
            self.assertIsNotNone(rt_proven.header_sha256(sol, deps))
            shadow = sol / "src" / "lib" / "vendor" / "math" / "detail"
            shadow.mkdir(parents=True)
            (shadow / "outside.hpp").write_text("inline int Helper() { return 2; }\n", encoding="utf-8")
            self.assertIsNone(rt_proven.header_sha256(sol, deps))

    def test_journal_sha256_covers_the_call_sites(self):
        """a proof is bound to names_callsites.csv (the checker reads the call sites' prototypes)
        and to every other journal of the database but the comments"""
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            for n in rt_proven.GEN_INPUTS:
                (d / n).write_text("x\n", encoding="utf-8")
            before = rt_proven.journal_sha256(d)
            (d / "names_comments.csv").write_text("y\n", encoding="utf-8")
            self.assertEqual(rt_proven.journal_sha256(d), before)
            (d / "names_callsites.csv").write_text("0x00401005,void __stdcall callsite(void *self, int value)\n",
                                                   encoding="utf-8")
            self.assertNotEqual(rt_proven.journal_sha256(d), before)
            for n in ("names_types.h", "names_data.csv"):
                now = rt_proven.journal_sha256(d)
                (d / n).write_text("changed\n", encoding="utf-8")
                self.assertNotEqual(rt_proven.journal_sha256(d), now, n)

    def test_com_methods_stdcall_in_the_program_header(self):
        """the program header: a COM vtable slot's function type gets __stdcall (it was __cdecl: the call popped its
        arguments again and the program crashed)"""
        import rt_header03
        text = ("typedef long (IDev_SetViewport)(struct IDev *, void *);\n"
                "typedef long (Other_Fn)(int);\n"
                "struct IDevVtbl {\n"
                "    IDev_QueryInterface *QueryInterface;\n"
                "    IDev_SetViewport *SetViewport;\n"
                "    long (*Release)(struct IDev *);\n"
                "};\n"
                "struct Plain {\n"
                "    Other_Fn *fn;\n"
                "};\n")
        out = rt_header03.com_stdcall(text)
        self.assertIn("typedef long (__stdcall IDev_SetViewport)(struct IDev *, void *);", out)
        self.assertIn("typedef long (Other_Fn)(int);", out)  # not a COM slot
        self.assertIn("long (__stdcall *Release)(struct IDev *);", out)
        self.assertEqual(rt_header03.com_stdcall(out), out)  # once is enough

    def test_vtable_slot_convention_by_address_in_the_program_header(self):
        """the program header: a vtable slot naming its function by address gets that function's convention, as in
        the types header - MgrVtbl's first slot is Mgr_QueryInterface, not QueryInterface, and its slots stayed
        __cdecl"""
        import rt_header03
        text = ("struct MgrVtbl {\n"
                "    int (*Mgr_QueryInterface)(struct Mgr *, void *, void **); // 0x00cb4940 Gfx::Q\n"
                "    int (*Mgr_Release)(struct Mgr *); // 0x00cb49b0 Gfx::Mgr_Release\n"
                "    int (*Member)(struct Mgr *); // 0x00cb4a00 Gfx::Member\n"
                "    int (*Unknown)(int); // 0x00cb4f00 Gfx::NotExported\n"
                "};\n"
                "constexpr uintptr_t Gfx__Mgr_QueryInterface_addr = 0x00cb4940;\n"
                "using Gfx__Mgr_QueryInterface_fn = int (__stdcall *)(Mgr *, void *, void **);\n"
                "constexpr uintptr_t Gfx__Mgr_Release_addr = 0x00cb49b0;\n"
                "using Gfx__Mgr_Release_fn = int (__stdcall *)(Mgr *);\n"
                "constexpr uintptr_t Gfx__Member_addr = 0x00cb4a00;\n"
                "using Gfx__Member_fn = int (__thiscall *)(Mgr *);\n")
        out = rt_header03.com_stdcall(text)
        self.assertIn("int (__stdcall *Mgr_Release)(struct Mgr *); // 0x00cb49b0", out)
        self.assertIn("int (__stdcall *Mgr_QueryInterface)(", out)
        self.assertIn("int (*Member)(struct Mgr *); // 0x00cb4a00 Gfx::Member  (__thiscall:", out)
        self.assertIn("    int (*Unknown)(int); // 0x00cb4f00 Gfx::NotExported\n", out)  # no convention known
        self.assertEqual(rt_header03.com_stdcall(out), out)  # once is enough

    def test_ltcg_verified_addresses(self):
        """an unproven LTCG round source behind a register hook is refused: its parameter order is the round's"""
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "verified.jsonl").write_text(
                '{"addr": "0x00cb8f70", "verdict": "match", "mode": "ltcg"}\n'
                '{"addr": "0x00401ab0", "verdict": "differ"}\n', encoding="utf-8")
            self.assertEqual(rt_proven.ltcg_verified(d), {0x00cb8f70})

    def test_ltcg_source_in_the_prototypes_order_is_taken(self):
        """the parameters named as the prototype names them, in its order, are the ones the hook hands; a swap or
        other names are not known to be"""
        sig = "char __usercall SetValue@<al>(int name@<ecx>, IEffect * fx@<esi>, int value)"
        same = 'extern "C" char SetValue_00cb8f70(int Name, struct IEffect *fx, int value = 0) { return 0; }'
        swap = 'extern "C" char SetValue_00cb8f70(struct IEffect *fx, int name, int value) { return 0; }'
        other = 'extern "C" char SetValue_00cb8f70(int n, struct IEffect *fx, int value) { return 0; }'
        fp = 'extern "C" void F_00401000(void (__cdecl *cb)(int), int n[4]) { }'
        fn = "SetValue_00cb8f70"
        self.assertTrue(rt_proven.prototype_order(same, fn, sig))
        self.assertFalse(rt_proven.prototype_order(swap, fn, sig))
        self.assertFalse(rt_proven.prototype_order(other, fn, sig))
        self.assertFalse(rt_proven.prototype_order(same, fn, None))
        self.assertTrue(rt_proven.prototype_order(fp, "F_00401000", "void __usercall F(void * cb@<eax>, int * n)"))
        self.assertFalse(rt_proven.prototype_order('extern "C" void F_00401000(int) { }', "F_00401000",
                                                   "void __usercall F(int int@<eax>)"))

    def test_proven_float_review_list(self):
        """review 923c827 P1: proven-float goes to Release only when reviewed for that source sha256"""
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / rt_proven.FLOAT_REVIEWED).write_text(
                "addr\tname\tbody_sha256\theader_sha256\tcompiler_version\twhy\n"
                "0x00c9c880\tVec::Length\tb1\th1\t19.0\tno integer depends on it\n"
                "0x00cc7ad0\tVec::Intersect\tb2\th2\t19.0\t\n", encoding="utf-8")
            self.assertEqual(rt_proven.proven_float_reviewed(d), {0x00c9c880: ("b1", "h1", "19.0")})  # no why: none

    def test_cl_env_takes_the_path_vcvarsall_sets(self):
        """os.environ says PATH, vcvarsall's set says Path - the merged environment must take vcvarsall's (a
        case-sensitive dict would keep both and the old PATH, without MSVC, would win)"""
        import os
        import subprocess
        import types
        import equiv_source
        from retools.platform import msvc  # where equiv_source.cl_env takes it from
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "cl.exe").write_bytes(b"")
            fake = types.SimpleNamespace(returncode=0, stdout=f"Path={d}\nINCLUDE=x\n", stderr="")
            run, environ = subprocess.run, dict(os.environ)
            saved = msvc._ENVS.pop("vcvarsall.bat", None)
            try:
                subprocess.run = lambda *a, **k: fake
                os.environ["PATH"] = str(Path(d) / "nothing-here")
                e = equiv_source.cl_env(types.SimpleNamespace(vcvars_bat=lambda: "vcvarsall.bat"))
                self.assertEqual(Path(e["cl"]).parent.resolve(), Path(d).resolve())
                self.assertNotIn("Path", e["env"])
                fake.returncode = 1
                msvc._ENVS.pop("vcvarsall.bat", None)
                with self.assertRaises(Exception):
                    equiv_source.cl_env(types.SimpleNamespace(vcvars_bat=lambda: "vcvarsall.bat"))
            finally:
                subprocess.run = run
                os.environ.clear()
                os.environ.update(environ)
                msvc._ENVS.pop("vcvarsall.bat", None)
                if saved is not None:
                    msvc._ENVS["vcvarsall.bat"] = saved

    def test_conventions_from_prototype_rows_only(self):
        """a keepregs row after the prototype ('0x00c0e780,keepregs,ECX') must not hide the register convention - a
        source that declared the function __cdecl crashed the program in it"""
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "names_signatures.csv").write_text(
                '0x00c0e780,Vec::Scale,"int *__usercall Vec::Scale@<eax>(int *out@<ecx>, '
                'int *scalar@<esi>, int *vec@<edi>)"\n0x00c0e780,keepregs,ECX\n'
                '0x00ca8240,Rec::Destroy,void __thiscall Destroy(void * this)\n', encoding="utf-8")
            self.assertEqual(rt_proven.db_conventions(d), {0x00c0e780: "register", 0x00ca8240: "__thiscall"})


class LiteralPairMadeUp(unittest.TestCase):
    """literal_pair on made-up programs (the sandbox shows the difference of both counterexamples here): the address of B's literal may go nowhere but to a C-string reader of the CRT, and is read only
    within the literal"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.cstr = self.buffers = None

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def program(self, text, rdata, prototypes):
        """an original of .text text and .rdata rdata, its journal's prototypes ({address: prototype})"""
        import equiv_static
        from pe_fixture import pe32
        self.dir = Path(tempfile.mkdtemp(dir=self.tmp))  # a folder each: an image opened stays mapped
        if self.buffers is not None:
            (self.dir / "equiv_buffers.csv").write_text("address,pointer,bytes,why\n" + self.buffers, encoding="utf-8")
        if self.cstr is not None:
            (self.dir / "equiv_cstr.csv").write_text("address,pointer,why\n" + "".join(
                f'0x00401040,{n},"a test\'s claim"\n' for n in self.cstr), encoding="utf-8")
        exe = self.dir / "orig.exe"
        exe.write_bytes(pe32({".text": (text, 0x60000020), ".rdata": (rdata, 0x40000040)}, entry=".text"))
        (self.dir / "names.csv").write_text("address,kind,name\n" + "".join(
            f"0x{a:08x},func,{p.split('(')[0].split()[-1]}\n" for a, p in prototypes.items()), encoding="utf-8")
        (self.dir / "names_signatures.csv").write_text("address,function,prototype\n" + "".join(
            f'0x{a:08x},{p.split("(")[0].split()[-1]},"{p}"\n' for a, p in prototypes.items()), encoding="utf-8")
        return equiv_static.Program(exe, self.dir)

    def both(self, prog, source):
        import equiv_rules
        import equiv_static
        from retools.platform import msvc
        from retools.rewrite import link
        r = msvc.compile_text(source, "/nologo /c /O2 /GS- /Zl /TP", [], msvc.vcvars_bat())
        self.assertTrue(r.ok, r.output)
        code, placed = link.link(r.obj, 0x401000, {})
        self.assertTrue(code.literals)
        on = equiv_static.check_linked(prog, code, placed, 0x401000)
        with equiv_rules.disabled("literal_pair"):
            off = equiv_static.check_linked(prog, code, placed, 0x401000)
        return on, off

    def caller(self, callee_name, cstr=None):
        """F passes the original's "AB" to the function at 0x00401040 (its code: return p == 0x00402000), named
        callee_name in the database; cstr: the project's equiv_cstr.csv rows (pointer parameter names of 0x00401040)"""
        f = bytes.fromhex("6800204000") + b"\xe8" + struct.pack("<i", 0x401040 - 0x40100a) + bytes.fromhex("59c3")
        g = bytes.fromhex("8b4424043d002040000f94c00fb6c0c3")
        self.cstr = cstr
        prog = self.program(f.ljust(0x40, b"\xcc") + g, b"AB\0", {0x401000: "int __cdecl F(void)",
                                                                 0x401040: f"int __cdecl {callee_name}(const char *p)"})
        return self.both(prog, 'extern "C" int G_00401040(const char *p);\n'
                               'extern "C" int F_00401000() { return G_00401040("AB"); }\n')

    def test_symex_takes_the_pair_where_static_does(self):
        """equiv_symex compared the call's argument by its value - the original's 0x00402000, B's own copy - a
        counterexample to a proof literal_pair made (two functions of a real program): a C-string reader's parameter
        (equiv_cstr.csv) takes the copy's address there too; another parameter of the journal does not"""
        import equiv_rules
        import equiv_symex
        from retools.platform import msvc
        from retools.rewrite import link
        for cstr, want in ((["p"], False), (["q"], True)):
            self.caller("G_00401040", cstr=cstr)  # (the program and journal of this case)
            r = msvc.compile_text('extern "C" int G_00401040(const char *p);\n'
                                  'extern "C" int F_00401000() { return G_00401040("AB"); }\n',
                                  "/nologo /c /O2 /GS- /Zl /TP", [], msvc.vcvars_bat())
            code, placed = link.link(r.obj, 0x401000, {})
            s = equiv_symex.check_linked(code, placed, 0x401000, [(0x401000, 0x40100c)], str(self.dir / "orig.exe"),
                                         self.dir, seconds=30)
            self.assertEqual(s["symex"] == "counterexample", want, s)
            if want:
                self.assertIn("argument 1", s["why"])
            with equiv_rules.disabled("literal_pair"):
                s = equiv_symex.check_linked(code, placed, 0x401000, [(0x401000, 0x40100c)],
                                             str(self.dir / "orig.exe"), self.dir, seconds=30)
                self.assertEqual(s["symex"], "counterexample", s)

    def test_a_callee_that_may_look_at_the_address(self):
        on, off = self.caller("G_00401040")
        self.assertEqual(on["verdict"], "out of scope", on.get("why"))
        self.assertIn("string literal's address passed to G_00401040", on["why"])  # (the database's name)
        self.assertNotEqual(off["verdict"], "proven", off.get("why"))

    def test_a_parameter_the_project_says_is_read_as_a_c_string(self):
        """equiv_cstr.csv: the project's claim (checked against the callee's code when written, like a prototype) -
        trusted, and a fact of the proof: its row gone, the proof's facts are another"""
        on, _ = self.caller("G_00401040", cstr=["q"])  # another parameter: not this one
        self.assertEqual(on["verdict"], "out of scope", on.get("why"))
        on, off = self.caller("G_00401040", cstr=["p"])
        self.assertEqual(on["verdict"], "proven", on.get("why"))
        self.assertIn(["cstr", 0x401040], on["facts"])
        self.assertIn(["rule", "literal_pair", 1], on["facts"])
        self.assertEqual(off["verdict"], "not proven", off.get("why"))
        import equiv_static
        prog = equiv_static.Program(self.dir / "orig.exe", self.dir)
        self.assertEqual(equiv_static.fact_value(prog.protos, None, ("cstr", 0x401040)), [["p", None]])
        (self.dir / "equiv_cstr.csv").unlink()
        prog = equiv_static.Program(self.dir / "orig.exe", self.dir)
        self.assertNotEqual(equiv_static.facts_sha256(prog.protos, None, on["facts"]), on["facts_sha256"])

    def test_a_c_string_reader_of_the_crt(self):
        on, off = self.caller("_strlen")
        self.assertEqual(on["verdict"], "proven", on.get("why"))
        self.assertIn(["rule", "literal_pair", 1], on["facts"])
        self.assertEqual(off["verdict"], "not proven", off.get("why"))

    def test_a_pointer_to_a_local_that_holds_it(self):
        """the literal's address in a local, the local's address to a callee that reads it (G: return *(int *)s - the
        address's bytes): out of scope even for a parameter the journal names. (A callee that reaches nothing through
        it - footprint 0 - is given no such object: the address is not seen)"""
        f = bytes.fromhex("51" "c7042400204000" "8d0424" "50") + b"\xe8" + struct.pack("<i", 0x401040 - 0x401011) + \
            bytes.fromhex("83c408c3")
        self.cstr = ["s"]
        prog = self.program(f.ljust(0x40, b"\xcc") + bytes.fromhex("8b4424048b00c3"), b"AB\0",
                            {0x401000: "int __cdecl F(void)", 0x401040: "int __cdecl G_00401040(void * s)"})
        on, _ = self.both(prog, 'extern "C" int G_00401040(void *s);\n'
                                'extern "C" int F_00401000() { const char *volatile p = "AB"; '
                                'return G_00401040((void *)&p); }\n')
        self.assertEqual(on["verdict"], "out of scope", on.get("why"))
        self.assertIn("a stack object holding a string literal's address", on["why"])

    def test_a_constant_offset_past_the_literal(self):
        """"AB" from a noinline helper, [eax+3] - the offset folded into a constant past the
        literal kept no mark of it under @3 (proven; the sandbox: A 88, B 0). @4: the literal's base symbol stays"""
        prog = self.program(bytes.fromhex("0fb60503204000c3"), b"AB\0X\0", {0x401000: "int __cdecl F(void)"})
        on, _ = self.both(prog, 'extern "C" __declspec(noinline) const char *Literal() { return "AB"; }\n'
                                'extern "C" int F_00401000() { return (unsigned char)Literal()[3]; }\n')
        self.assertEqual(on["verdict"], "out of scope", on.get("why"))
        self.assertIn("past its end", on["why"])

    def test_a_pointer_to_the_argument_slot_holding_it(self):
        """strcmp(&slot, literal) - the first argument points at the second's slot, whose bytes
        are the literal's address (" " at 0x00402000 the empty string, B's copy "0..."): @3 took the call's own
        argument slots for unreachable (proven; the sandbox: A -32, B 16). @4: a stack object over a slot holding it
        goes to no callee"""
        f = bytes.fromhex("680020400089e050") + b"\xe8" + struct.pack("<i", 0x401040 - 0x40100d) + \
            bytes.fromhex("83c408c3")
        g = bytes.fromhex("8b4c24048b5424080fb6013a02750884c0740a4142ebf10fb6122bc2c333c0c3")  # strcmp
        self.buffers = '0x00401040,a,4,"the slot"\n'  # (true of both runs: strcmp reads within the 4-byte slot)
        prog = self.program(f.ljust(0x40, b"\xcc") + g, b" \0", {
            0x401000: "int __cdecl F(void)", 0x401040: "int __cdecl strcmp(const char * a, const char * b)"})
        on, _ = self.both(prog, 'extern "C" int strcmp_00401040(const char *, const char *);\n'
                                'extern "C" __declspec(noinline) const char *Literal() { return " "; }\n'
                                'extern "C" __declspec(naked) int F_00401000() {\n'
                                '  __asm { call Literal\n push eax\n mov eax, esp\n push eax\n call strcmp_00401040\n'
                                ' add esp, 8\n ret }\n}\n')
        self.assertEqual(on["verdict"], "out of scope", on.get("why"))
        self.assertIn("a stack object holding a string literal's address", on["why"])

    def test_a_read_past_the_literal(self):
        prog = self.program(bytes.fromhex("8b4424040fb68000204000c3"), b"AB\0X\0",  # return original_data[i]
                            {0x401000: "int __cdecl F(int i)"})
        on, off = self.both(prog, 'extern "C" int F_00401000(int i) { return (unsigned char)"AB"[i]; }\n')
        self.assertEqual(on["verdict"], "out of scope", on.get("why"))
        self.assertIn("string literal at an offset not known", on["why"])  # i not known
        self.assertEqual(off["verdict"], "not proven", off.get("why"))


class VaListMadeUp(unittest.TestCase):
    """va_list_size and va_area on a made-up program (class_va_list.md): F(buf, fmt, ...) hands its va_start - the
    argument end, ESP0+0xc - to the CRT's _vsprintf; the database's va_list is 4 bytes"""
    F = bytes.fromhex("8d44240c" "50" "ff74240c" "ff74240c") + b"\xe8" + struct.pack("<i", 0x401040 - 0x401012) + \
        bytes.fromhex("83c40cc3")
    G = bytes.fromhex("8b44240c" "8b4c2404" "8b0488" "c3")  # return a[b]: what it reaches through a not known
    setUp, tearDown, program = LiteralPairMadeUp.setUp, LiteralPairMadeUp.tearDown, LiteralPairMadeUp.program

    def run_va(self, callee="_vsprintf", root="int __cdecl F(char * buf, char * fmt, ...)", start="fmt", off=None,
               disabled=()):
        import equiv_rules
        import equiv_static
        from retools.platform import msvc
        from retools.rewrite import link
        prog = self.program(self.F.ljust(0x40, b"\xcc") + self.G, b"\0", {
            0x401000: root, 0x401040: f"int __cdecl {callee}(char * b, char * f, va_list a)"})
        prog.protos.type_size = lambda name: 4 if name == "va_list" else None  # (the database's: no bridge here)
        va = f"(va_list)((char *)&{start} + 4)" if off is None else off
        r = msvc.compile_text('#include <stdarg.h>\nextern "C" int G_00401040(char *b, const char *f, va_list a);\n'
                              'extern "C" int F_00401000(char *buf, const char *fmt, ...) '
                              f'{{ return G_00401040(buf, fmt, {va}); }}\n',
                              "/nologo /c /O2 /GS- /Zl /TP", [], msvc.vcvars_bat())
        self.assertTrue(r.ok, r.output)
        code, placed = link.link(r.obj, 0x401000, {})
        with equiv_rules.disabled(*disabled):
            return equiv_static.check_linked(prog, code, placed, 0x401000)

    def test_the_argument_end_to_a_va_list_reader(self):
        r = self.run_va()
        self.assertEqual(r["verdict"], "proven", r.get("why"))
        for f in (["rule", "va_list_size", 1], ["rule", "va_area", 1], ["type", "va_list"]):
            self.assertIn(f, r["facts"])
        self.assertIn("unknown size (va_list)", self.run_va(disabled=("va_list_size",))["why"])
        self.assertNotEqual(self.run_va(disabled=("va_area",))["verdict"], "proven")

    def test_not_a_reader_not_the_end_not_variadic(self):
        self.assertNotEqual(self.run_va(callee="G")["verdict"], "proven")  # any function taking a va_list
        self.assertNotEqual(self.run_va(off="(va_list)&fmt")["verdict"], "proven")  # not the argument end
        r = self.run_va(root="int __cdecl F(char * buf, char * fmt, int x)")  # not variadic: an object of its own
        self.assertNotIn(["rule", "va_area", 1], r.get("facts") or [])


class VaFormatMadeUp(unittest.TestCase):
    """va_format_size on a made-up program: F(x) hands &x as the va_list of _vsprintf_s (its code reads it at a
    variable offset: no footprint) with a format of the original's .rdata; the replacement a local copy of x"""
    G = bytes.fromhex("8b442410" "8b4c2408" "8b0488" "c3")
    PROTOS = {0x401000: "int __cdecl F(int x)", 0x401040: "int __cdecl _vsprintf_s(char * b, int n, char * f, va_list a)"}
    setUp, tearDown, program = LiteralPairMadeUp.setUp, LiteralPairMadeUp.tearDown, LiteralPairMadeUp.program

    def run_f(self, fmt_at, disabled=()):
        import equiv_rules
        import equiv_static
        from retools.platform import msvc
        from retools.rewrite import link
        f = bytes.fromhex("8d442404" "50" "68") + struct.pack("<I", fmt_at) + bytes.fromhex("6a14" "6a00") + \
            b"\xe8" + struct.pack("<i", 0x401040 - 0x401013) + bytes.fromhex("83c410c3")
        prog = self.program(f.ljust(0x40, b"\xcc") + self.G, b"%d\0%d %d\0%n\0", self.PROTOS)
        prog.protos.type_size = lambda name: 4 if name == "va_list" else None  # (the database's: no bridge here)
        r = msvc.compile_text('#include <stdarg.h>\n'
                              'extern "C" int G_00401040(char *b, int n, const char *f, va_list a);\n'
                              'extern "C" int F_00401000(int x) { int n = x; '
                              f'return G_00401040(0, 20, (const char *)0x{fmt_at:08x}, (va_list)&n); }}\n',
                              "/nologo /c /O2 /GS- /Zl /TP", [], msvc.vcvars_bat())
        self.assertTrue(r.ok, r.output)
        code, placed = link.link(r.obj, 0x401000, {})
        with equiv_rules.disabled(*disabled):
            return equiv_static.check_linked(prog, code, placed, 0x401000)

    def test_the_bytes_the_format_takes(self):
        r = self.run_f(0x402000)  # "%d": 4 bytes, x on both sides
        self.assertEqual(r["verdict"], "proven", r.get("why"))
        self.assertIn(["rule", "va_format_size", 2], r["facts"])
        self.assertNotEqual(self.run_f(0x402000, disabled=("va_format_size",))["verdict"], "proven")

    def test_more_than_the_object_or_a_format_not_known(self):
        self.assertNotEqual(self.run_f(0x402003)["verdict"], "proven")  # "%d %d": 8 bytes, past x on A's side
        r = self.run_f(0x402009)  # "%n"
        self.assertNotEqual(r["verdict"], "proven")
        self.assertNotIn(["rule", "va_format_size", 2], r.get("facts") or [])


class ImportBuffersMadeUp(unittest.TestCase):
    """import_buffers on made-up programs: F hands stack objects to an import (CALL through its IAT word, __stdcall)
    - Imp(int a, int *out), Imp2(char *buf, int *cb) - whose code nobody has; equiv_buffers.csv's rows by its name"""
    setUp, tearDown = LiteralPairMadeUp.setUp, LiteralPairMadeUp.tearDown

    class Bridge:  # the externals and the IAT word's name, as the bridge gives them
        def __init__(self, slot, proto):
            self.slot, self.proto = slot, proto

        def call(self, what, **kw):
            if what == "externals":
                name = self.proto.split("(")[0].split()[-1]
                return [{"name": name, "typed": True, "prototype": self.proto, "convention": "__stdcall",
                         "stack_bytes": 8}]
            if what == "resolve" and int(kw["at"], 16) == self.slot:
                return {"name": f"PTR_{self.proto.split('(')[0].split()[-1]}_{self.slot:08x}"}
            return {}

    def run_f(self, code, proto, source, rows, disabled=()):
        import equiv_rules
        import equiv_static
        from pe_fixture import imports, pe32, section_rva
        from retools.platform import msvc
        from retools.rewrite import link
        name = proto.split("(")[0].split()[-1]
        idata, slots, iat = imports(section_rva(1), {"T.dll": [name]})
        slot = 0x400000 + slots[("T.dll", name)]
        d = Path(tempfile.mkdtemp(dir=self.tmp))
        (d / "equiv_buffers.csv").write_text("address,pointer,bytes,why\n" + "".join(
            f'{name},{p},{b},"a test\'s claim"\n' for p, b in rows), encoding="utf-8")
        (d / "names.csv").write_text("address,kind,name\n0x00401000,func,F\n", encoding="utf-8")
        (d / "names_signatures.csv").write_text('address,function,prototype\n0x00401000,F,"int __cdecl F(void)"\n',
                                                encoding="utf-8")
        exe = d / "orig.exe"
        exe.write_bytes(pe32({".text": (code(slot), 0x60000020), ".idata": (idata, 0xC0000040)}, entry=".text",
                             directories={1: (section_rva(1), len(idata)), 12: iat}))
        prog = equiv_static.Program(exe, d)
        prog.protos.bridge = self.Bridge(slot, proto)
        r = msvc.compile_text(f"typedef {proto.replace(name, '(__stdcall *PF)')};\n" +
                              source.replace("IMP", f"(*(PF *)0x{slot:08x})"),
                              "/nologo /c /O2 /GS- /Zl /TP", [], msvc.vcvars_bat())
        self.assertTrue(r.ok, r.output)
        code_b, placed = link.link(r.obj, 0x401000, {})
        with equiv_rules.disabled(*disabled):
            return equiv_static.check_linked(prog, code_b, placed, 0x401000)

    @staticmethod
    def out_code(slot):  # int x = 5; Imp(0, &x); return x
        return bytes.fromhex("83ec04" "c7042405000000" "8d0424" "50" "6a00" "ff15") + struct.pack("<I", slot) + \
            bytes.fromhex("8b0424" "83c404" "c3")

    OUT_SRC = 'extern "C" int F_00401000() { int x = 5; IMP(0, &x); return x; }\n'

    def test_a_parameter_the_row_names(self):
        proto = "int Imp(int a, int * out)"
        r = self.run_f(self.out_code, proto, self.OUT_SRC, [("out", 4)])
        self.assertEqual(r["verdict"], "proven", r.get("why"))
        self.assertIn(["rule", "import_buffers", 1], r["facts"])
        self.assertIn(["import_buffer", "Imp"], r["facts"])
        off = self.run_f(self.out_code, proto, self.OUT_SRC, [("out", 4)], disabled=("import_buffers",))
        self.assertNotEqual(off["verdict"], "proven", off.get("why"))
        for rows in ([], [("a", 4)]):  # no row; a row of another parameter
            r = self.run_f(self.out_code, proto, self.OUT_SRC, rows)
            self.assertNotEqual(r["verdict"], "proven", r.get("why"))
            self.assertNotIn(["rule", "import_buffers", 1], r.get("facts") or [])

    @staticmethod
    def cb_code(n):  # int cb = n; char buf[8]; Imp2(buf, &cb); return *(int *)buf
        return lambda slot: bytes.fromhex("83ec0c" "c70424") + struct.pack("<I", n) + \
            bytes.fromhex("8d0424" "50" "8d442408" "50" "ff15") + struct.pack("<I", slot) + \
            bytes.fromhex("8b442404" "83c40c" "c3")

    def cb_src(self, n):
        return ('extern "C" int F_00401000() { int cb = %d; int buf[2]; IMP((char *)buf, &cb); return buf[0]; }\n'
                % n)

    def test_the_word_a_parameter_points_to(self):
        """Imp2's buf: [cb] bytes - the word at cb at the call (8: the buffer; 12: past A's frame)"""
        proto = "int Imp2(char * buf, int * cb)"
        rows = [("buf", "[cb]"), ("cb", 4)]
        r = self.run_f(self.cb_code(8), proto, self.cb_src(8), rows)
        self.assertEqual(r["verdict"], "proven", r.get("why"))
        self.assertIn(["rule", "import_buffers", 1], r["facts"])
        r = self.run_f(self.cb_code(12), proto, self.cb_src(12), rows)
        self.assertNotEqual(r["verdict"], "proven", r.get("why"))


class SehMadeUp(unittest.TestCase):
    """seh_unlink on a made-up program: F links a C++ EH record (PUSH -1; PUSH handler; MOV EAX,FS:[0]; PUSH EAX;
    MOV FS:[0],ESP), calls G, unlinks it and returns 0; the replacement calls G and returns 0 with no frame. Equal
    when the record's FuncInfo has no try block; a catch (nTryBlocks 1) is a way out the check does not see"""
    PROTOS = {0x401000: "int __cdecl F(void)", 0x401060: "int __cdecl G(void)"}
    setUp, tearDown, program = LiteralPairMadeUp.setUp, LiteralPairMadeUp.tearDown, LiteralPairMadeUp.program

    def text(self, tries, restore=bytes.fromhex("8b0c24")):
        f = bytes.fromhex("6aff" "6880104000" "64a100000000" "50" "64892500000000") + b"\xe8" + \
            struct.pack("<i", 0x401060 - 0x40101a) + restore + bytes.fromhex("64890d00000000" "83c40c" "33c0c3")
        handler = b"\xb8" + struct.pack("<I", 0x4010a0) + b"\xe9" + struct.pack("<i", 0x401060 - 0x40108a)
        info = struct.pack("<IIIII", 0x19930522, 1, 0, tries, 0)
        return f.ljust(0x60, b"\xcc") + bytes.fromhex("33c0c3").ljust(0x20, b"\xcc") + handler.ljust(0x20, b"\xcc") \
            + info

    def run_f(self, tries, disabled=(), restore=bytes.fromhex("8b0c24")):
        import equiv_rules
        import equiv_static
        from retools.platform import msvc
        from retools.rewrite import link
        prog = self.program(self.text(tries, restore), b"\0", self.PROTOS)
        r = msvc.compile_text('extern "C" int G_00401060(void);\n'
                              'extern "C" int F_00401000(void) { G_00401060(); return 0; }\n',
                              "/nologo /c /O2 /GS- /Zl /TP", [], msvc.vcvars_bat())
        self.assertTrue(r.ok, r.output)
        code, placed = link.link(r.obj, 0x401000, {})
        with equiv_rules.disabled(*disabled):
            return equiv_static.check_linked(prog, code, placed, 0x401000)

    def test_a_frame_without_a_try_block(self):
        r = self.run_f(0)
        self.assertEqual(r["verdict"], "proven", r.get("why"))
        self.assertIn(["rule", "seh_unlink", 1], r["facts"])
        self.assertEqual(self.run_f(0, disabled=("seh_unlink",))["verdict"], "not proven")

    def test_a_catch_or_another_head_is_not_taken(self):
        r = self.run_f(1)  # try { G(); } catch (...) against G(): an exception G throws is caught on one side only
        self.assertEqual(r["verdict"], "not proven", r.get("why"))
        self.assertNotIn(["rule", "seh_unlink", 1], r.get("facts") or [])
        r = self.run_f(0, restore=bytes.fromhex("33c9"))  # XOR ECX,ECX: another value put back, not the entry's head
        self.assertEqual(r["verdict"], "not proven", r.get("why"))


class WrapperMadeUp(unittest.TestCase):
    """wrapper_follow on a made-up program: F(x) calls W(7, x), a straight wrapper - G(b, a, 0x14) - and the
    replacement calls G itself"""
    F = bytes.fromhex("ff742404" "6a07") + b"\xe8" + struct.pack("<i", 0x401040 - 0x40100b) + bytes.fromhex("83c408c3")
    W = bytes.fromhex("6a14" "ff742408" "ff742410") + b"\xe8" + struct.pack("<i", 0x401060 - 0x40104f) + \
        bytes.fromhex("83c40cc3")
    G = bytes.fromhex("8b442404c3")
    PROTOS = {0x401000: "int __cdecl F(int x)", 0x401040: "int __cdecl W(int a, int b)",
              0x401060: "int __cdecl G(int p, int q, int r)"}
    setUp, tearDown, program = LiteralPairMadeUp.setUp, LiteralPairMadeUp.tearDown, LiteralPairMadeUp.program

    def run_w(self, body, w=None, disabled=()):
        import equiv_rules
        import equiv_static
        from retools.platform import msvc
        from retools.rewrite import link
        w = self.W if w is None else w
        prog = self.program(self.F.ljust(0x40, b"\xcc") + w.ljust(0x20, b"\xcc") + self.G, b"\0", self.PROTOS)
        r = msvc.compile_text('extern "C" int G_00401060(int p, int q, int r);\n'
                              'extern "C" int W_00401040(int a, int b);\n'
                              f'extern "C" int F_00401000(int x) {{ {body} }}\n',
                              "/nologo /c /O2 /GS- /Zl /TP", [], msvc.vcvars_bat())
        self.assertTrue(r.ok, r.output)
        code, placed = link.link(r.obj, 0x401000, {})
        with equiv_rules.disabled(*disabled):
            return equiv_static.check_linked(prog, code, placed, 0x401000)

    def test_what_the_wrapper_calls(self):
        r = self.run_w("return G_00401060(x, 7, 0x14);")
        self.assertEqual(r["verdict"], "proven", r.get("why"))
        self.assertIn(["rule", "wrapper_follow", 2], r["facts"])
        self.assertEqual(self.run_w("return G_00401060(x, 7, 0x14);", disabled=("wrapper_follow",))["verdict"],
                         "not proven")

    def test_another_argument_a_branch_or_the_wrapper_itself(self):
        self.assertEqual(self.run_w("return G_00401060(x, 8, 0x14);")["verdict"], "not proven")  # caught inside
        branchy = bytes.fromhex("85c07400") + self.W[:-9] + b"\xe8" + struct.pack("<i", 0x401060 - 0x401053) + \
            bytes.fromhex("83c40cc3")  # TEST EAX,EAX; JZ +0: no straight run, not followed
        r = self.run_w("return G_00401060(x, 7, 0x14);", w=branchy)
        self.assertEqual(r["verdict"], "not proven", r.get("why"))
        self.assertNotIn(["rule", "wrapper_follow", 2], r.get("facts") or [])
        r = self.run_w("return W_00401040(7, x);")  # both call it: a call compared, as ever
        self.assertEqual(r["verdict"], "proven", r.get("why"))
        self.assertNotIn(["rule", "wrapper_follow", 2], r["facts"])


class Gate(unittest.TestCase):
    """rt_proven.import_proven on a solution of the test's own (named demo): its headers, a source with a register
    convention shipped through the header's hook"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.sol, self.match = self.tmp / "sol", self.tmp / "match"
        Naming.of_dict({}, "demo").write(self.sol)
        for h, text in zip(HEADERS, ("namespace demo\n{\nstruct Rec;\n}\n", DEMO_H,
                                     Naming().render(rt_vs.REPLACE_H))):
            (self.sol / h).parent.mkdir(parents=True, exist_ok=True)
            (self.sol / h).write_text(text, encoding="utf-8")
        self.src = self.match / "round9" / "src" / f"{F:08x}.cpp"
        self.src.parent.mkdir(parents=True)
        self.src.write_text(SOURCE, encoding="utf-8", newline="\n")
        (self.sol / "src" / "lib").mkdir(parents=True)
        (self.sol / "src" / "lib" / "helper.hpp").write_text("inline int Helper() { return 1; }\n", encoding="utf-8")
        self.deps = HEADERS + ["src/lib/helper.hpp"]  # as the compile's manifest lists them (a .hpp too)
        self.ctx = {"deps": self.deps, "header_sha256": rt_proven.header_sha256(self.sol, self.deps),
                    "binary_sha256": "BIN", "compiler_version": "19.0", "tool_sha256": rt_proven.tool_sha256(),
                    "journal_sha256": "J"}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def record(self, **kw):
        body = rt_proven.shipped_body(SOURCE, F, "Obj_Clear_00401ab0", rt_proven.hook_of(self.sol, F))
        r = {"addr": f"0x{F:08x}", "name": "Obj::Clear", "round": str(self.match / "round9"),
             "source": str(self.src), "source_sha256": hashlib.sha256(SOURCE.encode()).hexdigest(),
             "body_sha256": rt_proven.sha(body), "verdict": "proven"} | self.ctx | kw
        (self.match / rt_proven.RECORDS).write_text(json.dumps(r) + "\n", encoding="utf-8")

    def gate(self, skip=()):
        return rt_proven.import_proven(self.sol, self.match, {F}, set(skip), "BIN", "19.0", (), rt_vs.matched_path,
                                       journal="J")

    def change_hook(self):  # the program header's RT_HOOK for the function: a NOP more
        h = self.sol / "gen" / "demo.h"
        text = h.read_text(encoding="utf-8")
        j = text.index("__asm", text.index("#define RT_HOOK_Obj__Clear"))
        h.write_text(text[:j] + "__asm nop " + text[j:], encoding="utf-8")

    def files(self, *where):
        d = self.sol / "src" / Path(*where)
        return sorted(p.relative_to(d).as_posix() for p in d.rglob("*.cpp")) if d.is_dir() else []

    def test_a_proven_record_is_taken_into_release(self):
        self.record()
        p, u, notes = self.gate()
        self.assertEqual((p, u, notes), ({F}, set(), []))
        self.assertEqual(self.files("proven"), ["Obj/00401ab0_Clear.cpp"])
        text = (self.sol / "src" / "proven" / "Obj" / "00401ab0_Clear.cpp").read_text(encoding="utf-8")
        self.assertIn(f"// {rt_proven.TAG} 0x00401ab0\n#define RT_SELF_00401ab0\n", text)
        self.assertTrue(text.endswith("RT_REPLACE(0x00401ab0, Obj__Clear_hook);\n"))

    def test_proven_by_formula_is_taken_and_says_so(self):
        self.record(verdict="proven-float")
        p, u, _ = self.gate()
        self.assertEqual((p, u), ({F}, set()))  # by rule, no row in the registry (the user's decision, 2026-11-01)
        text = (self.sol / "src" / "proven" / "Obj" / "00401ab0_Clear.cpp").read_text(encoding="utf-8")
        self.assertIn("floating-point rounding apart", text.splitlines()[0])

    def left(self, sha_of_source=None):
        s = sha_of_source or hashlib.sha256(SOURCE.encode()).hexdigest()
        (self.sol / "gen" / rt_proven.MATCHED_LEFT).write_text(f"0x{F:08x}\t{s}\n", encoding="utf-8")

    def test_matched_not_refuted_goes_to_release(self):
        """the user's decision, 2026-11-01: matched with VS2005, the checker stopped at its own limit"""
        self.left()
        for kw in ({"verdict": "out of scope", "why": "more than 6000 instructions"},
                   {"verdict": "not proven", "why": "no difference, with the extents of stack objects assumed"},
                   {"verdict": "not proven", "why": "from (A 1, B 2) the two sides part: A to cut 0x00401003, B to EXIT"},
                   {"verdict": "not proven", "why": "memory at the return differs (from (A 1, B 2)) (Z3: unknown)"}):
            with self.subTest(kw):
                self.record(rule_version=4, **kw)
                self.assertEqual(self.gate()[:2], ({F}, set()))

    def test_matched_with_a_concrete_difference_stays_unproven(self):
        self.left()
        for kw in ({"verdict": "not proven", "why": "EDX, which a caller may read (the prototype says int F())"},
                   {"verdict": "not proven", "why": "return value EAX differs (from (A 1, B 2))"},
                   {"verdict": "not proven", "why": "from (A 1, B 2) the two sides part: A to cut 0x00401000, B to "
                                                    "TRAP_NULL; the memory there differs"},
                   {"verdict": "out of scope", "why": "x", "symex": {"symex": "counterexample", "why": "eax 1"}}):
            with self.subTest(kw):
                self.record(**kw)
                self.assertEqual(self.gate()[:2], (set(), {F}))

    def test_a_limit_said_by_a_rule_found_unsound_says_nothing(self):
        self.left()
        self.record(verdict="not proven", why="no difference, with the extents of stack objects assumed", rule_version=2)
        self.assertEqual(self.gate()[:2], (set(), {F}))

    def test_an_error_of_equiv_symex_is_no_second_opinion(self):
        """tail-symex's defect 1: rt_equiv.Spec.gap failed on every replay, verdict "error", and it passed the gate"""
        self.record(symex={"symex": "error", "why": "AttributeError"})
        self.assertEqual(self.gate()[:2], (set(), {F}))
        self.assertFalse(rt_proven.not_refuted({"verdict": "out of scope", "why": "x", "symex": {"symex": "error"}}))
        r = {"symex": {"symex": "error"}, "object_sha256": "o", "original_sha256": "b", "symex_seconds": 60}
        self.assertFalse(rt_proven.symex_reusable(r, "o", "b", 60, 1))  # never taken for the same object again
        r["symex"]["symex"] = "proven"
        self.assertTrue(rt_proven.symex_reusable(r, "o", "b", 60, 1))

    def test_no_answer_is_no_absence_of_a_difference(self):
        """a rule that slowed a check let a matched function past the refusal it had: a time limit, a dead
        process, a compile with no check after it say nothing; the last answer on this very object does"""
        from unittest import mock
        import equiv_static
        nr = rt_proven.not_refuted
        late = {"verdict": "out of scope", "why": rt_proven.BUDGET + "more than 300 s", "object_sha256": "o",
                "original_sha256": "b"}
        unknown = {"verdict": "not proven", "why": "memory differs (Z3: unknown)", "object_sha256": "o", "original_sha256": "b",
                   "rule_version": equiv_static.RULES}
        real = dict(unknown, why="return value EAX differs (from (A 1, B 2))")
        self.assertFalse(nr(late))
        self.assertFalse(nr(dict(late, why=rt_proven.DIED)))
        self.assertFalse(nr({"verdict": "out of scope", "why": "more than 6000 instructions", "partial": True}))
        self.assertFalse(nr(dict(late, why=rt_proven.BUDGET + "more than 300 s before the check")))
        self.assertTrue(nr(dict(late, former=unknown)))
        self.assertFalse(nr(dict(late, former=real)))  # the refusal stands
        self.assertFalse(nr(dict(late, former=dict(unknown, object_sha256="o2"))))  # of another object: says nothing
        self.assertFalse(nr(dict(late, former=dict(unknown, original_sha256="b2"))))
        self.assertFalse(nr(dict(late, object_sha256=None, former=dict(unknown, object_sha256=None))))
        self.assertFalse(nr(dict(late, former=dict(unknown, symex={"symex": "counterexample"}))))
        self.assertFalse(nr(dict(late, former=dict(late))))  # no answer on no answer
        # a refusal of a checker or a rule revoked: "no concrete difference" is just what it cannot say
        self.assertFalse(nr(dict(late, former=dict(unknown, rule_version=None))))
        self.assertFalse(nr(dict(late, former=dict(unknown, facts=[["rule", "icall_extents", 1]]))))
        tool = (equiv_static.RULES, "bad")
        with mock.patch.object(equiv_static, "UNSOUND_TOOLS", {tool}):
            self.assertFalse(nr(dict(late, former=dict(unknown, tool_sha256="bad"))))
            self.assertTrue(nr(dict(late, former=dict(unknown, tool_sha256="good"))))
        # bound to its facts, or it says nothing
        self.assertFalse(nr(dict(late, facts_sha256="other", former=dict(unknown, facts_sha256="F"))))
        # a limit of the checker's own stays the user's decision
        self.assertTrue(nr({"verdict": "out of scope", "why": "more than 6000 instructions"}))

    def test_matched_past_its_time_stays_unproven_without_an_answer(self):
        self.left()
        self.record(verdict="out of scope", why=rt_proven.BUDGET + "more than 300 s")
        self.assertEqual(self.gate()[:2], (set(), {F}))

    def test_a_failed_run_is_no_limit(self):
        self.assertFalse(rt_proven.not_refuted({"verdict": "error", "why": "TypeError"}))

    def test_not_refuted_without_the_match_of_this_source_stays_unproven(self):
        limit = {"verdict": "out of scope", "why": "more than 6000 instructions"}
        self.record(**limit)  # no gen/matched_left.tsv: not matched
        self.assertEqual(self.gate()[:2], (set(), {F}))
        self.left("another source")
        self.assertEqual(self.gate()[:2], (set(), {F}))

    def test_not_proven_or_a_counterexample_goes_to_unproven(self):
        for kw in ({"verdict": "not proven", "why": "memory differs"},
                   {"symex": {"symex": "counterexample", "why": "eax 1, the new code 0"}}):
            with self.subTest(kw):
                self.record(**kw)
                p, u, _ = self.gate()
                self.assertEqual((p, u), (set(), {F}))
                self.assertEqual(self.files("proven"), [])
                self.assertEqual(self.files("unproven", "static"), ["Obj/00401ab0_Clear.cpp"])

    def test_a_stale_record_is_refused(self):
        cases = {"the source changed": lambda: self.src.write_text(SOURCE.replace(">= 8", "> 8"), encoding="utf-8"),
                 "another checker": lambda: self.record(tool_sha256="0" * 64),
                 "other headers": lambda: self.record(header_sha256="0" * 64),
                 "a .hpp it includes changed (the review's case)": lambda: (
                     self.sol / "src" / "lib" / "helper.hpp").write_text("inline int Helper() { return 2; }\n",
                                                                       encoding="utf-8"),
                 "a header of it shadowed": lambda: (self.sol / "gen" / "helper.hpp").write_text(
                     "inline int Helper() { return 1; }\n", encoding="utf-8"),
                 "no include manifest": lambda: self.record(deps=None),
                 "its RT_HOOK macro changed": self.change_hook,
                 "another program": lambda: self.record(binary_sha256="OTHER"),
                 "another compiler": lambda: self.record(compiler_version="19.1"),
                 "other prototypes or buffers in the database": lambda: self.record(journal_sha256="K")}
        for what, spoil in cases.items():
            with self.subTest(what):
                (self.sol / "src" / "lib" / "helper.hpp").write_text("inline int Helper() { return 1; }\n",
                                                                     encoding="utf-8")
                (self.sol / "gen" / "helper.hpp").unlink(missing_ok=True)
                (self.sol / "gen" / "demo.h").write_text(DEMO_H, encoding="utf-8")
                self.record()
                self.src.write_text(SOURCE, encoding="utf-8", newline="\n")
                self.assertEqual(self.gate()[0], {F})  # fresh: taken
                spoil()
                p, u, notes = self.gate()
                self.assertEqual((p, u), (set(), set()))
                self.assertEqual(len(notes), 1, notes)
                self.assertEqual(self.files("proven") + self.files("unproven", "static"), [])

    def test_an_address_the_export_has_no_label_for_is_refused(self):
        self.record()
        pub = self.sol / "gen" / "asm" / "public.inc"
        pub.parent.mkdir(parents=True)
        pub.write_text("PUBLIC L00401ab0\n", encoding="utf-8")  # no L00ca8240: Destroy would not link
        p, u, notes = self.gate()
        self.assertEqual((p, u), (set(), set()))
        self.assertIn("0x00ca8240", notes[0][1])
        pub.write_text("PUBLIC L00401ab0\nPUBLIC L00ca8240\n", encoding="utf-8")
        self.assertEqual(self.gate()[0], {F})

    def test_a_function_taken_otherwise_is_left_alone(self):
        self.record()
        stale = self.sol / "src" / "proven" / "Old" / "00401ab0_Old.cpp"  # an earlier run's copy: gone
        stale.parent.mkdir(parents=True)
        stale.write_text("// old\n", encoding="utf-8")
        self.assertEqual(self.gate(skip={F})[:2], (set(), set()))
        self.assertEqual(self.files("proven"), [])


if __name__ == "__main__":
    unittest.main()
