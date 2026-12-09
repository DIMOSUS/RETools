"""retools.platform.msvc with the compilers of this machine: a compile's object, messages and the files it read
(nested includes too) in one CompileResult; a source that does not compile; two toolchains in one process - the
current Visual Studio and a compiler folder of its own (a project's match_cl: a skip without one) - neither
standing in for the other, either order.

    .venv\\Scripts\\python.exe tests\\compile_test.py
"""
import importlib.util
import json
import os
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(Path(__file__).resolve().parent)]
from retools.core.naming import Naming  # noqa: E402
from retools.formats import coff  # noqa: E402
from retools.platform import msvc  # noqa: E402

FLAGS = "/nologo /c /O2 /GS- /Zl /TP"
SOURCE = '#include "outer.h"\nextern "C" int __cdecl F_00401000(int a) { return helper(a); }\n'


def comp_id(obj):
    """the @comp.id symbol's value: the compiler that made the object"""
    return next(s["value"] for s in coff.read_object(obj)[1] if s and s["name"] == "@comp.id")


def legacy_cl():
    """a compiler folder of its own: the first project's match_cl (rt.json) that has a cl.exe"""
    for f in sorted((ROOT / "projects").glob("*/rt.json")):
        try:
            cl = json.loads(f.read_text(encoding="utf-8")).get("match_cl")
        except ValueError:
            continue
        if cl and cl != msvc.MODERN and (Path(cl) / "cl.exe").exists():
            return cl
    return None


class Compile(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vcvars = msvc.vcvars_bat()
        cls.tmp = tempfile.TemporaryDirectory()
        cls.inc = Path(cls.tmp.name) / "inc"
        (cls.inc / "detail").mkdir(parents=True)
        (cls.inc / "outer.h").write_text('#include "detail/inner.h"\n', encoding="utf-8")
        (cls.inc / "detail" / "inner.h").write_text("inline int helper(int a) { return a * 3 + 1; }\n",
                                                    encoding="utf-8")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_object_messages_and_what_it_read(self):
        r = msvc.compile_text(SOURCE, FLAGS, [self.inc], self.vcvars, includes=True)
        self.assertTrue(r.ok, r.output)
        self.assertIn(str((self.inc / "outer.h").resolve()), r.includes)
        self.assertIn(str((self.inc / "detail" / "inner.h").resolve()), r.includes)  # nested
        self.assertNotIn("Note: including file", r.output)
        self.assertIn(f"/I{self.inc}", r.args)
        self.assertTrue(any(s and s["name"] == "_F_00401000" for s in coff.read_object(r.obj)[1]))

    def test_a_source_that_does_not_compile(self):
        r = msvc.compile_text("int f( {", FLAGS, [], self.vcvars)
        self.assertFalse(r.ok)
        self.assertIn("error", r.output)

    @unittest.skipUnless(legacy_cl(), "no compiler folder of its own (a project's match_cl)")
    def test_two_toolchains_in_one_process(self):
        cl = legacy_cl()
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "s.cpp"
            src.write_text('extern "C" int __cdecl F_00401000(int a) { return a + 1; }\n', encoding="utf-8")
            modern = msvc.compile_text(src.read_text(encoding="utf-8"), FLAGS, [], self.vcvars)
            old = msvc.compile_file(src, d, cl, FLAGS)
            again = msvc.compile_text(src.read_text(encoding="utf-8"), FLAGS, [], self.vcvars)
        self.assertTrue(modern.ok and old.ok and again.ok, (modern.output, old.output))
        self.assertNotEqual(comp_id(modern.obj), comp_id(old.obj))  # each object of its own compiler
        self.assertEqual(comp_id(modern.obj), comp_id(again.obj))  # the old one did not take the place
        self.assertNotEqual(msvc.modern_version(self.vcvars), msvc.legacy_version(cl))
        self.assertEqual(Path(old.compiler).parent.resolve(), Path(cl).resolve())
        self.assertNotIn(str(Path(cl)).lower(), msvc.vcvars_env(self.vcvars)["env"]["PATH"].lower())


@unittest.skipUnless(importlib.util.find_spec("unicorn"), "unicorn not installed (equiv_source: rt_equiv's sandbox)")
class Receipt(unittest.TestCase):
    """equiv_source.build: the compile and the link of a solution source handed on as they are - the CompileResult
    (object, the files it read, the recipe) with the linked code - and the pair forms as before"""

    def test_build(self):
        import types
        import equiv_source
        import rt_vs
        d = Path(tempfile.mkdtemp())
        (d / "rt_replace.h").write_text(Naming().render(rt_vs.REPLACE_H), encoding="utf-8")
        text = '#include "rt_replace.h"\nextern "C" int __cdecl Fn(int a) { return a + 1; }\nRT_REPLACE(0x00401000, Fn);\n'
        rt = types.SimpleNamespace(vcvars_bat=msvc.vcvars_bat)
        b = equiv_source.build(text, 0x00401000, [d], {}, rt)
        self.assertTrue(b.compile.ok)
        self.assertIn(str((d / "rt_replace.h").resolve()).lower(), [p.lower() for p in b.compile.includes])
        self.assertIn("/O2", b.compile.args)
        self.assertEqual(b.pointer, "_rt_r_0x00401000")
        self.assertEqual(equiv_source.code_of(text, 0x00401000, [d], {}, rt), (b.code, b.placed))
        # a string literal of the source is known as one, whole (rt_equiv.same_literal: review 2737f4b); an array
        # of the same bytes is not
        lit = text.replace("return a + 1;", 'static const char t[] = "AB\\0Y"; G_00402000("AB\\0X", t); return a;')
        lit = lit.replace('extern "C" int', 'extern "C" void __cdecl G_00402000(const char *, const char *);\n'
                          'extern "C" int')
        placed = equiv_source.build(lit, 0x00401000, [d], {}, rt).code
        self.assertEqual(sorted(placed.literals.values()), [b"AB\0X\0"])
        obj, out = equiv_source.compile_source(text, [d], rt)  # another compile: its own object (a time stamp)
        self.assertIsNotNone(obj)
        self.assertNotIn("error", out)
        self.assertEqual(equiv_source.include_manifest(text, [d], rt), list(b.compile.includes))

    def test_admission_compiles_a_shipped_text_once(self):
        """rt_proven.object_compiler: the object code of a shipped text with the solution's headers, kept in
        gen/objects.json - the same text and headers are not compiled again"""
        import types
        import rt_proven
        import rt_vs
        from retools.rewrite import link
        sol = Path(tempfile.mkdtemp())
        Naming.of_dict({}, "demo").write(sol)
        for rel, text in (("include/rt_replace.h", Naming().render(rt_vs.REPLACE_H)), ("gen/demo.h", "// header\n")):
            (sol / rel).parent.mkdir(parents=True, exist_ok=True)
            (sol / rel).write_text(text, encoding="utf-8")
        body = '#include "rt_replace.h"\nextern "C" int __cdecl Fn_00401000(int a) { return a + 1; }\n' \
               'RT_REPLACE(0x00401000, Fn_00401000);\n'
        rt = types.SimpleNamespace(vcvars_bat=msvc.vcvars_bat)
        got = rt_proven.object_compiler(sol, rt)(body, ["include/rt_replace.h"], 0x00401000)
        r = msvc.compile_text(body, __import__("equiv_source").FLAGS, [sol / "gen", sol / "include"], msvc.vcvars_bat())
        self.assertEqual(got, link.object_sha256(r.obj, 0x00401000))
        cache = json.loads((sol / "gen" / "objects.json").read_text(encoding="utf-8"))
        self.assertEqual(len(cache), len(link.OBJECT_CODE_VERSIONS))  # one compile, each form of its object code
        self.assertEqual(set(cache.values()), {got})  # (no data of many symbols: every form the same)
        with unittest.mock.patch("equiv_source.compile_result", side_effect=AssertionError("compiled again")):
            self.assertEqual(rt_proven.object_compiler(sol, rt)(body, ["include/rt_replace.h"], 0x00401000), got)
        # the options cl compiles with are in the key: another FLAGS or a _CL_ in the environment compiles again
        # (external review of 09f60da, P1-2: a cached object of other options was taken as the one compiled now)
        for patch in (unittest.mock.patch("equiv_source.FLAGS", __import__("equiv_source").FLAGS + " /DRT_OTHER=1"),
                      unittest.mock.patch.dict(os.environ, {"_CL_": "/DRT_OTHER=1"})):
            with patch, unittest.mock.patch("equiv_source.compile_result", side_effect=AssertionError("compiled")):
                with self.assertRaises(AssertionError):
                    rt_proven.object_compiler(sol, rt)(body, ["include/rt_replace.h"], 0x00401000)

    def test_admission_compiles_a_framed_function_with_its_frame(self):
        """a function of gen/framed.txt: its object code as the solution builds it - with the C++ EH frame"""
        import types
        import rt_proven
        import rt_vs
        from retools.rewrite import link
        sol = Path(tempfile.mkdtemp())
        Naming.of_dict({}, "demo").write(sol)
        for rel, text in (("include/rt_replace.h", Naming().render(rt_vs.REPLACE_H)), ("gen/demo.h", "// header\n")):
            (sol / rel).parent.mkdir(parents=True, exist_ok=True)
            (sol / rel).write_text(text, encoding="utf-8")
        body = ('#include "rt_replace.h"\nstruct G { int v; ~G(); };\nextern "C" void Ext_00402000(int);\n'
                'extern "C" int __cdecl Fn_00401000(int a) { G g; g.v = a; Ext_00402000(a); return g.v; }\n'
                'RT_REPLACE(0x00401000, Fn_00401000);\n')
        rt = types.SimpleNamespace(vcvars_bat=msvc.vcvars_bat)
        plain = rt_proven.object_compiler(sol, rt)(body, ["include/rt_replace.h"], 0x00401000)
        (sol / "gen" / "framed.txt").write_text("0x00401000\n", encoding="utf-8")
        framed = rt_proven.object_compiler(sol, rt)(body, ["include/rt_replace.h"], 0x00401000)
        r = msvc.compile_text(body, __import__("equiv_source").FLAGS + " /EHs /Zc:implicitNoexcept-",
                              [sol / "gen", sol / "include"], msvc.vcvars_bat())
        self.assertEqual(framed, link.object_sha256(r.obj, 0x00401000))
        self.assertNotEqual(framed, plain)
        # either way on demand (rt vsproj: does the frame change an equivalence's code?)
        self.assertEqual(rt_proven.object_compiler(sol, rt)(body, ["include/rt_replace.h"], 0x00401000, frame=False),
                         plain)
        no_dtor = body.replace("~G();", "")
        self.assertEqual(rt_proven.object_compiler(sol, rt)(no_dtor, ["include/rt_replace.h"], 0x00401000, frame=False),
                         rt_proven.object_compiler(sol, rt)(no_dtor, ["include/rt_replace.h"], 0x00401000))
        self.assertTrue(any(s and s["name"] == "___CxxFrameHandler3" for s in coff.read_object(r.obj)[1]))


class ObjectCode(unittest.TestCase):
    """retools.rewrite.link.object_sha256: the function's own code and data of a compile, nothing else of the object"""

    def sha(self, text, header="// h\n", version=None):
        from retools.rewrite import link
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "h.h").write_text(header, encoding="utf-8")
            r = msvc.compile_text('#include "h.h"\n' + text, "/nologo /c /O2 /GS- /Zl /TP", [d], msvc.vcvars_bat())
            self.assertTrue(r.ok, r.output)
            return link.object_sha256(r.obj, 0x00401000, version or link.OBJECT_CODE_VERSION)

    ADAPTER = ("static void *const %(n)s_target = reinterpret_cast<void *>(0x%(a)08x);\n"  # as RtBridge writes it
               "__declspec(naked) static int __cdecl %(n)s_call(int a0) {\n  __asm {\n"
               "    push ebx\n    push esi\n    push edi\n    push ebp\n    mov ebp, esp\n"
               "    push dword ptr [ebp + 20]\n    call dword ptr [%(n)s_target]\n    add esp, 4\n"
               "    pop ebp\n    pop edi\n    pop esi\n    pop ebx\n    ret\n  }\n}\n")

    def adapters(self, *pairs):
        return "".join(self.ADAPTER % {"n": n, "a": a} for n, a in pairs)

    def test_an_adapter_by_the_address_it_loads(self):
        """the program header's adapters: their _target constants one section of the object - a function calling one
        has the object of that one's address, not of the table (another adapter added, its own callee moved)"""
        f = 'extern "C" int F_00401000(int a)\n{\n\treturn Two_call(a) + 1;\n}\n'
        h = self.adapters(("One", 0x00402000), ("Two", 0x00403000))
        more = self.adapters(("Zero", 0x00405000), ("One", 0x00402000), ("Other", 0x00406000), ("Two", 0x00403000))
        first = self.sha(f, h)
        self.assertEqual(self.sha(f, more), first)
        self.assertNotEqual(self.sha(f, h, version=2), self.sha(f, more, version=2))  # the table whole: what it was
        self.assertNotEqual(self.sha(f, self.adapters(("One", 0x00402000), ("Two", 0x00403010))), first)
        self.assertNotEqual(self.sha(f.replace("Two_call", "One_call"), h), first)

    VA_ADAPTER = ("static void *const %(n)s_target = reinterpret_cast<void *>(0x%(a)08x);\n"  # a fixed-arity one
                  "__declspec(naked) static int __cdecl %(n)s_call2(int a0, ...) {\n  __asm {\n"
                  "    push ebx\n    push esi\n    push edi\n    push ebp\n    mov ebp, esp\n"
                  "    push dword ptr [ebp + 28]\n    push dword ptr [ebp + 24]\n    mov ecx, dword ptr [ebp + 20]\n"
                  "    call dword ptr [%(n)s_target]\n    add esp, 8\n"
                  "    pop ebp\n    pop edi\n    pop esi\n    pop ebx\n    ret\n  }\n}\n")

    def test_a_fixed_arity_adapter_by_its_slot(self):
        """a variadic function's id_call<n> (exactly n words, no copy of the stack): its slot alone too"""
        f = 'extern "C" int F_00401000(int a)\n{\n\treturn Two_call2(a, 5, 6) + 1;\n}\n'
        h = self.adapters(("One", 0x00402000)) + self.VA_ADAPTER % {"n": "Two", "a": 0x00403000}
        more = self.adapters(("Zero", 0x00405000)) + h
        self.assertEqual(self.sha(f, more), self.sha(f, h))
        self.assertNotEqual(self.sha(f, h.replace("0x00403000", "0x00403010")), self.sha(f, h))

    def test_ff_15_inside_other_instructions(self):
        """review of 8865f87: MOV DL,0xFF; ADC EAX,offset g_a assembles to B2 FF 15 <g_a> - its field after FF 15,
        but an ADC computing g_a's address, then a read of g_b next to it: another g_b, another object"""
        f = ('extern "C" __declspec(naked) int F_00401000()\n'
             '{\n\t__asm {\n\t\tmov dl, 0ffh\n\t\tadc eax, offset g_a\n\t\tmov eax, [eax + 4]\n\t\tret\n\t}\n}\n')
        h = 'extern "C" { volatile int g_a = 7; volatile int g_b = %d; }\n'
        self.assertNotEqual(self.sha(f, h % 1), self.sha(f, h % 9))

    def test_data_by_a_computed_address(self):
        """review of 927806c, P1: g_a's address plus 4*i reads g_b, its neighbour in the section - another g_b is
        another object (version 3 took g_a alone and gave both one hash); a named array the same"""
        f = ('extern "C" int F_00401000(unsigned i)\n'
             '{\n\tif (i >= 2) return 0;\n\treturn *(volatile int *)((unsigned)&g_a + 4 * i);\n}\n')
        h = 'extern "C" { volatile int g_a = 7; volatile int g_b = %d; }\n'
        self.assertEqual(self.sha(f, h % 1), self.sha(f, h % 1))
        self.assertNotEqual(self.sha(f, h % 1), self.sha(f, h % 9))
        t = ('static const int T[4] = {%d, 2, 3, 4};\nstatic const int U[2] = {5, %d};\n'
             'extern "C" int F_00401000(int a)\n{\n\treturn T[a & 3] + T[2];\n}\n')
        self.assertNotEqual(self.sha(t % (1, 6)), self.sha(t % (9, 6)))

    def test_the_slot_of_a_call_through_it(self):
        """slot_extent: a generated adapter's CALL dword ptr [slot] (adapter_call_at, decoded from its entry) of a
        named 4-byte symbol with no relocation in it - those 4 bytes; anything else, the section"""
        from retools.rewrite import link
        rdata = {"name": ".rdata", "data": bytes(12), "chars": 0x40000040, "relocs": []}
        syms = [{"name": ".rdata", "value": 0, "section": 1}, None, {"name": "?A_target", "value": 0, "section": 1},
                {"name": "?B_target", "value": 4, "section": 1}, {"name": "?Big", "value": 8, "section": 1}]
        call, jmp, mov = b"\x55\xff\x15" + bytes(4), b"\x55\xff\x25" + bytes(4), b"\x55\x8b\x05" + bytes(4)
        secs = [dict(rdata, data=bytes(16))]
        self.assertEqual(link.slot_extent(secs, syms, 3, 0, link.REL_DIR32, call, 3), (4, 8))
        self.assertIsNone(link.slot_extent(secs, syms, 2, 0, link.REL_DIR32, jmp, 3))  # no adapter jumps
        self.assertIsNone(link.slot_extent(secs, syms, 3, 0, link.REL_DIR32, mov, 3))  # a load: its value used
        # review of 8865f87: FF 15 at the seam of MOV DL,0xFF and ADC EAX,imm32 - no CALL there
        self.assertIsNone(link.slot_extent(secs, syms, 3, 0, link.REL_DIR32, b"\xb2\xff\x15" + bytes(4), 3))
        self.assertIsNone(link.slot_extent(secs, syms, 3, 0, link.REL_DIR32, b"\x90\xff\x15" + bytes(4), 3))
        self.assertIsNone(link.slot_extent(secs, syms, 3, 4, link.REL_DIR32, call, 3))  # [B_target + 4]
        self.assertIsNone(link.slot_extent(secs, syms, 4, 0, link.REL_DIR32, call, 3))  # 8 bytes to the end
        self.assertIsNone(link.slot_extent(secs, syms, 0, 4, link.REL_DIR32, call, 3))  # the section's own
        with_reloc = [dict(secs[0], relocs=[(4, 0, link.REL_DIR32)])]
        self.assertIsNone(link.slot_extent(with_reloc, syms, 3, 0, link.REL_DIR32, call, 3))

    def test_the_same_code_whatever_else_changes(self):
        f = ('extern "C" int __cdecl G_00402000(int);\n'
             'extern "C" int __cdecl F_00401000(int a)\n{\n\tswitch (a) { case 0: return G_00402000(1); case 1: return 7;'
             ' case 2: return 9; case 3: return 11; case 4: return 13; }\n\treturn a > 9 ? (int)"x"[0] : 2;\n}\n')
        first = self.sha(f)
        self.assertEqual(self.sha(f), first)  # another compile (another time stamp)
        self.assertEqual(self.sha(f, "// h, a comment changed\nstruct Other { int x; };\n"), first)
        self.assertEqual(self.sha(f + 'extern "C" int __cdecl H_00403000(int a) { return a - 1; }\n'), first)
        self.assertNotEqual(self.sha(f.replace("return 7", "return 8")), first)
        self.assertNotEqual(self.sha(f.replace('"x"', '"y"')), first)  # its own literal
        self.assertNotEqual(self.sha(f.replace("G_00402000(1)", "G_00402000(2)")), first)

    def test_a_helper_of_a_header_it_calls_counts(self):
        """the source unchanged, a function of the header changed: another behaviour, so another hash"""
        f = 'extern "C" int F_00401000()\n{\n\treturn Helper() + 2;\n}\n'
        h = 'extern "C" __declspec(noinline) inline int Helper() { return %d; }\n'
        self.assertEqual(self.sha(f, h % 1), self.sha(f, h % 1))
        self.assertNotEqual(self.sha(f, h % 1), self.sha(f, h % 9))

    def test_helpers_calling_each_other_end(self):
        """a cycle of helpers: walked once each"""
        h = ('extern "C" int B(int a);\n'
             'extern "C" __declspec(noinline) inline int A(int a) { return a ? B(a - 1) : %d; }\n'
             'extern "C" __declspec(noinline) inline int B(int a) { return a ? A(a - 2) : 5; }\n')
        f = 'extern "C" int F_00401000(int a)\n{\n\treturn A(a);\n}\n'
        self.assertNotEqual(self.sha(f, h % 1), self.sha(f, h % 2))

    def test_a_helper_it_does_not_reach_does_not_count(self):
        f = 'extern "C" int F_00401000()\n{\n\treturn 2;\n}\n'
        h = 'extern "C" __declspec(noinline) inline int Helper() { return %d; }\n'
        self.assertEqual(self.sha(f, h % 1), self.sha(f, h % 9))


class PackAsMsvc(unittest.TestCase):
    """the build driver's _layout under every #pragma pack form against cl's own offsetof"""
    CASES = [
        ("", 8),
        ("#pragma pack(1)\n", 1),
        ("#pragma pack(2)\n#pragma pack()\n", 8),
        ("#pragma pack(push, 1)\n", 1),
        ("#pragma pack(push, 1)\n#pragma pack(pop)\n", 8),
        ("#pragma pack(push, 1)\n#pragma pack(push, 2)\n#pragma pack(pop)\n", 1),
        ("#pragma pack(push, outer, 1)\n#pragma pack(push, inner, 2)\n#pragma pack(pop, outer)\n", 8),
        ("#pragma pack(push, outer, 1)\n#pragma pack(push, inner, 2)\n#pragma pack(pop, inner)\n", 1),
        ("#pragma pack(push, outer, 1)\n#pragma pack(push, 2)\n#pragma pack(push, 4)\n#pragma pack(pop, outer)\n", 8),
        ("#pragma pack(push, outer, 1)\n#pragma pack(pop, nosuch)\n", 1),
        ("#pragma pack(4)\n#pragma pack(push, outer)\n#pragma pack(1)\n#pragma pack(pop, outer)\n", 4),
        ("#pragma pack(push, outer, 1)\n#pragma pack(pop, outer, 2)\n", 2),
        ("#pragma pack(2)\n#pragma pack(pop)\n", 2),
    ]

    def test_offsets_are_cl_s(self):
        spec = importlib.util.spec_from_file_location("driver_p", ROOT / "retools" / "build" / "driver.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for pragmas, pack in self.CASES:
            with self.subTest(pragmas=pragmas):
                al = min(8, pack)
                text = (pragmas + "struct Named { char a; double b; };\n"
                        f"static_assert(__alignof(Named) == {al}, \"pack\");\n"
                        f"static_assert((unsigned long)&((Named *)0)->b == {al}, \"offset\");\n")
                r = msvc.compile_text(text, "/nologo /c /GS- /Zl /TP /wd4103 /wd4161 /wd4155", [], msvc.vcvars_bat())
                self.assertTrue(r.ok, r.output)
                self.assertEqual(mod._packed(pragmas, len(pragmas)), pack)
                self.assertEqual(mod._layout("char a; double b;", dict(mod._SIZES), mod._packed(pragmas, len(pragmas))),
                                 [("a", 0, 1), ("b", al, 8)])


class ComdatRelocations(unittest.TestCase):
    """the build driver's coffren (RTC3) on real objects: one member two sources define, differing only in a
    relocation"""

    def objs(self, *texts):
        import importlib.util
        spec = importlib.util.spec_from_file_location("driver_c", ROOT / "retools" / "build" / "driver.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        d = Path(tempfile.mkdtemp())
        out = []
        for k, text in enumerate(texts):
            r = msvc.compile_text(text, "/nologo /c /O2 /Gy /GS- /Zl /TP", [str(d)], msvc.vcvars_bat())
            self.assertTrue(r.ok, r.output)
            p = d / f"o{k}.obj"
            p.write_bytes(r.obj)
            out.append(str(p))
        return mod, out

    SHARED = ('extern int table[4];\nstruct Shared\n{\n\tint get() { return table[%d]; }\n};\n'
              'extern "C" int F(Shared *s) { return s->get(); }\n')
    STRING = ('struct Shared\n{\n\tconst char *get() { static const char *const t = "%s"; return t; }\n};\n'
              'extern "C" const char *F(Shared *s) { return s->get(); }\n')

    def test_the_same_member_passes(self):
        mod, objs = self.objs(self.SHARED % 1, self.SHARED % 1)
        mod.coffren(objs)

    def test_another_addend_stops(self):
        mod, objs = self.objs(self.SHARED % 0, self.SHARED % 1)
        with self.assertRaises(SystemExit):
            mod.coffren(objs)

    def test_another_local_literal_stops(self):
        mod, objs = self.objs(self.STRING % "one", self.STRING % "two")
        with self.assertRaises(SystemExit):
            mod.coffren(objs)

    def test_the_same_local_literal_passes(self):
        mod, objs = self.objs(self.STRING % "one", self.STRING % "one")
        mod.coffren(objs)


if __name__ == "__main__":
    unittest.main(verbosity=2)
