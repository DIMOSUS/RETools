"""Callee declarations by block kind (static members,
namespaces, calls in bodies, two-line and const/throw declarations), a hookless entry's own convention, the
database keyword of the function itself, the fast path's staleness over every journal, the proven-float review of
the built code.

    .venv/Scripts/python.exe tests/proven_review_test.py
"""
import hashlib
import json
import shutil
import sys
import tempfile
import types
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE)]
import rt_proven  # noqa: E402
import rt_vs  # noqa: E402
from retools.core.naming import Naming  # noqa: E402

rt_proven.use(Naming())  # these tests' solution has the default names (RT)

HEADERS = ["gen/rttypes.h", "gen/demo.h", "include/rt_replace.h"]
G_FN = "Get_00402000"
G_HOOK = ("G", """#define RT_HOOK_G(impl) \\
  __declspec(naked) static void G_hook() { \\
    __asm push ebp __asm mov ebp, esp \\
    __asm push eax __asm push ecx __asm push ebx __asm push esi __asm push edi \\
    __asm push esi __asm push eax __asm call impl __asm add esp, 8 \\
    __asm pop edi __asm pop esi __asm pop ebx __asm pop ecx __asm pop eax __asm pop ebp \\
    __asm ret 0 \\
  }
""")
F = 0x00401ab0
# the program header of a solution named demo: Obj::Clear (F) with a register convention and its hook, Obj::Update
# (0x00c47ff0) with a stack one
DEMO_H = """// 0x00401ab0  void Obj::Clear(Obj * obj@<eax>)
// register arguments (return: <VOID>, obj: EAX:4, stack purge 0): no _fn; Obj__Clear_call below (x86)
constexpr uintptr_t Obj__Clear_addr = 0x00401ab0;
#define RT_HOOK_Obj__Clear(impl) \\
  __declspec(naked) static void Obj__Clear_hook() { \\
    __asm push eax __asm call impl __asm add esp, 4 \\
    __asm ret 0 \\
  }
// 0x00c47ff0  void __stdcall Obj::Update(Obj * p)
constexpr uintptr_t Obj__Update_addr = 0x00c47ff0;
"""


def demo_solution(sol):
    """a solution's naming (demo) and its headers: gen/rttypes.h, gen/demo.h, include/rt_replace.h"""
    Naming.of_dict({}, "demo").write(sol)
    for rel, text in (("gen/rttypes.h", "namespace demo\n{\nstruct Obj;\n}\n"), ("gen/demo.h", DEMO_H),
                      ("include/rt_replace.h", Naming().render(rt_vs.REPLACE_H))):
        (sol / rel).parent.mkdir(parents=True, exist_ok=True)
        (sol / rel).write_text(text, encoding="utf-8")


class CalleeMisfits(unittest.TestCase):
    CONV = {0x00402000: "register", 0x00403000: "__cdecl", 0x00404000: "__thiscall"}

    def fit(self, src):
        return rt_proven.callee_misfits(src, F, self.CONV)

    def test_static_member_is_not_thiscall(self):
        # a source's struct CalleesLocal { static short Find_00405000(...); } - the database's __cdecl.
        # A static member function has no this: MSVC calls it __cdecl
        src = "struct CalleesLocal\n{\n\tstatic int Assign_00403000(void *s);\n};\n"
        self.assertEqual(self.fit(src), [])

    def test_static_member_against_a_thiscall_callee(self):
        # the reverse: a static member (really __cdecl) for a __thiscall function of the database fits by mistake
        src = "struct CalleesLocal\n{\n\tstatic void Destroy_00404000(void *self);\n};\n"
        self.assertNotEqual(self.fit(src), [])

    def test_declaration_split_over_two_lines(self):
        src = ('extern "C" int __stdcall\nRead_00402000(void *f, int size, int count, void *buf);\n')
        self.assertNotEqual(self.fit(src), [])

    def test_member_declaration_with_const_or_throw(self):
        # a source with `void Release_00406000() throw();` (skipped: not followed by ';')
        src = "struct S\n{\n\tint Read_00402000(int a) const;\n};\n"
        self.assertNotEqual(self.fit(src), [])

    def test_a_call_in_a_body_is_not_a_declaration(self):
        # `n * Foo(...)` / `a & Foo(...)` ends with * or & before the name: taken for a declaration, and inside a
        # function body (more { than }) for a member, i.e. __thiscall - a false refusal of a __cdecl callee
        src = ('extern "C" int Assign_00403000(void *s);\n'
               'extern "C" int __cdecl F_00401ab0(int n)\n{\n\tint r;\n\tr = n * Assign_00403000(0);\n'
               '\treturn r;\n}\n')
        self.assertEqual(self.fit(src), [])

    def test_namespace_block_is_not_a_class(self):
        # sources do use `namespace demo {` blocks (the program header's namespace); a free declaration there is
        # __cdecl
        src = 'namespace demo {\nextern "C" int Assign_00403000(void *s);\n}\n'
        self.assertEqual(self.fit(src), [])
        src2 = 'namespace demo {\nextern "C" void Destroy_00404000(void *self);\n}\n'  # really __cdecl
        self.assertNotEqual(self.fit(src2), [])


class HookMisfit(unittest.TestCase):
    def test_convention_on_the_line_before_the_name(self):
        src = ('extern "C" __declspec(noinline) Rec * __stdcall\n'
               f'{G_FN}(Obj *res, Rec *out)\n{{\n\treturn out;\n}}\n')
        self.assertIsNotNone(rt_proven.hook_misfit(G_HOOK, src, G_FN))


class DbConventions(unittest.TestCase):
    def test_a_function_pointer_parameter_is_not_the_convention(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "names_signatures.csv").write_text(
                '0x00401234,List::ForEach,"void __cdecl ForEach(int (__stdcall * cb)(int), int n)"\n',
                encoding="utf-8")
            self.assertEqual(rt_proven.db_conventions(d), {0x00401234: "__cdecl"})


class OwnConvention(unittest.TestCase):
    """an entry the database has with a stack convention gets no hook: RT_REPLACE jumps from the program's callers
    straight to the source's function, so its own convention must be the database's - unchecked for unproven texts
    (a __stdcall function of the database, its round source __cdecl; refused before only for its callees)"""

    def test_an_unproven_cdecl_text_for_a_stdcall_entry_stays_out(self):
        ea, fn = 0x00c47ff0, "Obj_Update_00c47ff0"
        src_text = f'#include "rttypes.h"\nusing namespace demo;\nextern "C" void __cdecl {fn}(Obj *p)\n{{\n}}\n'
        tmp = Path(tempfile.mkdtemp())
        try:
            sol, match = tmp / "sol", tmp / "match"
            demo_solution(sol)
            self.assertIsNone(rt_proven.hook_of(sol, ea))
            (tmp / "names_signatures.csv").write_text("0x00c47ff0,Obj::Update,void __stdcall Update(Obj * p)\n",
                                                      encoding="utf-8")
            src = match / "round9" / "src" / f"{ea:08x}.cpp"
            src.parent.mkdir(parents=True)
            src.write_text(src_text, encoding="utf-8", newline="\n")
            body = rt_proven.shipped_body(src_text, ea, fn, None)
            r = {"addr": f"0x{ea:08x}", "name": "Obj::Update", "round": str(match / "round9"),
                 "source": str(src), "source_sha256": hashlib.sha256(src_text.encode()).hexdigest(),
                 "body_sha256": rt_proven.sha(body), "verdict": "not proven", "why": "x",
                 "deps": HEADERS, "header_sha256": rt_proven.header_sha256(sol, HEADERS), "binary_sha256": "BIN",
                 "compiler_version": "19.0", "tool_sha256": rt_proven.tool_sha256(), "journal_sha256": "J"}
            (match / rt_proven.RECORDS).write_text(json.dumps(r) + "\n", encoding="utf-8")
            p, u, notes = rt_proven.import_proven(sol, match, {ea}, set(), "BIN", "19.0", (), rt_vs.matched_path,
                                                  journal="J")
            self.assertEqual(u, set(), f"taken into Unproven: a __cdecl impl the program calls as __stdcall ({notes})")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class FastPathStaleness(unittest.TestCase):
    """rt vsproj --only proven refuses only when journal_sha256 changed: names_signatures.csv, names.csv,
    equiv_buffers.csv. gen/ (the program header, the types header, asm) is also made from names_types.h and
    names_data.csv"""

    def run_only(self, proj, out):
        cfg = {"name": "p", "binary": str(out / "demo.exe")}
        stub = types.SimpleNamespace(project_dir=lambda n: proj, RtError=RuntimeError,
                                     vcvars_bat=lambda: "none.bat")
        return rt_vs.vsproj_only_proven(cfg, types.SimpleNamespace(out=str(out)), stub)

    def test_a_types_journal_change_is_refused(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            proj, out = tmp / "proj", tmp / "out"
            (proj / "match").mkdir(parents=True)
            (out / "gen" / "asm").mkdir(parents=True)
            Naming.of_dict({}, "demo").write(out)
            for n in ("names.csv", "names_signatures.csv", "names_data.csv"):
                (proj / n).write_text("0x00401000,A::B\n", encoding="utf-8")
            (proj / "names_types.h").write_text("struct S { int a; };\n", encoding="utf-8")
            (out / "demo.exe").write_bytes(b"MZ")
            (out / "demo.vcxproj").write_text("<Project/>", encoding="utf-8")
            (out / "gen" / "functions.tsv").write_text("entry\tname\tpatch_bytes\tnot_replaceable\n",
                                                       encoding="utf-8")
            (out / "gen" / "rtbuild.json").write_text(json.dumps(
                {"gen_inputs_sha256": rt_proven.gen_inputs_sha256(proj, out / "demo.exe")}), encoding="utf-8")
            self.assertEqual(rt_proven.gen_inputs_sha256(proj, out / "demo.exe"),
                             json.loads((out / "gen" / "rtbuild.json").read_text(encoding="utf-8"))["gen_inputs_sha256"])
            # the database's types change (rt declare / names_types.h): a full run makes another gen/rttypes.h,
            # and every record's header_sha256 (gen/rttypes.h is in its deps) is refused
            (proj / "names_types.h").write_text("struct S { float a; };\n", encoding="utf-8")
            (proj / "names_data.csv").write_text("0x00600000,float\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "changed since gen/ was made"):
                self.run_only(proj, out)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class FloatReview(unittest.TestCase):
    def test_a_review_is_of_the_built_code_not_only_the_source(self):
        # the reviews say "by the built code"; the list is keyed by the source sha256 alone: the same source
        # re-proven with another gen/rttypes.h (a field float -> int) keeps the review and Release
        tmp = Path(tempfile.mkdtemp())
        try:
            sol, match = tmp / "sol", tmp / "match"
            demo_solution(sol)
            self.assertEqual(rt_proven.hook_of(sol, F)[0], "Obj__Clear")
            src_text = ('#include "rttypes.h"\nextern "C" __declspec(noinline) void __cdecl '
                        'Obj_Clear_00401ab0(void *obj)\n{\n}\n')
            src = match / "round9" / "src" / f"{F:08x}.cpp"
            src.parent.mkdir(parents=True)
            src.write_text(src_text, encoding="utf-8", newline="\n")
            s256 = hashlib.sha256(src_text.encode()).hexdigest()
            body0 = rt_proven.shipped_body(src_text, F, "Obj_Clear_00401ab0", rt_proven.hook_of(sol, F))
            (match / rt_proven.FLOAT_REVIEWED).write_text(
                "addr\tname\tbody_sha256\theader_sha256\tcompiler_version\twhy\n"
                f"0x{F:08x}\tObj::Clear\t{rt_proven.sha(body0)}\t{rt_proven.header_sha256(sol, HEADERS)}\t19.1"
                "\tby the built code\n", encoding="utf-8")
            # the headers change (another struct layout), proven_static.py proves the same source again
            h = sol / "gen" / "rttypes.h"
            h.write_text(h.read_text(encoding="utf-8") + "\n// a type changed\n", encoding="utf-8")
            body = rt_proven.shipped_body(src_text, F, "Obj_Clear_00401ab0", rt_proven.hook_of(sol, F))
            r = {"addr": f"0x{F:08x}", "name": "Obj::Clear", "round": str(match / "round9"),
                 "source": str(src), "source_sha256": s256, "body_sha256": rt_proven.sha(body),
                 "verdict": "proven-float", "deps": HEADERS, "header_sha256": rt_proven.header_sha256(sol, HEADERS),
                 "binary_sha256": "BIN", "compiler_version": "19.1", "tool_sha256": rt_proven.tool_sha256(),
                 "journal_sha256": "J"}
            (match / rt_proven.RECORDS).write_text(json.dumps(r) + "\n", encoding="utf-8")
            p, u, notes = rt_proven.import_proven(sol, match, {F}, set(), "BIN", "19.1", (), rt_vs.matched_path,
                                                  journal="J")
            self.assertEqual(p, {F}, "proven-float goes to Release by rule, whatever the registry holds")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
