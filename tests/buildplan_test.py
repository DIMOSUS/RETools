"""What rt vsproj makes of a solution, as it is: every generated file's bytes (golden, tests/data/vsproj_golden.json),
which sources each configuration builds (Asm, Release, Unproven), the build driver's prebuild and postlink guard, the
driver run without RETools, regeneration twice, and who owns a file in the tool's folders (an edited copy). Known
failures stay here as @unittest.expectedFailure with the reason until they are fixed.

    .venv\\Scripts\\python.exe tests\\buildplan_test.py
    set RT_WRITE_GOLDEN=1 to write the golden file again (only with a change of the generated files meant)
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE)]
import rt_proven  # noqa: E402
import rt_vs  # noqa: E402
from pe_fixture import pe32  # noqa: E402
from retools.core.naming import Naming  # noqa: E402

NAME = "demo"
GOLDEN = HERE / "data" / "vsproj_golden.json"
GENERATED = (f"{NAME}.sln", f"{NAME}.vcxproj", f"{NAME}.vcxproj.filters", "tools/rtbuild.py", "include/rt_replace.h",
             "README.md", ".gitignore", ".editorconfig", ".clang-format", "src/rt_support.cpp")
# a source per kind of the tool's folders and one of the solution's own: (path under src/, its first line)
SOURCES = {
    "hand.cpp": "// the solution's own code",
    "matched/Rec/00402000_Read.cpp": "// Rec::Read (0x00402000): ... (rt match, round1, source sha256 "
                                           + "a" * 64 + ")",
    "ltcg/Part/00403000_Free.cpp": "// Part::Free (0x00403000): ... (rt match --ltcg, round4, source sha256 "
                                      + "b" * 64 + ")",
    "ltcg/Part/00403000_Free.glue.cpp": "// Part::Free (0x00403000): the glue of 00403000_Free.cpp",
    "equiv/Gui/00404000_Draw.cpp": "// Gui::Draw (0x00404000): ... (rt equiv, w1, source sha256 " + "c" * 64 + ")",
    "unproven/Gui/00405000_List.cpp": "// Gui::List (0x00405000): UNPROVEN ... source sha256 " + "d" * 64,
    "unproven/static/Global/00406000_S.cpp": "// UNPROVEN S (0x00406000): ... source sha256 " + "e" * 64,
    "proven/Global/00407000_P.cpp": "// P (0x00407000): proven ... source sha256 " + "f" * 64,
    "unproven/ltcg/Img/00408000_W.cpp": "// UNPROVEN Img::W (0x00408000): ... source sha256 " + "0" * 64,
}
ENTRY = {"hand.cpp": 0x00401000}


def make_solution(out):
    """write_solution, the sources above (each RT_REPLACE of its address but src/matched's), the LTCG defines,
    write_sources and write_filters"""
    nm = Naming.of_dict({}, NAME)
    nm.write(out)
    rt_vs.write_solution(out, NAME, False, nm)
    (out / "gen").mkdir(exist_ok=True)
    (out / "gen" / f"{NAME}.h").write_text("// header\n", encoding="utf-8")
    for rel, first in SOURCES.items():
        p = out / "src" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        ea = ENTRY.get(rel) or int(re.search(r"([0-9a-f]{8})_", rel).group(1), 16)
        body = "" if rel.startswith("matched/") or rel.endswith(".glue.cpp") else f"RT_REPLACE(0x{ea:08x}, F);\n"
        p.write_text(first + "\n" + body, encoding="utf-8", newline="\n")
    (out / "src" / "ltcg" / "defines.txt").write_text(
        "src\\ltcg\\Part\\00403000_Free.cpp\tRT_SELF_00403000;G_00409000=G_00409000_rt00403000\n", encoding="utf-8")
    (out / "src" / "unproven" / "ltcg" / "defines.txt").write_text(
        "src\\unproven\\ltcg\\Img\\00408000_W.cpp\tRT_SELF_00408000\n", encoding="utf-8")
    rt_vs.write_sources(out, NAME)
    rt_vs.write_filters(out, NAME)


def digest(out):
    return {rel: hashlib.sha256((out / rel).read_bytes()).hexdigest() for rel in GENERATED}


def built(vcxproj, config):
    """the sources the configuration compiles: Asm none (its ItemDefinitionGroup), an item's own ExcludedFromBuild
    condition otherwise"""
    out = []
    for m in re.finditer(r'<ClCompile Include="([^"]+)"( />|>(.*?)</ClCompile>)', vcxproj, re.S):
        own = re.search(r"<ExcludedFromBuild Condition=\"'\$\(Configuration\)'!='(\w+)'\">true", m.group(3) or "")
        excluded = (config != own.group(1)) if own else config == "Asm"
        if not excluded:
            out.append(m.group(1))
    return sorted(out)


class Solution(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.out = self.tmp / "sol"
        self.out.mkdir()
        make_solution(self.out)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class Generated(Solution):
    def test_golden(self):
        got = digest(self.out)
        if os.environ.get("RT_WRITE_GOLDEN") == "1":
            GOLDEN.write_text(json.dumps(got, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        self.assertEqual(got, json.loads(GOLDEN.read_text(encoding="utf-8")))

    def test_twice_is_the_same(self):
        before = {p: p.read_bytes() for p in self.out.rglob("*") if p.is_file()}
        make_solution(self.out)
        self.assertEqual({p: p.read_bytes() for p in self.out.rglob("*") if p.is_file()}, before)

    def test_configurations(self):
        v = (self.out / f"{NAME}.vcxproj").read_text(encoding="utf-8")
        every = sorted("src\\" + r.replace("/", "\\") for r in list(SOURCES) + ["rt_support.cpp"])
        self.assertEqual(built(v, "Asm"), [])
        self.assertEqual(built(v, "Release"), [r for r in every if not r.startswith("src\\unproven\\")])
        self.assertEqual(built(v, "Unproven"), every)

    def test_defines(self):
        d = rt_vs.source_defines(self.out)
        self.assertEqual(d["src\\ltcg\\Part\\00403000_Free.cpp"], "RT_SELF_00403000;G_00409000=G_00409000_rt00403000")
        self.assertEqual(d["src\\unproven\\ltcg\\Img\\00408000_W.cpp"], "RT_SELF_00408000")
        self.assertEqual(d["src\\matched\\Rec\\00402000_Read.cpp"], "RT_SELF_00402000")
        self.assertNotIn("src\\hand.cpp", d)


class Driver(Solution):
    """tools/rtbuild.py as the solution gets it: run without RETools (python -I, its own folder only)"""

    def setUp(self):
        super().setUp()
        (self.out / "gen" / "asm").mkdir(parents=True)
        (self.out / "gen" / "asm" / "program.asm").write_text("", encoding="utf-8")
        (self.out / "gen" / "functions.tsv").write_text(
            "entry\tname\tpatch_bytes\tnot_replaceable\n" + "".join(
                f"0x{ea:08x}\tF{k}\t6\t\n" for k, ea in enumerate(range(0x00401000, 0x00409000, 0x1000))),
            encoding="utf-8")

    def prebuild(self, config):
        away = self.tmp / "elsewhere"
        away.mkdir(exist_ok=True)
        r = subprocess.run([sys.executable, "-I", str(self.out / "tools" / "rtbuild.py"), "prebuild", str(self.out),
                            config], cwd=away, capture_output=True, text=True)
        inc = (self.out / "gen" / "asm" / "replace.inc").read_text(encoding="utf-8") if r.returncode == 0 else ""
        return r, sorted(int(x, 16) for x in re.findall(r"^RT_R_([0-9a-f]{8}) EQU", inc, re.M))

    def test_each_configuration_replaces(self):
        self.assertEqual(self.prebuild("Asm")[1], [])
        self.assertEqual(self.prebuild("Release")[1], [0x00401000, 0x00402000, 0x00403000, 0x00404000, 0x00407000])
        self.assertEqual(self.prebuild("Unproven")[1], list(range(0x00401000, 0x00409000, 0x1000)))

    def test_one_entry_replaced_twice_is_refused(self):
        (self.out / "src" / "again.cpp").write_text("RT_REPLACE(0x00404000, Other);\n", encoding="utf-8")
        r, _ = self.prebuild("Release")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("0x00404000 replaced twice", r.stderr)

    def test_postlink_guard(self):
        code = bytes(range(0x40)).ljust(0x2000, b"\xcc")
        orig = self.tmp / "orig.exe"
        orig.write_bytes(pe32({".text": (code, 0x60000020)}, entry=".text"))
        (self.out / "gen" / "rtbuild.json").write_text(json.dumps({"original": str(orig), "image_base": 0x400000}),
                                                       encoding="utf-8")
        self.prebuild("Release")
        tool = self.out / "tools" / "rtbuild.py"

        def postlink(patch_at):
            exe = self.tmp / "Release" / "demo.exe"
            exe.parent.mkdir(exist_ok=True)
            d = bytearray(orig.read_bytes())
            d[0x200 + patch_at:0x200 + patch_at + 6] = b"\xff\x25\x00\x00\x00\x00"  # .text's raw data at 0x200
            exe.write_bytes(bytes(d))
            return subprocess.run([sys.executable, "-I", str(tool), "postlink", str(self.out), str(exe)],
                                  capture_output=True, text=True)
        self.assertEqual(postlink(0x0000).returncode, 0)  # 0x00401000: a replaced entry, its 6 bytes
        bad = postlink(0x0010)  # 0x00401010: no entry
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("RTL3", bad.stderr)


class ComdatClash(unittest.TestCase):
    """driver.coffren: one function name two objects define as COMDATs of different code stops the build (RTC3) -
    the linker would keep one and the other source would run another local type's member"""

    @staticmethod
    def obj(path, name, code):
        import struct
        rawptr = 20 + 40
        symtab = rawptr + len(code)
        hdr = struct.pack("<HHIIIHH", 0x14C, 1, 0, symtab, 1, 0, 0)
        sec = b".text\0\0\0" + struct.pack("<IIIIIIHHI", 0, 0, len(code), rawptr, 0, 0, 0, 0, 0x60301020)
        sym = b"\0\0\0\0" + struct.pack("<I", 4) + struct.pack("<IhHBB", 0, 1, 0x20, 2, 0)
        strtab = struct.pack("<I", 4 + len(name) + 1) + name.encode() + b"\0"
        path.write_bytes(hdr + sec + code + sym + strtab)

    def coffren(self, *codes):
        import importlib.util
        spec = importlib.util.spec_from_file_location("rtbuild_t", HERE.parent / "retools" / "build" / "driver.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        d = Path(tempfile.mkdtemp())
        objs = []
        for k, code in enumerate(codes):
            self.obj(d / f"o{k}.obj", "??1TextLocal@@QAE@XZ", code)
            objs.append(str(d / f"o{k}.obj"))
        mod.coffren(objs)

    def test_same_code_passes_other_code_stops(self):
        self.coffren(b"\x8b\x41\x18\xc3", b"\x8b\x41\x18\xc3")
        with self.assertRaises(SystemExit):
            self.coffren(b"\x8b\x41\x18\xc3", b"\x8b\x41\x1c\xc3")  # res at +0x18 in one, +0x1c in the other


def driver_module():
    import importlib.util
    spec = importlib.util.spec_from_file_location("rtbuild_t", HERE.parent / "retools" / "build" / "driver.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class LayoutCheck(unittest.TestCase):
    """driver.layoutcheck: a local copy of a type laid out unlike gen/rttypes.h (RTC4), a field not where its
    own offset comment says (RTC5) - typical bugs (a pad counted wrong, implicit alignment, a member
    missing); a reviewed field passes"""
    HDR = ("#pragma pack(push, 1)\nstruct Cell {\n    uchar type;\n    int value;\n};\n"
           "struct File {\n    void *handle;\n    uint flags;\n    char pad[0x44];\n    int catalogueIndex;\n"
           "    uint hash;\n};\n#pragma pack(pop)\n")

    def check(self, src, reviewed=""):
        mod = driver_module()
        sol = Path(tempfile.mkdtemp())
        (sol / "gen").mkdir()
        (sol / "gen" / "rttypes.h").write_text(self.HDR, encoding="utf-8")
        f = sol / "00405280_F.cpp"
        f.write_text(src, encoding="utf-8")
        if reviewed:
            (sol / "refcheck_reviewed.tsv").write_text(reviewed, encoding="utf-8")
        mod.layoutcheck(sol, [str(f)])

    def test_a_copy_as_the_game_s_passes(self):
        self.check("#pragma pack(push, 1)\nstruct CellL_x00405280 { unsigned char type; int value; };\n#pragma pack(pop)\n"
                   "struct FileL_x00405280 { void *handle; unsigned flags; char pad8[0x44]; int catalogueIndex;\n"
                   "  int hash;  // +0x50\n};\n")

    def test_a_missing_member_or_padding_stops(self):
        with self.assertRaises(SystemExit):  # catalogueIndex left out: hash at +0x4c
            self.check("struct FileL_x00405280 { void *handle; unsigned flags; char pad8[0x44]; int hash; };\n")
        with self.assertRaises(SystemExit):  # no pack(1): value at +4
            self.check("struct CellL_x00405280 { unsigned char type; int value; };\n")

    def test_an_offset_comment_that_does_not_add_up_stops(self):
        with self.assertRaises(SystemExit):  # pad0[6] then an int: +8, not +6
            self.check("struct StatL_x00405280 {\n  char pad0[6];\n  unsigned mode;  // +0x6\n};\n")
        self.check("struct StatL_x00405280 {\n  char pad0[6];\n  unsigned short mode;  // +0x6\n};\n")

    def test_natural_alignment_as_msvc_s(self):
        """as cl's offsetof: a double or an __int64 at 8 under the default pack, up to the pack in force"""
        self.check("struct SampleL_x00405280 {\n  char a;\n  double b;  // +0x8\n  __int64 c;  // +0x10\n};\n")
        with self.assertRaises(SystemExit):
            self.check("struct SampleL_x00405280 {\n  char a;\n  double b;  // +0x4\n};\n")
        self.check("#pragma pack(push, 4)\nstruct SampleL_x00405280 {\n  char a;\n  double b;  // +0x4\n};\n#pragma pack(pop)\n")
        self.check("#pragma pack(2)\nstruct SampleL_x00405280 {\n  char a;\n  int b;  // +0x2\n};\n#pragma pack()\n"
                   "struct OtherL_x00405280 {\n  char a;\n  int b;  // +0x4\n};\n")
        self.check("#pragma pack(push, 1)\n#pragma pack(push, 4)\n#pragma pack(pop)\n"
                   "struct SampleL_x00405280 {\n  char a;\n  int b;  // +0x1\n};\n#pragma pack(pop)\n")
        self.check("struct SampleL_x00405280 {\n  char a;\n  struct { char x; double y; } in;  // +0x8\n  int z;  // +0x18\n};\n")

    def test_a_comma_list_is_counted(self):
        with self.assertRaises(SystemExit):  # a struct with a list is checked, not skipped whole
            self.check("struct ModelL_x00405280 {\n  int a, b, *c, d[2];\n  int e;  // +0x20\n};\n")
        self.check("struct ModelL_x00405280 {\n  int a, b, *c, d[2];\n  int e;  // +0x14\n};\n")

    def test_a_list_s_comment_names_its_first_field(self):
        self.check("struct ModelL_x00405280 {\n  int a, b;\n  int c, d;  // +0x8, +0xc\n};\n")

    def test_a_comment_before_the_brace_does_not_hide_the_struct(self):
        with self.assertRaises(SystemExit):
            self.check("struct ModelL_x00405280  // the model\n{\n  char a;\n  int b;  // +0x1\n};\n")

    def test_a_struct_of_bytes_aligns_to_a_byte(self):
        self.check("struct C_x00405280 { unsigned char t; char v[4]; };\n"
                   "struct H_x00405280 {\n  C_x00405280 c;\n  char pad5[3];\n  int n;  // +0x8\n};\n")
        with self.assertRaises(SystemExit):  # an int inside: 8 bytes, aligned to 4
            self.check("struct C_x00405280 { unsigned char t; int v; };\n"
                       "struct H_x00405280 {\n  C_x00405280 c;\n  char pad8[3];\n  int n;  // +0xb\n};\n")

    def test_a_size_comment_that_does_not_add_up_stops(self):
        with self.assertRaises(SystemExit):  # the tail left out, an array of it steps wrong
            self.check("struct RowL_x00405280  // 0x3c bytes\n{\n  int a;\n};\n")
        self.check("struct RowL_x00405280  // 0x3c bytes\n{\n  int a;\n  char pad4[0x38];\n};\n")

    def test_a_reviewed_field_passes(self):
        self.check("struct CellL_x00405280 { unsigned char type; int value; };\n",
                   "0x00405280\tRTC4\tCellL_x00405280.value\tonly type is read\n")

    def test_a_copy_under_its_own_name_is_found_by_its_fields(self):
        # ViewLocal's viewport order: the offsets as a set are the game's, so no comparison of code can see it
        self.HDR = "struct View { int roll; int zoom; int vpTop; int vpBottom; int vpLeft; int vpRight; };\n"
        with self.assertRaises(SystemExit):
            self.check("struct ViewLocal_x00405280 { int roll; int zoom; int vpLeft; int vpRight; int vpTop; int vpBottom; };\n")
        self.check("struct ViewLocal_x00405280 { int roll; int zoom; int vpTop; int vpBottom; int vpLeft; int vpRight; };\n")
        with self.assertRaises(SystemExit):  # the name says nothing, three fields do
            self.check("struct Other_x00405280 { int roll; int zoom; int vpTop; int vpLeft; };\n")
        self.check("struct Other_x00405280 { int roll; int vpLeft; };\n")  # one field in common is no copy

    def test_one_shared_field_and_a_long_name_of_the_type_make_a_copy(self):
        # a local copy with the field 0x20 past where the program's type has it
        self.HDR = "struct Config { int selections; short currentSelection; };\nstruct Other { int zzz; };\n"
        with self.assertRaises(SystemExit):
            self.check("struct CfgLocal_x00405280 { int selections; char pad[0x1c]; short currentSelection; };\n")
        self.check("struct CfgLocal_x00405280 { int selections; short currentSelection; };\n")

    def test_a_reviewed_copy_passes(self):
        self.HDR = "struct View { int roll; int zoom; int vpTop; };\n"
        self.check("struct ViewL2_View_x00405280 { int roll; int zoom; int pad; int vpTop; };\n",
                   "0x00405280\tRTC7\tViewL2_View_x00405280.vpTop\tanother field of that name\n")


class FormatCheck(unittest.TestCase):
    """driver.formatcheck: a conversion against its argument's type (RTC8), the shape of a name lookup's "%d" into a
    short; what it cannot type passes"""

    def check(self, src, reviewed=""):
        mod = driver_module()
        sol = Path(tempfile.mkdtemp())
        (sol / "gen").mkdir()
        f = sol / "00405280_F.cpp"
        f.write_text(src, encoding="utf-8")
        if reviewed:
            (sol / "refcheck_reviewed.tsv").write_text(reviewed, encoding="utf-8")
        mod.formatcheck(sol, [str(f)])

    def test_scanf_into_the_wrong_width_stops(self):
        with self.assertRaises(SystemExit):
            self.check('void f(char *s) { short id; sscanf_x(s, "%d", &id); }\n')
        with self.assertRaises(SystemExit):
            self.check('void f(char *s) { int id; sscanf_x(s, "%hd", &id); }\n')
        with self.assertRaises(SystemExit):
            self.check('void f(char *s) { double v; sscanf_x(s, "%f", &v); }\n')
        with self.assertRaises(SystemExit):  # no pointer
            self.check('void f(char *s) { int id; sscanf_x(s, "%d", id); }\n')
        self.check('void f(char *s) { int id; short h; float v; double d; char b[8];\n'
                   ' sscanf_x(s, "%d %hd %f %lf %s %*d", &id, &h, &v, &d, b); }\n')

    def test_printf_arguments_stop(self):
        with self.assertRaises(SystemExit):  # the arguments after a double read shifted
            self.check('void f(char *b, double v) { printf_x(b, "%d", v); }\n')
        with self.assertRaises(SystemExit):
            self.check('void f(char *b, int v) { printf_x(b, "%f", v); }\n')
        with self.assertRaises(SystemExit):
            self.check('void f(char *b, short v) { printf_x(b, "%s", v); }\n')
        with self.assertRaises(SystemExit):
            self.check('void f(char *b, int v) { printf_x(b, "%d %d", v); }\n')
        self.check('void f(char *b, int v, double d, char *p, short s) { printf_x(b, "%d %f %s %5.2f %hd %*d %%", v, d, p, d, s, v, v); }\n')

    def test_what_it_cannot_type_passes(self):
        self.check('int g(); void f(char *b) { printf_x(b, "%d %s", g() + 1, b + 1); }\n')

    def test_a_reviewed_call_passes(self):
        self.check('void f(char *s) { short id; sscanf_x(s, "%d", &id); }\n',
                   "0x00405280\tRTC8\tsscanf_x:2\tthe bytes after it are a pad\n")


class PlanAgrees(Driver):
    """retools.rewrite.buildplan: the plan says what the project file and the driver do"""

    def test_replacements_are_the_driver_s(self):
        from retools.rewrite import buildplan
        plan = buildplan.scan(self.out)
        for config in buildplan.CONFIGURATIONS:
            self.assertEqual(sorted(plan.replacements(config)), self.prebuild(config)[1], config)
        self.assertEqual(plan.conflicts(), [])

    def test_configurations_are_the_project_s(self):
        from retools.rewrite import buildplan
        plan = buildplan.scan(self.out)
        v = (self.out / f"{NAME}.vcxproj").read_text(encoding="utf-8")
        for config in buildplan.CONFIGURATIONS:
            self.assertEqual(sorted(plan.built(config)), built(v, config), config)

    def test_an_entry_replaced_twice(self):
        from retools.rewrite import buildplan
        (self.out / "src" / "again.cpp").write_text("RT_REPLACE(0x00404000, Other);\n", encoding="utf-8")
        (self.out / "src" / "unproven" / "x.cpp").write_text("RT_REPLACE(0x00401000, Other);\n", encoding="utf-8")
        got = [(c, ea, len(rels)) for c, ea, rels in buildplan.scan(self.out).conflicts()]
        self.assertEqual(got, [("Release", 0x00404000, 2), ("Unproven", 0x00401000, 2), ("Unproven", 0x00404000, 2)])


class Framed(Solution):
    """gen/framed.txt: a function file of the tool's folders whose address it lists is compiled with its C++ EH frame
    (buildplan.EH_FLAGS); glue and the solution's own files are not"""

    def setUp(self):
        super().setUp()
        (self.out / "gen" / "framed.txt").write_text("0x00402000\n0x00403000\n0x00401000\n", encoding="utf-8")
        rt_vs.write_sources(self.out, NAME)

    def test_plan(self):
        from retools.rewrite import buildplan
        self.assertEqual(buildplan.scan(self.out).framed(), ["src\\ltcg\\Part\\00403000_Free.cpp",
                                                             "src\\matched\\Rec\\00402000_Read.cpp"])

    def test_project_items(self):
        v = (self.out / f"{NAME}.vcxproj").read_text(encoding="utf-8")
        items = {m.group(1): m.group(2) or "" for m in
                 re.finditer(r'<ClCompile Include="([^"]+)"(?: />|>(.*?)</ClCompile>)', v, re.S)}
        eh = sorted(r for r, body in items.items() if "<ExceptionHandling>SyncCThrow</ExceptionHandling>" in body
                    and "/Zc:implicitNoexcept-" in body)
        self.assertEqual(eh, ["src\\ltcg\\Part\\00403000_Free.cpp", "src\\matched\\Rec\\00402000_Read.cpp"])
        self.assertIn("<ExceptionHandling>false</ExceptionHandling>", v)  # every other file: no /EH


class Ownership(unittest.TestCase):
    """a file in the folders rt vsproj empties every run (src/ltcg, src/unproven/ltcg, src/proven,
    src/unproven/static) that is not what the tool left there (gen/owned.json): moved to src/user_kept, not built"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.out, self.match = self.tmp / "sol", self.tmp / "match"
        (self.out / "gen" / "asm").mkdir(parents=True)
        Naming.of_dict({}, "demo").write(self.out)
        self.match.mkdir()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def tool_file(self, rel):
        p = self.out / "src" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("// the tool's\nRT_REPLACE(0x00403000, F);\n", encoding="utf-8")
        return p

    def edit(self, p):
        p.write_text("// mine now\nRT_REPLACE(0x00403000, Mine);\n", encoding="utf-8")

    def test_matched_moves_an_edited_copy_out_of_the_build(self):
        """src/matched (as src/equiv, src/unproven...): a copy that is none of the tool's texts goes to src/user_kept"""
        p = self.tool_file("matched/Global/00403000_F.cpp")
        self.edit(p)
        rt_vs.import_matched(self.out, self.match, {0x00403000}, None, None)
        self.assertFalse(p.exists())
        self.assertTrue((self.out / "src" / "user_kept" / "matched" / "Global" / "00403000_F.cpp").exists())

    def test_without_a_manifest_everything_there_is_the_tool_s(self):
        """a solution of an rt vsproj before gen/owned.json: the folders emptied as before"""
        p = self.tool_file("ltcg/Global/00403000_F.cpp")
        self.edit(p)
        rt_vs.import_ltcg(self.out, self.match, {0x00403000}, "H", set(), [])
        self.assertFalse(p.exists())
        self.assertFalse((self.out / "src" / "user_kept").exists())

    def check_kept(self, rel, empty):
        from retools.rewrite import buildplan, ownership
        p, untouched = self.tool_file(rel), self.tool_file(rel.replace("00403000_F", "00404000_G"))
        added = self.out / "src" / Path(rel).parent / "notes.txt"
        ownership.record(self.out)
        self.edit(p)
        added.write_text("by hand\n", encoding="utf-8")
        empty()
        kept = self.out / "src" / "user_kept" / rel
        self.assertFalse(p.exists() or untouched.exists() or added.exists())
        self.assertTrue(kept.exists() and "mine now" in kept.read_text(encoding="utf-8"))
        self.assertTrue((kept.parent / "notes.txt").exists())
        plan = buildplan.scan(self.out)
        self.assertEqual((plan.compiled(), plan.replacements("Unproven")), ([], {}))
        self.assertEqual(plan.kept_functions(), [(f"src\\user_kept\\{rel}".replace("/", "\\"), 0x00403000)])
        rows = rt_vs.kept_decisions(self.out)
        self.assertEqual([(r.addr, r.kind, r.decision) for r in rows], [(0x00403000, "user_kept", "refuse")])

    def test_ltcg_keeps_an_edited_copy_out_of_the_build(self):
        self.check_kept("ltcg/Global/00403000_F.cpp",
                        lambda: rt_vs.import_ltcg(self.out, self.match, {0x00403000}, "H", set(), []))

    def test_unproven_ltcg_too(self):
        self.check_kept("unproven/ltcg/Global/00403000_F.cpp",
                        lambda: rt_vs.import_ltcg(self.out, self.match, {0x00403000}, "H", set(), []))

    def test_proven_keeps_an_edited_copy_out_of_the_build(self):
        self.check_kept("proven/Global/00403000_F.cpp", lambda: rt_proven.clear(self.out))

    def test_unproven_static_too(self):
        self.check_kept("unproven/static/Global/00403000_F.cpp", lambda: rt_proven.clear(self.out))

    def test_a_name_taken_in_user_kept(self):
        from retools.rewrite import ownership
        p = self.tool_file("proven/Global/00403000_F.cpp")
        ownership.record(self.out)
        for k in range(2):
            self.edit(p)
            rt_proven.clear(self.out)
            p = self.tool_file("proven/Global/00403000_F.cpp")
            ownership.record(self.out)
        names = sorted(f.name for f in (self.out / "src" / "user_kept" / "proven" / "Global").iterdir())
        self.assertEqual(names, ["00403000_F.1.cpp", "00403000_F.cpp"])


class DoubleReplacement(Solution):
    """rt vsproj refuses to write the project when an entry is replaced twice in one configuration"""

    def test_refused_with_the_files(self):
        import types
        rt = types.SimpleNamespace(RtError=RuntimeError)
        rt_vs.check_plan(self.out, rt)
        (self.out / "src" / "again.cpp").write_text("RT_REPLACE(0x00404000, Other);\n", encoding="utf-8")
        with self.assertRaisesRegex(RuntimeError, r"Release: 0x00404000 by src\\again.cpp, src\\equiv"):
            rt_vs.check_plan(self.out, rt)

    def test_an_edited_copy_in_user_kept_replaces_nothing(self):
        import types
        kept = self.out / "src" / "user_kept" / "proven" / "Global" / "00407000_P.cpp"
        kept.parent.mkdir(parents=True)
        kept.write_text("RT_REPLACE(0x00407000, Mine);\n", encoding="utf-8")
        rt_vs.check_plan(self.out, types.SimpleNamespace(RtError=RuntimeError))
        rt_vs.write_sources(self.out, NAME)
        self.assertNotIn("user_kept", (self.out / f"{NAME}.vcxproj").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
