"""libmatch: a static library's functions found in a program linked with it - a library of its own compiled and
linked by the current Visual Studio, each function looked for and placed where the link map says.

    .venv\\Scripts\\python.exe tests\\libmatch_test.py
"""
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import libmatch  # noqa: E402
from retools.formats import archive  # noqa: E402

LIBRARY = r"""
extern "C" {
int g_scale = 3;
static int twice(int v) { return v * 2 + g_scale; }
__declspec(noinline) int add3(int a, int b, int c) { return twice(a) + b * 7 - c; }
__declspec(noinline) int tiny(int a) { return a + 1; }
__declspec(noinline) int weigh(const int *v, int n)
{
	int s = 0;
	for (int i = 0; i < n; ++i)
	{
		s += add3(v[i], i, n) ^ (v[i] >> 3);
	}
	return s + tiny(s);
}
}
"""
PROGRAM = r"""
extern "C" int weigh(const int *v, int n);
extern "C" int add3(int a, int b, int c);
extern "C" int __cdecl start()
{
	static int data[4] = {1, 2, 3, 4};
	return weigh(data, 4) + add3(1, 2, 3);
}
"""
FLAGS = "/nologo /c /O2 /GS- /Gy /Zl"


def toolchain():
    try:
        from retools.platform import msvc
        return msvc, msvc.vcvars_env(msvc.vcvars_bat())
    except Exception:  # noqa: BLE001 - no Visual Studio: the suite says so
        return None, None


class Archive(unittest.TestCase):
    def test_members_and_long_names(self):
        def member(name, body):
            hdr = name.ljust(16) + "0".ljust(12) + "0".ljust(6) + "0".ljust(6) + "644".ljust(8) + \
                str(len(body)).ljust(10) + "`\n"
            return hdr.encode() + body + (b"\n" if len(body) & 1 else b"")
        longnames = b"obj\\i386\\a_long_member_name.obj/\0"
        data = archive.MAGIC + member("/", b"\0\0\0\0") + member("//", longnames) + member("/0", b"abc") + \
            member("short.obj/", b"xy")
        self.assertEqual(archive.members(data), [("obj\\i386\\a_long_member_name.obj", b"abc"), ("short.obj", b"xy")])
        with self.assertRaises(ValueError):
            archive.members(b"MZ")

    def test_display_names(self):
        self.assertEqual(libmatch.display_name("_png_read_info"), "png_read_info")
        self.assertEqual(libmatch.display_name("_Vec3Length@4"), "Vec3Length")
        self.assertEqual(libmatch.display_name("?Assemble@Assembler@@QAEJXZ"), "Assembler::Assemble")
        self.assertEqual(libmatch.display_name("??0Bone@@QAE@XZ"), "??0Bone@@QAE@XZ")


class Linked(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        msvc, e = toolchain()
        if e is None:
            raise unittest.SkipTest("no Visual Studio with the C++ tools")
        cls.tmp = tempfile.TemporaryDirectory()
        d = Path(cls.tmp.name)
        for name, text in (("lib", LIBRARY), ("main", PROGRAM)):
            r = msvc.compile_text(text, FLAGS, [], msvc.vcvars_bat())
            if not r.ok:
                raise AssertionError(r.output)
            (d / f"{name}.obj").write_bytes(r.obj)
        tools = Path(e["cl"]).parent
        for cmd in ([str(tools / "lib.exe"), "/nologo", f"/OUT:{d / 'x.lib'}", str(d / "lib.obj")],
                    [str(tools / "link.exe"), "/nologo", "/NODEFAULTLIB", "/ENTRY:start", "/SUBSYSTEM:CONSOLE",
                     "/OPT:NOICF", f"/MAP:{d / 'p.map'}", f"/OUT:{d / 'p.exe'}", str(d / "main.obj"),
                     str(d / "x.lib")]):
            r = subprocess.run(cmd, capture_output=True, text=True, env=e["env"], cwd=d)
            if r.returncode:
                raise AssertionError(r.stdout + r.stderr)
        cls.lib, cls.exe = (d / "x.lib").read_bytes(), (d / "p.exe").read_bytes()
        cls.where = {}  # symbol -> address, from the link map
        for m in re.finditer(r"^\s*\w+:\w+\s+(\S+)\s+([0-9a-f]{8}) f\s+(?:i\s+)?\S*lib", (d / "p.map").read_text(),
                             re.M):
            cls.where[m.group(1)] = int(m.group(2), 16)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def placed(self, exe):
        res = libmatch.match(self.lib, exe, min_fixed=8)
        return {r["symbol"]: (int(r["address"], 16) if r["address"] else None, r["status"]) for r in res["functions"]}

    def test_every_linked_function_where_the_map_says(self):
        got = self.placed(self.exe)
        self.assertTrue({"_add3", "_weigh", "_tiny"} <= set(self.where), self.where)
        for sym, at in self.where.items():
            self.assertEqual(got[sym][0], at, f"{sym}: {got[sym]}")
        self.assertIn(got["_weigh"][1], ("matched",))

    def test_a_changed_byte_is_no_match(self):
        at = self.where["_weigh"]
        layout = libmatch.pe.parse(self.exe)
        text = next(s for s in layout.sections if s.chars & 0x20)
        off = text.raw_offset + at - layout.image_base - text.rva + 2
        bad = bytearray(self.exe)
        bad[off] ^= 0x40
        got = self.placed(bytes(bad))
        self.assertIsNone(got["_weigh"][0], got["_weigh"])


if __name__ == "__main__":
    unittest.main()
