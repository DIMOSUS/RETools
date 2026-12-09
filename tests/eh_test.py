"""A C++ EH frame of the current cl in a program built with an older CRT: the solution compiles a function with a
frame (buildplan.EH_FLAGS) and links ___CxxFrameHandler3 to the program's (rt_vs.crt_alias_table). That handler must
take the frame the current cl writes - FuncInfo magic 0x19930522, its unwind map and try blocks: a program of a
function with a frame (a local with a destructor, a throw from a callee), compiled with the solution's flags and
EH_FLAGS, linked with an older libcmt that has ___CxxFrameHandler3 (VS 2005's: the lib folder next to a project's
match_link) - an exception thrown inside runs the destructor and is caught, unwound by that CRT's handler.

    .venv\\Scripts\\python.exe tests\\eh_test.py
"""
import json
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE)]
from retools.platform import msvc  # noqa: E402
from retools.rewrite import buildplan  # noqa: E402

PROGRAM = r"""
extern "C" int printf(const char *, ...);
struct Guard {
    int id;
    Guard(int i) : id(i) {}
    ~Guard() { printf("dtor %d\n", id); }
};
extern "C" __declspec(noinline) void Thrower(int x) { if (x) throw x; }  // extern "C": /EHs still unwinds
__declspec(noinline) int Framed(int x) {
    Guard a(1);
    Guard b(2);
    Thrower(x);
    return a.id + b.id;
}
int main(int argc, char **) {
    try { Framed(argc); printf("no throw\n"); }
    catch (int v) { printf("caught %d\n", v); }
    printf("after %d\n", Framed(0));
    return 0;
}
"""
# the solution's ClCompile (equiv_source.FLAGS, which needs the sandbox to import) - its CRT here an older libcmt
FLAGS = "/nologo /c /std:c++17 /O2 /GS- /GR- /arch:IA32 /fp:precise /Zc:threadSafeInit- /bigobj /Zl /TP"


def old_crt_lib():
    """an older MSVC's lib folder (libcmt.lib with ___CxxFrameHandler3, kernel32.lib): next to the first project's
    match_link (its bin) that has one"""
    for f in sorted((HERE.parent / "projects").glob("*/rt.json")):
        try:
            link = json.loads(f.read_text(encoding="utf-8")).get("match_link")
        except ValueError:
            continue
        lib = Path(link).parent / "lib" if link else None
        if lib and (lib / "libcmt.lib").exists() and (lib / "kernel32.lib").exists() \
                and b"___CxxFrameHandler3" in (lib / "libcmt.lib").read_bytes():
            return lib
    return None


def image(path):
    """read(va, n) of a PE file's mapped bytes"""
    d = Path(path).read_bytes()
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    base = struct.unpack_from("<I", d, pe + 0x34)[0]
    so = pe + 24 + struct.unpack_from("<H", d, pe + 20)[0]
    secs = [struct.unpack_from("<IIII", d, so + 40 * i + 8) for i in range(struct.unpack_from("<H", d, pe + 6)[0])]

    def read(va, n):
        for _, sva, rs, ro in secs:
            if sva <= va - base < sva + rs:
                o = ro + va - base - sva
                return d[o:o + n]
        return None

    def text():
        _, sva, rs, ro = secs[0]
        return base + sva, d[ro:ro + rs]
    return read, text


def handler_of(path):
    """the handler the EH stubs of a program jump to (MOV EAX, FuncInfo; JMP rel32 - a FuncInfo of magic 0x19930522)
    and the magics of its FuncInfos"""
    read, text = image(path)
    at, code = text()
    targets, magics = {}, set()
    for m in re.finditer(rb"\xB8(....)\xE9(....)", code, re.S):
        fi = read(struct.unpack("<I", m.group(1))[0], 4)
        if fi is None or not 0x19930520 <= struct.unpack("<I", fi)[0] <= 0x19930522:
            continue
        magics.add(struct.unpack("<I", fi)[0])
        t = at + m.start() + 10 + struct.unpack("<i", m.group(2))[0]
        targets[t] = targets.get(t, 0) + 1
    return (max(targets, key=targets.get) if targets else None), magics


@unittest.skipUnless(old_crt_lib(), "no older CRT's lib folder with ___CxxFrameHandler3 (a project's match_link)")
class Unwound(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = Path(cls.tmp.name)
        r = msvc.compile_text(PROGRAM, f"{FLAGS} {buildplan.EH_FLAGS}", [], msvc.vcvars_bat())
        if not r.ok:
            raise AssertionError(r.output)
        (d / "p.obj").write_bytes(r.obj)
        e = msvc.vcvars_env(msvc.vcvars_bat())
        lib = old_crt_lib()
        link = subprocess.run([str(Path(e["cl"]).with_name("link.exe")), "/nologo", "/NODEFAULTLIB", "/SAFESEH:NO",
                               "/SUBSYSTEM:CONSOLE", f"/OUT:{d / 'p.exe'}", str(d / "p.obj"), str(lib / "libcmt.lib"),
                               str(lib / "kernel32.lib")], capture_output=True, text=True, env=e["env"], cwd=d)
        if link.returncode:
            raise AssertionError(link.stdout + link.stderr)
        cls.exe = d / "p.exe"

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_a_throw_inside_runs_the_destructors(self):
        r = subprocess.run([str(self.exe)], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.split(), "dtor 2 dtor 1 caught 1 dtor 2 dtor 1 after 3".split())

    def test_funcinfo_magic(self):
        self.assertEqual(handler_of(self.exe)[1], {0x19930522})


if __name__ == "__main__":
    unittest.main(verbosity=2)
