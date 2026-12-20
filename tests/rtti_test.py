"""scripts/msvc_rtti.py on programs built here with the current Visual Studio, x86 and x64: a small hierarchy
(Shape <- Circle, Shape <- Square, Named + Square <- Tile: a second vftable at an offset) - every class, its bases,
its vftables and their slots, the deleting destructors named, operator delete found.

    .venv\\Scripts\\python.exe tests\\rtti_test.py
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [str(HERE), str(ROOT)]

PROGRAM = r"""
#include <cstdio>
struct Shape { virtual ~Shape() {} virtual double Area() const = 0; virtual const char* Kind() const { return "shape"; } };
struct Circle : Shape { double r = 1; double Area() const override { return 3.14 * r * r; } };
struct Square : Shape { double s = 2; double Area() const override { return s * s; }
                        const char* Kind() const override { return "square"; } };
struct Named { virtual ~Named() {} virtual const char* Name() const { return "n"; } };
struct Tile : Square, Named { const char* Name() const override { return "tile"; } };
__declspec(noinline) Shape* Make(int k) { if (k == 0) return new Circle; if (k == 1) return new Square; return new Tile; }
int main(int argc, char**) {
  double a = 0;
  for (int k = 0; k < 3; k++) { Shape* s = Make(k + argc - 1); a += s->Area(); printf("%s\n", s->Kind()); delete s; }
  Named* n = new Tile; printf("%s %f\n", n->Name(), a); delete n;
  return 0;
}
"""


def have_msvc():
    try:
        from retools.platform import msvc
        msvc.vcvars_env(msvc.vcvars_bat())
        return True
    except Exception:
        return False


@unittest.skipUnless(sys.platform == "win32" and have_msvc(), "Visual Studio with the C++ tools")
class Rtti(unittest.TestCase):
    def build_and_scan(self, arch):
        from retools.platform import msvc
        tc = msvc.vcvars_env(msvc.vcvars_bat(), arch)
        td = Path(tempfile.mkdtemp())
        (td / "shapes.cpp").write_text(PROGRAM, encoding="utf-8")
        r = subprocess.run([tc["cl"], "/nologo", "/O2", "/GR", "/EHsc", "/MT", "shapes.cpp", "/Fe:shapes.exe"], cwd=td,
                           env=tc["env"], capture_output=True, text=True, errors="replace")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r = subprocess.run([sys.executable, str(ROOT / "scripts" / "msvc_rtti.py"), str(td / "shapes.exe"), "-o", str(td)],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        classes = {c["name"]: c for c in json.loads((td / "shapes_rtti.json").read_text(encoding="utf-8"))}
        csv = (td / "shapes_rtti.csv").read_text(encoding="utf-8")
        return classes, csv, r.stdout

    def check(self, arch):
        classes, csv, out = self.build_and_scan(arch)
        for name in ("Shape", "Circle", "Square", "Named", "Tile"):
            self.assertIn(name, classes)
        self.assertEqual(classes["Circle"]["bases"][:2], ["Circle", "Shape"])
        self.assertEqual(classes["Tile"]["bases"][:3], ["Tile", "Square", "Shape"])
        self.assertIn("Named", classes["Tile"]["bases"])
        self.assertEqual(sorted(v["offset"] for v in classes["Tile"]["vftables"])[0], 0)
        self.assertEqual(len(classes["Tile"]["vftables"]), 2)  # its own and the Named part's, at an offset
        self.assertEqual(len(classes["Square"]["vftables"][0]["slots"]), 3)  # destructor, Area, Kind
        self.assertIn("Circle::vftable", csv)
        self.assertRegex(csv, r"Tile::vftable_off[0-9A-F]+")
        self.assertIn("scalar_deleting_destructor", csv)
        self.assertNotIn("operator delete: not found", out)

    def test_x86(self):
        self.check("x86")

    def test_x64(self):
        self.check("amd64")


if __name__ == "__main__":
    unittest.main()
