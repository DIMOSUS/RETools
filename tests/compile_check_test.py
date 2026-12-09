"""rt compile-check on a solution of the test's own: each source compiled as the solution compiles it - the solution's
flags and include folders, a matched file's RT_SELF_<addr>, an LTCG file's line of src/ltcg/defines.txt, its own
folder for "..." includes - and a verdict per file with its first errors; exit 3 when one does not compile. The case
it is for: a header changed by honest types (an int parameter now char *) breaks sources written against the old
one - seen before any proof or snapshot is run.

    .venv\\Scripts\\python.exe tests\\compile_check_test.py
"""
import contextlib
import io
import json
import shutil
import sys
import tempfile
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import rt  # noqa: E402
import rt_vs  # noqa: E402
from retools.core.naming import Naming  # noqa: E402

DEMO_H = "#pragma once\nextern \"C\" int __cdecl Length_00402000(int text);\n"
DEMO_H_HONEST = "#pragma once\nextern \"C\" int __cdecl Length_00402000(const char *text);\n"
MATCHED = ('#include "demo.h"\n#ifndef RT_SELF_00401000\n#error not compiled as the solution does\n#endif\n'
           'extern "C" int __cdecl F_00401000(int a) { return Length_00402000(a); }\n')
LTCG = ('#include "demo.h"\n#include "local.h"\n#if !defined(RT_SELF_00403000) || SHIM != 7\n#error defines\n#endif\n'
        'extern "C" int __cdecl G_00403000(void) { return LOCAL; }\n')


class CompileCheck(unittest.TestCase):
    def setUp(self):
        self.sol = Path(tempfile.mkdtemp())
        for d in ("gen", "include", "src/lib", "src/matched", "src/ltcg"):
            (self.sol / d).mkdir(parents=True)
        Naming.of_dict({}, "demo").write(self.sol)  # gen/solution.json: RT_SELF_<addr>, gen/demo.h
        (self.sol / "gen" / "demo.h").write_text(DEMO_H, encoding="utf-8")
        (self.sol / "src" / "matched" / "00401000_F.cpp").write_text(MATCHED, encoding="utf-8")
        (self.sol / "src" / "ltcg" / "00403000_G.cpp").write_text(LTCG, encoding="utf-8")
        (self.sol / "src" / "ltcg" / "local.h").write_text("#define LOCAL 5\n", encoding="utf-8")
        (self.sol / "src" / "ltcg" / "defines.txt").write_text("src\\ltcg\\00403000_G.cpp\tRT_SELF_00403000;SHIM=7\n",
                                                               encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.sol, ignore_errors=True)

    def run_cli(self, *extra):
        a = types.SimpleNamespace(out=str(self.sol), sources=None, jobs=2, json=True)
        for k, v in extra:
            setattr(a, k, v)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = rt_vs.compile_check_cli({}, a, rt)
        return code, [json.loads(ln) for ln in out.getvalue().splitlines()]

    def test_every_source_compiles_as_the_solution_compiles_it(self):
        code, res = self.run_cli()
        self.assertEqual(code, 0, res)
        self.assertEqual([(Path(v["file"]).name, v["verdict"]) for v in res],
                         [("00403000_G.cpp", "compiles"), ("00401000_F.cpp", "compiles")])
        self.assertEqual(res[0]["defines"], ["RT_SELF_00403000", "SHIM=7"])

    def test_honest_types_break_an_old_source(self):
        (self.sol / "gen" / "demo.h").write_text(DEMO_H_HONEST, encoding="utf-8")
        code, res = self.run_cli()
        self.assertEqual(code, 3)
        bad = {Path(v["file"]).name: v for v in res if v["verdict"] != "compiles"}
        self.assertEqual(list(bad), ["00401000_F.cpp"])
        self.assertTrue(any("C2664" in e for e in bad["00401000_F.cpp"]["errors"]), bad)

    def test_sources_elsewhere(self):
        other = self.sol / "round" / "00401000.cpp"
        other.parent.mkdir()
        other.write_text(MATCHED, encoding="utf-8")
        code, res = self.run_cli(("sources", [str(other)]))
        self.assertEqual((code, [v["defines"] for v in res]), (0, [["RT_SELF_00401000"]]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
