"""retools.core.naming: the names of a generated solution from one prefix, a project's rt.json, a solution's
gen/solution.json.

    .venv\\Scripts\\python.exe tests\\naming_test.py
"""
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from retools.core.naming import Naming  # noqa: E402


class Derived(unittest.TestCase):
    def test_defaults(self):
        n = Naming.of_config({"name": "demo"})
        self.assertEqual((n.prefix, n.header, n.namespace), ("RT", "demo.h", "demo"))
        self.assertEqual((n.types_header, n.replace_header, n.support_source, n.driver, n.section),
                         ("rttypes.h", "rt_replace.h", "rt_support.cpp", "rtbuild", ".rt"))
        self.assertEqual((n.types_namespace, n.asm_header), ("demo", "rtasm.h"))
        self.assertEqual(n.replace, "RT_REPLACE")
        self.assertEqual(n.self_define(0x401000), "RT_SELF_00401000")
        self.assertEqual(n.replace_line(0x401000, "f"), "RT_REPLACE(0x00401000, f);")

    def test_program_name(self):
        n = Naming.of_config({"name": "proj", "program": "Game-Main.exe"})
        self.assertEqual((n.header, n.namespace), ("game_main.h", "game_main"))

    def test_prefix(self):
        n = Naming.of_config({"name": "demo", "naming": {"prefix": "GAME", "header": "g.h", "namespace": "g"}})
        self.assertEqual((n.types_header, n.driver, n.section, n.member), ("gametypes.h", "gamebuild", ".game",
                                                                            "GAME_MEMBER"))
        self.assertEqual(n.replace_re().findall("  GAME_REPLACE(0x0040abcd, f);\nRT_REPLACE(0x1, g);"), ["0040abcd"])

    def test_explicit_names(self):
        n = Naming.of_dict({"prefix": "Q", "types_header": "q_types.h", "driver": "q_build", "section": ".qcpp"}, "q")
        self.assertEqual((n.types_header, n.driver, n.section, n.header), ("q_types.h", "q_build", ".qcpp", "q.h"))

    def test_refused(self):
        for bad in ({"prefix": "1X"}, {"prefix": "A_B"}, {"section": ".toolongname"}, {"color": "red"}):
            with self.assertRaises((ValueError, TypeError)):
                Naming.of_dict(bad, "p")

    def test_render(self):
        n = Naming.of_dict({"prefix": "GAME"}, "g")
        self.assertEqual(n.render("@PREFIX@_REPLACE @prefix@alias.obj tools/@DRIVER@.py @SECTION@ @HEADER@"),
                         "GAME_REPLACE gamealias.obj tools/gamebuild.py .game g.h")


class Solution(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_written_and_read(self):
        n = Naming.of_dict({"prefix": "GAME", "header": "g.h", "namespace": "g"}, "g")
        n.write(self.tmp)
        self.assertEqual(Naming.of_solution(self.tmp), n)

    def test_project_fallback(self):
        self.assertEqual(Naming.of_solution(self.tmp, {"name": "p"}).header, "p.h")
        with self.assertRaises(FileNotFoundError):
            Naming.of_solution(self.tmp)

    def test_a_solution_without_its_file_gets_no_guessed_names(self):
        self.assertEqual(Naming.of_solution(self.tmp, default=True), Naming())  # no gen/: no solution yet
        (self.tmp / "gen").mkdir()  # a solution's gen/ made before gen/solution.json was written
        with self.assertRaises(FileNotFoundError):
            Naming.of_solution(self.tmp, default=True)
        self.assertEqual(Naming.of_solution(self.tmp, {"name": "p", "naming": {"prefix": "P"}}).prefix, "P")


class Program(unittest.TestCase):
    def test_namespace_is_the_bridges(self):
        self.assertEqual(Naming.of_config({"name": "x", "program": "3d-Game.exe"}).namespace, "_3d_game")
        self.assertEqual(Naming.of_config({"name": "x", "program": "Foo.exe", "naming": {"namespace": "foo"}}).header,
                         "foo.h")
        with self.assertRaises(ValueError):  # the header's namespace is the program's: the glue would not compile
            Naming.of_config({"name": "x", "program": "Foo.exe", "naming": {"namespace": "game"}})

    def test_a_long_prefix_gets_a_section_that_fits(self):
        self.assertEqual(Naming.of_dict({"prefix": "MECHWARS"}, "m").section, ".mechwar")


class Crt(unittest.TestCase):
    """retools.core.crt: a project's own CRT names, and the proof's and gen/'s hashes over them"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def rt_json(self, cfg):
        import json
        (self.tmp / "rt.json").write_text(json.dumps(cfg), encoding="utf-8")

    def test_names(self):
        from retools.core import crt
        self.assertEqual(crt.crt_names(self.tmp, ("__invalid_parameter",)),
                         {"__invalid_parameter", "_invalid_parameter"})
        self.rt_json({"crt_names": {"__invalid_parameter": ["App::BadParam"]},
                      "crt_aliases": {"__ftol2": ["App::Ftol"], "_own": ["App::Own"]}})
        self.assertIn("App::BadParam", crt.crt_names(self.tmp, ("__invalid_parameter",)))
        self.assertEqual(crt.crt_names(self.tmp, ("__ftol2",)), {"__ftol2", "App::Ftol"})
        table = crt.crt_alias_table({"__ftol2": ["__ftol2", "App::Ftol"], "_own": ["App::Own"]})
        self.assertEqual((table["__ftol2"], table["_own"]), (["__ftol2", "App::Ftol"], ["App::Own"]))

    def test_the_hashes_hold_them(self):
        from retools.core import snapshot
        before = snapshot.journal_sha256(self.tmp)
        self.rt_json({"name": "p"})  # rt.json without them: the hash made before they were read
        self.assertEqual(snapshot.journal_sha256(self.tmp), before)
        self.rt_json({"crt_names": {"__invalid_parameter": ["App::BadParam"]}})
        with_names = snapshot.journal_sha256(self.tmp)
        self.assertNotEqual(with_names, before)
        self.rt_json({"crt_names": {"__invalid_parameter": ["App::Other"]}})
        self.assertNotEqual(snapshot.journal_sha256(self.tmp), with_names)
        binary = self.tmp / "p.exe"
        binary.write_bytes(b"MZ")
        g1 = snapshot.gen_inputs_sha256(self.tmp, binary)
        self.rt_json({"crt_aliases": {"_own": ["App::Own"]}})
        self.assertNotEqual(snapshot.gen_inputs_sha256(self.tmp, binary), g1)


class PerSolution(unittest.TestCase):
    """the names of one solution never stick to another's in the same process"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.a, self.b = self.tmp / "a", self.tmp / "b"
        Naming.of_dict({"prefix": "AAA"}, "a").write(self.a)
        Naming.of_dict({"prefix": "BBB", "section": ".bcpp"}, "b").write(self.b)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_refcheck(self):
        import build_refcheck as rc
        rc.use_naming(sol=self.a)
        self.assertEqual((rc.P, rc.DRIVER, rc.SECTION), ("AAA", "aaabuild", ".aaa"))
        rc.use_naming(sol=self.b)
        self.assertEqual((rc.P, rc.DRIVER, rc.SECTION), ("BBB", "bbbbuild", ".bcpp"))
        rc.use_naming(sol=self.tmp / "none")
        self.assertEqual((rc.P, rc.DRIVER, rc.SECTION), rc.DEFAULTS)
        self.assertTrue(rc.refcheck.__doc__)

    def test_shipped_body(self):
        import rt_proven
        text = "int F_00401000(int x) { return x; }\n"
        a = rt_proven.shipped_body(text, 0x401000, "F_00401000", sol=self.a)
        b = rt_proven.shipped_body(text, 0x401000, "F_00401000", sol=self.b)
        self.assertIn("#define AAA_SELF_00401000", a)
        self.assertIn("#define BBB_SELF_00401000", b)
        self.assertNotIn("AAA", b)


if __name__ == "__main__":
    unittest.main()
