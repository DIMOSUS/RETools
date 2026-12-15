"""Tests of retools.core.resources (ProjectResources): the default layout gives the files, orders and sha256s the
consumers had before it (records made then stay valid); a journal outside the project folder under another name
takes its siblings along, and the consumers read those - not files of the default names left in the project folder.
No Ghidra, no game; the standard library only (core) - the consumers that need the sandbox (rt_equiv: Unicorn) are
tests/resources_consumers_test.py's.

    .venv\\Scripts\\python.exe tests\\resources_test.py
"""
import ast
import contextlib
import hashlib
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
import bridge_cache  # noqa: E402
import equiv_static  # noqa: E402
import rt  # noqa: E402
import rt_proven  # noqa: E402
from retools.core import resources as R  # noqa: E402
from retools.core.naming import Naming  # noqa: E402

# the lists the consumers had before ProjectResources (c89e319), in their orders
OLD_GEN_INPUTS = ("names.csv", "names_signatures.csv", "names_comments.csv", "names_data.csv", "names_types.h",
                  "names_callsites.csv", "equiv_buffers.csv")
OLD_PROOF = tuple(n for n in OLD_GEN_INPUTS if n != "names_comments.csv")
OLD_REPLAY = ("names_types.h", "names.csv", "names_data.csv", "names_signatures.csv", "names_comments.csv",
              "names_callsites.csv")


def old_sha256(d, names):
    h = hashlib.sha256()
    for n in names:
        p = Path(d) / n
        h.update(n.encode() + b"\0" + (p.read_bytes() if p.exists() else b"") + b"\0")
    return h


SIG = "0x00401000,f,int __stdcall f(int a)\n0x00401000,keepregs,ECX\n"
CALLSITE = '0x00401005,"void __stdcall callsite(void *self, int value)"\n'
NAMES = "0x00401000,func,Demo::F\n0x00401100,func,Lib::FloatToInt\n"
BUFFERS = "address,pointer,bytes,why\n0x00401000,a,4,test\n"


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, d, files):
        d.mkdir(parents=True, exist_ok=True)
        for n, text in files.items():
            (d / n).write_text(text, encoding="utf-8")


class DefaultLayout(Fixture):
    """a project folder with the default names: what the consumers took before"""

    def setUp(self):
        super().setUp()
        self.d = self.tmp / "proj"
        self.write(self.d, {"names.csv": NAMES, "names_signatures.csv": SIG, "names_callsites.csv": CALLSITE,
                            "names_types.h": "struct T { int a; };\n", "names_data.csv": "0x00500000,int\n",
                            "names_comments.csv": "0x00401000,plate,x\n", "equiv_buffers.csv": BUFFERS})

    def test_groups_are_the_old_lists(self):
        self.assertEqual(rt_proven.GEN_INPUTS, OLD_GEN_INPUTS)
        self.assertEqual(rt_proven.JOURNALS, OLD_PROOF)
        self.assertEqual(bridge_cache.JOURNALS, OLD_REPLAY)
        res = R.ProjectResources(self.d)
        self.assertEqual([p.name for _, p in res.items("gen")], list(OLD_GEN_INPUTS))
        self.assertEqual([p.parent for _, p in res.items("gen")], [self.d] * len(OLD_GEN_INPUTS))

    def test_sha256s_are_the_old_ones(self):
        """a proof's journal_sha256, gen/'s gen_inputs_sha256 and the bridge cache's file name stay what they were"""
        exe = self.tmp / "p.exe"
        exe.write_bytes(b"MZ")
        self.assertEqual(rt_proven.journal_sha256(self.d), old_sha256(self.d, OLD_PROOF).hexdigest())
        old_gen = old_sha256(self.d, OLD_GEN_INPUTS)
        old_gen.update(b"binary\0MZ")
        self.assertEqual(rt_proven.gen_inputs_sha256(self.d, exe), old_gen.hexdigest())
        self.assertEqual(bridge_cache.state_sha256(self.d), old_sha256(self.d, OLD_REPLAY).hexdigest())
        (self.d / "names_callsites.csv").unlink()  # a missing journal: empty, as before
        self.assertEqual(rt_proven.journal_sha256(self.d), old_sha256(self.d, OLD_PROOF).hexdigest())

    def test_journal_set_order(self):
        cfg = {"journal": str(self.d / "names.csv")}
        self.assertEqual([p.name for p in rt.journal_set(cfg)], list(OLD_REPLAY))

    def test_a_folder_and_its_resources_are_the_same_to_the_consumers(self):
        res = R.ProjectResources(self.d)
        self.assertEqual(rt_proven.journal_sha256(res), rt_proven.journal_sha256(self.d))
        p = equiv_static.Protos(self.d)
        self.assertEqual((p.text, p.keep, p.callsites, p.buffers), (
            {0x00401000: "int __stdcall f(int a)"}, {0x00401000: ["ECX"]},
            {0x00401005: "void __stdcall callsite(void *self, int value)"}, {0x00401000: {"a": ["4"]}}))


class Elsewhere(Fixture):
    """rt attach --journal D:/re/names/game_db.csv: the journal outside the project folder, under another name;
    decoys of the default names in the project folder must not be read"""

    def setUp(self):
        super().setUp()
        self.proj = self.tmp / "projects" / "demo"
        self.ext = self.tmp / "elsewhere" / "names"
        self.journal = self.ext / "game_db.csv"
        self.write(self.ext, {"game_db.csv": NAMES, "game_db_signatures.csv": SIG,
                              "game_db_callsites.csv": CALLSITE, "game_db_types.h": "struct T { int a; };\n"})
        self.write(self.proj, {"equiv_buffers.csv": BUFFERS,  # the project's own file stays in the project
                               "names.csv": "0x00402000,func,Decoy\n",
                               "names_signatures.csv": "0x00402000,g,void __cdecl decoy(void)\n",
                               "names_callsites.csv": "0x00402005,void __cdecl decoy(void)\n"})
        self.res = R.ProjectResources(self.proj, self.journal)


class JournalElsewhere(Elsewhere):
    def test_paths(self):
        self.assertEqual(self.res.path("names"), self.journal)
        self.assertEqual(self.res.path("signatures"), self.ext / "game_db_signatures.csv")
        self.assertEqual(self.res.path("types"), self.ext / "game_db_types.h")
        self.assertEqual(self.res.path("buffers"), self.proj / "equiv_buffers.csv")
        self.assertEqual([p.name for p in self.res.existing("replayed")],
                         ["game_db_types.h", "game_db.csv", "game_db_signatures.csv", "game_db_callsites.csv"])
        self.assertEqual(rt.journal_set({"journal": str(self.journal)}), self.res.existing("replayed"))
        cfg = {"name": "demo", "journal": str(self.journal)}
        self.assertEqual(R.of(self.res), self.res)

    def test_the_checkers_read_the_journal_not_the_decoys(self):
        p = equiv_static.Protos(self.res)
        self.assertEqual(p.text, {0x00401000: "int __stdcall f(int a)"})
        self.assertEqual(p.callsites, {0x00401005: "void __stdcall callsite(void *self, int value)"})
        self.assertEqual(p.buffers, {0x00401000: {"a": ["4"]}})
        self.assertEqual(set(rt_proven.db_prototypes(self.res)), {0x00401000})

    def test_a_proof_is_bound_to_the_journal_it_was_made_with(self):
        before = rt_proven.journal_sha256(self.res)
        (self.proj / "names_callsites.csv").write_text("0x00402005,int decoy(int)\n", encoding="utf-8")
        self.assertEqual(rt_proven.journal_sha256(self.res), before)  # a decoy says nothing
        (self.ext / "game_db_callsites.csv").write_text("0x00401005,void __stdcall callsite(void *self)\n",
                                                        encoding="utf-8")
        self.assertNotEqual(rt_proven.journal_sha256(self.res), before)  # the override corrected: stale

    def test_the_bridge_cache_looks_at_the_journal(self):
        class Fake:
            state = {"pid": 1, "port": 1}

            def call(self, op, rpc_timeout=None, **a):
                return {"sha256": "x"} if op == "info" else {"op": op}
        c = bridge_cache.Cached(Fake(), self.res)
        try:
            self.assertEqual(c.path.parent, self.proj / "bridge_cache")
            stamp = c.stamp
            self.assertEqual(bridge_cache.journal_stamp(self.res), stamp)
            (self.ext / "game_db_signatures.csv").write_text(SIG + "0x00403000,h,void h(void)\n", encoding="utf-8")
            self.assertNotEqual(bridge_cache.journal_stamp(self.res), stamp)
        finally:
            c.db.close()


class EndToEnd(Elsewhere):
    """a project whose rt.json keeps its journal elsewhere (rt attach --journal), through rt's own commands: rt
    vsproj --only proven reuses gen/ while the journal it was made from is the same - the journal of rt.json, not
    files of the default names in the project folder"""

    def setUp(self):
        super().setUp()
        self.saved = rt.PROJECTS
        rt.PROJECTS = self.proj.parent
        self.cfg = {"name": "demo", "binary": str(self.tmp / "demo.exe"), "journal": str(self.journal)}
        (self.tmp / "demo.exe").write_bytes(b"MZ")
        self.out = self.tmp / "sol"
        (self.out / "gen" / "asm").mkdir(parents=True)
        (self.out / "demo.vcxproj").write_text("<Project/>", encoding="utf-8")
        Naming.of_dict({}, "demo").write(self.out)
        (self.out / "gen" / "functions.tsv").write_text("entry\tname\tpatch_bytes\tnot_replaceable\n",
                                                       encoding="utf-8")
        made = rt_proven.gen_inputs_sha256(R.of_config(self.cfg, rt.project_dir("demo")), self.cfg["binary"])
        (self.out / "gen" / "rtbuild.json").write_text(json.dumps({"gen_inputs_sha256": made}), encoding="utf-8")

    def tearDown(self):
        rt.PROJECTS = self.saved
        super().tearDown()

    def only_proven(self):
        import rt_vs
        with contextlib.redirect_stdout(io.StringIO()):
            return rt_vs.vsproj_only_proven(self.cfg, types.SimpleNamespace(out=str(self.out)), rt)

    def test_rt_vsproj_only_proven_looks_at_the_journal_of_rt_json(self):
        self.assertEqual(rt.journal_set(self.cfg), self.res.existing("replayed"))
        self.assertEqual(self.only_proven(), 0)
        (self.proj / "names_types.h").write_text("struct Decoy { float a; };\n", encoding="utf-8")
        self.assertEqual(self.only_proven(), 0)  # a decoy: gen/ is still of the database's journals
        (self.ext / "game_db_types.h").write_text("struct T { float a; };\n", encoding="utf-8")
        with self.assertRaisesRegex(rt.RtError, "journals or the program changed"):
            self.only_proven()


def imports(tree):
    """the module names a tree's import statements take"""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            yield from (a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            yield node.module or ""
            yield from (f"{node.module}.{a.name}" for a in node.names)


class Layering(unittest.TestCase):
    # retools.wave is no layer but a user of them all (rt wave): its functions may take these, where they need them
    WAVE = {"capstone", "equiv_mutate", "equiv_source", "equiv_static", "rt_equiv"}

    def files(self):
        for f in (ROOT / "retools").rglob("*.py"):
            yield f, ast.parse(f.read_text(encoding="utf-8")), f.parent == ROOT / "retools" / "wave"

    def test_core_imports_the_standard_library_only(self):
        for f, tree, wave in self.files():
            for n in imports(tree):
                top = n.split(".")[0]
                self.assertTrue(top in sys.stdlib_module_names or top == "retools" or wave and top in self.WAVE,
                                f"{f.name} imports {n}")

    def test_wave_is_imported_by_no_layer_and_loads_without_its_tools(self):
        for f, tree, wave in self.files():
            if not wave:
                self.assertFalse([n for n in imports(tree) if n.startswith("retools.wave")], f.name)
                continue
            at_import = ast.Module([n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))], [])
            self.assertFalse({n.split(".")[0] for n in imports(at_import)} & self.WAVE, f.name)


if __name__ == "__main__":
    unittest.main(verbosity=2)
