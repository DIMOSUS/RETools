r"""The journals rebuild the database they were written by (rt rebuild-check), on a program of the test's own
(tests/pe_fixture.py): a prototype and a structure field with known types - identical; a prototype naming a type
not yet known (rt sig makes the placeholder /rt_auto/Foo) and then a field of that pointer type (rt field journals
the whole structure into names_types.h, which is replayed before names_signatures.csv) - a known failure (names_types.h
failed as a whole, then the rows of names_data.csv that use its types).

    .venv\Scripts\python.exe tests\replay_test.py
Needs Ghidra and a projects folder Ghidra accepts (no '.'-element in its path); the projects are removed after.
"""
import contextlib
import io
import re
import shutil
import sys
import time
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(Path(__file__).resolve().parent)]
import rt  # noqa: E402
from pe_fixture import pe32  # noqa: E402

# 0x401000: F(p) - MOV EAX,[ESP+4]; RET 4.  0x401010: G() - RET
CODE = bytes.fromhex("8b442404c20400").ljust(0x10, b"\xcc") + bytes.fromhex("c3")


def cli(*argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        rc = rt.main(list(argv))
    return rc, out.getvalue()


class Replay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.name = "_replay_" + uuid.uuid4().hex[:8]
        cls.dir = rt.project_dir(cls.name)
        cls.dir.mkdir(parents=True)
        exe = cls.dir / "replay.exe"
        exe.write_bytes(pe32({".text": (CODE, 0x60000020)}, entry=".text"))
        rc, out = cli("new", cls.name, str(exe))
        assert rc == 0, out
        for at, n in (("0x401000", "Fixture::F"), ("0x401010", "Fixture::G")):
            rc, out = cli("-p", cls.name, "mkfunc", at, n)
            assert rc == 0, out

    @classmethod
    def tearDownClass(cls):
        for n in (cls.name, "_rebuild_" + cls.name.lstrip("_")):
            if (rt.project_dir(n) / "rt.json").exists():
                rt.stop_bridge(rt.load_project(n))
        time.sleep(1)
        for n in (cls.name, "_rebuild_" + cls.name.lstrip("_")):
            d = rt.project_dir(n).resolve()
            if d.exists():
                assert d.parent == rt.PROJECTS.resolve() and d.name.startswith("_")
                shutil.rmtree(d, ignore_errors=True)

    def assert_rebuilds(self):
        """the journals replay with nothing failed, and the rebuild is identical: what failed or differs said"""
        rc, out = cli("-p", self.name, "rebuild-check")
        failed = [re.sub(r".*[\\/]", "", ln.strip()) for ln in out.splitlines()
                  if re.search(r"\): \d+ applied, [1-9]\d* failed", ln)]
        self.assertEqual(failed, [], "journals not replayed")
        report = self.dir / "rebuild_check.md"
        text = report.read_text(encoding="utf-8") if report.exists() else out[-1500:]
        differ = [ln.strip() for ln in text.splitlines() if "Verdict" in ln or ln.strip().startswith("- only in")]
        self.assertEqual(rc, 0, "; ".join(differ))

    def test_1_known_types_rebuild_identical(self):
        for argv in (("sig", "0x401000", "int __stdcall F(int x)"),
                     ("field", "Known", "0", "int", "a"), ("field", "Known", "4", "short", "b")):
            rc, out = cli("-p", self.name, *argv)
            self.assertEqual(rc, 0, out)
        self.assert_rebuilds()

    @unittest.expectedFailure  # open
    def test_2_a_field_of_a_placeholder_type_rebuilds(self):
        for argv in (("sig", "0x401010", "void __stdcall G(Foo *p)"),  # Foo: unknown - /rt_auto/Foo
                     ("field", "Holder", "0", "Foo *", "foo")):
            rc, out = cli("-p", self.name, *argv)
            self.assertEqual(rc, 0, out)
        self.assert_rebuilds()


if __name__ == "__main__":
    unittest.main(verbosity=2)
