r"""The bridge's revision on a program of the test's own (tests/pe_fixture.py): the database's modification number
in every answer ("rev"), the op "revision" and the bridge's start ("instance" in its state file). Reads leave the
number as it is (else bridge_cache would keep nothing); every way the database moves moves it - a journalled
rename, a rename past the journals (rt apply without --journal: "log": false), rt undo, rt undo --force - and a
restart is another instance; bridge_cache.Cached answers what the database says after each. health warns of
journals changed outside the bridge.

    .venv\Scripts\python.exe tests\revision_test.py
Needs Ghidra and a projects folder Ghidra accepts (no '.'-element in its path); the project is removed after.
"""
import contextlib
import io
import shutil
import sys
import time
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(Path(__file__).resolve().parent)]
import bridge_cache  # noqa: E402
from retools.core import snapshot  # noqa: E402
import rt  # noqa: E402
from pe_fixture import pe32  # noqa: E402

# 0x401000: F(p) - MOV EAX,[ESP+4]; RET 4.  0x401010: G() - CALL F; RET
F, G = "0x401000", "0x401010"
CODE = bytes.fromhex("8b442404c20400").ljust(0x10, b"\xcc") + bytes.fromhex("e8ebffffffc3")


def cli(*argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        rc = rt.main(list(argv))
    return rc, out.getvalue()


class Revision(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.name = "_rev_" + uuid.uuid4().hex[:8]
        cls.dir = rt.project_dir(cls.name)
        cls.dir.mkdir(parents=True)
        exe = cls.dir / "rev.exe"
        exe.write_bytes(pe32({".text": (CODE, 0x60000020)}, entry=".text"))
        rc, out = cli("new", cls.name, str(exe))
        assert rc == 0, out
        for at, n in ((F, "Fixture::F"), (G, "Fixture::G")):
            rc, out = cli("-p", cls.name, "mkfunc", at, n)
            assert rc == 0, out
        cls.cfg = rt.load_project(cls.name)
        cls.b = rt.connect(cls.name, quiet=True)

    @classmethod
    def tearDownClass(cls):
        cls.b.close()
        if (cls.dir / "rt.json").exists():
            rt.stop_bridge(rt.load_project(cls.name))
        time.sleep(1)
        d = cls.dir.resolve()
        assert d.parent == rt.PROJECTS.resolve() and d.name.startswith("_")
        shutil.rmtree(d, ignore_errors=True)

    def rev(self):
        return self.b.call("revision")["rev"]

    def name_of(self, cached, at=F):
        return cached.call("resolve", at=at)["function"]["name"]

    def moves(self, step, *argv, want):
        """rt <argv> moves the revision; a Cached opened before it answers `want` after it"""
        c = bridge_cache.Cached(self.b, self.dir)
        try:
            self.name_of(c)
            before = self.rev()
            run = snapshot.AnalysisContext.of_run(self.dir, self.b)  # a run that read its facts before the step
            self.assertEqual(snapshot.DbRevision.of(self.dir, self.b).rev, before)
            rc, out = cli("-p", self.name, *argv)
            self.assertEqual(rc, 0, out)
            self.assertGreater(self.rev(), before, step)
            self.assertEqual(self.name_of(c), want, step)
            self.assertEqual(run.changed(), ["db"], step)
        finally:
            c.db.close()

    def journal(self):
        return (self.dir / "names.csv").read_text(encoding="utf-8") if (self.dir / "names.csv").exists() else ""

    def test_1_reads_leave_the_revision(self):
        before = self.rev()
        reads = [("abi", {"at": F}), ("abi", {"at": G}), ("resolve", {"at": F}), ("resolve", {"at": G}),
                 ("decomp", {"at": F}), ("decomp", {"at": G}), ("funclist", {}), ("summary", {"at": G}),
                 ("kills", {"at": F}), ("externals", {})]
        run = snapshot.AnalysisContext.of_run(self.dir, self.b)
        for _ in range(5):
            for op, args in reads:
                self.b.call(op, **args)
                self.assertEqual(self.b.last_rev, before, op)
        self.assertEqual(self.rev(), before)
        self.assertEqual(run.changed(), [])  # a run's own reads do not stop it
        self.assertEqual(self.b.call("info")["revision"], before)
        st = rt._read_state(self.cfg)
        self.assertEqual(self.b.call("health")["instance"], st["instance"])
        self.assertEqual(self.b.call("revision")["instance"], st["instance"])

    def test_2_writes_move_it(self):
        self.moves("journalled rename", "rename", F, "Fixture::F2", want="Fixture::F2")
        self.assertIn("Fixture::F2", self.journal())
        # rt apply without --journal ("log": false): the database only
        replay = self.dir / "replay_names.csv"
        replay.write_text(f"{F},func,Fixture::F3,\n", encoding="utf-8")
        journal = self.journal()
        self.moves("rt apply without --journal", "apply", str(replay), want="Fixture::F3")
        self.assertEqual(self.journal(), journal)
        self.moves("journalled rename", "rename", F, "Fixture::F4", want="Fixture::F4")
        self.moves("undo", "undo", want="Fixture::F3")
        self.moves("journalled rename", "rename", F, "Fixture::F5", want="Fixture::F5")
        # its journal line gone (edited by hand): undo --force undoes the base and leaves the journal as it is
        names = self.dir / "names.csv"
        lines = names.read_text(encoding="utf-8").splitlines(keepends=True)
        names.write_text("".join(ln for ln in lines if "Fixture::F5" not in ln), encoding="utf-8")
        journal = self.journal()
        self.moves("undo --force", "undo", "--force", want="Fixture::F3")
        self.assertEqual(self.journal(), journal)

    def test_2b_a_comment_leaves_abi_rev(self):
        """abi_rev moves with the rev but by a comment: bridge_cache keeps abi and kills across it"""
        def revs():
            r = self.b.call("revision")
            return r["rev"], r["abi_rev"]
        rev, abi = revs()
        abi_f = self.b.call("abi", at=F)
        rc, out = cli("-p", self.name, "comment", F, "a comment changes no register")
        self.assertEqual(rc, 0, out)
        rev2, abi2 = revs()
        self.assertGreater(rev2, rev)
        self.assertEqual(abi2, abi)
        self.assertEqual(self.b.last_abi_rev, abi)
        self.assertEqual(self.b.call("abi", at=F), abi_f)
        for step, argv in (("undo of the comment", ("undo",)), ("rename", ("rename", G, "Fixture::G1"))):
            rc, out = cli("-p", self.name, *argv)
            self.assertEqual(rc, 0, out)
            now = revs()
            self.assertGreater(now[1], abi2, step)
            abi2 = now[1]

    def test_3_journals_changed_outside_the_bridge(self):
        """health warns of a journal edited past the bridge, until the bridge's next write (it refuses nothing)"""
        h = self.b.call("health")
        self.assertIs(h["journals_changed_outside"], False)
        self.assertNotIn("warning", h)
        names = self.dir / "names.csv"
        names.write_text(names.read_text(encoding="utf-8") + "# a line by hand\n", encoding="utf-8")
        h = self.b.call("health")
        self.assertIs(h["journals_changed_outside"], True)
        self.assertIn("changed outside the bridge", h["warning"])
        rc, out = cli("-p", self.name, "rename", G, "Fixture::G2")
        self.assertEqual(rc, 0, out)
        self.assertIs(self.b.call("health")["journals_changed_outside"], False)

    def test_4_a_restart_is_another_instance(self):
        before = rt._read_state(self.cfg)["instance"]
        c = bridge_cache.Cached(self.b, self.dir)
        c.db.close()
        self.b.close()
        rt.stop_bridge(self.cfg)
        type(self).b = rt.connect(self.name, quiet=True)
        after = rt._read_state(self.cfg)["instance"]
        self.assertNotEqual(after, before)
        c2 = bridge_cache.Cached(self.b, self.dir)
        try:
            self.assertNotEqual(c2.path, c.path)
            self.assertEqual(self.name_of(c2), "Fixture::F3")
        finally:
            c2.db.close()
        self.assertEqual([f.name for f, _ in bridge_cache.unused_files(self.dir, after)], [c.path.name])
        rc, out = cli("-p", self.name, "doctor")
        self.assertEqual(rc, 0, out)
        self.assertIn("bridge cache: 1 file(s) not in use", out)
        self.assertTrue(c.path.exists())
        rc, out = cli("-p", self.name, "doctor", "--prune-cache")
        self.assertIn("deleted", out)
        self.assertFalse(c.path.exists())
        self.assertTrue(c2.path.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
