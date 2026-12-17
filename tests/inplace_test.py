"""retools.rewrite.inplace: rt vsproj makes the solution in a stage, then brings the solution to it - a file written
only where its bytes differ, deleted only where no longer made, moved where moved; a failed run or a solution changed
under the run writes nothing; the build's outputs and the editors' state are not touched.

    .venv\\Scripts\\python.exe tests\\inplace_test.py
"""
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from retools.rewrite import inplace, ownership  # noqa: E402


class FileHash(unittest.TestCase):
    def test_one_hash_of_a_file(self):
        """ownership.sha, read in pieces, is the sha256 of the whole file; rt, decomp_diff, inplace, wave use it"""
        import hashlib
        import decomp_diff
        import rt
        from retools.wave import config
        tmp = Path(tempfile.mkdtemp())
        try:
            for n, data in (("empty", b""), ("big", os.urandom((1 << 20) + 3))):
                p = tmp / n
                p.write_bytes(data)
                want = hashlib.sha256(data).hexdigest()
                self.assertEqual({f(p) for f in (ownership.sha, inplace._sha, config.sha256, rt.sha256_of,
                                                 decomp_diff.sha256_file)}, {want})
                self.assertEqual(ownership.sha(str(p)), want)
        finally:
            shutil.rmtree(tmp)


class InPlace(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.out = self.tmp / "sol"
        for rel, text in {"src/proven/A.cpp": "// A\n", "src/proven/B.cpp": "// B\n", "src/lib/l.h": "// l\n",
                          "gen/demo.h": "// header\r\n", "x.vcxproj": "<Project/>\r\n", "build/Release/x.obj": "obj",
                          ".git/HEAD": "ref", "build_Release.log": "log"}.items():
            p = self.out / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(text.encode())
        old = 1_600_000_000_000_000_000  # an old time: a file written again would show a new one
        for p in self.out.rglob("*"):
            if p.is_file():
                os.utime(p, ns=(old, old))
        ownership.record(self.out)
        os.utime(self.out / "gen" / ownership.MANIFEST, ns=(old, old))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def state(self):
        return {p.relative_to(self.out).as_posix(): (p.read_bytes(), p.stat().st_mtime_ns)
                for p in self.out.rglob("*") if p.is_file()}

    def run_with(self, change):
        with inplace.Staged(self.out, said=lambda *a: None) as st:
            change(st.dir)
            return st.commit()

    def rewrite_all(self, d, proven=None):
        """as rt vsproj does: the tool's folder emptied and written again, gen/ written again"""
        ownership.empty(d, ("proven",), said=lambda *a: None)
        for n, text in (proven or {"A": "// A\n", "B": "// B\n"}).items():
            p = d / "src" / "proven" / f"{n}.cpp"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(text.encode())
        (d / "gen" / "demo.h").write_bytes(b"// header\r\n")
        ownership.record(d)

    def test_the_same_run_touches_nothing(self):
        before = self.state()
        self.assertEqual(self.run_with(self.rewrite_all), (0, 0, 0))
        self.assertEqual(self.state(), before)
        self.assertFalse((self.tmp / f"sol.rt-stage-{os.getpid()}").exists())

    def test_one_changed_source_only_its_file(self):
        before = self.state()
        self.run_with(lambda d: self.rewrite_all(d, {"A": "// A again\n", "B": "// B\n"}))
        after = self.state()
        self.assertEqual({k for k in after if after[k] != before.get(k)}, {"src/proven/A.cpp", "gen/owned.json"})

    def test_a_function_gone_deletes_its_file_only(self):
        before = self.state()
        self.run_with(lambda d: self.rewrite_all(d, {"B": "// B\n"}))
        after = self.state()
        self.assertEqual(set(before) - set(after), {"src/proven/A.cpp"})
        self.assertEqual({k for k in after if after[k] != before[k]}, {"gen/owned.json"})

    def test_a_hand_edited_file_is_moved_with_its_time(self):
        p = self.out / "src" / "proven" / "A.cpp"
        p.write_bytes(b"// A, edited by hand\n")
        os.utime(p, ns=(1_600_000_000_000_000_000, 1_600_000_000_000_000_000))
        edited = p.stat().st_mtime_ns
        self.assertEqual(self.run_with(self.rewrite_all)[2], 1)  # moved, A written again
        kept = self.out / "src" / ownership.KEPT / "proven" / "A.cpp"
        self.assertEqual((kept.read_bytes(), kept.stat().st_mtime_ns), (b"// A, edited by hand\n", edited))
        self.assertEqual(p.read_bytes(), b"// A\n")

    def test_a_failed_run_leaves_the_solution(self):
        before = self.state()

        def fail(d):
            self.rewrite_all(d, {})
            raise RuntimeError("the run failed")
        with self.assertRaises(RuntimeError):
            self.run_with(fail)
        self.assertEqual(self.state(), before)
        self.assertFalse((self.tmp / f"sol.rt-stage-{os.getpid()}").exists())

    @unittest.skipUnless(os.name == "nt", "a file held open without delete sharing: Windows")
    def test_a_swap_stopped_half_way_is_undone(self):
        """the swap replaced A.cpp, then cannot replace B.cpp (another process holds it open without sharing its
        delete): what it did goes back, the stage is kept"""
        before = self.state()
        held = open(self.out / "src" / "proven" / "B.cpp", "rb")  # Python's open: no FILE_SHARE_DELETE
        try:
            with self.assertRaises(inplace.SwapFailed) as e:
                self.run_with(lambda d: self.rewrite_all(d, {"A": "// A again\n", "B": "// B again\n", "C": "// C\n"}))
        finally:
            held.close()
        self.assertIn("undone, the solution as it was", str(e.exception))
        self.assertEqual(self.state(), before)  # A.cpp back with its time, C.cpp not left, no .rt-tmp
        stage = self.tmp / f"sol.rt-stage-{os.getpid()}"
        self.assertEqual((stage / "src" / "proven" / "B.cpp").read_bytes(), b"// B again\n")  # kept for a look
        self.assertFalse((self.tmp / f"sol.rt-backup-{os.getpid()}").exists())
        self.assertEqual(self.run_with(lambda d: None)[0], 0)  # the next run: the lock free, the stage of before gone

    def test_an_interrupt_half_way_is_undone_too(self):
        """not an OS error only - Ctrl+C in the middle of the swap undoes it and goes on up"""
        before = self.state()
        real, calls = shutil.copyfile, []

        def copyfile(a, b):  # the second file's copy interrupted
            calls.append(a)
            if len(calls) == 2:
                raise KeyboardInterrupt
            return real(a, b)
        from unittest import mock
        with mock.patch.object(inplace.shutil, "copyfile", copyfile), self.assertRaises(KeyboardInterrupt):
            self.run_with(lambda d: self.rewrite_all(d, {"A": "// A again\n", "B": "// B again\n"}))
        self.assertEqual(self.state(), before)

    def test_an_undo_that_fails_too_says_so_and_keeps_the_old_files(self):
        real = os.replace
        calls = []

        def replace(a, b):  # the third replace (A.cpp aside, after gen/owned.json's two) fails, and every one after
            calls.append((a, b))
            if len(calls) >= 3:
                raise PermissionError(13, "held", str(a))
            return real(a, b)
        from unittest import mock
        with mock.patch.object(inplace.os, "replace", replace), self.assertRaises(inplace.SwapFailed) as e:
            self.run_with(lambda d: self.rewrite_all(d, {"A": "// A again\n", "B": "// B again\n"}))
        self.assertIn("PARTLY the run's", str(e.exception))
        aside = self.tmp / f"sol.rt-backup-{os.getpid()}"
        before = (aside / "gen" / ownership.MANIFEST).read_bytes()  # the old one kept aside, the new one in place
        self.assertNotEqual((self.out / "gen" / ownership.MANIFEST).read_bytes(), before)
        self.assertEqual((self.out / "src" / "proven" / "A.cpp").read_bytes(), b"// A\n")  # not reached

    def test_a_solution_changed_under_the_run_is_not_written(self):
        def meanwhile(d):
            self.rewrite_all(d, {"A": "// A again\n"})
            (self.out / "src" / "lib" / "l.h").write_bytes(b"// l, edited meanwhile\n")
        with self.assertRaises(inplace.Changed):
            self.run_with(meanwhile)
        self.assertEqual((self.out / "src" / "proven" / "B.cpp").read_bytes(), b"// B\n")  # nothing deleted
        stage = self.tmp / f"sol.rt-stage-{os.getpid()}"
        self.assertTrue((stage / "src" / "proven" / "A.cpp").exists())  # kept for a look

    def test_a_second_run_on_the_solution_does_not_start(self):
        """two runs must not share one stage (the second would empty the first's, the first then put the second's
        files in place): one run at a time - the second refuses at once, the first commits its own"""
        first = inplace.Staged(self.out, said=lambda *a: None)
        with first as st:
            (st.dir / "src" / "proven" / "A.cpp").write_bytes(b"// first run\n")
            with self.assertRaises(inplace.Busy):
                with inplace.Staged(self.out, said=lambda *a: None) as other:
                    (other.dir / "src" / "proven" / "A.cpp").write_bytes(b"// second run\n")
            st.commit()
        self.assertEqual((self.out / "src" / "proven" / "A.cpp").read_bytes(), b"// first run\n")
        with inplace.Staged(self.out, said=lambda *a: None) as st:  # the lock is free again
            st.commit()

    def test_a_stage_a_dead_run_left_is_removed(self):
        left = self.tmp / "sol.rt-stage-99999999"
        (left / "src").mkdir(parents=True)
        self.run_with(lambda d: None)
        self.assertFalse(left.exists())

    def test_outputs_and_editors_state_are_not_copied_or_touched(self):
        seen = []
        self.run_with(lambda d: seen.extend(p.relative_to(d).as_posix() for p in d.rglob("*") if p.is_file()))
        self.assertFalse([s for s in seen if s.startswith(("build/", ".git/")) or s.endswith(".log")])
        self.assertEqual((self.out / "build" / "Release" / "x.obj").read_bytes(), b"obj")
        self.assertTrue((self.out / ".git" / "HEAD").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
