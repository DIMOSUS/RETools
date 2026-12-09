"""A verdict and the context it is recorded with: what rt equiv run and equiv_static.check_linked record when an input
changes while they run (a snapshot rewritten, a journal written, the checker edited). Known failures stay here as
@unittest.expectedFailure with the reason until they are fixed. No game, no Ghidra, no compiler: the engines are
replaced by stand-ins that change an input in the middle of the run.

    .venv\\Scripts\\python.exe tests\\context_test.py
"""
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
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import equiv_static  # noqa: E402
import rt_equiv  # noqa: E402
import rt_proven  # noqa: E402

ENTRY = 0x00401000


class RtError(Exception):
    pass


class Bridge:
    """a bridge with revisions: rev moves on write(); write_at: an op whose answer comes after another client's write
    (the write lands, then the answer)"""

    def __init__(self):
        self.rev, self.state, self.write_at = 3, {"instance": "i1", "pid": 1, "port": 1}, None

    def write(self):
        self.rev += 1

    def call(self, op, rpc_timeout=None, **a):
        if op == self.write_at:
            self.write()
        if op == "revision":
            return {"rev": self.rev, "instance": self.state["instance"]}
        if op == "resolve":
            return {"function": {"entry": f"0x{ENTRY:08x}", "name": "f"}}
        return {}


class EquivRun(unittest.TestCase):
    """rt equiv run on one snapshot; evaluate (the stand-in) changes `change` while it runs"""

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.snaps = self.d / "snapshots"
        (self.snaps / f"{ENTRY:08x}").mkdir(parents=True)
        self.snap = self.snaps / f"{ENTRY:08x}" / "s1.snap"
        rt_equiv.Snapshot({"eip": ENTRY}).save(self.snap)
        self.loaded = self.snap.read_bytes()
        self.signatures = self.d / "names_signatures.csv"
        self.signatures.write_text(f"0x{ENTRY:08x},f,int __cdecl f(void)\n", encoding="utf-8")
        (self.d / "equiv").mkdir()
        self.cfg = {"name": "t", "binary": str(self.d / "orig.exe")}
        self.rt = types.SimpleNamespace(RtError=RtError, project_dir=lambda name: self.d)
        self.change = None
        self.bridge = Bridge()

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def evaluate(self, *a, **k):
        if self.change:
            self.change()
        return {"verdict": "equivalent", "equivalent": 1, "snapshots": 1, "blocks": "1/1", "why": None, "runs": []}

    def run_cli(self):
        bridge = self.bridge
        a = types.SimpleNamespace(args=[f"0x{ENTRY:08x}"], no_inputs=True, src=None, sol=None,
                                  exe=str(self.d / "new.exe"), json=True)
        with mock.patch.object(rt_equiv, "PeImage", lambda p: p), \
                mock.patch.object(rt_equiv, "function_blocks", lambda b, at: [(ENTRY, ENTRY + 1)]), \
                mock.patch.object(rt_equiv, "load_boundary", lambda *x: None), \
                mock.patch.object(rt_equiv, "evaluate", self.evaluate), \
                contextlib.redirect_stdout(io.StringIO()):
            return rt_equiv.run_cli(self.cfg, bridge, a, self.rt, self.snaps)

    def records(self):
        log = self.d / "equiv" / "runs.jsonl"
        return [json.loads(x) for x in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []

    def rewrite_snapshot(self):
        rt_equiv.Snapshot({"eip": ENTRY, "eax": 1}).save(self.snap)

    def test_a_run_records_its_verdict(self):
        self.assertEqual(self.run_cli(), 0)
        self.assertEqual([r["verdict"] for r in self.records()], ["equivalent"])

    def test_the_snapshots_recorded_are_those_evaluated(self):
        self.change = self.rewrite_snapshot
        self.run_cli()
        want = hashlib.sha256(self.snap.name.encode() + b"\0" + self.loaded).hexdigest()
        self.assertEqual([r["snapshots_sha256"] for r in self.records()], [want])

    def test_the_journals_are_recorded(self):
        self.run_cli()
        self.assertEqual([r.get("journal_sha256") for r in self.records()], [rt_proven.journal_sha256(self.d)])

    def test_a_journal_written_during_the_run_leaves_no_record(self):
        self.change = lambda: self.signatures.write_text(f"0x{ENTRY:08x},f,int __stdcall f(int)\n", encoding="utf-8")
        with self.assertRaisesRegex(RtError, "changed during the run"):
            self.run_cli()
        self.assertEqual(self.records(), [])


class EquivRunDatabase(EquivRun):
    """the database the run's live facts (resolve, blocks) come from: one state of it from before the first fact to
    the record (R02 checkpoint: the guard began after resolve/blocks, and saw no write past the journals)"""

    def test_a_write_past_the_journals_during_the_run_leaves_no_record(self):
        self.change = self.bridge.write  # rt apply without --journal, undo --force: the journals stay as they were
        with self.assertRaisesRegex(RtError, "changed during the run: db"):
            self.run_cli()
        self.assertEqual(self.records(), [])

    def test_a_write_between_the_facts_and_the_computation(self):
        self.bridge.write_at = "resolve"  # the first fact's answer is of the state after another client's write
        with self.assertRaisesRegex(RtError, "changed during the run: db"):
            self.run_cli()
        self.assertEqual(self.records(), [])

    def test_a_restart_during_the_run(self):
        self.change = lambda: self.bridge.state.update(instance="i2")
        with self.assertRaisesRegex(RtError, "changed during the run: db"):
            self.run_cli()

    def test_the_record_keeps_content_not_the_revision(self):
        """a record is bound to what was read (journals, snapshots), never to the run's revision: a later restart or
        write makes no record stale by itself"""
        self.run_cli()
        (r,) = self.records()
        self.assertNotIn("db", r)
        self.assertEqual(r["journal_sha256"], rt_proven.journal_sha256(self.d))


class CheckLinked(unittest.TestCase):
    """check_linked's tool_sha256 is the checker that made the verdict"""

    def check(self, tools, during=None):
        it = iter(tools)
        from retools.core import snapshot
        bridge = Bridge()
        prog = types.SimpleNamespace(image=types.SimpleNamespace(path="x"),
                                     run=snapshot.AnalysisContext.of_run(Path("."), bridge))

        def check(*a, **k):
            if during:
                during(bridge)
            return {"verdict": "proven", "seconds": 0}
        # the image check_linked links B into: an object it sets the check's rule log on (review 09f60da: a None here
        # failed with AttributeError before the engine's mock ran - the guards below were not tested)
        img = types.SimpleNamespace(rule_log=None, literal_map=[])
        with mock.patch.object(equiv_static.Image, "with_code", staticmethod(lambda *a: img)), \
                mock.patch.object(equiv_static, "check", check), \
                mock.patch.object(rt_proven, "tool_sha256", lambda: next(it)):
            return equiv_static.check_linked(prog, {}, (0, 1), ENTRY)

    def test_the_checker_is_recorded(self):
        out = self.check(["T1", "T1"])
        self.assertEqual((out["verdict"], out["tool_sha256"]), ("proven", "T1"))

    def test_a_write_to_the_database_during_the_check_is_no_proof(self):
        """the callees' prototypes, kills, abi... asked of the bridge during the check may be of two states"""
        out = self.check(["T1", "T1"], during=Bridge.write)
        self.assertEqual(out["verdict"], "error")
        self.assertIn("the database changed", out["why"])

    def test_reads_during_the_check_leave_it(self):
        self.assertEqual(self.check(["T1", "T1"], during=lambda b: b.call("abi"))["verdict"], "proven")

    def test_the_checker_edited_during_the_check_is_no_proof(self):
        out = self.check(["T1", "T2"])
        self.assertEqual(out["verdict"], "error")
        self.assertIn("changed during the check", out["why"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
