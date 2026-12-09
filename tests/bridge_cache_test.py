"""bridge_cache.Cached against a database that changes under it: every way the database moves - a journalled write,
a write past the journals (rt apply without --journal: "log": false), rt undo, undo --force, a bridge restarted with
the pid of the one before, a journal rewritten to the same size within one file time, another client's write while a
read is under way - and what Cached answers after it. Known failures stay here as @unittest.expectedFailure with the
reason until they are fixed (tests/run.py: an expected failure that starts to pass fails the run, so the mark goes
with the fix). No Ghidra: a backend of its own, with a revision counter as the bridge's database has.

    .venv\\Scripts\\python.exe tests\\bridge_cache_test.py
"""
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import bridge_cache  # noqa: E402
from retools.core import snapshot  # noqa: E402

AT = "0x00401000"


class Backend:
    """a database with one prototype and its journal line. rev: the database's modification number (any change
    moves it); instance: this start of the bridge (a restart: another). write_during_next_read: another client's
    journalled write lands while the next read is under way (after Cached looked at the journals, before the
    answer). A bridge older than rev/instance: Backend(..., old=True)."""

    def __init__(self, journal, pid=1, old=False):
        self.journal, self.signature, self.old = journal, "A", old
        self.rev, self.starts, self.pid = 0, 1, pid
        self.write_during_next_read = None
        self.reads = 0  # the reads that reached the database
        self.last_rev = None

    @property
    def state(self):
        st = {"pid": self.pid, "port": 1}
        if not self.old:
            st["instance"] = f"start{self.starts}"
        return st

    def _set(self, signature, journal):
        self.signature = signature
        self.rev += 1
        if journal:
            self.journal.write_text(f"{AT},f,int {signature}()\n", encoding="utf-8")

    def write(self, signature):
        """a journalled write (rt sig): the database and the journal"""
        self._set(signature, True)

    def write_unlogged(self, signature):
        """a write with "log": false (rt apply without --journal), or undo --force: the database only"""
        self._set(signature, False)

    def restart(self, pid=None):
        """the bridge started again (the database as saved): another instance, the modification number anew"""
        self.starts += 1
        self.rev = 0
        if pid is not None:
            self.pid = pid

    def call(self, op, rpc_timeout=None, **a):
        if self.write_during_next_read and op not in ("info", "revision"):
            self.write(self.write_during_next_read)
            self.write_during_next_read = None
        if op == "revision":
            if self.old:
                raise RuntimeError("IllegalArgumentException: unknown op revision")
            r = {"rev": self.rev, "instance": self.state["instance"]}
        elif op == "info":
            r = {"sha256": "x", "program": "p", "functions": 1, "symbols": 1}
            if not self.old:
                r["revision"] = self.rev
        else:
            self.reads += 1
            r = {"signature": self.signature}
        self.last_rev = None if self.old else self.rev
        return r


class Case(unittest.TestCase):
    old = False

    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.journal = self.d / "names_signatures.csv"
        self.journal.write_text(f"{AT},f,int A()\n", encoding="utf-8")
        self.b = Backend(self.journal, old=self.old)
        self.opened = []

    def tearDown(self):
        for c in self.opened:
            if c.db is not None:
                c.db.close()
        shutil.rmtree(self.d, ignore_errors=True)

    def cached(self, b=None):
        c = bridge_cache.Cached(b or self.b, self.d)
        self.opened.append(c)
        return c

    def read(self, c):
        return c.call("resolve", at=AT)["signature"]


class Moves(Case):
    """each way the database moves, then the answer of a Cached that read before it (and of one opened after)"""

    def test_a_read_is_asked_once(self):
        c = self.cached()
        self.assertEqual([self.read(c), self.read(c), self.read(self.cached())], ["A", "A", "A"])
        self.assertEqual(self.b.reads, 1)

    def test_a_journalled_write_is_seen(self):
        c = self.cached()
        self.read(c)
        self.b.write("Bee")
        self.assertEqual(self.read(c), "Bee")
        self.assertEqual(self.read(self.cached()), "Bee")

    def test_undo_is_seen(self):
        """rt undo: the journal back as it was - the database as well, so A's answers are A's again"""
        c = self.cached()
        self.read(c)
        self.b.write("Bee")
        self.assertEqual(self.read(c), "Bee")
        self.b.write("A")
        self.assertEqual(self.read(c), "A")

    def test_a_write_without_the_journal_is_seen(self):
        c = self.cached()
        self.read(c)
        self.b.write_unlogged("B")
        self.assertEqual(self.read(c), "B")

    def test_undo_force_is_seen(self):
        c = self.cached()
        self.b.write("B")
        self.assertEqual(self.read(c), "B")
        self.b.write_unlogged("A")  # the base undone, the journal still B's
        self.assertEqual(self.read(c), "A")
        self.assertEqual(self.read(self.cached()), "A")

    def test_a_restart_with_the_same_pid_is_another_database(self):
        """the database the restarted bridge opened is the one saved after a write past the journals: the file of
        the bridge before (the same pid, port, info and journals) answers what it was before that write"""
        self.read(self.cached())
        self.b.write_unlogged("B")
        self.b.restart()  # the same pid
        self.assertEqual(self.read(self.cached()), "B")

    def test_a_journal_rewritten_to_the_same_size_and_time_is_seen(self):
        c = self.cached()
        self.read(c)
        st = self.journal.stat()
        self.b.write("B")  # "int B()": as long as "int A()"
        os.utime(self.journal, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertEqual(self.read(c), "B")


class Interleaving(Case):
    def test_an_answer_of_a_later_state_is_not_kept_for_the_earlier_one(self):
        """state A; a read whose answer comes after another client's write B is kept in A's file; undo brings back
        A's journal (the same file name) - and the cache answers B where the database says A"""
        c = self.cached()
        self.b.write_during_next_read = "B"
        self.assertEqual(self.read(c), "B")
        c.db.close()
        self.b.write("A")  # rt undo: the journal as it was
        self.assertEqual(self.read(self.cached()), self.b.signature)


class AbiRevision(Case):
    """abi and kills by the bridge's abi_rev: a comment moves the rev, not them; any other write moves both"""

    def setUp(self):
        super().setUp()
        self.b.abi_rev = 0
        call = self.b.call

        def with_abi_rev(op, rpc_timeout=None, **a):
            r = call(op, rpc_timeout, **a)
            if op == "revision":
                r = dict(r, abi_rev=self.b.abi_rev)
            self.b.last_abi_rev = self.b.abi_rev
            return r
        self.b.call = with_abi_rev

    def comment(self):
        self.b.rev += 1

    def write(self, signature):
        self.b.write(signature)
        self.b.abi_rev += 1

    def test_a_comment_leaves_abi_and_kills(self):
        c = self.cached()
        c.call("abi", at=AT)
        c.call("resolve", at=AT)
        before = self.b.reads
        self.comment()
        c.call("abi", at=AT)
        self.assertEqual(self.b.reads, before)
        c.call("resolve", at=AT)  # anything else: by the rev
        self.assertEqual(self.b.reads, before + 1)
        self.write("B")
        self.assertEqual(c.call("abi", at=AT)["signature"], "B")

    def test_a_bridge_without_it_by_the_rev(self):
        c = self.cached()
        self.b.call = type(self.b).call.__get__(self.b)  # no abi_rev in its answers
        c.call("abi", at=AT)
        before = self.b.reads
        self.comment()
        c.call("abi", at=AT)
        self.assertEqual(self.b.reads, before + 1)


class OldBridge(Case):
    """a bridge older than rev/instance: what the journals' stamp sees, and nothing more"""
    old = True

    def test_a_journalled_write_is_seen(self):
        c = self.cached()
        self.read(c)
        self.b.write("Bee")
        self.assertEqual(self.read(c), "Bee")

    def test_an_answer_of_a_later_state_is_not_kept_for_the_earlier_one(self):
        c = self.cached()
        self.b.write_during_next_read = "B"
        self.assertEqual(self.read(c), "B")
        c.db.close()
        self.b.write("A")
        self.assertEqual(self.read(self.cached()), self.b.signature)


class Revision(Case):
    """retools.core.snapshot: the revision bridge_cache names its files by, an analysis's context"""

    def test_an_older_bridge_s_file_name_is_the_state_sha256_of_before(self):
        old = Backend(self.journal, old=True)
        rev = snapshot.DbRevision.of(self.d, old)
        self.assertEqual(rev.state_sha256, bridge_cache.state_sha256(self.d, old))
        self.assertEqual(rev.stamp, bridge_cache.journal_stamp(self.d))
        self.assertEqual(self.cached(old).path.name, f"bridge-{rev.state_sha256[:16]}.sqlite")

    def test_a_bridge_with_revisions_has_a_file_per_start(self):
        self.assertEqual(self.cached().path.name, "bridge-rev-start1.sqlite")
        self.b.restart()
        self.assertEqual(self.cached().path.name, "bridge-rev-start2.sqlite")

    def test_the_files_no_bridge_uses(self):
        """rt doctor: every cache file but the running bridge's; none running - all of them"""
        self.read(self.cached(Backend(self.journal, old=True)))
        self.read(self.cached())
        self.b.restart()
        self.read(self.cached())
        for c in self.opened:
            c.db.close()
        names = lambda instance: [(f.name, why.split(" ")[0]) for f, why in  # noqa: E731
                                  bridge_cache.unused_files(self.d, instance)]
        self.assertEqual(sorted(names("start2")), sorted([(self.opened[0].path.name, "the"),
                                                          ("bridge-rev-start1.sqlite", "another")]))
        self.assertEqual(len(names(None)), 3)

    def test_a_revision_of_a_bridge_with_revisions(self):
        rev = snapshot.DbRevision.of(self.d, self.b)
        self.assertEqual((rev.instance, rev.rev), ("start1", 0))
        self.b.write_unlogged("B")
        self.assertEqual(snapshot.DbRevision.of(self.d, self.b).rev, 1)
        old = snapshot.DbRevision.of(self.d, Backend(self.journal, old=True))
        self.assertEqual((old.instance, old.rev), (None, None))
        self.assertEqual(old.run_key(), ("journals", old.stamp))

    def test_a_run_key_moves_with_every_write_and_a_restart_not_with_reads(self):
        k = snapshot.run_key(self.d, self.b)
        self.assertEqual(k, snapshot.DbRevision.of(self.d, self.b).run_key())
        self.read(self.cached())
        self.assertEqual(snapshot.run_key(self.d, self.b), k)
        for move in (lambda: self.b.write("B"), lambda: self.b.write_unlogged("C"), self.b.restart):
            move()
            self.assertNotEqual(snapshot.run_key(self.d, self.b), k)
            k = snapshot.run_key(self.d, self.b)

    def test_an_older_bridge_s_run_key_sees_the_journals_only(self):
        old = Backend(self.journal, old=True)
        k = snapshot.run_key(self.d, old)
        old.write_unlogged("B")
        self.assertEqual(snapshot.run_key(self.d, old), k)  # what an older bridge cannot show
        old.write("Cee")
        self.assertNotEqual(snapshot.run_key(self.d, old), k)

    def test_a_run_s_context_keeps_the_revision_out_of_its_record(self):
        run = snapshot.AnalysisContext.of_run(self.d, self.b, journals=lambda: snapshot.journal_sha256(self.d))
        self.assertEqual(set(run.record_parts()), {"journals"})
        self.b.write_unlogged("B")
        self.assertEqual(run.changed(), ["db"])

    def test_a_context_names_what_changed(self):
        ctx = snapshot.AnalysisContext.capture(journals=lambda: snapshot.journal_sha256(self.d),
                                               missing=lambda: (self.d / "nothing").read_bytes())
        self.assertEqual(ctx.changed(), [])
        ctx.check()
        self.b.write("B")
        self.assertEqual(ctx.changed(), ["journals"])
        with self.assertRaisesRegex(snapshot.ContextChanged, "context changed during the run: journals"):
            ctx.check()
        self.assertTrue(ctx.record()["missing"].startswith("<FileNotFoundError"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
