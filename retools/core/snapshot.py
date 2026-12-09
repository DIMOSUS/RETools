"""What an answer or a verdict is made of, taken as values: the database's revision as a client sees it (DbRevision)
and the context of an analysis - its inputs' fingerprints taken at the start and looked at again before its result is
published (AnalysisContext).

DbRevision: the journals' stamp (sizes and times: a cheap look) and the sha256 of what the database is rebuilt from
(the journals rt apply replays), the bridge process serving it (pid, port) and what its info says of the program; a
bridge that reports them adds its start (`instance`, another one each start) and the database's modification number
(`rev`, moved by any change - journalled or not, undo, undo --force).

Two kinds of identity, kept apart: a run's consistency - the live facts one analysis asks the bridge for all come
from one state of the database (run_key: instance and rev, taken before the first fact and again before the result
is published; AnalysisContext.of_run) - and the content a record is bound to for good (journal_sha256, headers, the
program, the checker: fingerprints of what was read). A restart or any later write moves the first and invalidates
nothing already recorded; only a change of the second makes a record stale. No atomicity of the database and the files is
promised here: the journals are written after the database is saved, and a write can fail between the two.

The content fingerprints (journal_sha256, gen_inputs_sha256) are the ones proofs and gen/ have always been made with
(the default file names as labels, retools.core.resources).

Standard library only: nothing here imports the CLI, the bridge or a checker."""
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from retools.core import resources


def journal_stamp(project):
    """the replayed journals' sizes and times (project: a folder - the default layout - or ProjectResources)"""
    return resources.of(project).stamp("replayed")


def journals_sha256(project):
    """hashlib object over the journals the database is rebuilt from (rt apply's order)"""
    return resources.of(project).update_sha256(hashlib.sha256(), "replayed")


def journal_sha256(project):
    """the files a proof holds with besides the code: every journal but the comments, and equiv_buffers.csv"""
    return resources.of(project).update_sha256(hashlib.sha256(), "proof").hexdigest()


def gen_inputs_sha256(project, binary):
    """gen/'s inputs: the project's journals and buffers, and the program's bytes"""
    h = resources.of(project).update_sha256(hashlib.sha256(), "gen")
    h.update(b"binary\0" + Path(binary).read_bytes())
    return h.hexdigest()


def bridge_identity(bridge):
    """[pid, port, sha256, program, functions, symbols]: the bridge process and what its info says of the program"""
    st = getattr(bridge, "state", None) or {}
    info = bridge.call("info") or {}
    return [st.get("pid"), st.get("port"), info.get("sha256"), info.get("program"), info.get("functions"),
            info.get("symbols")]


@dataclass(frozen=True)
class DbRevision:
    stamp: tuple
    state_sha256: str
    instance: str | None = None  # the bridge's start (None: a bridge older than it, or none)
    rev: int | None = None  # the database's modification number when taken (None: not reported)

    @classmethod
    def of(cls, project, bridge=None):
        """the revision now: the journals (stamp, then their sha256), and with a bridge its identity - a bridge that
        reports them, its start and the database's modification number (asked: "revision")"""
        stamp = journal_stamp(project)
        h = journals_sha256(project)
        if bridge is not None:
            h.update(json.dumps(bridge_identity(bridge), sort_keys=True).encode())
        instance = bridge_instance(bridge)
        rev = bridge.call("revision")["rev"] if instance else None
        return cls(stamp, h.hexdigest(), instance, rev)

    def run_key(self):
        """what one run's facts must stay the same as: (instance, rev) of a bridge with revisions, else the journals'
        stamp - never a long-lived identity (a restart is another instance; a proof does not depend on it)"""
        return ("rev", self.instance, self.rev) if self.instance else ("journals", self.stamp)


def bridge_instance(bridge):
    """the bridge's start (its state file's "instance"), None for a bridge older than it, or none"""
    return ((getattr(bridge, "state", None) or {}) if bridge is not None else {}).get("instance")


def run_key(project, bridge=None):
    """DbRevision.run_key, cheaply: a bridge with revisions is asked "revision" (waits for no running operation);
    an older bridge, or none, - the journals' sizes and times (what it can see: not a write past the journals)"""
    instance = bridge_instance(bridge)
    if instance:
        return ("rev", instance, bridge.call("revision")["rev"])
    return ("journals", journal_stamp(project))


class ContextChanged(Exception):
    """an input of an analysis changed while it ran: its result is not published"""


class AnalysisContext:
    """an analysis's inputs, each a fingerprint taken by a function of no arguments: capture() takes them all at the
    start (the values the result is recorded with), changed() takes them again - before the result is published -
    and names those that differ. A part that cannot be taken (a missing file) is its exception's text."""

    def __init__(self, parts, values):
        self.parts, self.values = dict(parts), dict(values)

    @staticmethod
    def _take(f):
        try:
            return f()
        except Exception as e:  # noqa: BLE001 - a fingerprint that cannot be taken now is a value of its own
            return f"<{type(e).__name__}: {e}>"

    @classmethod
    def capture(cls, **parts):
        return cls(parts, {k: cls._take(f) for k, f in parts.items()})

    @classmethod
    def of_run(cls, project, bridge=None, **parts):
        """capture() of one analysis run: the database it reads its live facts from ("db": run_key - taken first,
        before any fact is asked) and the content parts given. "db" is for the run's own consistency only: a record
        keeps the content parts (record_parts), never the revision"""
        return cls.capture(db=lambda: run_key(project, bridge), **parts)

    def record_parts(self):
        """the content fingerprints a record keeps: every part but the run's database revision"""
        return {k: v for k, v in self.values.items() if k != "db"}

    def changed(self):
        """the parts whose fingerprint is another now, in the order given"""
        return [k for k, f in self.parts.items() if self._take(f) != self.values[k]]

    def check(self, what="the run"):
        """ContextChanged naming the parts that changed during `what`, else nothing"""
        bad = self.changed()
        if bad:
            raise ContextChanged(f"context changed during {what}: {', '.join(bad)} - not recorded, run it again")

    def record(self):
        """{part: fingerprint} as taken at the start"""
        return dict(self.values)
