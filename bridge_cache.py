"""bridge_cache.py: the answers of the bridge's read-only analyses (abi, kills, resolve, type, funclist, summary,
externals) kept on disk, so a pass of many processes asks the bridge - one Ghidra, its requests in turn - each question
once.

Cached(bridge, project_dir).call(op, **args) is bridge.call's answer, kept by the database it was given by:
- a bridge that reports its start and the database's modification number (`instance` in its state file, `rev` in
  every answer, the op `revision`): <project>/bridge_cache/bridge-rev-<instance>.sqlite, each answer under the rev it
  was given at. Before every answer Cached asks the bridge for the rev now (`revision` waits for no running
  operation); an answer is kept only when the rev it came with is the one asked before it (else a write landed in
  between: of which state?). Any change of the database moves the rev - a journalled write or not (rt apply without
  --journal, "log": false), rt undo, undo --force - and a restart is another instance, whatever its pid. The answers
  of abi and kills (ABI_OPS) are kept under the bridge's abi_rev instead, when it gives one: it moves with the rev
  but by a request whose only writes are comments (RtBridge WRITES_KEEP_ANSWERS) - a comment leaves them warm.
- an older bridge: <project>/bridge_cache/bridge-<state>.sqlite, <state> the sha256 of what the database is rebuilt
  from and what answers from it: the journals (names.csv, names_types.h, names_data.csv, names_signatures.csv,
  names_comments.csv, names_callsites.csv - every write of rt goes to them, rt undo too; looked at again, by size and
  time, before every answer and after it: an answer given while they changed - another client's write - is passed
  on, not kept), the bridge process serving them (its pid) and what its info says of the program. Not seen there: a
  write past the journals, undo --force, a restart with the same pid, a journal rewritten to the same size within
  one file time - stop the bridge after one.
Operations not in OPS go to the bridge as they are; an error is not kept. RT_BRIDGE_CACHE=0 turns the cache off.
`rt doctor` lists the files no bridge uses any more (another start, the older scheme); --prune-cache deletes them."""
import json
import os
import sqlite3
from retools.core import resources, snapshot

OPS = frozenset({"abi", "kills", "resolve", "type", "funclist", "summary", "externals"})
ABI_OPS = frozenset({"abi", "kills"})  # kept by abi_rev: what a comment cannot change
JOURNALS = tuple(resources.BY_ROLE[n].default for n in resources.REPLAYED)  # the default names, in rt apply's order


def journal_stamp(project_dir):
    """the journals' sizes and times: a cheap look whether one changed (project_dir: a folder - the default layout -
    or ProjectResources)"""
    return snapshot.journal_stamp(project_dir)


def state_sha256(project_dir, bridge=None):
    """the database's state: the journals, the bridge process and its program"""
    return snapshot.DbRevision.of(project_dir, bridge).state_sha256


class Cached:
    def __init__(self, bridge, project_dir):
        """project_dir: the project's folder (the default layout) or its ProjectResources"""
        self.resources = resources.of(project_dir)
        self.bridge, self.project_dir, self.db, self.stamp = bridge, self.resources.project_dir, None, None
        self.instance = (getattr(bridge, "state", None) or {}).get("instance")  # None: an older bridge
        self.mem_rev = None
        self.pinned = False
        self._open()

    def _open(self):
        if self.db is not None:
            self.db.close()
        self.mem = {}
        d = self.project_dir / "bridge_cache"
        d.mkdir(exist_ok=True)
        if self.instance:
            self.path = d / f"bridge-rev-{self.instance}.sqlite"
        else:
            rev = snapshot.DbRevision.of(self.resources, self.bridge)
            self.stamp = rev.stamp
            self.path = d / f"bridge-{rev.state_sha256[:16]}.sqlite"
        self.db = sqlite3.connect(self.path, timeout=60, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        if self.instance:
            self.db.execute("CREATE TABLE IF NOT EXISTS r (rev INTEGER, k TEXT, v TEXT, PRIMARY KEY (rev, k))")
            self.db.execute("CREATE TABLE IF NOT EXISTS ar (arev INTEGER, k TEXT, v TEXT, PRIMARY KEY (arev, k))")
        else:
            self.db.execute("CREATE TABLE IF NOT EXISTS a (k TEXT PRIMARY KEY, v TEXT)")

    def call(self, op, rpc_timeout=None, **args):
        if op not in OPS:
            return self.bridge.call(op, rpc_timeout, **args)
        if self.instance:
            return self._by_rev(op, rpc_timeout, args)
        if journal_stamp(self.resources) != self.stamp:  # a journal changed (an rt write, rt undo): another file
            self._open()
        k = json.dumps([op, {a: v for a, v in args.items() if v is not None}], sort_keys=True)
        if k in self.mem:
            return json.loads(self.mem[k])
        row = self.db.execute("SELECT v FROM a WHERE k=?", (k,)).fetchone()
        if row is not None:
            self.mem[k] = row[0]
            return json.loads(row[0])  # a copy each time: a caller that changes an answer changes no other
        v = json.dumps(self.bridge.call(op, rpc_timeout, **args))
        if journal_stamp(self.resources) == self.stamp:  # else a write landed while it was asked: of which state?
            self.db.execute("INSERT OR REPLACE INTO a VALUES (?, ?)", (k, v))
            self.mem[k] = v
        return json.loads(v)

    def pin(self):
        """a run that gives no result once the database moved (equiv_static.database_moved, looked at after each check):
        an answer already in memory is taken without asking for the revision - tens of thousands of round trips"""
        self.pinned = True

    def _by_rev(self, op, rpc_timeout, args):
        if self.pinned and self.mem_rev is not None:
            k = json.dumps([op, {a: v for a, v in args.items() if v is not None}], sort_keys=True)
            if k in self.mem:
                return json.loads(self.mem[k])
        now = self.bridge.call("revision")
        by_abi = op in ABI_OPS and now.get("abi_rev") is not None
        # the abi/kills answers by abi_rev, the rest by rev (a key of its own each: never one for the other)
        rev, table, col, last = (now["abi_rev"], "ar", "arev", "last_abi_rev") if by_abi else \
            (now["rev"], "r", "rev", "last_rev")
        if now["rev"] != self.mem_rev:
            self.mem, self.mem_rev = {}, now["rev"]
        k = json.dumps([op, {a: v for a, v in args.items() if v is not None}], sort_keys=True)
        if k in self.mem:
            return json.loads(self.mem[k])
        row = self.db.execute(f"SELECT v FROM {table} WHERE {col}=? AND k=?", (rev, k)).fetchone()
        if row is not None:
            self.mem[k] = row[0]
            return json.loads(row[0])
        v = json.dumps(self.bridge.call(op, rpc_timeout, **args))
        if getattr(self.bridge, last, None) == rev:  # else the database moved while it was asked
            self.db.execute(f"INSERT OR REPLACE INTO {table} VALUES (?, ?, ?)", (rev, k, v))
            self.mem[k] = v
        return json.loads(v)

    def answers_key(self):
        """what the answers of the analyses are of, asked now: [the bridge's start, abi_rev - any write but a comment -
        or rev]; None for an older bridge (no revisions)"""
        if not self.instance:
            return None
        now = self.bridge.call("revision")
        return [self.instance, now["abi_rev"] if now.get("abi_rev") is not None else now["rev"]]

    def __getattr__(self, name):
        return getattr(self.bridge, name)


def unused_files(project_dir, instance=None):
    """[(path, why)] of <project>/bridge_cache/*.sqlite no bridge uses: every one but the running bridge's
    (instance: its start; None - none running, or an older bridge - all of them)"""
    d = resources.of(project_dir).project_dir / "bridge_cache"
    out = []
    for f in sorted(d.glob("bridge-*.sqlite")) if d.exists() else []:
        if instance and f.name == f"bridge-rev-{instance}.sqlite":
            continue
        out.append((f, "another start of the bridge" if f.name.startswith("bridge-rev-") else
                    "the scheme before revisions (journals' sha256, pid)"))
    return out


def wrap(bridge, project_dir):
    """the bridge with its answers kept (None stays None; RT_BRIDGE_CACHE=0: the bridge itself)"""
    if bridge is None or isinstance(bridge, Cached) or os.environ.get("RT_BRIDGE_CACHE") == "0":
        return bridge
    return Cached(bridge, project_dir)
