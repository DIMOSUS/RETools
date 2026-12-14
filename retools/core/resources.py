"""A project's files by what they are (ProjectResources) - one place that knows where each one is, what reads it and
what it is bound to. The consumers ask for a role ("signatures", "callsites") or a group (the journals rt apply
replays, gen/'s inputs, a proof's inputs) and never put a file name together themselves.

The names journal is cfg["journal"] (`rt attach --journal` takes one anywhere, under any name), by default
<project>/names.csv; the other journals are its siblings named after it, as RtBridge.java writes them: <stem>_types.h,
<stem>_data.csv, <stem>_signatures.csv, <stem>_comments.csv, <stem>_callsites.csv. The project's own files
(equiv_buffers.csv) are in the project folder. The file names of the default layout are the defaults of CATALOG and
also each resource's label in the sha256s below - a hash made before ProjectResources stays the same.

Standard library only: nothing here imports the CLI, the bridge or a checker."""
import json
from dataclasses import dataclass
from pathlib import Path

JOURNAL, PROJECT = "journal", "project"  # where a resource is: next to the names journal / in the project folder
STEM = "names"  # the names journal's stem in the default layout


@dataclass(frozen=True)
class Resource:
    role: str
    default: str  # its file in the default layout; its label in the sha256s
    anchor: str  # JOURNAL or PROJECT
    replay: int | None  # its place in rt apply's replay (the order the database is rebuilt in); None: not a journal
    proof: bool  # a proof is bound to it (rt_proven.journal_sha256): a checker reads it, or the bridge answers from it
    what: str
    gen: bool = True  # one of gen/'s inputs (rt vsproj --only proven reuses gen/ while they are the same)


# gen/'s inputs in the order their sha256 has been made in (rt_proven.gen_inputs_sha256, gen/rtbuild.json); a new
# resource goes in here once, with its anchor, replay and proof
CATALOG = (
    Resource("names", "names.csv", JOURNAL, 1, True, "functions, labels, the CRT's _ftol by name"),
    Resource("signatures", "names_signatures.csv", JOURNAL, 3, True, "prototypes, keepregs, vtbltype"),
    Resource("comments", "names_comments.csv", JOURNAL, 4, False, "comments: nothing a checker reads"),
    Resource("data", "names_data.csv", JOURNAL, 2, True, "defined data"),
    Resource("types", "names_types.h", JOURNAL, 0, True, "data types (C)"),
    Resource("callsites", "names_callsites.csv", JOURNAL, 5, True, "the call sites' prototypes (Override Signature)"),
    Resource("buffers", "equiv_buffers.csv", PROJECT, None, True, "the bytes a callee reaches through a pointer"),
    # a proof is bound to its rows through the facts it read ("cstr", callee): a row added or changed moves only those
    Resource("cstr", "equiv_cstr.csv", PROJECT, None, False,
             "callees that only read a C string through a parameter (equiv_rules.literal_pair)", gen=False),
    Resource("outs", "equiv_out.csv", PROJECT, None, False,
             "pointer parameters whose bytes the callee does not read (equiv_rules.out_params)", gen=False),
)
BY_ROLE = {r.role: r for r in CATALOG}

# rt.json's entries a proof and gen/ hold with besides the files (retools.core.crt: the project's CRT names, which the
# checker and the link take); label in the sha256s, after the files; a project without them hashes as before
CONFIG_KEYS = ("crt_aliases", "crt_names")
CONFIG_LABEL = "rt.json:crt"

# the groups, each in the order its consumers have always taken it in
REPLAYED = tuple(r.role for r in sorted((r for r in CATALOG if r.replay is not None), key=lambda r: r.replay))
GEN_INPUTS = tuple(r.role for r in CATALOG if r.gen)
PROOF_INPUTS = tuple(r.role for r in CATALOG if r.proof)
GROUPS = {"replayed": REPLAYED, "gen": GEN_INPUTS, "proof": PROOF_INPUTS}


class ProjectResources:
    """where a project's resources are: project_dir and its names journal (None: <project_dir>/names.csv)"""

    def __init__(self, project_dir, journal=None):
        self.project_dir = Path(project_dir)
        self.journal = Path(journal) if journal else self.project_dir / BY_ROLE["names"].default

    @classmethod
    def of_config(cls, cfg, project_dir):
        """a project's rt.json (cfg) and its folder"""
        return cls(project_dir, cfg.get("journal"))

    def __repr__(self):
        return f"ProjectResources({str(self.project_dir)!r}, journal={str(self.journal)!r})"

    def __eq__(self, other):
        return isinstance(other, ProjectResources) and (self.project_dir, self.journal) == \
            (other.project_dir, other.journal)

    def __hash__(self):
        return hash((self.project_dir, self.journal))

    def path(self, role):
        r = BY_ROLE[role]
        if r.anchor == PROJECT:
            return self.project_dir / r.default
        if role == "names":
            return self.journal
        # <stem><suffix>: the stem up to the last dot, as RtBridge.journalSibling (a name without one: all of it)
        return self.journal.with_name(self.journal.stem + r.default[len(STEM):])

    def items(self, group):
        """[(Resource, its path)] of a group ("replayed", "gen", "proof") or of a tuple of roles, in its order"""
        return [(BY_ROLE[n], self.path(n)) for n in (GROUPS[group] if isinstance(group, str) else group)]

    def existing(self, group):
        """the paths of a group's resources that exist, in its order"""
        return [p for _, p in self.items(group) if p.exists()]

    def config(self):
        """rt.json's CONFIG_KEYS that are set ({} without rt.json or with none of them)"""
        p = self.project_dir / "rt.json"
        try:
            cfg = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
        except ValueError:
            cfg = {}
        return {k: cfg[k] for k in CONFIG_KEYS if cfg.get(k)}

    def update_sha256(self, h, group):
        """h (a hashlib object) updated with a group's files: label NUL bytes NUL each, a missing file empty; the
        proof's and gen/'s also with config() when it is set (CONFIG_LABEL NUL its canonical JSON NUL)"""
        for r, p in self.items(group):
            h.update(r.default.encode() + b"\0" + (p.read_bytes() if p.exists() else b"") + b"\0")
        cfg = self.config() if group in ("proof", "gen") else None
        if cfg:
            h.update(CONFIG_LABEL.encode() + b"\0" + json.dumps(cfg, sort_keys=True).encode() + b"\0")
        return h

    def stamp(self, group):
        """((label, size, mtime_ns) ...) of a group: a cheap look whether one of its files changed"""
        out = []
        for r, p in self.items(group):
            try:
                st = p.stat()
                out.append((r.default, st.st_size, st.st_mtime_ns))
            except OSError:
                out.append((r.default, None, None))
        return tuple(out)


def of_config(cfg, project_dir):
    """ProjectResources of a project's rt.json (cfg) and folder: the journal where cfg["journal"] says"""
    return ProjectResources.of_config(cfg, project_dir)


def of(where):
    """ProjectResources of where: one already (as it is), or a project folder (the default layout) - the adapter for
    the callers that give a folder (project scripts, tests)"""
    return where if isinstance(where, ProjectResources) else ProjectResources(where)
