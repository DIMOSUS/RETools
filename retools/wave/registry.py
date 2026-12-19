"""The evidence registry of a solution (rt wave registry): what is known of each function of gen/functions.tsv against
the original program, one JSON object a line in evidence/functions.jsonl (a function without one is unverified), and
where a function comes from in evidence/origins.jsonl (library code is not reconstructed).

A record has entry, status (STATUSES), original_sha256, context, evidence [{ref, description}]; a graph_proven one a
proof_binding (the source, its headers, the compiler, the checker), a composed_proof its parts, a reviewed one an
adversarial_review bound to the source's SHA-256. The acceptance level is derived (level): a proof first, then the
review's outcome. validate checks structure, references and hashes; it does not reproduce a proof or a test."""
import csv
import json
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

from retools.wave.config import WaveError, rows, sha256

ORIGINS = ("unknown", "game", "runtime", "third_party", "import_thunk")
STATUSES = ("unverified", "partial", "tested", "binary_match", "graph_proven", "composed_proof")
PROVEN = ("binary_match", "graph_proven", "composed_proof")
LEVELS = ("unverified", "partial", "tested", "follow_up", "reviewed", "proven")


def records_path(cfg):
    return cfg.evidence / "functions.jsonl"


def recorded_sources(cfg):
    """{entry: the source its record binds, "" for none} of every recorded function"""
    return {int(r["entry"], 16): (r.get("proof_binding") or r.get("adversarial_review") or {}).get("source") or ""
            for r in rows(records_path(cfg))}


def level(record):
    if not record:
        return "unverified"
    if record["status"] in PROVEN:
        return "proven"
    if record["status"] == "partial":
        return "partial"
    review = record.get("adversarial_review")
    if review:
        return "reviewed" if review["outcome"] == "accepted" else "follow_up"
    return "tested"


def checker_text(tool_sha256):
    return f"RETools equiv_static.check_linked, tool_sha256 {tool_sha256}"


def proof_binding(cfg, source, source_sha256, headers, compiler, tool_sha256):
    """the binding of a proof rt wave's checker made (checker.Checker.check)"""
    return {
        "source": source, "source_sha256": source_sha256, "headers": headers,
        "compiler": f"cl {compiler} with RETools equiv_source.FLAGS (the Release ClCompile options)",
        "checker": checker_text(tool_sha256),
        "shipped_identity": "Release compiles this exact file with the same options and headers; the checker linked its "
                            "object by hand at the original image base with the entry jump through rt_r_<addr>, as the "
                            "Release postlink does; a call to another replaced function went to that function's original "
                            "entry. The linked Release body is not compared byte for byte."}


def _text(v):
    return isinstance(v, str) and bool(v.strip())


def address(value):
    if not isinstance(value, str):
        raise ValueError("entry must be a hexadecimal string")
    try:
        n = int(value, 16)
    except ValueError:
        raise ValueError(f"invalid hexadecimal entry {value!r}") from None
    if not 0 <= n <= 0xFFFFFFFF:
        raise ValueError(f"entry out of 32-bit range: {value!r}")
    return f"0x{n:08x}"


class Registry:
    """root: the solution; original: the original program's SHA-256"""

    def __init__(self, root, original, ref=None):
        self.root, self.original, self.ref = Path(root).resolve(), original, ref
        with open(self.root / "gen" / "functions.tsv", encoding="utf-8-sig", newline="") as f:
            got = list(csv.DictReader(f, delimiter="\t"))
        if not got or not {"entry", "name"} <= set(got[0]):
            raise ValueError("gen/functions.tsv needs entry and name columns")
        self.known = {}
        for r in got:
            key = address(r["entry"])
            if key in self.known:
                raise ValueError(f"duplicate entry {key} in gen/functions.tsv")
            self.known[key] = r
        self.records = self._load("functions.jsonl", self._record)
        self.origins = self._load("origins.jsonl", self._origin)

    def _load(self, name, check):
        p, out = self.root / "evidence" / name, {}
        for k, ln in enumerate(p.read_text(encoding="utf-8-sig").splitlines() if p.exists() else [], 1):
            if not ln.strip():
                continue
            try:
                r = json.loads(ln)
                if not isinstance(r, dict):
                    raise ValueError("a record must be an object")
                key = address(r.get("entry"))
                if key not in self.known:
                    raise ValueError(f"unknown function {key}")
                if key in out:
                    raise ValueError(f"duplicate entry {key}")
                check(r)
                out[key] = r
            except (ValueError, TypeError) as e:
                raise ValueError(f"{p}:{k}: {e}") from e
        return out

    def _record(self, r):
        if r.get("status") not in STATUSES or r["status"] == "unverified":
            raise ValueError("status must be a recorded status (omit unverified records)")
        if r.get("original_sha256") != self.original:
            raise ValueError("original_sha256 is not the original program's")
        if not _text(r.get("context")):
            raise ValueError("context must describe scope and limitations")
        self.links(r.get("evidence"), "evidence")
        if r["status"] == "graph_proven":
            self.binding(r.get("proof_binding"), "graph_proven")
        if r["status"] == "composed_proof":
            self.composition(r.get("composition"), r.get("proof_binding"))
        if "adversarial_review" in r:
            self.review(r["adversarial_review"])

    def _origin(self, r):
        if r.get("origin") not in ORIGINS or r["origin"] == "unknown":
            raise ValueError("origin must be an explicit classification (omit unknown records)")
        if not _text(r.get("context")):
            raise ValueError("context must describe classification and uncertainty")
        self.links(r.get("evidence"), "origin evidence")

    def file(self, rel, where):
        """a path inside the repository, existing"""
        p = Path(rel)
        if urlparse(rel).scheme or p.is_absolute() or ".." in p.parts:
            raise ValueError(f"{where}: use a repository-relative path: {rel}")
        if not (self.root / p).is_file():
            raise ValueError(f"{where}: no file {rel}")
        return self.root / p

    def digests(self, rel, where):
        """the SHA-256s a file the records bind may have. With a git ref the registry is closed at (rt.json
        wave.registry_ref: after it the sources go on changing, the records describe them at the ref): a file git
        holds as it was at the ref is checked as it is; one changed since is the solution's later work, and the record
        stands for its state at the ref"""
        if self.ref and not (self.root / rel).is_file():
            self._changed_since_ref(Path(rel).as_posix(), None)  # loads the ref's tree
            if Path(rel).as_posix() in self._at_ref:
                return None  # moved or removed after the ref: the record stands for the file the ref has
        f = self.file(rel, where)
        if self.ref and self._changed_since_ref(Path(rel).as_posix(), f):
            return None
        return {sha256(f)}

    def _changed_since_ref(self, rel, f):
        import subprocess
        if not hasattr(self, "_at_ref"):
            got = subprocess.run(["git", "-C", str(self.root), "ls-tree", "-r", self.ref], capture_output=True,
                                 text=True)
            if got.returncode:
                raise ValueError(f"registry_ref {self.ref}: {got.stderr.strip()}")
            self._at_ref = {ln.split("\t", 1)[1]: ln.split()[2] for ln in got.stdout.splitlines() if "\t" in ln}
            self._now = {}
        if f is None:
            return True
        if rel not in self._now:
            got = subprocess.run(["git", "-C", str(self.root), "hash-object", "--", str(f)], capture_output=True,
                                 text=True)
            self._now[rel] = got.stdout.strip()
        return self._at_ref.get(rel) != self._now[rel]

    def links(self, value, where):
        if not isinstance(value, list) or not value:
            raise ValueError(f"{where} must be a nonempty array of evidence links")
        for x in value:
            if not isinstance(x, dict) or not _text(x.get("ref")) or not _text(x.get("description")):
                raise ValueError(f"{where}: each link needs ref and description")
            u = urlparse(x["ref"])
            if not (u.scheme in ("http", "https") and u.netloc):
                self.file(x["ref"], where)

    def source(self, binding, where):
        if not isinstance(binding, dict) or not _text(binding.get("source")) or not _text(binding.get("source_sha256")):
            raise ValueError(f"{where} requires source and source_sha256")
        digest = binding["source_sha256"]
        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ValueError(f"{where}: source_sha256 must be 64 lowercase hexadecimal characters")
        if (d := self.digests(binding["source"], where)) is not None and digest not in d:
            raise ValueError(f"{where}: source_sha256 does not match {binding['source']}")

    def binding(self, b, where):
        if not isinstance(b, dict) or not all(_text(b.get(k)) for k in ("compiler", "checker", "shipped_identity")):
            raise ValueError(f"{where} requires proof_binding: source, source_sha256, compiler, checker, "
                             f"shipped_identity")
        self.source(b, where)
        headers = b.get("headers", {})
        if not isinstance(headers, dict):
            raise ValueError(f"{where}: headers must map a header path to its SHA-256")
        for rel, digest in headers.items():  # what the source included when it was proven
            if (d := self.digests(rel, where)) is not None and digest not in d:
                raise ValueError(f"{where}: header {rel} changed since the proof: rt wave rebind")

    def review(self, r):
        where = "adversarial_review"
        self.source(r, where)
        if r.get("outcome") not in ("accepted", "follow_up") or not _text(r.get("limitations")):
            raise ValueError(f"{where} requires an outcome and explicit limitations")
        if not isinstance(r.get("passes"), list) or not r["passes"]:
            raise ValueError(f"{where} requires at least one review pass")
        seen = set()
        for p in r["passes"]:
            if not isinstance(p, dict) or not _text(p.get("reviewer")) or not _text(p.get("context")):
                raise ValueError(f"{where}: each pass requires reviewer and context")
            who = p["reviewer"].strip().casefold()
            if who in seen:
                raise ValueError(f"{where}: use a different reviewer for each pass")
            seen.add(who)
            self.links(p.get("evidence"), f"{where} pass evidence")

    def composition(self, c, shared=None):
        if not isinstance(c, dict):
            raise ValueError("composed_proof needs a composition object")
        size = c.get("size_bytes")
        if type(size) is not int or size <= 0:
            raise ValueError("composition size_bytes must be a positive integer")
        if c.get("boundaries_validated") is not True or c.get("coverage_validated") is not True:
            raise ValueError("composition requires explicitly validated boundaries and coverage")
        self.links(c.get("boundary_evidence"), "composition boundary_evidence")
        self.links(c.get("coverage_evidence"), "composition coverage_evidence")
        if not isinstance(c.get("parts"), list) or not c["parts"]:
            raise ValueError("composition needs a nonempty parts array")
        at = 0
        for p in c["parts"]:
            if not isinstance(p, dict) or type(p.get("start")) is not int or type(p.get("end")) is not int:
                raise ValueError("each part needs integer start and end offsets")
            if p["start"] != at or p["end"] <= at or p["end"] > size:
                raise ValueError("parts must partition [0, size_bytes) in order, without gaps or overlaps")
            if p.get("status") not in ("binary_match", "graph_proven"):
                raise ValueError("each composed part must be binary_match or graph_proven")
            if not _text(p.get("context")):
                raise ValueError("each composed part needs context")
            self.links(p.get("evidence"), "part evidence")
            if p["status"] == "graph_proven":
                self.binding(p.get("proof_binding", shared), "graph_proven part")
            at = p["end"]
        if at != size:
            raise ValueError("parts do not cover the complete function")

    # ---- the commands
    def summary(self):
        status = Counter(r["status"] for r in self.records.values())
        status["unverified"] = len(self.known) - len(self.records)
        levels = Counter(level(self.records.get(k)) for k in self.known)
        origin = Counter(r["origin"] for r in self.origins.values())
        origin["unknown"] = len(self.known) - len(self.origins)
        return [f"total\t{len(self.known)}", *(f"{s}\t{status[s]}" for s in STATUSES), "level\tcount",
                *(f"{n}\t{levels[n]}" for n in reversed(LEVELS)), "origin\tcount",
                *(f"{o}\t{origin[o]}" for o in ORIGINS)]

    def listed(self, status=None, level_=None, origin=None):
        out = []
        for key, row in self.known.items():
            r, o = self.records.get(key), self.origins.get(key)
            x = {"entry": key, "name": row["name"], "status": r["status"] if r else "unverified", "level": level(r),
                 "origin": o["origin"] if o else "unknown", "record": r, "origin_record": o}
            if (status in (None, x["status"])) and (level_ in (None, x["level"])) and (origin in (None, x["origin"])):
                out.append(x)
        return out


def load(cfg):
    try:
        return Registry(cfg.sol, cfg.original_sha256, cfg.settings.get("registry_ref"))
    except (OSError, ValueError) as e:
        raise WaveError(f"registry: {e}") from None


def run(cfg, action, status=None, level_=None, origin=None, as_json=False):
    if action != "list" and not records_path(cfg).exists():
        print(f"no registry yet ({records_path(cfg)}): the first rt wave admit makes it")
        return
    r = load(cfg)
    if action == "validate":
        print(f"Valid: {len(r.known)} functions, {len(r.records)} recorded entries, {len(r.origins)} classified origins; "
              f"baseline {r.original}")
    elif action == "summary":
        print("\n".join(r.summary()))
    else:
        got = r.listed(status, level_, origin)
        if as_json:
            print(json.dumps(got, indent=2))
        else:
            print("entry\tname\tstatus\tlevel\torigin")
            for x in got:
                print("\t".join(x[k] for k in ("entry", "name", "status", "level", "origin")))
