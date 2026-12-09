"""What rt vsproj admits a function by, as values: a record's field that is not there (MISSING - never equal to any
value, never taken for a safe default), the evidence a record is (its kind, verdict, where it was read) and the
decision made of it (Release, Unproven, left out) with its reasons.

Standard library only: nothing here imports the CLI, the bridge or a checker."""
from dataclasses import dataclass, field as _field


class _Missing:
    """a context field a record does not have (made before the field was recorded)"""
    __slots__ = ()

    def __repr__(self):
        return "MISSING"

    def __bool__(self):
        return False

    def __eq__(self, other):
        return False

    def __hash__(self):
        return 0


MISSING = _Missing()


def field(record, name):
    """record[name], MISSING when it is not there (absent, None or empty)"""
    v = record.get(name)
    return MISSING if v is None or v == "" else v


@dataclass(frozen=True)
class Evidence:
    """a record a decision is made of: its kind (matched, ltcg, equiv, static_proof, proven_static), the address, the
    verdict, the record itself and where it was read (file, line - 1-based)"""
    kind: str
    addr: int
    verdict: str
    record: dict = _field(compare=False, hash=False)
    file: str = ""
    line: int = 0

    def ref(self):
        return f"{self.file}:{self.line}" if self.file else ""

    def get(self, name):
        return field(self.record, name)


# a decision: release (the build's Release, by automatic evidence), unproven (the configuration Unproven only),
# refuse (left out; a file edited in the solution: kind user_kept, kept out of the build), skip (another kind or the
# solution's own code takes the function, or a verdict no kind admits)
DECISIONS = ("release", "unproven", "refuse", "skip")


@dataclass(frozen=True)
class Reason:
    """a machine-readable reason (code) with its text, as the run's output says it"""
    code: str
    text: str


def reason(code, text):
    return Reason(code, text)


@dataclass(frozen=True)
class Decision:
    """what admission decided of a function: its kind (the folder its file goes to: matched, ltcg, equiv, proven,
    unproven/<kind>...), the decision, the reasons (Reason), the evidence (the record's file:line), the policy, the
    artifact - the sha256 of the very code the solution builds for it (not a source hash a comment names) - and
    payload: what the materializer writes (not part of the trace)"""
    addr: int
    kind: str
    decision: str
    reasons: tuple = ()
    evidence: str = ""
    policy: int = 0
    artifact: str = ""
    payload: dict = _field(default_factory=dict, compare=False, hash=False)

    @property
    def why(self):
        """the first reason's text ('' without one)"""
        return self.reasons[0].text if self.reasons else ""

    def row(self):
        """a line of gen/admission.jsonl"""
        texts = [r.text if isinstance(r, Reason) else str(r) for r in self.reasons]
        codes = [r.code if isinstance(r, Reason) else "" for r in self.reasons]
        out = {"addr": f"0x{self.addr:08x}", "kind": self.kind, "decision": self.decision, "reasons": texts,
               "codes": codes, "evidence": self.evidence, "admission_policy": self.policy}
        if self.artifact:
            out["artifact_sha256"] = self.artifact
        return out
