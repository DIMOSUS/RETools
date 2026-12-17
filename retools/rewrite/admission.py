"""One admission of rt vsproj's records: a record's context against the solution's - each field the same, another
one, or MISSING - under a policy, the one place the importers (rt_vs.import_matched, import_ltcg, static_proofs,
rt_proven.import_proven) ask it.

A field is one of:
- required: the solution has a value of it; a record of another is "other", one without it is "missing" - which
  policy 1 (the older records') let pass for the solution's, and policy 2 does not (never Release by default);
- strict: required, and missing was never let pass (rt_proven's fields, an LTCG match's program);
- per function: the solution's value is a function of the address (the snapshots of an equivalence) - strict;
- optional: a record without it used none of it (the pinned inline-asm helpers): only another value is "other".
The solution having no value of a required field (None) holds the record to nothing there.

evaluate_admission(candidate, evidence, context, policy) -> Decision is the decision itself, pure (no file is read
or written, nothing printed): the steps every kind shares (taken by another kind or by the solution's own code, an
entry that cannot take the jump, an exception frame, the record's context, the source changed since, an address
without a label) and the kind's own rules (context.rules, in order), each a pure function of the same arguments
returning a Decision or None; the first decision ends it, none - Release. The importers read what it needs
(Candidate.facts), call it and carry out its Decision (materialize: copy, write, delete).

Standard library only."""
import re
from dataclasses import dataclass, field as _field

from retools.rewrite.evidence import MISSING, Decision, field, reason

CURRENT = 2  # the policy rt vsproj admits with (gen/admission.jsonl's admission_policy)
OPTIONAL = frozenset({"asm_header_sha256"})


def reasons(record, want, strict=(), policy=None):
    """[(field, "other" | "missing")] of a record (a dict) against want {field: the solution's value, or a function
    of the address giving it}, in want's order"""
    policy = CURRENT if policy is None else policy
    out = []
    for k, w in want.items():
        got = field(record, k)
        if callable(w):
            w = w(int(record["addr"], 16))
            if got is MISSING or got != w:
                out.append((k, "missing" if got is MISSING else "other"))
        elif k in OPTIONAL:
            if got is not MISSING and got != w:
                out.append((k, "other"))
        elif k in strict:
            if got is MISSING or got != w:
                out.append((k, "missing" if got is MISSING else "other"))
        elif w is None or w == "":
            continue
        elif got is MISSING:
            if policy >= 2:
                out.append((k, "missing"))
        elif got != w:
            out.append((k, "other"))
    return out


def holds(record, want, strict=(), policy=None):
    """the record's context is the solution's (no reason against it)"""
    return not reasons(record, want, strict, policy)


def only_missing(found):
    """reasons that are all of fields the record lacks (nothing of it is known to be another)"""
    return bool(found) and all(how == "missing" for _, how in found)


def say(found):
    """'no header_sha256 in the record; made with another binary_sha256'"""
    return "; ".join(f"no {k} in the record" if how == "missing" else f"made with another {k}" for k, how in found)


@dataclass(frozen=True)
class Candidate:
    """a function's source as an importer found it: the text now (None: gone), its sha256, and what the importer
    read for the kind's rules (facts: the headers by the record's include manifest now, the hook, the glue...)"""
    addr: int
    name: str | None = None
    text: str | None = None
    facts: dict = _field(default_factory=dict, compare=False, hash=False)

    @property
    def sha256(self):
        import hashlib
        return None if self.text is None else hashlib.sha256(self.text.encode("utf-8")).hexdigest()

    def named_addresses(self):
        """the addresses the text names in C++ names (Name_<addr>), comments apart"""
        if self.text is None:
            return []
        return [t.lower() for t in re.findall(r"\b[A-Za-z_]\w*_([0-9a-fA-F]{8})\b", re.sub(r"//[^\n]*", "", self.text))]


@dataclass(frozen=True)
class Context:
    """the solution's side of a kind's admission: kind (the folder a release goes to), the entries that can take the
    jump, the functions with an exception frame it does not build, the entries taken otherwise, the export's labels
    (None: unknown), the fields a record is held to (want, strict), the kind's rules and the functions it builds with
    their C++ EH frame (frameless: a verdict made on the source compiled without it is not the solution's)"""
    kind: str
    replaceable: frozenset = frozenset()
    framed: frozenset = frozenset()
    taken: frozenset = frozenset()
    labels: frozenset | None = None
    want: dict = _field(default_factory=dict)
    strict: tuple = ()
    rules: tuple = ()
    frameless: frozenset = frozenset()


def decide(candidate, evidence, context, decision, code, text, kind=None, policy=None, **payload):
    """a Decision of the candidate (a helper of the rules)"""
    return Decision(candidate.addr, kind or context.kind, decision, (reason(code, text),), evidence.ref(),
                    CURRENT if policy is None else policy, payload.pop("artifact", ""), payload)


def evaluate_admission(candidate, evidence, context, policy=None):
    """the Decision of one candidate (see the module): pure"""
    policy = CURRENT if policy is None else policy
    if candidate.addr in context.taken:
        return decide(candidate, evidence, context, "skip", "taken-otherwise",
                      "taken another way (another kind, or the solution's own code)", policy=policy)
    for rule in context.rules:
        d = rule(candidate, evidence, context, policy)
        if d is not None:
            return d
    return Decision(candidate.addr, context.kind, "release", (), evidence.ref(), policy)


# the shared steps, as rules (each kind lists them in its own order, with its own texts)
def replaceable(text="its entry cannot take the jump"):
    def rule(c, e, ctx, policy):
        if c.addr not in ctx.replaceable:
            return decide(c, e, ctx, "refuse", "not-replaceable", text, policy=policy)
    return rule


FRAME_NOT_BUILT = ("an exception frame the solution does not build (an SEH frame: the current cl compiles __try with "
                   "__except_handler3, which the game does not have; or no ___CxxFrameHandler3 in the program)")
FRAMELESS = ("verified compiled without the C++ EH frame the solution builds it with (/EHs): not the code the "
             "verdict was made on")


def framed(text=FRAME_NOT_BUILT):
    def rule(c, e, ctx, policy):
        if c.addr in ctx.framed:
            return decide(c, e, ctx, "refuse", "exception-frame", text, policy=policy)
    return rule


def source_unchanged(text):
    """text(c, e): the refusal's text when the source now is not the one the record verified"""
    def rule(c, e, ctx, policy):
        if c.text is None or c.sha256 != e.record.get("source_sha256"):
            return decide(c, e, ctx, "refuse", "source-changed", text(c, e), policy=policy)
    return rule


def fresh(texts, order=None):
    """the record's context against ctx.want/strict (reasons()): texts {field: text(c, e, how)} of the refusal of a
    field in another or no value - the first field of order (default: want's) that is off decides"""
    def rule(c, e, ctx, policy):
        want = {**ctx.want, **c.facts.get("want", {})}  # a candidate's own values (its headers by its deps)
        found = dict(reasons(e.record, want, ctx.strict, policy))
        for k in order or want:
            if k in found:
                return decide(c, e, ctx, "refuse", f"context-{found[k]}:{k}", texts[k](c, e, found[k]), policy=policy)
    return rule


def labels(text):
    """text(missing): the refusal when the source names addresses the export has no label for"""
    def rule(c, e, ctx, policy):
        if ctx.labels is None:
            return None
        missing = sorted({a for a in c.named_addresses() if int(a, 16) != c.addr and a not in ctx.labels})
        if missing:
            return decide(c, e, ctx, "refuse", "no-label", text(missing), policy=policy)
    return rule
