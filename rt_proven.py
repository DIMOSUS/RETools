"""rt vsproj's admission of sources proven by the value graph (equiv_static) without snapshots: an rt match source
that did not match byte for byte (register allocation, scheduling) but whose logic is the game's.

The source (match/<round>/src/<addr>.cpp, on the types header) goes into the solution as one file:
`#define <P>_SELF_<addr>`, the source as it is, `#include "<p>_replace.h"` and `<P>_REPLACE(0x<addr>, <its function>);`
(shipped_body; the names are the solution's, retools/core/naming.py: of the solution it is given, else the ones use()
set for the run). That text,
compiled as the solution compiles it (equiv_source: the current cl, the solution's options and headers) and linked by
hand, is what equiv_static.check_linked proves against the game's function - projects/<p>/match/proven_static.py
writes the records (match/proven_static.jsonl): addr, round, source, source_sha256, deps (the files the compile
read: cl /showIncludes), header_sha256 (header_sha256 here: those files' bytes, none of them shadowed), body_sha256
(the shipped text: the source with the RT_HOOK macro the program header has for it), binary_sha256, compiler_version, tool_sha256 (equiv_static.py, equiv_contract.py), verdict, why,
symex (equiv_symex's verdict on the same code, when it ran). rt vsproj (import_proven) takes a proven record whose
source, headers, program, compiler and equiv_static.py are the ones now, and that equiv_symex found no counterexample
(confirmed or unconfirmed) for, into src/proven/<Namespace>/<addr>_<Name>.cpp (Release); a record of the same context not proven (not proven, out
of scope) into src/unproven/static/... (the configuration Unproven only). Both folders are the tool's own: made again
on every run (clear(), before the other kinds are taken - so a copy of an earlier run never stands in their way).
"""
import contextlib
import copy
import hashlib
import json
import re
import sys
from pathlib import Path

from retools.core import abi, resources, snapshot
from retools.core.naming import Naming
from retools.rewrite import legacy_records, ownership

DIR = "proven"
NAMING = None  # the solution's names the source texts are shipped with when shipped_body is given no solution (use())


def use(naming):
    """the names shipped_body writes (a Naming, or a solution folder)"""
    global NAMING
    NAMING = naming if isinstance(naming, Naming) else Naming.of_solution(naming, default=True)
    return NAMING


NO_NAMING = ("no solution's names: pass sol=<solution folder> to shipped_body, or call rt_proven.use(<solution folder>) "
             "once (the source has no REPLACE line of its own to take the prefix from)")


def naming():
    if NAMING is None:
        raise ValueError(NO_NAMING)
    return NAMING
UNPROVEN_DIR = ("unproven", "static")
RECORDS = "proven_static.jsonl"
TAG = "RT: proven-static"
UNTAG = "RT: unproven-static"


def sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


INCLUDE_DIRS = ("gen", "include", "src/lib")


def deps_of(sol, paths):
    """a compile's include manifest (equiv_source.include_manifest) as a record keeps it: a file of the solution by
    its path in it, any other (the compiler's headers) absolute"""
    sol = Path(sol).resolve()
    out = []
    for p in paths:
        p = Path(p).resolve()
        try:
            out.append(p.relative_to(sol).as_posix())
        except ValueError:
            out.append(str(p))
    return sorted(set(out))


def header_sha256(sol, deps):
    """the sha256 a proof is made with: every file the compile read (deps: deps_of - its name and bytes, nested
    headers, a .hpp, the compiler's own); None when the manifest is missing, a file of it is gone, or one of the
    solution's is shadowed now - a file of the same name in another place the compiler looks (an include folder, the
    folder of a header that includes it) could take the include's place"""
    if not deps:
        return None
    key = (str(sol), tuple(deps))
    if _HEADERS_FROZEN is not None and key in _HEADERS_FROZEN:
        return _HEADERS_FROZEN[key]
    got = _header_sha256(sol, deps)
    if _HEADERS_FROZEN is not None:
        _HEADERS_FROZEN[key] = got
    return got


_HEADERS_FROZEN = None  # headers_frozen: {(solution, deps): header_sha256} while gen/ cannot change


@contextlib.contextmanager
def headers_frozen():
    """in it header_sha256 of the same solution and deps is read once (rt vsproj: some 3000 questions of a few
    manifests, the same 6 MB of headers each)"""
    global _HEADERS_FROZEN
    _HEADERS_FROZEN = {}
    try:
        yield
    finally:
        _HEADERS_FROZEN = None


def _header_sha256(sol, deps):
    sol = Path(sol)
    roots = [sol / d for d in INCLUDE_DIRS]
    own = [sol / n for n in deps if not Path(n).is_absolute()]
    looks = list(dict.fromkeys(roots + [p.parent for p in own]))
    h = hashlib.sha256()
    for name in sorted(deps):
        p = Path(name) if Path(name).is_absolute() else sol / name
        if not p.is_file():
            return None
        h.update(name.encode() + b"\0" + p.read_bytes() + b"\0")
        root = next((r for r in roots if r in p.parents), None)
        if root is not None:
            rel = p.relative_to(root)
            if any((c / rel).is_file() and (c / rel).resolve() != p.resolve() for c in looks):
                return None
        elif Path(name).is_absolute():
            # a file outside the solution (the compiler's, a third party's): the solution's folders come first in
            # the search (/I before INCLUDE), so a file there under any name it could have been included by - any
            # tail of its path (<x.h>, <sys/x.h>, <vendor/math/detail/x.hpp>) - would be compiled instead
            parts = p.parts
            for k in range(1, len(parts)):
                rel = Path(*parts[-k:])
                if any((c / rel).is_file() and (c / rel).resolve() != p.resolve() for c in looks):
                    return None
    return h.hexdigest()


def proof_context(sol, includes, binary, compiler, project):
    """the context fields admission holds a proof record to (rt_vs.static_proofs, import_proven): deps (the compile's
    include manifest - its includes, CompileResult.includes or equiv_source.include_manifest - the solution's files by
    their path in sol), header_sha256 of them, binary_sha256, compiler_version, journal_sha256. The source must have
    been compiled with the solution's own headers (equiv_source.headers(sol)) for its deps to be the solution's"""
    deps = deps_of(sol, includes)
    return {"deps": deps, "header_sha256": header_sha256(sol, deps),
            "binary_sha256": hashlib.sha256(Path(binary).read_bytes()).hexdigest(), "compiler_version": compiler,
            "journal_sha256": journal_sha256(project)}


def original_sha256(binary, ea, size):
    """sha256 of the original's bytes of a function: size bytes from its entry (the program's file, its sections)"""
    import rt_match
    got = rt_match.image(binary)[1](ea, size)
    return hashlib.sha256(got).hexdigest() if got is not None else None


_BINARY_SHA = {}


def binary_sha256(binary):
    """sha256 of the whole original program's file, once per (path, size, mtime) in a process"""
    p = Path(binary)
    st = p.stat()
    key = (str(p.resolve()), st.st_size, st.st_mtime_ns)
    if key not in _BINARY_SHA:
        _BINARY_SHA[key] = hashlib.sha256(p.read_bytes()).hexdigest()
    return _BINARY_SHA[key]


def object_context(obj, ea, binary, size):
    """what a verdict is bound to of the code (agreed step 3): object_sha256 - the object code its source compiles to
    (retools.rewrite.link.object_sha256 of the compile's object) -, original_sha256 and original_size - the
    original's bytes of the function (size: its extent, the bridge's funclist), object_code_version - the form of
    the object code (link.OBJECT_CODE_VERSION). With check_linked's facts, facts_sha256 and rule_version, a record
    holds while these are what they are now, whatever the headers' text, the compiler or the checker"""
    from retools.rewrite import link
    return {"object_sha256": link.object_sha256(obj, ea), "object_code_version": link.OBJECT_CODE_VERSION,
            "original_sha256": original_sha256(binary, ea, size), "original_size": size}


def object_version(r):
    """the form of the object code a record's object_sha256 is of (link.object_code's version): its
    object_code_version, 2 for a record of before the field - it holds by that form (object_why, admission), until
    restamped (restamp) to the form now"""
    return r.get("object_code_version") or 2


def restamp(r, compile_object, compiled):
    """the record r bound to its object code in an older form (object_version) with its object_sha256 in the form
    now (link.OBJECT_CODE_VERSION) - only where the text compiled now (compiled: the shipped text) gives its
    object_sha256 in its own form: the very object it was made on, by another hash (a symex verdict made on that
    object too). None when there is nothing to do or it does not hold (a check again decides it)"""
    from retools.rewrite import link
    v = object_version(r)
    if not r.get("object_sha256") or v == link.OBJECT_CODE_VERSION:
        return None
    ea, deps = int(r["addr"], 16), r.get("deps") or []
    if compile_object(compiled, deps, ea, version=v) != r["object_sha256"]:
        return None
    now = compile_object(compiled, deps, ea, version=link.OBJECT_CODE_VERSION)
    if now is None:
        return None
    out = dict(r, object_sha256=now, object_code_version=link.OBJECT_CODE_VERSION)
    if r.get("symex_object_sha256") == r["object_sha256"]:
        out["symex_object_sha256"] = now
    return out


def object_holds(r, text, ea, binary, compile_object, facts_now, compiled=None):
    """None when a record bound to its object code (object_sha256) holds now - the rule version not unsound, the
    original's bytes the same, the text compiled now the same object code, the facts it read the same (a record
    without facts: none read) - else why not. compiled: the text as it is compiled (the shipped text), default the
    text itself"""
    got = object_why(r, text, ea, binary, compile_object, facts_now, compiled)
    return got[1] if got else None


def object_why(r, text, ea, binary, compile_object, facts_now, compiled=None):
    """object_holds' answer with its kind: None, or (kind, why) - kind "unsound", "original", "object" or "facts"
    (the keep policy's reasons, keep_reason)"""
    import equiv_static
    why = equiv_static.unsound(r)
    if why:
        return "unsound", f"verified by {why}"
    if r.get("original_sha256") and (not binary or original_sha256(binary, ea, r.get("original_size") or 0)
                                     != r["original_sha256"]):
        return "original", "the original's bytes of it are not the ones verified against"
    # a proof reads more of the original than the function's bytes (read-only data, a wrapper's body it followed):
    # until those ranges are recorded, the whole program bounds it
    if r.get("binary_sha256") and binary and binary_sha256(binary) != r["binary_sha256"]:
        return "original", "the original program is not the one verified against (binary_sha256)"
    got = compile_object(compiled if compiled is not None else text, r.get("deps") or [], ea,
                         version=object_version(r)) if compile_object else None
    if got != r["object_sha256"]:
        return "object", "its object code is another now" if got else "its object code cannot be made here"
    if r.get("facts"):
        if facts_now is None:
            return "facts", "the database's facts cannot be read here (no bridge)"
        if facts_of(facts_now, r) != r.get("facts_sha256"):
            return "facts", "a fact of the database it read changed (a callee's prototype or ABI, a call site, a type)"
    return None


def shipped_holds(r, text, ea, sol, binary, compile_object, facts_now):
    """object_holds of a proven_static record on what the proven step would build of its source: the shipped text, its
    hook as proven_rules' `shipped` takes it - None when it holds, else why not"""
    fn, err = function_of(text, ea)
    if err:
        return err
    hook = hook_of(sol, ea)
    if hook and is_member(text, fn):
        if not thiscall_shaped(sol, ea):
            return f"a member function ({fn}) of a register convention"
        hook = None
    return object_holds(r, text, ea, binary, compile_object, facts_now, compiled=shipped_body(text, ea, fn, hook, sol=sol))


def symex_reusable(r, object_sha, original_sha, seconds, rules):
    """whether the equiv_symex verdict of the record r (its symex) stands for the code compiled now (object_sha,
    against original_sha) given seconds: the same object code against the same original, made by the symex rules
    now (rules: equiv_symex.SYMEX_RULES) with no fewer seconds. Its files' bytes (symex_tool_sha256) do not count: symex in
    admission only keeps a proof out (a counterexample), and a symex that finds more raises SYMEX_RULES. A record
    of before the fields (symex_rules, symex_object_sha256, symex_seconds) was made by rules 1, on its object, with
    60 s - every pass's default"""
    if not (r and r.get("symex") and object_sha) or r["symex"].get("symex") == "error":  # (no verdict: never reused)
        return False
    return (r.get("symex_object_sha256") or r.get("object_sha256")) == object_sha and \
        r.get("original_sha256") == original_sha and r.get("symex_rules", 1) == rules and \
        (r.get("symex_seconds") or 60) >= seconds


def symex_replayed(sx):
    """a record's symex "unconfirmed" whose every candidate (its brief: equiv_symex.brief) the sandbox ran
    faithfully - not through a callee - and found equivalent; False without the brief (a record of before it)"""
    got = (sx or {}).get("unconfirmed")
    return (sx or {}).get("symex") == "unconfirmed" and isinstance(got, list) and bool(got) and all(
        isinstance(c, dict) and c.get("replay") == "equivalent" and c.get("through_callee") is False for c in got)


def symex_refutes(sx):
    """equiv_symex's verdict keeps a function out of Release: a counterexample, its own error (no second opinion given),
    an unconfirmed one not replayed"""
    sx = sx or {}
    return sx.get("symex") in ("counterexample", "error") or (sx.get("symex") == "unconfirmed" and not symex_replayed(sx))


BUDGET = "budget: "  # the why of a record whose check ran past its time (proven_static.py --limit)
DIED = "the check's process died"  # the why of a record whose worker went: no answer either


def over_time(r):
    """the check of the record gave no answer: it ran past its time, or its process died (proven_static.py record). The
    verdict "out of scope" of such a record says nothing of the function"""
    why = str(r.get("why") or "")
    return why.startswith(BUDGET) or why == DIED


# of the last check that finished, kept in a record past its time: its refusal (a rule's selector reads those) and what
# that answer holds for, the object and original, the facts it read and the checker's rules - or an answer of another
# object or of a rule revoked would stand for this one
FORMER_FIELDS = ("verdict", "why", "exactly", "by_formula", "diff", "symex", "object_sha256", "original_sha256", "rules",
                 "rule_version", "tool_sha256", "facts", "facts_sha256", "facts_values")
FORMER_BINDS = ("rule_version", "facts", "facts_sha256", "facts_values")


def finished_check(r):
    """what the record says of the last check that finished, a refusal of it (a dict of FORMER_FIELDS), None if it says
    nothing: a proof that a run past its time replaced is no refusal, a record never bound to an object is of no text"""
    if not r:
        return None
    if over_time(r):
        return r.get("former")
    if r.get("partial") or not r.get("object_sha256") or r.get("verdict") not in ("not proven", "out of scope"):
        return None
    return {k: r[k] for k in FORMER_FIELDS if k in r}


def former_holds(f, facts_now):
    """the refusal kept says something now: no rule or checker of it revoked, the facts it read as they are"""
    import equiv_static
    return not equiv_static.unsound(f) and (not f.get("facts") or facts_of(facts_now, f) == f.get("facts_sha256"))


def over_time_record(rec, before, holds=None):
    """rec, the record of a check that gave no answer, with the refusal of the record before it kept (former) - else a
    budget record overwrites its why, and no rule enabled later can select it (whole batches of them). On the same
    object and original, when the former answer holds now (holds(former), former_holds), its facts and rule version are
    the record's own: it stands for that answer while they hold (object_holds), and is checked again when one of them
    moves. One that does not hold binds nothing: only a selector reads it, or the record would be refused for its old
    facts in Unproven too and checked again at every run for its limit"""
    f = finished_check(before)
    if not f:
        return rec
    rec = dict(rec, former=f)
    if rec.get("object_sha256") and f.get("object_sha256") == rec["object_sha256"] and \
            f.get("original_sha256") == rec.get("original_sha256") and (holds is None or holds(f)):
        rec |= {k: f[k] for k in FORMER_BINDS if k in f}
    return rec


def as_last_checked(r):
    """the record as a rule's selector is to read it: past its time, its last finished refusal (a new rule may prove it
    in the time it has); any other record as it is"""
    f = r.get("former") if over_time(r) else None
    return dict(r, **{k: f[k] for k in ("verdict", "why", "exactly", "by_formula", "diff") if k in f}) if f else r


def past_limit(r, limit):
    """the record's check ran past its time, and that time was limit seconds or more: the same check within limit is
    not to be expected (a limit it does not name, a stop before the check: no)"""
    m = re.fullmatch(re.escape(BUDGET) + r"more than (\d+) s", str(r.get("why") or ""))
    return bool(m) and int(m.group(1)) >= limit


def keep_reason(r, source, text, ea, binary, compile_object, facts_now, compiled=None, rules=(), again=False,
                unproven=False, budget=False, limit=None):
    """why proven_static.py / static_proofs.py check the record r of the function ea again - None when it stands as
    it is (the keep policy): the same source (its path and text), and, bound to its object code (object_sha256),
    held by object_why - the very rule rt vsproj admits it by (object_holds), so a record kept is in Release exactly
    when it would be after a check again. The checker's bytes (tool_sha256), the headers' text, the journal and the
    compiler do not count: a change of them that matters changes the object or a fact read, a checker that proves
    more is a rule of its own (rules), one that proves less revokes what it must (equiv_static.UNSOUND_*).
    A record not proven stands while no rule enabled now and not when it was made (r["rules"]: {name: version})
    selects it (rule.selects(r)): its check read the same object, original and facts, and refuses as it did.
    rules: the rules enabled now, each with name, version and selects. compiled: the text as it is compiled (the
    shipped text), default text. The reasons: "new" (no record), "again", "source", "error" (always checked again),
    "budget" (a check past its time: only with budget, and a limit above the one it ran past), "unproven" (every not proven one: unproven), "new-rule:<name>",
    "unbound" (checked, no object_sha256), "unsound", "original", "object", "facts"""
    if r is None:
        return "new"
    if again:
        return "again"
    if r.get("source") != Path(source).as_posix() or r.get("source_sha256") != sha(text):
        return "source"
    verdict = r.get("verdict")
    if verdict == "error" or r.get("partial"):
        return "error"
    proven = verdict in PROVEN_KINDS
    late = not proven and over_time(r)
    if not r.get("object_sha256"):  # refused before the check (no function in the text): the text decides it; past
        if late:                    # its time before its compile was done: not known what it is of
            return "budget" if budget else None
        return "unbound" if r.get("tool_sha256") else None
    got = object_why(r, text, ea, binary, compile_object, facts_now, compiled)
    if got:  # (a check past its time too: what it ran on changed)
        return got[0]
    if late and budget and not (limit and past_limit(r, limit)):  # the same object, original and facts it read: the same
        return "budget"                                           # check, as long - when asked, for longer
    if late and not r.get("former"):  # (nothing a selector could read: no check of it ever finished)
        return None
    if not proven:
        made = r.get("rules") or {}
        seen = as_last_checked(r)  # (past its time: its last refusal, a rule since may open it in the time it has)
        for rule in rules:
            if made.get(rule.name) != rule.version and rule.selects(seen):
                return f"new-rule:{rule.name}"
        if late:
            return None
        if unproven:
            return "unproven"
    return None


def facts_reader(cfg, res, bridge):
    """facts_now for object_holds and import_proven: the database's facts a proof read, as they are now (the sha256
    of their values, equiv_static.facts_sha256) - None without a bridge. Protos as equiv_static.Program makes them:
    with the original (closed_world facts read the whole program's calls through pointers: without it they are None,
    and every proof that read one would look changed - rt_vs's own reader once missed it)"""
    if bridge is None:
        return None
    import equiv_static
    import bridge_cache  # the answers proven_static's proofs got from this database: abi is slow to ask again
    once = _AnswerOnce(bridge_cache.wrap(bridge, res))  # ~1300 records read the same callees: each question once
    protos = equiv_static.Protos(res, once)
    protos.original = cfg.get("binary")
    return lambda keys, made=None: equiv_static.facts_sha256(protos, once, keys, made)


def facts_of(facts_now, r):
    """facts_now of a record's facts - with its facts_values when it has them (equiv_static.MONOTONE)"""
    return facts_now(r.get("facts") or [], r["facts_values"]) if r.get("facts_values") else \
        facts_now(r.get("facts") or [])


def compiler_version(rt):
    """the current Visual Studio's cl version (retools.platform.msvc, as equiv_source.compiler_version)"""
    from retools.platform import msvc
    return msvc.modern_version(rt.vcvars_bat())


# what rt vsproj's gen/ is made from besides the program: every journal rt apply rebuilds the database with, and
# equiv_buffers.csv (retools.core.resources: GEN_INPUTS; the default file names)
GEN_INPUTS = tuple(resources.BY_ROLE[n].default for n in resources.GEN_INPUTS)
# what a proof is bound to: the checkers read names_signatures.csv, names.csv, equiv_buffers.csv and the call sites'
# prototypes (names_callsites.csv: equiv_static.Protos) themselves, and ask the bridge for the rest -
# whose answers come from the whole database: every journal but the comments, which say nothing to a checker
JOURNALS = tuple(resources.BY_ROLE[n].default for n in resources.PROOF_INPUTS)


def gen_inputs_sha256(project_dir, binary):
    """the sha256 of gen/'s inputs: the project's journals (GEN_INPUTS) and the program's bytes - rt vsproj --only
    proven reuses gen/ only while it is the same. project_dir: a folder (the default layout) or ProjectResources"""
    return snapshot.gen_inputs_sha256(project_dir, binary)


def journal_sha256(project_dir):
    """the project's files a proof holds with besides the code (JOURNALS): the callees' prototypes and keepregs,
    the names (the CRT's _ftol), the buffers callees reach (equiv_buffers.csv), the call sites' prototypes
    (names_callsites.csv), and the types and data the bridge answers from - every journal but the comments.
    project_dir: a folder (the default layout) or ProjectResources"""
    return snapshot.journal_sha256(project_dir)


# tests/tool_files_test.py: every module the checker imports
TOOL_FILES = ("equiv_static.py", "equiv_model.py", "equiv_contract.py", "equiv_rules.py", "bridge_cache.py",
              "retools/__init__.py", "retools/core/__init__.py", "retools/core/abi.py", "retools/core/resources.py",
              "retools/core/snapshot.py", "retools/core/crt.py")


def tool_sha256():
    """the checker a proof is made with: equiv_static.py, equiv_contract.py and the modules they read the program
    through (TOOL_FILES)"""
    h = hashlib.sha256()
    for n in TOOL_FILES:
        h.update(n.encode() + b"\0" + (Path(__file__).parent / n).read_bytes() + b"\0")
    return h.hexdigest()


def function_of(text, ea):
    """the C++ name of the source's definition of the function named with _<addr> - a member's qualified, Class::Name
    (shipped_body replaces the entry with the REPLACE header's MEMBER thunk) - or (None, why)"""
    t = re.sub(r"/\*.*?\*/", "", re.sub(r"//[^\n]*", "", text), flags=re.S)
    found = []
    for m in re.finditer(r"((?:\w+\s*::\s*)*)\b([A-Za-z_]\w*_" + f"{ea:08x}" + r")\s*\(", t):
        depth, k = 1, m.end()
        while k < len(t) and depth:
            depth += {"(": 1, ")": -1}.get(t[k], 0)
            k += 1
        if re.match(r"\s*(const\s*)?\{", t[k:]):
            found.append((m.group(1), m.group(2)))
    if len(found) != 1:
        own = own_replace(text, ea)  # a source written for the solution (an equivalence wave's): its own entry
        if own:
            hook = re.search(r"\bRT_HOOK_" + re.escape(own[:-5]) + r"\s*\(\s*(\w+)\s*\)", t) if own.endswith("_hook") \
                else None
            return (hook.group(1) if hook else own), None
        return None, f"{len(found)} definitions of a function named with _{ea:08x} (one needed)"
    return re.sub(r"\s+", "", found[0][0]) + found[0][1], None


def own_replace(text, ea):
    """the impl the source's own REPLACE line of ea names (a source written as the solution builds it: its REPLACE
    header, its RT_HOOK, its entry - match/equiv_*), else None. Any solution's prefix: <P>_REPLACE, <P>_MEMBER"""
    m = _own_replace(text, ea)
    return (m.group(2) or m.group(3)) if m else None


def own_prefix(text, ea):
    """the prefix of the source's own REPLACE line of ea (its solution's names), else None"""
    m = _own_replace(text, ea)
    return m.group(1) if m else None


def _own_replace(text, ea):
    t = re.sub(r"/\*.*?\*/", "", re.sub(r"//[^\n]*", "", text), flags=re.S)
    return re.search(r"^\s*([A-Za-z][A-Za-z0-9]*)_REPLACE\s*\(\s*0x0*" + f"{ea:x}"
                     + r"\s*,\s*(?:\1_MEMBER\s*\(\s*([\w:]+)\s*\)|(\w+))\s*\)", t, re.M | re.I)


def is_member(text, fn):
    """whether fn (function_of's name) is a non-static member function - __thiscall, behind a MEMBER thunk -
    and not a free one: unqualified, in a namespace, or a static member (a plain function to C++)"""
    if "::" not in fn:
        return False
    owner, name = fn.rsplit("::", 1)
    t = _strip(text)
    if re.search(r"\bnamespace\s+" + re.escape(owner.rsplit("::", 1)[-1]) + r"\b", t):
        return False
    return not re.search(r"\bstatic\b[^;{}()]*\b" + re.escape(name) + r"\s*\(", t)


_HOOKS = {}


def hook_of(sol, ea):
    """(Name, its RT_HOOK_Name macro as the program header defines it) of a function the database has with a register
    convention, else None: the game's callers pass arguments in registers, the hook hands them to a __cdecl impl.
    """
    nm = Naming.of_solution(sol, default=True)
    h = Path(sol) / "gen" / nm.header
    key = (str(h), h.stat().st_mtime_ns if h.exists() else None)
    if key not in _HOOKS:
        text = h.read_text(encoding="utf-8") if h.exists() else ""
        names = {int(m.group(2), 16): m.group(1) for m in
                 re.finditer(r"constexpr uintptr_t (\w+)_addr = 0x([0-9a-fA-F]{8});", text)}
        macros = {m.group(1): m.group(0) for m in re.finditer(r"^#define RT_HOOK_(\w+)\(impl\) \\\n(?:.*\\\n)*.*\n",
                                                               text, re.M)}
        storage = {int(m.group(1), 16): m.group(2) for m in
                   re.finditer(r"^// 0x([0-9a-fA-F]{8})  .*\n// register arguments \((.*)\): no _fn", text, re.M)}
        _HOOKS.clear()
        _HOOKS[key] = (names, macros, storage)
    names, macros, _ = _HOOKS[key]
    name = names.get(ea)
    return (name, macros[name]) if name in macros else None


def thiscall_shaped(sol, ea):
    """whether the program header's register convention of ea is __thiscall's in all but the keyword: the first argument in
    ECX, every other on the stack in order (Stack[0x4], [0x8], ...), the stack cleaned by the callee (purge = their
    size, or not known: a function that does not return). A member behind it needs no hook: the MEMBER
    thunk takes the arguments as the game's callers pass them. False also when the header has no such line"""
    hook_of(sol, ea)
    storage = next(iter(_HOOKS.values()))[2].get(ea) if _HOOKS else None
    if not storage:
        return False
    args = [s.strip() for s in storage.split(",")]
    purge = next((s for s in args if s.startswith("stack purge ")), None)
    regs = [s.split(": ", 1)[1] for s in args if s != purge and not s.startswith("return:") and ": " in s]
    if not regs or regs[0] != "ECX:4":
        return False
    for k, r in enumerate(regs[1:]):
        if not re.fullmatch(rf"Stack\[0x{4 * (k + 1):x}\]:[1-4]", r):
            return False
    n = int(purge.split()[-1]) if purge else 0
    return n in (4 * (len(regs) - 1), 0x7fffffff)


def _strip(text):
    return re.sub(r"/\*.*?\*/", "", re.sub(r"//[^\n]*", "", text), flags=re.S)


def _blocks(t):
    """[(start, end, kind)] of the text's brace blocks: "class" (struct/class/union), "ns" (namespace, extern "C"),
    "func" (a function body and everything inside it), "other" (an initializer)"""
    out, stack = [], []
    last = 0  # the end of the last ;, { or } - a block's head is the text after it
    for k, c in enumerate(t):
        if c == "{":
            head = t[last:k]
            inside = stack[-1][1] if stack else None
            kind = ("func" if inside == "func" else
                    "class" if re.search(r"\b(struct|class|union)\b[^;{}()]*$", head) else
                    "ns" if re.search(r"(\bnamespace\b[^;{}()]*|\bextern\s+\"C\"\s*)$", head) else
                    "func" if ")" in head else "other")
            stack.append((k, kind))
            last = k + 1
        elif c == "}":
            if stack:
                s, kind = stack.pop()
                out.append((s, k, kind))
            last = k + 1
        elif c == ";":
            last = k + 1
    return out


def _context(blocks, pos):
    """the innermost block kind at pos (None: file scope)"""
    inner = None
    for s, e, kind in blocks:
        if s < pos < e and (inner is None or s > inner[0]):
            inner = (s, kind)
    return inner[1] if inner else None


def _head(t, pos):
    """a declaration's text before the name at pos: back to the last ;, {, } or a preprocessor line"""
    a = max(t.rfind(";", 0, pos), t.rfind("{", 0, pos), t.rfind("}", 0, pos))
    head = t[a + 1:pos]
    return "\n".join(ln for ln in head.split("\n") if not ln.lstrip().startswith("#"))


def _keyword(head, default):
    return next((c for c in ("__thiscall", "__stdcall", "__fastcall", "__cdecl") if re.search(rf"\b{c}\b", head)),
                default)


def _params(text, fn):
    """(the declaration's head before fn's definition - its words back to the last ;, {, }, [its parameters]) or None"""
    t = _strip(text)
    m = re.search(r"\b" + re.escape(fn) + r"\s*\(", t)
    if not m:
        return None
    depth, k, cur, out = 1, m.end(), "", []
    while k < len(t) and depth:
        c = t[k]
        depth += {"(": 1, ")": -1}.get(c, 0)
        if depth == 1 and c == ",":
            out.append(cur.strip())
            cur = ""
        elif depth:
            cur += c
        k += 1
    out.append(cur.strip())
    return _head(t, m.start()), [p for p in out if p not in ("", "void")]


def hook_misfit(hook, text, fn):
    """why the RT_HOOK macro of hook (hook_of) cannot call fn as the source defines it, else None. The hook pushes k
    argument slots and calls impl as __cdecl (ADD ESP, 4k after the call): an impl that cleans the stack itself
    (__stdcall, __thiscall) or takes another number of slots gets its arguments from the wrong places and leaves ESP
    off. __fastcall fits only where its ECX/EDX arguments are the registers the hook pushes as the first two (the
    registers still hold them at the call)."""
    if not hook:
        return None
    pre, _, post = hook[1].partition("call impl")
    add = re.search(r"add esp, (\d+)", post)
    k = int(add.group(1)) // 4 if add else 0
    got = _params(text, fn)
    if got is None:
        return f"{fn}'s parameters not found in the source"
    before, params = got
    if any("..." in p for p in params):
        return f"{fn} is variadic; the hook passes {k} arguments"
    slots = sum(2 if "*" not in p and "&" not in p and re.search(r"\b(double|__int64|long\s+long)\b", p) else 1
                for p in params)
    conv = _keyword(before, "__cdecl")
    if conv in ("__stdcall", "__thiscall"):
        return f"{fn} is {conv} (cleans its own arguments), the hook calls a __cdecl impl"
    if slots != k:
        return f"{fn} takes {slots} argument slots, the hook passes {k}"
    if conv == "__fastcall":
        if k > 2:
            return f"{fn} is __fastcall with {k} argument slots: it cleans those past the second itself"
        pushed = re.findall(r"__asm push (\w+(?: ptr \[[^\]]*\])?)", pre)[-k:] if k else []
        if pushed[::-1][:2] != ["ecx", "edx"][:min(k, 2)]:
            return f"{fn} is __fastcall but the hook's first arguments are not ECX, EDX"
    return None


def db_prototypes(project_dir):
    """{address: the database's prototype} from names_signatures.csv (its last row of an address counts);
    project_dir: a folder (the default layout) or ProjectResources"""
    import csv
    out = {}
    p = resources.of(project_dir).path("signatures")
    if p.exists():
        with open(p, encoding="utf-8", newline="") as f:
            for row in csv.reader(f):
                # a prototype row only: keepregs/vtbltype rows of the same address say other things
                if len(row) >= 3 and re.fullmatch(r"0x[0-9a-fA-F]{8}", row[0]) and "(" in row[2] \
                        and row[1] not in ("keepregs", "vtbltype"):
                    out[int(row[0], 16)] = row[2]
    return out


def db_convention(sig):
    """the database's convention of a prototype (the ABI model's reading): "register" (registers written, @<reg>:
    called through the program header's Name_call), "__thiscall", "__stdcall", "__fastcall" or "__cdecl" (any other, a
    __usercall without registers too)"""
    if "@<" in sig:
        return "register"
    try:
        conv = abi.from_prototype(sig).convention
    except (ValueError, KeyError):
        return "__cdecl"
    return conv if conv in ("__thiscall", "__stdcall", "__fastcall") else "__cdecl"


def db_conventions(project_dir):
    """{address: the database's convention} from names_signatures.csv (its last row of an address counts): see
    db_convention"""
    return {ea: db_convention(sig) for ea, sig in db_prototypes(project_dir).items()}


def _param_name(p):
    """a parameter declaration's name ('' for none): the one in (*name) of a function pointer, else the last word"""
    p = re.sub(r"@<\w+>", "", re.sub(r"=.*$", "", p)).strip()
    m = re.search(r"\(\s*(?:__\w+\s+)?[*&]\s*(\w+)\s*\)", p) if "(" in p else None
    m = m or re.search(r"(\w+)\s*(?:\[[^\]]*\]\s*)*$", p)
    return m.group(1) if m and m.start() > 0 else ""


def parameters_sha(text, fn):
    """sha256 of the source's fn's parameter list, spaces apart - what a review of its parameter order holds for (the
    whole text's sha silently refused 13 reviewed sources at an edit of their bodies); None when not found"""
    got = _params(text, fn)
    return None if got is None else sha(",".join(re.sub(r"\s+", " ", p).strip() for p in got[1]))


def prototype_order(text, fn, sig):
    """True when the source's fn names its parameters as the database's prototype sig does (the ABI model's reading
    of it: the order of the call), in the same order: then its parameter k is the prototype's k, the one the
    database's hook hands it. None or False otherwise"""
    got = _params(text, fn)
    if got is None or not sig or "(" not in sig:
        return False
    try:
        a = abi.from_prototype(sig)
    except (ValueError, KeyError):
        return False
    theirs = [p.name for p in a.params] + [""] * a.variadic  # a variadic one never: its ... has no name
    mine = [_param_name(p) for p in got[1]]
    return len(mine) == len(theirs) and all(mine) and [n.lower() for n in mine] == [n.lower() for n in theirs]


def callee_misfits(text, ea, conventions):
    """the source's own declarations of the game's functions (Name_<addr>, not its own) that call them otherwise
    than the database's convention: the solution links the name to the original, so a register convention declared
    as a plain function, a __thiscall one not as a member, or another keyword gets the arguments from the wrong
    places (an rt match source declared its callees for the round's context, where they were compiled with it).
    A register convention is called through the program header's Name_call, which carries no address in its name."""
    t = _strip(text)
    blocks = _blocks(t)
    out = []
    for m in re.finditer(r"\b([A-Za-z_]\w*_([0-9a-fA-F]{8}))\s*\(", t):
        a = int(m.group(2), 16)
        if a == ea or a not in conventions:
            continue
        where = _context(blocks, m.start())
        if where in ("func", "other"):
            continue  # inside a function body: a call (or a local declaration, which the sources do not use)
        depth, k = 1, m.end()
        while k < len(t) and depth:
            depth += {"(": 1, ")": -1}.get(t[k], 0)
            k += 1
        if not re.match(r"\s*(const\s*)?(throw\s*\([^)]*\)\s*)?;", t[k:]):
            continue  # a definition (or no declaration at all)
        head = _head(t, m.start())
        if not re.search(r"[\w\*&]\s*$", head) or re.search(r"[=(]", head):
            continue  # a declaration has its type before the name
        static = re.search(r"\bstatic\b", head) is not None
        member = where == "class" and not static  # a static member has no this: __cdecl
        conv = _keyword(head, "__thiscall" if member else "__cdecl")
        if conv == "__thiscall" and not member:
            conv = "__thiscall-not-member"
        db = conventions[a]
        if db != conv:
            out.append(f"{m.group(1)} declared {conv}{' (a member)' if member else ''}, the database's is {db}")
    return sorted(set(out))


INGAME_BAD = "unproven_ingame_bad.tsv"


def ingame_failures(match_dir):
    """{address: [(why, body_sha256 or None)]} of match/unproven_ingame_bad.tsv (addr, name, group, why, and an
    optional body_sha256; a header line): unproven texts an in-game bisection found in a group that crashes or
    misbehaves - kept out of the configuration Unproven until the text is fixed (a proven one is not affected: the
    proof outranks the bisection). A row with body_sha256 is of that shipped text only (another text of the function
    is not kept out by it); a row without it, of the address"""
    out = {}
    for f in legacy_records.tsv(Path(match_dir) / INGAME_BAD, 4):
        body = f[4].strip() if len(f) > 4 and f[4].strip() else None
        out.setdefault(int(f[0], 16), []).append((f"{f[2]}: {f[3]}", body))
    return out


_LTCG = {}


def ltcg_verified(round_dir):
    """the addresses a round's verified.jsonl has a verdict for in rt match's LTCG mode"""
    key = str(round_dir)
    if key not in _LTCG:
        out = set()
        p = Path(round_dir) / "verified.jsonl"
        if p.exists():
            for ln in p.read_text(encoding="utf-8").splitlines():
                if ln.strip():
                    v = json.loads(ln)
                    if v.get("mode") == "ltcg":
                        out.add(int(v["addr"], 16))
        _LTCG[key] = out
    return _LTCG[key]


FLOAT_REVIEWED = "proven_float_reviewed.tsv"


def proven_float_reviewed(match_dir):
    """{address: (body_sha256, header_sha256, compiler_version)} of match/proven_float_reviewed.tsv (addr, name,
    body_sha256, header_sha256, compiler_version, why; a header line): proven-float records someone checked by the
    built code - no integer, branch or call argument the abstracted rounding feeds can differ. The review holds for
    that shipped text, headers and compiler: any other build of it needs the review again"""
    return {int(f[0], 16): (f[2], f[3], f[4]) for f in legacy_records.tsv(Path(match_dir) / FLOAT_REVIEWED, 6)
            if f[5].strip()}


ORDER_REVIEWED = "ltcg_order_reviewed.tsv"


def ltcg_order_reviewed(match_dir):
    """{address: parameters_sha} of match/ltcg_order_reviewed.tsv (addr, name, parameters_sha, why; a header line): LTCG
    round sources behind a register hook whose parameters someone checked, against the callers' registers and pushes,
    to be the prototype's in its order under other names. The review holds for that source text only"""
    return {int(f[0], 16): f[2] for f in legacy_records.tsv(Path(match_dir) / ORDER_REVIEWED, 4) if f[3].strip()}


PROVEN_KINDS = ("proven", "proven-float", "proven-parts")  # a verdict of a proof (parts: equiv_static.parts_record)
MATCHED_LEFT = "matched_left.tsv"
LOOP_NOT_PAIRED = re.compile(r"the two sides part: A to (cut 0x[0-9a-f]+, B to EXIT|EXIT, B to cut 0x[0-9a-f]+)")


def matched_left(out):
    """{address: source_sha256} of gen/matched_left.tsv (rt_vs.matched_by_proof, full rt vsproj): the functions rt match
    matched in the current context, left to the proven step because their record does not refute them"""
    p = Path(out) / "gen" / MATCHED_LEFT
    if not p.exists():
        return {}
    return {int(a, 16): s for a, s in (ln.split("\t") for ln in p.read_text(encoding="utf-8").splitlines() if ln)}


def not_refuted(r):
    """a record not proven for a limit of the checker alone (instruction limit, out of scope, Z3 unknown, a loop it
    cannot pair, extents assumed): no concrete difference. A counterexample, a value or a register a caller reads that
    differs, a fault only one side makes (the sides part to anything but a loop's cut and the exit), a failed run are
    one or may hide one, and so is a check that gave no answer: past its time it says what its last answer on this very
    object said, nothing without one"""
    if symex_refutes(r.get("symex")) or r.get("partial"):
        return False
    if over_time(r):  # no answer is no "no difference": only the last answer on this very object can say so (a rule that
        f = r.get("former") or {}  # slows a check must not let past a difference that check found)
        import equiv_static
        # (bound to it: over_time_record; a checker or rule revoked says nothing, whatever the record's own fields)
        return bool(r.get("object_sha256")) and f.get("object_sha256") == r["object_sha256"] and \
            f.get("original_sha256") == r.get("original_sha256") and not over_time(f) and \
            r.get("facts_sha256") == f.get("facts_sha256") and not equiv_static.unsound(f) and not_refuted(f)
    why = r.get("why") or ""
    return r.get("verdict") == "out of scope" or (r.get("verdict") == "not proven" and (
        why.startswith("no difference") or "(Z3: unknown" in why or LOOP_NOT_PAIRED.search(why) is not None))


def own_misfit(text, fn, db):
    """why fn, which the game's entry jumps to straight (no hook), cannot stand for a function of the database's
    convention db, else None: its callers clean the stack the database's way, so the keyword must be the same - a
    __thiscall one written as __fastcall with a dummy EDX parameter is the same"""
    got = _params(text, fn)
    if got is None or db is None or db == "register":
        return None
    conv = _keyword(got[0], "__thiscall" if is_member(text, fn) else "__cdecl")  # shipped_body's MEMBER thunk
    if conv == db or (db == "__thiscall" and conv == "__fastcall" and len(got[1]) >= 2) or \
            (not got[1] and {conv, db} <= {"__cdecl", "__stdcall"}):  # no stack arguments: nothing to clean
        return None
    return f"{fn} is {conv}, the database's {db}"


def own_types(text, ea):
    """the source with its own types (struct/class/union it defines) renamed X -> X_x<addr> where it names them
    unqualified (the headers it includes are not its text). Two sources' local types of one name (BufLocal 0x1c in one,
    0x20 in another) would otherwise share their inline members' COMDATs - the linker keeps one, and the other source
    runs a member of another layout. Kept: a name with an address tag (it links to the game), a type the source
    catches or throws (a catch matches the thrown type by its name), the standard library's (std::nothrow_t...);
    <namespace>::X and the headers keep their names"""
    at, names = _own_type_names(text)
    body = text[at:]
    for n in names:
        body = _rename(body, n, ea)
    return text[:at] + body


def _own_type_names(text):
    """(0 - the whole source: the headers it includes are not its text -, the types own_types renames)"""
    at = 0
    tail = _strip(text)
    caught = set(re.findall(r"\bcatch\s*\(\s*(?:const\s+)?(?:\w+::)*(\w+)", tail)) | \
        set(re.findall(r"\bthrow\s+(?:\w+::)*(\w+)", tail))
    blocks = _blocks(tail)  # a type nested in a class is the outer one's: named through it (Outer::Inner)
    return at, sorted({m.group(1) for m in re.finditer(
        r"\b(?:struct|class|union)\s+([A-Za-z_]\w*)\s*(?::[^{;()]*)?\{", tail)
        if not ADDR_TAG.search(m.group(1)) and m.group(1) not in caught | STD_NAMES
        and _context(blocks, m.start()) != "class"})


_NOT_CODE = re.compile(r"""//[^\n]*|/\*.*?\*/|R"(?P<raw>[^()\\\s]{0,16})\(.*?\)(?P=raw)"|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'""", re.S)


def _rename(text, name, ea):
    """name -> name_x<addr> where it stands unqualified in the code: not <namespace>::X, not a member .X / ->X, not in a
    string or character literal (the program's data: a format, a path, extern "C" beside a struct C) or a comment"""
    out, at = [], 0
    for m in _NOT_CODE.finditer(text):
        out += [_rename_code(text[at:m.start()], name, ea), m.group(0)]
        at = m.end()
    return "".join(out) + _rename_code(text[at:], name, ea)


def _rename_code(text, name, ea):
    new = f"{name}_x{ea:08x}"
    text = re.sub(rf"(?<![\w:.>]){re.escape(name)}\b", new, text)
    # a qualifier after a member access: p->X::X() (an explicit constructor call)
    text = re.sub(rf"((?:->|\.)\s*){re.escape(name)}(?=\s*::)", rf"\g<1>{new}", text)
    # its constructor and destructor defined out of the class: X_x::X(...) / X_x::~X() -> X_x::X_x / X_x::~X_x
    return re.sub(rf"\b{re.escape(new)}(\s*::\s*~?\s*){re.escape(name)}\b", rf"{new}\g<1>{new}", text)


ADDR_TAG = re.compile(r"_[0-9a-fA-F]{8}$")
STD_NAMES = {"nothrow_t", "type_info", "exception", "bad_alloc", "char_traits", "allocator", "basic_string",
             "basic_ostream", "basic_istream", "basic_ostringstream", "basic_stringbuf", "locale", "string"}


def shipped_body(text, ea, fn, hook=None, naming=None, sol=None):
    """what is proven and what goes into the solution (but for its two comment lines): the source with <P>_SELF_<addr>
    defined, the entry replaced by its function - through the header's RT_HOOK_Name (hook_of) for a register
    convention. The names: naming, else a source's own REPLACE line's prefix, else the solution's (sol's
    gen/solution.json; without sol the ones use() set)"""
    own = own_prefix(text, ea)
    if naming is None and sol is None and NAMING is None and not own:
        raise ValueError(f"shipped_body 0x{ea:08x}: " + NO_NAMING)
    nm = naming or (Naming.of_solution(sol, default=True) if sol is not None else NAMING or Naming())
    if naming is None and own and own != nm.prefix:
        nm = nm.with_(prefix=own, types_header="", replace_header="", support_source="", driver="", section="",
                      asm_header="")
    for n in _own_type_names(text)[1]:  # the function's class too (<P>_MEMBER(Owner::Name))
        fn = _rename(fn, n, ea)
    text = own_types(text, ea)
    if own_replace(text, ea):  # its own entry already (the REPLACE header, the hook, the line): shipped as it is
        return f"#define {nm.self_define(ea)}\n" + text + ("" if text.endswith("\n") else "\n")
    body = (f"#define {nm.self_define(ea)}\n" + text + ("" if text.endswith("\n") else "\n")
            + f"\n#include \"{nm.replace_header}\"\n")
    if is_member(text, fn):  # __thiscall: the entry jumps to a __fastcall thunk calling it; no register hook
        return body + f"{nm.replace}(0x{ea:08x}, {nm.member}({fn}));\n"
    if hook:
        name, macro = hook
        return body + f"// the game's callers pass the arguments in registers (the database): gen/{nm.header}'s hook\n" + \
            macro + f"RT_HOOK_{name}({fn});\n{nm.replace}(0x{ea:08x}, {name}_hook);\n"
    return body + f"{nm.replace}(0x{ea:08x}, {fn});\n"


FRESH = "source_fresh.txt"  # match/: addresses (0x<addr> per line, # why) whose proven text a newer source replaces


def fresh_addresses(match_dir):
    """the addresses of match/source_fresh.txt (a deliberate replacement of a proven text: kept_proven)"""
    p = Path(match_dir) / FRESH
    out = set()
    for ln in p.read_text(encoding="utf-8").splitlines() if p.exists() else []:
        m = re.match(r"\s*0x([0-9a-fA-F]{1,8})\b", ln)
        if m:
            out.add(int(m.group(1), 16))
    return out


def candidates(match_dir, keep_proven=True):
    """{address: (round dir, source)} - per function the newest rt match source (match/round*/src/<addr>.cpp, its
    .defs/.stubs only the matching's context), but an equivalence wave's (match/equiv_*/src) that ran equivalent on
    the snapshots as it is now, or with no round source the newest of a wave; of a function no round verified byte
    for byte in object mode. A function's proven text stays its source while it is as proven (its latest record in
    proven_static.jsonl proven or proven-float, the file's sha256 the record's): another wave's run, a refusal of the
    one that chose it - a static audit's, a verify_equiv run under new rules - does not swap a proof for an unchecked
    text - unless match/source_fresh.txt lists the address (FRESH: the newer source is meant to replace it; a
    proven text kept over a newer one is said - kept_proven, warn_shadowed). keep_proven=False: the rule alone"""
    matched = set()
    for v in Path(match_dir).glob("round*/verified.jsonl"):
        for ln in v.read_text(encoding="utf-8").splitlines():
            r = json.loads(ln)
            if r.get("verdict") == "match" and (r.get("mode") or "object") == "object":
                matched.add(int(r["addr"], 16))
    out = {}
    for src in Path(match_dir).glob("round*/src/*.cpp"):
        if not re.fullmatch(r"[0-9a-f]{8}", src.stem):
            continue
        ea = int(src.stem, 16)
        if ea not in out or src.stat().st_mtime > out[ea][1].stat().st_mtime:
            out[ea] = (src.parent.parent, src)
    # (a function matched byte for byte too: the record stands by when src/matched does not take the match - a
    # verdict made with other headers that does not hold again; rt vsproj skips one src/matched holds)
    # an equivalence wave's source (match/equiv_*/src), written for the solution: the one taken when it ran
    # equivalent on the game's snapshots as it is now (some blocks or all - an rt match round's text ran on none:
    # it may be a stub that never takes the original's way), else when no round has a source
    # (an inconclusive run leaves it nowhere else)
    ran, _ = equiv_runs(match_dir)
    late = {}
    for src in Path(match_dir).glob("equiv_*/src/*.cpp"):
        if not re.fullmatch(r"[0-9a-f]{8}", src.stem):
            continue
        ea = int(src.stem, 16)
        if ea in matched or (ea in out and src not in ran):
            continue
        if ea not in late or (src in ran) > (late[ea][1] in ran) or \
                (src in ran) == (late[ea][1] in ran) and src.stat().st_mtime > late[ea][1].stat().st_mtime:
            late[ea] = (src.parent.parent, src)
    out |= late
    if not keep_proven:
        return out
    fresh = fresh_addresses(match_dir)
    for ea, r in latest_records(match_dir).items():  # the proven text stays
        src = Path(r.get("source") or "")
        if ea not in fresh and r.get("verdict") in PROVEN_KINDS and src.is_file() and \
                sha(src.read_text(encoding="utf-8")) == r.get("source_sha256"):
            out[ea] = (src.parent.parent, src)
    return out


def kept_proven(match_dir, cands=None):
    """{address: (its proven text candidates() keeps, the source the rule alone takes)} where they differ - a newer
    round's or wave's file (a fix of the function: equiv_fix*, a behaviour audit) not checked while the proven one
    stays; list the address in match/source_fresh.txt to check and ship the newer one (its proof decides then)"""
    cands = candidates(match_dir) if cands is None else cands
    rule = candidates(match_dir, keep_proven=False)
    return {ea: (cands[ea][1], rule[ea][1]) for ea in sorted(set(cands) & set(rule)) if cands[ea][1] != rule[ea][1]}


def equiv_runs(match_dir):
    """(the equivalence waves' sources that ran equivalent as they are now, those that ran equivalent as they were
    before an edit)"""
    ran, before = set(), set()
    for v in Path(match_dir).glob("equiv_*/verified_equiv.jsonl"):
        for ln in v.read_text(encoding="utf-8").splitlines():
            r = json.loads(ln)
            src = v.parent / "src" / f"{int(r['addr'], 16):08x}.cpp"
            if r.get("verdict") == "equivalent" and src.exists():
                (ran if sha(src.read_text(encoding="utf-8")) == r.get("source_sha256") else before).add(src)
    return ran, before - ran


def shadowed(match_dir, cands=None):
    """{address: (an equivalence wave's source edited since it ran equivalent, the source candidates() takes
    instead)} - the edit lost the run that chose it, so another file stands for the function (a round's, another
    wave's) and a check of the address checks that one; say so where a check starts, until the wave runs it again"""
    cands = candidates(match_dir) if cands is None else cands
    _, edited = equiv_runs(match_dir)
    out = {}
    for src in sorted(edited):
        ea = int(src.stem, 16)
        if ea in cands and cands[ea][1] != src:
            out[ea] = (src, cands[ea][1])
    return out


def warn_shadowed(match_dir, cands=None, only=None, out=sys.stderr):
    """print shadowed()'s and kept_proven()'s addresses (of only, when given); their number"""
    sh = {ea: v for ea, v in shadowed(match_dir, cands).items() if only is None or ea in only}
    for ea, (edited, took) in sorted(sh.items()):
        print(f"WARNING 0x{ea:08x}: {_rel(edited, match_dir)} was edited after its equivalent run - "
              f"{_rel(took, match_dir)} is checked and shipped instead", file=out)
    kp = {ea: v for ea, v in kept_proven(match_dir, cands).items() if only is None or ea in only}
    for ea, (kept, newer) in sorted(kp.items()):
        print(f"WARNING 0x{ea:08x}: {_rel(kept, match_dir)} is proven and stays - {_rel(newer, match_dir)} (the source "
              f"the rule takes) is not checked; list 0x{ea:08x} in match/{FRESH} to check and ship it", file=out)
    return len(sh) + len(kp)


def _rel(p, base):
    try:
        return Path(p).relative_to(base)
    except ValueError:
        return Path(p)


def latest_records(match_dir):
    return {ea: r for ea, (_, r) in legacy_records.last_lines(Path(match_dir) / RECORDS).items()}


def clear(out):
    """src/proven and src/unproven/static of an earlier run: gone before anything else is taken - a file edited
    there in the solution moved to src/user_kept (retools.rewrite.ownership), not built"""
    for parts in ((DIR,), UNPROVEN_DIR):
        ownership.empty(out, parts)


PROVEN_VERDICTS = ("proven", "proven-float", "proven-parts", "not proven", "out of scope")


def proven_rules(tool, binary_sha, compiler, journal, conventions, prototypes, ingame_bad, float_reviewed,
                 order_reviewed=None, matched_left=None):
    """the rules of a proven_static record (retools.rewrite.admission.evaluate_admission, in this order) - pure: the
    candidate's facts carry what was read for it (header_sha256 by its deps now - a function of the address, read
    only when the rule asks -, the hook of the program header, whether its round is an LTCG one)"""
    from retools.rewrite import admission as adm

    def verdict(c, e, ctx, policy):
        if e.record.get("verdict") not in PROVEN_VERDICTS:
            return adm.decide(c, e, ctx, "skip", "verdict", f"verdict {e.record.get('verdict')}: nothing to build",
                              policy=policy)

    def checked(c, e, ctx, policy):
        if not e.record.get("tool_sha256"):  # refused before the check (a member function): nothing to build
            return adm.decide(c, e, ctx, "refuse", "not-checked", f"not checked: {e.record.get('why')}", policy=policy)

    stale = {"binary_sha256": lambda c, e, how: "proven on another program",
             "header_sha256": lambda c, e, how: "proven with other headers (a file its compile read changed, went or "
                                                "was added near it): proven_static.py again",
             "compiler_version": lambda c, e, how: f"proven with another compiler ({e.record.get('compiler_version')}, "
                                                   f"now {compiler})",
             "tool_sha256": lambda c, e, how: "proven by another equiv_static.py: proven_static.py again",
             "journal_sha256": lambda c, e, how: "the project's journals not given (import_proven(journal=None)): no "
                                                 "record is taken" if journal is None else
                                                 "proven with other prototypes or buffers of the database (its "
                                                 "journals): proven_static.py again"}

    def shipped(c, e, ctx, policy):
        fn, err = function_of(c.text, c.addr)
        if err:
            return adm.decide(c, e, ctx, "refuse", "no-function", err, policy=policy)
        if c.facts.get("hook") and is_member(c.text, fn):
            if not c.facts.get("thiscall_shaped"):
                return adm.decide(c, e, ctx, "refuse", "no-function", f"a member function ({fn}) of a register "
                                  "convention: the hook calls a __cdecl impl", policy=policy)
            c.facts["hook"] = None  # __thiscall but for the keyword: the MEMBER thunk, no hook (shipped_body)
        body = shipped_body(c.text, c.addr, fn, c.facts.get("hook"))
        c.facts.update(fn=fn, body=body)
        if e.record.get("object_sha256"):  # bound to its object code: the object rule decides, not the text
            return None
        if e.record.get("body_sha256") != sha(body):  # the text compiled: the source and the program header's RT_HOOK in it
            return adm.decide(c, e, ctx, "refuse", "shipped-text-changed", "the shipped text changed since proven "
                              "(its RT_HOOK from the program header): proven_static.py again", policy=policy)
        c.facts.update(fn=fn, body=body)

    old_context = adm.fresh(stale)

    def old_first(rule):
        """a record without object_sha256: its context fields first, as before"""
        return lambda c, e, ctx, policy: None if e.record.get("object_sha256") else rule(c, e, ctx, policy)

    def context(c, e, ctx, policy):
        """a record bound to its object code (object_sha256): the original's bytes, the rule version, the object the
        source compiles to now and the facts it read, as they are now - the headers' text, the compiler, the checker's
        bytes and the whole journal do not count; a record without: the context fields"""
        r = e.record
        if not r.get("object_sha256"):
            return old_context(c, e, ctx, policy)
        import equiv_static
        # a rule or checker found unsound could prove wrongly, never refuse wrongly: a record not proven by it is not
        # proven all the same, and Unproven takes it on no proof (rule 4's rerun: 750 such left Unproven)
        why = equiv_static.unsound(r) if r.get("verdict") in PROVEN_KINDS else None
        if why:
            return adm.decide(c, e, ctx, "refuse", "rule-unsound", f"proven by {why}: proven_static.py again",
                              policy=policy)
        now = c.facts.get("original")
        if now is None or now(r.get("original_size")) != r.get("original_sha256"):
            return adm.decide(c, e, ctx, "refuse", "original-changed", "the original's bytes of it are not the ones "
                              "proven against", policy=policy)
        obj = c.facts.get("object")
        got = obj(c.facts["body"], r) if obj else None
        if got != r["object_sha256"]:
            return adm.decide(c, e, ctx, "refuse", "object-changed", "its object code is another now" if got else
                              f"its object code cannot be made here ({c.facts.get('object_why') or 'no compiler'})"
                              ": proven_static.py again", policy=policy)
        facts = c.facts.get("facts_now")
        if facts is None or facts_of(facts, r) != r.get("facts_sha256"):
            return adm.decide(c, e, ctx, "refuse", "facts-changed", "a fact of the database the proof read changed "
                              "(a callee's prototype or ABI, a call site, a type)" if facts else
                              "the database's facts cannot be read here (no bridge)", policy=policy)

    def strength(c, e, ctx, policy):
        r, ea, text, fn, hook, body = e.record, c.addr, c.text, c.facts["fn"], c.facts.get("hook"), c.facts["body"]
        # equiv_symex's counterexample, or one its replay could not confirm: not in Release all the same - but an
        # unconfirmed one whose every candidate the sandbox ran faithfully (none through a callee) and found
        # equivalent stands like a bounded one: equiv_static's proof decides (symex_replayed)
        sx = r.get("symex") or {}
        replayed = symex_replayed(sx)
        # (its own error: no second opinion given - a candidate unchecked goes for none, tail-symex's defect 1)
        cx = symex_refutes(sx)
        # proven-float compares the formulas with the rounding between them abstracted away: Release takes it by rule
        # (a policy decision: behaviour no worse with float tolerance; traps, integers, memory and calls
        # proven as for proven). match/proven_float_reviewed.tsv stays the record of the exact reviews
        reviewed = float_reviewed.get(ea) == (r.get("body_sha256"), r.get("header_sha256"), r.get("compiler_version"))
        # built with its C++ EH frame, proven compiled without it (equiv_static takes no frame: out of scope) - a
        # record bound to its object code was held to the object with the frame by the context rule
        frameless = ea in ctx.frameless and not r.get("object_sha256")
        ok = r["verdict"] in PROVEN_KINDS and not cx and not frameless
        # matched with VS2005 from this very source, and the checker found no concrete difference on the object built
        # (a policy decision): Release - after the same checks as any function not proven, below
        import equiv_static
        unrefuted = not ok and not frameless and (matched_left or {}).get(ea) == r.get("source_sha256") and \
            not_refuted(r) and not equiv_static.unsound(r)
        # a proof covers the hook with the impl; an unproven text nothing checked: the hook must be able to call it
        # (an impl that cleans its own stack or takes other arguments crashes the game at its first call)
        db = "__thiscall" if c.facts.get("thiscall_shaped") and is_member(text, fn) else conventions.get(ea)
        misfit = None if ok else hook_misfit(hook, text, fn) if hook else own_misfit(text, fn, db)
        if misfit:
            return adm.decide(c, e, ctx, "refuse", "hook-misfit" if hook else "own-misfit",
                              f"not proven, and its hook cannot call it: {misfit}" if hook else
                              f"not proven, and the game's entry jumps to it otherwise than its convention: {misfit}",
                              policy=policy)
        if not ok and hook and c.facts.get("ltcg_round") and not prototype_order(text, fn, prototypes.get(ea)) and \
                (parameters_sha(text, fn) is None or
                 (order_reviewed or {}).get(ea) != parameters_sha(text, fn)):  # by hand: ltcg_order_reviewed.tsv
            # an rt match LTCG round's source takes its parameters in the round's order - the probes of rt_ltcg's
            # glue map them to the registers, the database's hook passes them in the prototype's order instead
            # (a setter taking (ECX name, ESI fx) written (fx, name): the name's bytes called as a vtable).
            # A source that names its parameters as the prototype does, in its order, takes them as the hook hands
            # them; one with the names permuted (dst, src for the prototype's src, dst) is refused
            return adm.decide(c, e, ctx, "refuse", "ltcg-parameter-order", "not proven, and an LTCG round's source "
                              "behind a register hook: its parameter order is the round's (rt_ltcg's glue maps it), "
                              "not the hook's", policy=policy)
        bad = [w for w, b in ingame_bad.get(ea, ()) if b is None or b == r.get("body_sha256")]
        if not ok and bad:
            return adm.decide(c, e, ctx, "refuse", "ingame-bad", f"not proven, and in a group that failed in the game: "
                              f"{bad[0]}", policy=policy)
        wrong = [] if ok else callee_misfits(text, ea, conventions)
        if wrong:
            return adm.decide(c, e, ctx, "refuse", "callee-misfit", "not proven, and it calls the game's functions "
                              "otherwise than the database: " + "; ".join(wrong[:3]), policy=policy)
        if ok:
            how = "proven on every path to do what the game's function does" if r["verdict"] == "proven" else \
                f"proven part by part over every value of its input {r['parts']['symbol']}, {r['parts']['proven']} of " \
                f"{r['parts']['count']}" + (f", {len(r['parts']['float'])} of them rounding apart" if r["parts"].get("float") else "") \
                if r["verdict"] == "proven-parts" else \
                "proven on every path to compute what the game's function does by the same formulas, floating-point " \
                "rounding apart (x87 and SSE, 80, 64 and 32 bits alike), integers, pointers, memory and calls exactly"
            first = (f"// {r.get('name')} ({ea:#010x}): {how} "
                     f"(equiv_static: the value graphs of this file as the solution compiles it and of the original; "
                     f"rt match {Path(r['round']).name}, not byte for byte; source sha256 {r['source_sha256']})\n"
                     f"// {TAG} {ea:#010x}\n")
            code, why = r["verdict"], "proven by equiv_static" + ("" if r["verdict"] in ("proven", "proven-parts") else
                                                                  ", reviewed in " + FLOAT_REVIEWED if reviewed else
                                                                  ", rounding apart: admitted by rule")
            if replayed:
                why += (f"; equiv_symex unconfirmed, each of its {len(sx['unconfirmed'])} candidates replayed "
                        f"equivalent, none through a callee")
        elif unrefuted:
            said = r.get("why") or ""  # (past its time: the answer it stands on, then what became of the last run)
            if over_time(r):
                said = f"{r['former'].get('why') or ''} (the last run: {said})"
            first = (f"// {r.get('name')} ({ea:#010x}): matched byte for byte with VS2005 (rt match "
                     f"{Path(r['round']).name}), no concrete difference on the object built ({r['verdict']} by "
                     f"equiv_static for a limit of the checker: {said[:120]}; source sha256 "
                     f"{r['source_sha256']})\n// {TAG} {ea:#010x}\n")
            code, why = "matched-unrefuted", f"matched with VS2005, {r['verdict']} by equiv_static: " \
                                             f"{said[:200]}"
        else:
            what = f"equiv_symex: {r['symex']['symex']}: " + (r["symex"].get("why") or "") if cx else \
                f"{r['verdict']} by equiv_static, {adm.FRAMELESS}" if frameless and r["verdict"] in PROVEN_KINDS else \
                f"{r['verdict']} by equiv_static: {r.get('why') or ''}"
            first = (f"// UNPROVEN {r.get('name')} ({ea:#010x}): {what[:300]} (rt match {Path(r['round']).name}, "
                     f"source sha256 {r['source_sha256']}); built only in the configuration Unproven, never in "
                     f"Release.\n// {UNTAG} {ea:#010x}\n")
            code = "symex-counterexample" if cx else \
                "frameless-verdict" if frameless and r["verdict"] in PROVEN_KINDS else r["verdict"]
            why = what[:300]
        ok = ok or unrefuted
        return adm.decide(c, e, ctx, "release" if ok else "unproven", code.replace(" ", "-"), why,
                          kind=DIR if ok else "/".join(UNPROVEN_DIR), policy=policy, artifact=sha(body),
                          first=first, body=body, name=r.get("name"))

    return (verdict, checked, adm.replaceable(), adm.framed(),
            adm.source_unchanged(lambda c, e: f"the source changed since proven ({Path(e.record['source'])})"),
            old_first(old_context), shipped, context, adm.labels(lambda m: "naming addresses the export has no label for: "
                                         + ", ".join(f"0x{t}" for t in m[:4])), strength)


def import_proven(out, match_dir, replaceable, skip, binary_sha, compiler, framed=(), path_of=None, notes=None,
                  journal=None, project=None, decisions_out=None, binary=None, compile_object=None, facts_now=None,
                  frameless=()):
    """the records of match/proven_static.jsonl into src/proven (proven) and src/unproven/static (not proven, out of
    scope) - only a record made in the solution's context now: its source's text, header_sha256(out), binary_sha,
    compiler (the current cl's version), the equiv_static.py of this RETools; equiv_symex's counterexample (symex
    "counterexample") keeps a proven one out of Release. Not taken: skip (a function taken another way: matched,
    ltcg, an equivalence, a hand-written REPLACE line), an entry that cannot take the jump (replaceable), a function with
    an exception frame the solution does not build (framed: SEH, rt_vs.frame_sets). A function the solution builds
    with its C++ EH frame (frameless) proven without it - a record not bound to its object code - goes to Unproven
    (equiv_static takes no frame: its records of them are out of scope already). path_of(dst, addr, name) is the
    file's path.
    project: the project's ProjectResources (the database's prototypes); None - match_dir's parent, the default layout.
    The decisions are proven_rules' (retools.rewrite.admission.evaluate_admission, pure), all made before a file is
    written; then they are carried out. decisions_out (a list): every Decision.
    A record bound to its object code (object_sha256) is held to what it was proven on, read here: the original's
    bytes (binary: the program's file), the object its shipped text compiles to now (compile_object(body, deps) ->
    object_sha256 or None; compile_object(body, deps, ea, version=...): in the record's form, object_version) and
    the database's facts it read (facts_now(keys) ->
    facts_sha256); without them it is
    refused, never taken on less.
    Returns (proven taken, unproven taken), notes [(address, why)]"""
    from retools.rewrite import admission as adm
    from retools.rewrite.evidence import Evidence
    notes = [] if notes is None else notes
    out, match_dir = Path(out), Path(match_dir)
    clear(out)
    project = match_dir.parent if project is None else project
    pub = out / "gen" / "asm" / "public.inc"  # the export's labels: what an address in a C++ name links to
    labels = set(re.findall(r"^PUBLIC L([0-9a-f]{8})$", pub.read_text(encoding="utf-8"), re.M)) if pub.exists() \
        else None
    want = {"binary_sha256": binary_sha, "compiler_version": compiler, "tool_sha256": tool_sha256()}
    if journal is not None or adm.CURRENT >= 2:  # not given: no record is in that context
        want["journal_sha256"] = journal
    rules = proven_rules(want["tool_sha256"], binary_sha, compiler, journal, db_conventions(project),
                         db_prototypes(project), ingame_failures(match_dir), proven_float_reviewed(match_dir),
                         ltcg_order_reviewed(match_dir), matched_left(out))
    records = legacy_records.last_lines(Path(match_dir) / RECORDS)
    if compile_object is not None and hasattr(compile_object, "warm"):  # the objects of every bound record at once
        items = []
        for ea, (line, r) in records.items():
            src = Path(r["source"]) if r.get("source") else None
            if not (r.get("object_sha256") and src and src.exists()):
                continue
            text = src.read_text(encoding="utf-8")
            fn, err = function_of(text, ea)
            if not err:
                items.append((shipped_body(text, ea, fn, hook_of(out, ea), sol=out), r.get("deps") or [], ea))
        compile_object.warm(items)
    decisions = []
    for ea, (line, r) in sorted(records.items()):
        src = Path(r["source"]) if r.get("source") else None
        deps = r.get("deps")
        cand = adm.Candidate(ea, r.get("name"), src.read_text(encoding="utf-8") if src and src.exists() else None,
                             {"hook": hook_of(out, ea), "thiscall_shaped": thiscall_shaped(out, ea),
                              "ltcg_round": r.get("round") and ea in ltcg_verified(Path(r["round"])),
                              "original": (lambda size, ea=ea: original_sha256(binary, ea, size)
                                           if binary and isinstance(size, int) else None),
                              "object": (lambda body, rec, ea=ea: compile_object(
                                  body, rec.get("deps") or [], ea, version=object_version(rec))
                                         ) if compile_object else None,
                              "facts_now": facts_now,
                              # the headers by the record's include manifest now: read when the rule asks
                              "want": {"header_sha256": lambda a, deps=deps: header_sha256(out, deps)}})
        ctx = adm.Context(DIR, frozenset(replaceable), frozenset(framed), frozenset(skip),
                          frozenset(labels) if labels is not None else None,
                          {"binary_sha256": want["binary_sha256"], "header_sha256": None,
                           "compiler_version": compiler, "tool_sha256": want["tool_sha256"],
                           **({"journal_sha256": want["journal_sha256"]} if "journal_sha256" in want else {})},
                          ("binary_sha256", "header_sha256", "compiler_version", "tool_sha256", "journal_sha256"),
                          rules, frozenset(frameless))
        decisions.append(adm.evaluate_admission(cand, Evidence("proven_static", ea, r.get("verdict"), r,
                                                               str(Path(match_dir) / RECORDS), line), ctx))
    # carried out: the files of the release and unproven decisions, a note of each refusal
    proven, unproven = set(), set()
    for d in decisions:
        if d.decision == "refuse":
            notes.append((d.addr, d.why))
        elif d.decision in ("release", "unproven"):
            ok = d.decision == "release"
            to = path_of(out / "src" / (DIR if ok else Path(*UNPROVEN_DIR)), d.addr, d.payload.get("name"))
            to.parent.mkdir(parents=True, exist_ok=True)
            to.write_text(d.payload["first"] + d.payload["body"], encoding="utf-8", newline="\n")
            (proven if ok else unproven).add(d.addr)
    if decisions_out is not None:
        decisions_out += decisions
    return proven, unproven, notes


def object_compiler(out, rt, cache_path=None):
    """compile_object(body, deps, ea) -> object_sha256 of a shipped text compiled as the solution compiles it now (its
    headers, the current cl), None when it does not compile - cached in gen/objects.json (cache_path: another file,
    proven_static.py's own) by the text, the headers it read (header_sha256 by its record's deps) and the compiler: a
    header change touching nothing it includes costs no compile. A function of gen/framed.txt is compiled with its
    C++ EH frame, as the solution builds it. version: the form of the object code (link.object_code; default now) -
    one compile gives every form, each cached. The cache is written whole and at once (a file of its own, replaced),
    over what another run wrote to it meanwhile"""
    from retools.rewrite import buildplan
    out = Path(out)
    eh = buildplan.framed(out)
    cache_path = Path(cache_path) if cache_path else out / "gen" / "objects.json"

    def read():
        try:
            return json.loads(cache_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
    cache = read()

    def save():
        import os
        cache.update({k: v for k, v in read().items() if k not in cache})  # another run's answers kept
        tmp = cache_path.with_name(f"{cache_path.name}.{os.getpid()}.tmp")
        tmp.write_text(json.dumps(cache, indent=0, sort_keys=True), encoding="utf-8")
        os.replace(tmp, cache_path)
    compiler = compiler_version(rt)

    def key_of(body, deps, ea, frame=None, version=None):
        import os
        import equiv_source
        from retools.rewrite import link
        with_frame = ea in eh if frame is None else frame
        headers = header_sha256(out, deps) if deps else equiv_source.header_sha256(equiv_source.headers(out))
        # what cl compiles with besides the text and headers: the options (FLAGS, the EH frame's) and the environment
        # cl reads them from too (CL, _CL_) - a change of any compiles again
        options = [equiv_source.FLAGS, buildplan.EH_FLAGS if with_frame else "",
                   os.environ.get("CL", ""), os.environ.get("_CL_", "")]
        return hashlib.sha256(json.dumps([sha(body), headers, compiler, ea, version or link.OBJECT_CODE_VERSION]
                                         + (["eh"] if with_frame else []) + [options]).encode()
                              ).hexdigest(), with_frame

    def compiled(body, ea, with_frame):
        """{version: object_sha256 or None} of one compile, every form"""
        import equiv_source
        from retools.rewrite import link
        r = equiv_source.compile_result(body, equiv_source.headers(out), rt, eh=with_frame)
        got = {}
        for v in link.OBJECT_CODE_VERSIONS:
            try:
                got[v] = link.object_sha256(r.obj, ea, v) if r.ok else None
            except link.LinkError:
                got[v] = None
        return got

    def fill(body, deps, ea, with_frame, got):
        from retools.rewrite import link
        for v in link.OBJECT_CODE_VERSIONS:
            cache[key_of(body, deps, ea, with_frame, v)[0]] = got[v]

    def compile_object(body, deps, ea, frame=None, version=None):
        """frame: with the C++ EH frame (True) or without (False) - None: as the solution builds ea; version: the
        object code's form, None: now"""
        key, with_frame = key_of(body, deps, ea, frame, version)
        if key not in cache:
            fill(body, deps, ea, with_frame, compiled(body, ea, with_frame))
            save()
        return cache[key]

    def warm(items, jobs=None):
        """compile_object for many (body, deps, ea[, frame]) at once, the compiles in parallel (each cl a process of its
        own): the cache filled before the decisions ask one by one; the same keys and results as compile_object"""
        import os
        from concurrent.futures import ThreadPoolExecutor
        todo = {}
        for body, deps, ea, *frame in items:
            key, with_frame = key_of(body, deps, ea, *frame)
            if key not in cache:
                todo[key] = (body, deps, ea, with_frame)
        if not todo:
            return 0
        import equiv_source
        equiv_source.cl_env(rt)  # the toolchain's environment once, before the threads
        with ThreadPoolExecutor(max_workers=jobs or max(1, (os.cpu_count() or 2) - 1)) as ex:
            for (body, deps, ea, with_frame), got in zip(todo.values(), ex.map(
                    lambda t: compiled(t[0], t[2], t[3]), todo.values())):
                fill(body, deps, ea, with_frame, got)
        save()
        return len(todo)
    compile_object.warm = warm
    return compile_object


class _AnswerOnce:
    """the bridge for one run's reading of facts (the database does not change in it): each question asked once,
    its answer kept - the same callee's resolve/abi and the whole kills/externals lists are read by every record"""

    def __init__(self, bridge):
        self.bridge, self.answers = bridge, {}

    def call(self, method, **kw):
        key = (method, json.dumps(kw, sort_keys=True, default=str))
        if key not in self.answers:
            try:
                self.answers[key] = (True, self.bridge.call(method, **kw))
            except Exception as e:  # asked again it fails again: the same error
                self.answers[key] = (False, e)
        ok, v = self.answers[key]
        if not ok:
            raise v
        # the whole lists, asked once per fact: only read (equiv_static.fact_value, Contracts); a copy each time cost
        # minutes
        return v if method in ("kills", "externals", "funclist") else copy.deepcopy(v)

    def __getattr__(self, name):  # (what is not an answer: the bridge's own - answers_key, resources)
        return getattr(self.bridge, name)


def vsproj_proven(out, rt, cfg, replaceable, binary_sha, framed, path_of, notes_out=None, decisions_out=None,
                  bridge=None, frameless=()):
    """rt vsproj's step: after every other kind is taken - what their files replace is skipped (src/matched, src/ltcg,
    src/equiv, src/unproven, a hand-written REPLACE line); an equivalence its kind did not take comes in here"""
    use(Naming.of_solution(out, cfg))  # the texts are shipped with this solution's names
    match_dir = rt.project_dir(cfg["name"]) / "match"
    if not (match_dir / RECORDS).exists():
        return None
    warn_shadowed(match_dir, out=sys.stdout)  # a newer source not shipped: an edited wave's, a proven text kept
    out = Path(out)
    clear(out)
    skip = set()
    for f in (out / "src").rglob("*.cpp") if (out / "src").is_dir() else []:
        if ownership.kept(f.relative_to(out / "src").parts):
            continue  # not built: replaces nothing
        m = re.match(r"([0-9a-fA-F]{8})(_|$)", f.stem)
        parts = f.relative_to(out / "src").parts
        # a matched copy (src/matched, and src/unproven/matched or /ltcg: matched, not proven) has no REPLACE line
        if m and (parts[:1] == ("matched",) or parts[:2] in (("unproven", "matched"), ("unproven", "ltcg"))):
            skip.add(int(m.group(1), 16))
        text = re.sub(r"/\*.*?\*/", "", re.sub(r"//[^\n]*", "", f.read_text(encoding="utf-8", errors="replace")),
                      flags=re.S)
        skip |= {int(x, 16) for x in Naming.of_solution(out, default=True).replace_re().findall(text)}
    # an equivalence taken is a REPLACE line in src/ above (src/equiv, src/unproven): one its kind refused (a
    # source changed since, a rerun that fails or differs, a partial verdict) stands here like any other source
    res = resources.of_config(cfg, rt.project_dir(cfg["name"]))
    facts_now = facts_reader(cfg, res, bridge)
    p, u, notes = import_proven(out, match_dir, replaceable, skip, binary_sha, compiler_version(rt), framed, path_of,
                                journal=journal_sha256(res), project=res, decisions_out=decisions_out,
                                binary=cfg.get("binary"), compile_object=object_compiler(out, rt), facts_now=facts_now,
                                frameless=frameless)
    if notes_out is not None:
        notes_out += notes
    why = {}
    for _, w in notes:
        k = w.split(" (")[0].split(":")[0]
        why[k] = why.get(k, 0) + 1
    print(f"proven rt match sources (equiv_static, {RECORDS}): {len(p)} in src/{DIR}, {len(u)} not proven in "
          f"src/{'/'.join(UNPROVEN_DIR)} (built only in the configuration Unproven), {len(notes)} left out"
          + "".join(f"\n    {n} {k}" for k, n in sorted(why.items(), key=lambda x: -x[1]))
          + "".join(f"\n      {ea:#010x}: {w}" for ea, w in sorted(notes)))  # each one: its address and why
    return p, u
