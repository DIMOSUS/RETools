"""The admission matrix: every kind of record rt vsproj takes (rt match's object and LTCG matches, equivalences on
snapshots, static proofs of partial ones, proven_static's records) with each context field the same, another or
missing, and what becomes of the function - Release (src/matched, src/ltcg, src/equiv, src/proven), Unproven
(src/unproven/...), left out (with its reason). A synthetic solution and records; no compiler, no program: what a
step would run again (rt match, a run on the snapshots) is a stand-in saying yes, no or "cannot run here" (None).

    .venv\\Scripts\\python.exe tests\\admission_test.py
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
import rt_proven  # noqa: E402
import rt_vs  # noqa: E402
from retools.core.naming import Naming  # noqa: E402

EA = 0x00401000
TAG = f"{EA:08x}"
SRC = f'#include "rttypes.h"\nextern "C" int __cdecl F_{TAG}(int a)\n{{\n\treturn a;\n}}\n'
SHA = hashlib.sha256(SRC.encode()).hexdigest()
CTX = {"header_sha256": "H", "binary_sha256": "B", "asm_header_sha256": None}


def sha(t):
    return hashlib.sha256(t.encode()).hexdigest()


class Solution(unittest.TestCase):
    """a solution folder (gen/ with its naming, labels and headers) and a project's match/ with one round"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.out, self.match = self.tmp / "sol", self.tmp / "proj" / "match"
        (self.out / "gen" / "asm").mkdir(parents=True)
        (self.out / "src").mkdir()
        (self.out / "include").mkdir()
        (self.out / "gen" / "asm" / "public.inc").write_text(f"PUBLIC L{TAG}\n", encoding="utf-8")
        Naming.of_dict({}, "demo").write(self.out)  # gen/solution.json: RT_SELF_<addr>, gen/demo.h, gen/rtbuild.json
        (self.out / "gen" / "rttypes.h").write_text("// types\n", encoding="utf-8")
        (self.out / "gen" / "demo.h").write_text(f"constexpr uintptr_t F_addr = 0x{TAG};\n", encoding="utf-8")
        (self.out / "include" / "rt_replace.h").write_text("// replace\n", encoding="utf-8")
        self.round = self.match / "round1"
        (self.round / "src").mkdir(parents=True)
        (self.round / "src" / f"{TAG}.cpp").write_text(SRC, encoding="utf-8", newline="\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def files(self):
        """the folders under src/ the function's file landed in"""
        return sorted("/".join(p.relative_to(self.out / "src").parts[:-2] or p.relative_to(self.out / "src").parts[:1])
                      for p in (self.out / "src").rglob(f"{TAG}*.cpp") if not p.name.endswith(".glue.cpp"))

    def write(self, name, *recs, where=None):
        p = (where or self.round) / name
        p.write_text("".join(json.dumps(r) + "\n" for r in recs), encoding="utf-8")


class Matched(Solution):
    """rt match's object matches (verified.jsonl) - import_matched, its context: gen/rttypes.h's sha256, the program"""

    def record(self, **kw):
        r = {"addr": f"0x{TAG}", "name": "F", "verdict": "match", "mode": "object", "source_sha256": SHA,
             "header_sha256": "H", "binary_sha256": "B"}
        r.update(kw)
        return {k: v for k, v in r.items() if v is not None}

    def take(self, rec, recheck=None, replaceable=(EA,), framed=()):
        self.write("verified.jsonl", rec)
        notes = []
        n, _ = rt_vs.import_admitted(self.out, self.match, set(replaceable), dict(CTX),
                                     (lambda ea, src: recheck) if recheck is not None else None, framed=set(framed),
                                     notes=notes)
        return n, self.files(), notes

    def test_in_context(self):
        n, files, _ = self.take(self.record())
        self.assertEqual((n[0], files), (1, ["matched"]))

    def test_matched_not_refuted_goes_to_the_proven_step(self):
        """the user's decision, 2026-11-01: its record of this very source found no concrete difference - the proven
        step takes it (gen/matched_left.tsv); a record of another source, or with a concrete difference, does not"""
        import rt_proven
        for why, sha, to in (("more than 6000 instructions", SHA, True), ("x", "another", False)):
            with self.subTest(why):
                self.tearDown()
                self.setUp()
                decisions = []
                self.write("verified.jsonl", self.record())
                rt_vs.import_admitted(self.out, self.match, {EA}, dict(CTX), None, decisions_out=decisions)
                self.write("proven_static.jsonl", {"addr": f"0x{TAG}", "verdict": "out of scope", "why": why,
                                                   "source_sha256": sha}, where=self.match)
                to_proof, to_unproven = rt_vs.matched_by_proof(self.out, self.match, decisions)
                self.assertEqual((to_proof, to_unproven), (({EA}, set()) if to else (set(), {EA})))
                self.assertEqual(rt_proven.matched_left(self.out), {EA: SHA} if to else {})

    def test_a_proven_record_keeps_no_partial_copy(self):
        """9 proven functions reached neither Release nor the check: the refused equivalence's copy in src/unproven
        put them in the proven step's skip"""
        self.assertEqual(rt_vs.partial_copies({EA, EA + 16, EA + 32}, {EA + 32}, self.match), {EA, EA + 16})
        self.write("proven_static.jsonl", {"addr": f"0x{TAG}", "verdict": "proven-float"}, where=self.match)
        self.assertEqual(rt_vs.partial_copies({EA, EA + 16, EA + 32}, {EA + 32}, self.match), {EA + 16})

    def test_the_equiv_step_warms_what_it_will_ask(self):
        src = self.round / "src" / f"{TAG}.cpp"
        runs = {EA: (self.round / "verified_equiv.jsonl", 1, {"object_sha256": "o", "deps": ["d"]}),
                EA + 16: (self.round / "verified_equiv.jsonl", 1, {})}  # (no source of it, nothing bound)
        self.assertEqual(rt_vs.equiv_step_objects(runs, set(), self.match), [(SRC, ["d"], EA)])
        self.assertEqual(rt_vs.equiv_step_objects(runs, {EA}, self.match),
                         [(SRC, ["d"], EA), (SRC, [], EA, False), (SRC, [], EA, True)])
        self.write("static_proofs.jsonl", {"addr": f"0x{EA + 32:08x}", "source": src.as_posix(), "object_sha256": "o",
                                           "deps": []}, where=self.match)
        self.assertIn((SRC, [], EA + 32), rt_vs.equiv_step_objects(runs, set(), self.match))

    def test_a_proven_text_goes_over_a_snapshots_copy(self):
        """0x00c43000: Release by snapshots kept its record's text, the source's later fix did not ship"""
        src = self.round / "src" / f"{TAG}.cpp"
        runs = {EA: (self.match / "equiv_w1" / "verified_equiv.jsonl", 1, {"source_sha256": "the copy's"})}
        good = {"addr": f"0x{TAG}", "verdict": "proven", "source": src.as_posix(), "source_sha256": SHA,
                "object_sha256": "o", "rule_version": equiv_static.RULES}
        over = lambda holds=None, labels=None: rt_vs.proofs_over_copies(runs, self.match, lambda r, text: holds, labels)

        def rec(**kw):
            self.write("proven_static.jsonl", dict(good, **kw), where=self.match)
        self.assertEqual(over(), {})  # no record
        rec()
        self.assertEqual(over(), {EA: src})
        rec(verdict="proven-float")
        self.assertEqual(over(), {EA: src})
        rec(verdict="proven-parts")
        self.assertEqual(over(), {EA: src})
        for kw in ({"verdict": "not proven"}, {"verdict": "out of scope"}, {"source_sha256": "the copy's"},
                   {"source_sha256": "moved on since"}, {"object_sha256": None},
                   {"symex": {"symex": "counterexample"}}, {"symex": {"symex": "error"}}, {"symex": {"symex": "unconfirmed"}},
                   {"source": (self.tmp / "gone.cpp").as_posix()},
                   {"facts": [["rule", "icall_extents", 1]]}):
            with self.subTest(kw):
                rec(**kw)
                self.assertEqual(over(), {})
        rec()
        self.assertEqual(over("the object moved"), {})  # a proof that does not hold now: the copy stays
        self.assertEqual(rt_vs.proofs_over_copies({}, self.match, lambda r, text: None), {})
        # a label the export has not: the proven step would refuse it, and a function with no copy has no C++ at all
        src.write_text(SRC + "extern int G_00402000;\n", encoding="utf-8", newline="\n")
        rec(source_sha256=rt_proven.sha(src.read_text(encoding="utf-8")))
        self.assertEqual(over(labels={"00401000"}), {})
        self.assertEqual(over(labels={"00401000", "00402000"}), {EA: src})

    def test_the_proof_is_held_to_its_shipped_text(self):
        """the record's object is of the shipped text: the source as it is compiles to another (5 of 39 such copies stayed)"""
        src = self.round / "src" / f"{TAG}.cpp"
        asked = []

        def compile_object(body, deps, ea, version=None):
            asked.append(body)
            return "o"
        r = {"addr": f"0x{TAG}", "object_sha256": "o", "rule_version": equiv_static.RULES}
        self.assertIsNone(rt_proven.shipped_holds(r, SRC, EA, self.out, None, compile_object, None))
        fn, _ = rt_proven.function_of(SRC, EA)
        self.assertEqual(asked, [rt_proven.shipped_body(SRC, EA, fn, rt_proven.hook_of(self.out, EA))])
        self.assertNotEqual(asked, [SRC])

    def test_matched_leaves_release_for_a_proof(self):
        """review 349baac P2-2: rt match matched VS2005's bytes, the solution's cl builds another object - src/matched
        is no proof: a function with a proven_static.jsonl record goes to the proven step (its file gone, the
        decision a refusal), one without it to src/unproven/matched"""
        decisions = []
        self.write("verified.jsonl", self.record())
        rt_vs.import_admitted(self.out, self.match, {EA}, dict(CTX), None, decisions_out=decisions)
        self.assertEqual(self.files(), ["matched"])
        to_proof, to_unproven = rt_vs.matched_by_proof(self.out, self.match, decisions)
        self.assertEqual((to_proof, to_unproven, self.files()), (set(), {EA}, ["unproven/matched"]))
        self.assertEqual([(d.kind, d.decision) for d in decisions if d.addr == EA], [("unproven/matched", "unproven")])
        text = next((self.out / "src").rglob(f"{TAG}*.cpp")).read_text(encoding="utf-8")
        self.assertIn(f"// {rt_vs.MATCHED_UNPROVEN['tag']} 0x{TAG}", text)
        shutil.rmtree(self.out / "src" / "unproven")
        decisions = []
        rt_vs.import_admitted(self.out, self.match, {EA}, dict(CTX), None, decisions_out=decisions)
        # not proven: Unproven with its own copy (the proven step's Unproven may refuse it: no glue there)
        self.write("proven_static.jsonl", {"addr": f"0x{TAG}", "verdict": "not proven"}, where=self.match)
        to_proof, to_unproven = rt_vs.matched_by_proof(self.out, self.match, list(decisions))
        self.assertEqual((to_proof, to_unproven, self.files()), (set(), {EA}, ["unproven/matched"]))
        shutil.rmtree(self.out / "src" / "unproven")
        decisions = []
        rt_vs.import_admitted(self.out, self.match, {EA}, dict(CTX), None, decisions_out=decisions)
        self.write("proven_static.jsonl", {"addr": f"0x{TAG}", "verdict": "proven"}, where=self.match)
        self.assertEqual(rt_vs.proven_addresses(self.match), {EA})
        to_proof, to_unproven = rt_vs.matched_by_proof(self.out, self.match, decisions)
        self.assertEqual((to_proof, to_unproven, self.files()), ({EA}, set(), []))
        self.assertEqual([(d.kind, d.decision, d.reasons[0].code) for d in decisions if d.addr == EA],
                         [("matched", "refuse", "matched-built-by-cl")])

    def test_another_header_checked_again(self):
        self.assertEqual(self.take(self.record(header_sha256="X"), recheck=True)[1], ["matched"])

    def test_another_header_that_no_longer_matches(self):
        n, files, _ = self.take(self.record(header_sha256="X"), recheck=False)
        self.assertEqual((n[4], files), (1, []))

    def test_another_program_nothing_to_check_it_with(self):
        n, files, _ = self.take(self.record(binary_sha256="X"))
        self.assertEqual((n[4], files), (1, []))

    def test_missing_header_is_no_release(self):
        """a record without header_sha256 (policy 1 took it as made with the solution's): checked again when it can
        be (rt match), else Unproven - never Release by default"""
        _, files, notes = self.take(self.record(header_sha256=None))
        self.assertEqual(files, ["unproven/matched"])
        self.assertIn("to Unproven: no header_sha256 in the record", notes[0][1])
        self.assertEqual(self.take(self.record(header_sha256=None), recheck=True)[1], ["matched"])

    def test_policy_1_took_it_for_the_solution_s(self):
        from retools.rewrite import admission
        self.assertTrue(admission.holds(self.record(header_sha256=None), CTX, policy=1))
        self.assertFalse(admission.holds(self.record(header_sha256=None), CTX, policy=2))

    def test_missing_binary_that_no_longer_matches_is_left_out(self):
        n, files, _ = self.take(self.record(binary_sha256=None), recheck=False)
        self.assertEqual((n[4], files), (1, []))

    def test_not_replaceable(self):
        n, files, _ = self.take(self.record(), replaceable=())
        self.assertEqual((n[3], files), (1, []))

    def test_framed(self):
        """a frame the solution does not build (SEH): left out"""
        _, files, notes = self.take(self.record(), framed=(EA,))
        self.assertEqual(files, [])
        self.assertIn("exception frame", notes[0][1])

    def test_a_cxx_frame_rt_match_verified(self):
        """a C++ EH frame is built with the function, and rt match compared it: Release"""
        self.write("verified.jsonl", self.record())
        rt_vs.import_admitted(self.out, self.match, {EA}, dict(CTX), None, frameless=set())
        self.assertEqual(self.files(), ["matched"])

    def test_source_changed_since(self):
        n, files, _ = self.take(self.record(source_sha256="0" * 64))
        self.assertEqual((n[2], files), (1, []))

    def test_an_address_without_a_label(self):
        (self.round / "src" / f"{TAG}.cpp").write_text(SRC + "extern int g_X_00600000;\n", encoding="utf-8",
                                                       newline="\n")
        _, files, notes = self.take(self.record(source_sha256=sha(SRC + "extern int g_X_00600000;\n")))
        self.assertEqual(files, [])
        self.assertIn("0x00600000", notes[0][1])

    def test_ltcg_only(self):
        _, files, notes = self.take(self.record(mode="ltcg"))
        self.assertEqual(files, [])
        self.assertIn("ltcg", notes[0][1])


class Equivalent(Solution):
    """equivalences on snapshots (verified_equiv.jsonl) - import_equiv, its context: the program header's sha256, the
    program and
    the function's snapshots now (a function of the address)"""

    def record(self, **kw):
        r = {"addr": f"0x{TAG}", "name": "F", "verdict": "equivalent", "source_sha256": SHA, "header_sha256": "H",
             "binary_sha256": "B", "snapshots_sha256": "S", "blocks": "3/3", "snapshots": 2}
        r.update(kw)
        return {k: v for k, v in r.items() if v is not None}

    def take(self, rec, recheck=None):
        self.write("verified_equiv.jsonl", rec)
        ctx = dict(CTX, snapshots_sha256=lambda ea: "S")
        n = rt_vs.import_equiv(self.out, self.match, {EA}, ctx,
                               (lambda ea, src: recheck) if recheck is not None else None)
        return n, self.files()

    def test_in_context(self):
        self.assertEqual(self.take(self.record())[1], ["equiv"])

    def test_other_snapshots_run_again(self):
        self.assertEqual(self.take(self.record(snapshots_sha256="T"), recheck=True)[1], ["equiv"])
        self.assertEqual(self.take(self.record(snapshots_sha256="T"), recheck=False)[1], [])

    def test_missing_snapshots_run_again(self):
        """a field each function has its own value of: missing is not in context (already so)"""
        self.assertEqual(self.take(self.record(snapshots_sha256=None), recheck=False)[1], [])

    def test_missing_header_run_again(self):
        self.assertEqual(self.take(self.record(header_sha256=None), recheck=False)[1], [])
        self.assertEqual(self.take(self.record(header_sha256=None), recheck=True)[1], ["equiv"])

    def test_missing_header_that_cannot_run_again_is_unproven(self):
        self.write("verified_equiv.jsonl", self.record(header_sha256=None))
        ctx = dict(CTX, snapshots_sha256=lambda ea: "S")
        _, moved = rt_vs.import_admitted(self.out, self.match, {EA}, ctx, lambda ea, src: None, kind=rt_vs.EQUIV)
        self.assertEqual((moved, self.files()), ({EA}, ["unproven/equiv"]))

    def test_run_without_the_frame_it_is_built_with_is_unproven(self):
        """a function the solution builds with its C++ EH frame (frameless): an equivalence run on the source compiled
        without it is not the solution's code - Unproven, built with its frame there"""
        self.write("verified_equiv.jsonl", self.record())
        ctx = dict(CTX, snapshots_sha256=lambda ea: "S")
        notes = []
        _, moved = rt_vs.import_admitted(self.out, self.match, {EA}, ctx, None, kind=rt_vs.EQUIV, notes=notes,
                                         frameless={EA})
        self.assertEqual((moved, self.files()), ({EA}, ["unproven/equiv"]))
        self.assertIn("without the C++ EH frame", notes[0][1])


class KeptCopyGate(unittest.TestCase):
    """review of ddaeaba #4 (probe_gate_bypass.py): the Release gates looked at a function's latest record, and a copy
    already in src/equiv stayed by any record of its text - an old one of before the audit. admits(r) holds every
    record that keeps a copy"""

    def test_a_copy_is_kept_only_by_a_record_release_admits(self):
        import os
        ea, h = 0xc2f850, "1" * 64
        match, sol = Path(tempfile.mkdtemp()), Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, match, True)
        self.addCleanup(shutil.rmtree, sol, True)
        t1, t2 = "RT_REPLACE(0x00c2f850, hook); // T1\n", "RT_REPLACE(0x00c2f850, hook); // T2\n"
        base = {"addr": f"{ea:#010x}", "name": "F", "verdict": "equivalent", "snapshots": 3, "blocks": "6/6",
                "header_sha256": h}
        (match / "eq1" / "src").mkdir(parents=True)
        (match / "eq1" / "src" / f"{ea:08x}.cpp").write_text(t1, encoding="utf-8", newline="\n")
        r1 = dict(base, source_sha256=sha(t1))
        (match / "eq1" / "verified_equiv.jsonl").write_text(json.dumps(r1) + "\n", encoding="utf-8")
        ctx = {"header_sha256": h}
        self.assertEqual(rt_vs.import_equiv(sol, match, {ea}, ctx, lambda a, src: False)[0], 1)  # T1 copied
        old = (match / "eq1" / "verified_equiv.jsonl").stat().st_mtime - 1000
        os.utime(match / "eq1" / "verified_equiv.jsonl", (old, old))
        (match / "eq8" / "src").mkdir(parents=True)
        r8 = dict(base, source_sha256=sha(t2), static_accepted=True)
        (match / "eq8" / "verified_equiv.jsonl").write_text(json.dumps(r8) + "\n", encoding="utf-8")
        (match / "eq8" / "src" / f"{ea:08x}.cpp").write_text(t2 + "// edited after\n", encoding="utf-8", newline="\n")
        copies = lambda: [f.read_text(encoding="utf-8") for f in (sol / "src" / "equiv").rglob("*.cpp")]  # noqa: E731
        decisions = []  # without a gate on the copy's record (as ddaeaba): T1 kept in Release
        rt_vs.import_matched(sol, match, {ea}, ctx, lambda a, src: False, kind=rt_vs.EQUIV, decisions_out=decisions)
        self.assertTrue(any("T1" in t for t in copies()))
        self.assertIn("release", [d.decision for d in decisions])
        admits = lambda r: None if r.get("static_accepted") else "no static audit accepted"  # noqa: E731
        decisions = []
        rt_vs.import_matched(sol, match, {ea}, ctx, lambda a, src: False, kind=rt_vs.EQUIV, decisions_out=decisions,
                             admits=admits)
        self.assertEqual(copies(), [])  # T1 not kept
        self.assertNotIn("release", [d.decision for d in decisions])


class Ltcg(Solution):
    """rt match --ltcg matches - import_ltcg, its context: rttypes.h, the program, the asm helpers"""

    def record(self, **kw):
        r = {"addr": f"0x{TAG}", "name": "F", "verdict": "match", "mode": "ltcg", "source_sha256": SHA,
             "header_sha256": "H", "binary_sha256": "B", "glue": {"ok": True}}
        r.update(kw)
        return {k: v for k, v in r.items() if v is not None}

    def take(self, rec, replaceable=(EA,), framed=(), by_proof=None, decisions=None):
        self.write("verified.jsonl", rec)
        notes = []
        with mock.patch.object(rt_vs, "ltcg_glue", lambda r, hdr, nn, keep_of, naming=None: ([], [f"RT_SELF_{TAG}"])):
            taken = rt_vs.import_ltcg(self.out, self.match, set(replaceable), "H", set(), notes,
                                      binary_sha="B", framed=set(framed), by_proof=by_proof, decisions_out=decisions)
        return taken, self.files(), notes

    def test_in_context(self):
        self.assertEqual(self.take(self.record())[:2], ({EA}, ["ltcg"]))

    def test_an_ltcg_match_leaves_release_for_a_proof(self):
        """review of ddaeaba #5: VS2005's /GL object matched, the current cl builds it without /GL - no proof of the
        object built, as src/matched (P2-2): with a proven_static record to the proven step, without to Unproven"""
        decisions = []
        self.assertEqual(self.take(self.record(), by_proof={EA}, decisions=decisions)[:2], (set(), []))
        self.assertEqual([(d.decision, d.reasons[0].code) for d in decisions], [("refuse", "ltcg-built-by-cl")])
        decisions = []
        taken, files, _ = self.take(self.record(), by_proof=set(), decisions=decisions)
        self.assertEqual((taken, files), (set(), ["unproven/ltcg"]))
        self.assertEqual([(d.kind, d.decision) for d in decisions], [("unproven/ltcg", "unproven")])

    def test_another_header(self):
        self.assertEqual(self.take(self.record(header_sha256="X"))[1], [])

    def test_missing_binary(self):
        self.assertEqual(self.take(self.record(binary_sha256=None))[1], [])

    def test_missing_header_is_unproven(self):
        """no rerun of an LTCG match here (verify_pilot.py --ltcg): Unproven, with its glue and defines"""
        taken, files, notes = self.take(self.record(header_sha256=None))
        self.assertEqual((taken, files), (set(), ["unproven/ltcg"]))
        self.assertIn("to Unproven", notes[0][1])
        self.assertIn(f"RT_SELF_{TAG}", "".join(rt_vs.source_defines(self.out).values()))

    def test_glue_not_checked(self):
        self.assertEqual(self.take(self.record(glue={"ok": False, "why": "x"}))[1], [])

    def test_not_replaceable_or_framed(self):
        self.assertEqual(self.take(self.record(), replaceable=())[1], [])
        self.assertEqual(self.take(self.record(), framed=(EA,))[1], [])


class ObjectBound(Solution):
    """a proven_static record bound to its object code (step 3): held while the original's bytes, the object its
    shipped text compiles to now and the database's facts it read are what they were - the headers' text, the
    compiler, the checker's bytes and the whole journal do not count"""

    def setUp(self):
        super().setUp()
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from pe_fixture import pe32
        self.exe = self.tmp / "orig.exe"
        self.exe.write_bytes(pe32({".text": (bytes(range(0x40)), 0x60000020)}, entry=".text"))
        self.deps = ["gen/rttypes.h", "include/rt_replace.h"]
        self.object, self.facts = "O1", "F1"

    def record(self, **kw):
        body = rt_proven.shipped_body(SRC, EA, f"F_{TAG}", None)
        r = {"addr": f"0x{TAG}", "name": "F", "round": str(self.round), "source": str(self.round / "src" / f"{TAG}.cpp"),
             "source_sha256": SHA, "binary_sha256": rt_proven.binary_sha256(self.exe), "compiler_version": "18.0",
             "journal_sha256": "old", "deps": self.deps, "header_sha256": "old", "body_sha256": rt_proven.sha(body), "verdict": "proven",
             "why": "", "tool_sha256": "old", "object_sha256": "O1", "facts": [["proto", EA]],
             "facts_sha256": "F1", "rule_version": equiv_static.RULES, "original_size": 16,
             "original_sha256": rt_proven.original_sha256(self.exe, EA, 16)}
        r.update(kw)
        return r

    def take(self, rec, objects=True, facts=True):
        self.write(rt_proven.RECORDS, rec, where=self.match)
        p, u, notes = rt_proven.import_proven(
            self.out, self.match, {EA}, set(), "B", "19.0", (), rt_vs.matched_path, journal="J",
            project=self.tmp / "proj", binary=self.exe,
            compile_object=(lambda body, deps, ea, version=None: self.object) if objects else None,
            facts_now=(lambda keys: self.facts) if facts else None)
        return self.files(), notes

    def test_the_same_object_and_facts_whatever_else_changed(self):
        self.assertEqual(self.take(self.record())[0], ["proven"])

    def test_another_object(self):
        self.object = "O2"
        files, notes = self.take(self.record())
        self.assertEqual(files, [])
        self.assertIn("object code is another now", notes[0][1])

    def test_a_fact_read_changed(self):
        self.facts = "F2"
        self.assertIn("a fact of the database the proof read changed", self.take(self.record())[1][0][1])

    def test_the_original_changed(self):
        self.assertIn("original's bytes", self.take(self.record(original_sha256="0" * 64))[1][0][1])

    def test_an_unsound_rule_version(self):
        import equiv_static
        with mock.patch.object(equiv_static, "UNSOUND_RULES", frozenset({equiv_static.RULES})):
            self.assertIn("rule version found unsound", self.take(self.record())[1][0][1])
            # not proven by it: not proven all the same - Unproven, which takes no proof
            self.assertEqual(self.take(self.record(verdict="not proven", why="x"))[0], ["unproven/static"])
            self.assertEqual(self.take(self.record(verdict="out of scope", why="x"))[0], ["unproven/static"])

    def test_a_checker_found_unsound_within_its_rule_version(self):
        # review c9790a8: a rule-2 proof of the B5 filter of a24389f..39c2fc3 (any value with one unwritten-stack byte
        # dropped) is refused though its object, facts and original are what they were; rule 2 of another checker
        # holds. The same answer from object_holds (the other kinds' admission)
        import equiv_static
        from unittest import mock
        with mock.patch.object(equiv_static, "UNSOUND_RULES", frozenset({1})):  # (rules 2 and 3 revoked whole since 4)
            bad = self.record(rule_version=2, tool_sha256=sorted(equiv_static.UNSOUND_TOOLS)[0][1])
            self.assertIn("checker found unsound", self.take(bad)[1][0][1])
            self.assertEqual(self.take(self.record(rule_version=2, tool_sha256="ffaaff"))[0], ["proven"])
            for v, sha in sorted(equiv_static.UNSOUND_TOOLS):
                why = rt_proven.object_holds(dict(bad, rule_version=v, tool_sha256=sha), SRC, EA, self.exe,
                                             lambda body, deps, ea, version=None: self.object, lambda keys: self.facts)
                self.assertIn("checker found unsound", why or "")
        self.assertIn("rule version found unsound (2)", self.take(self.record(rule_version=2))[1][0][1])
        self.assertIsNone(rt_proven.object_holds(self.record(), SRC, EA, self.exe,
                                                 lambda body, deps, ea, version=None: self.object,
                                                 lambda keys: self.facts))

    def test_nothing_to_check_it_with_is_no_release(self):
        self.assertIn("cannot be made here", self.take(self.record(), objects=False)[1][0][1])
        self.assertIn("cannot be read here", self.take(self.record(), facts=False)[1][0][1])

    def test_symex_unconfirmed_replayed_equivalent_stands_like_bounded(self):
        """equiv_symex "unconfirmed": a counterexample of the solver its sandbox replay did not show. Every candidate
        replayed faithfully (none through a callee) and equivalent: Release, the reason said; any other - one through
        a callee, one not replayed, a record of before the brief - Unproven, as a counterexample is"""
        same = {"why": "EAX differs", "through_callee": False, "replay": "equivalent"}
        ok = {"symex": "unconfirmed", "why": "EAX differs", "unconfirmed": [same, dict(same, why="memory")]}
        files, notes = self.take(self.record(symex=ok))
        self.assertEqual(files, ["proven"])
        d = []
        self.write(rt_proven.RECORDS, self.record(symex=ok), where=self.match)
        rt_proven.import_proven(self.out, self.match, {EA}, set(), "B", "19.0", (), rt_vs.matched_path, journal="J",
                                project=self.tmp / "proj", binary=self.exe, decisions_out=d,
                                compile_object=lambda body, deps, ea, version=None: self.object,
                                facts_now=lambda keys: self.facts)
        self.assertTrue(any(x.decision == "release" and "replayed equivalent" in x.why for x in d),
                        [x.why for x in d])
        for bad in ([dict(same, through_callee=True)], [dict(same, replay="not replayed")],
                    [same, dict(same, replay="inconclusive")], None):
            sx = dict(ok, unconfirmed=bad) if bad is not None else {"symex": "unconfirmed", "why": "x"}
            self.assertEqual(self.take(self.record(symex=sx))[0], ["unproven/static"], bad)
        self.assertEqual(self.take(self.record(symex={"symex": "counterexample", "why": "x"}))[0],
                         ["unproven/static"])

    def test_a_record_holds_by_its_object_code_version(self):
        """link.object_code's form changed (3: a named data symbol, not its section whole): a record of before the
        field (2) is held by the object code in its own form, a record of now by the form now - no proof made again
        for the hash; rt_proven.restamp gives it the form now where its own form holds, its symex too"""
        from retools.rewrite import link
        forms = {2: "O1", link.OBJECT_CODE_VERSION: "O3"}
        asked = []

        def compile_object(body, deps, ea, version=None):
            asked.append(version)
            return forms[version or link.OBJECT_CODE_VERSION]
        old = self.record()
        self.assertEqual(rt_proven.object_version(old), 2)
        self.assertIsNone(rt_proven.object_holds(old, SRC, EA, self.exe, compile_object, lambda keys: self.facts))
        self.assertEqual(asked, [2])
        now = self.record(object_sha256="O3", object_code_version=link.OBJECT_CODE_VERSION)
        self.assertIsNone(rt_proven.object_holds(now, SRC, EA, self.exe, compile_object, lambda keys: self.facts))
        self.assertIn("object code is another", rt_proven.object_holds(
            self.record(object_sha256="O1", object_code_version=link.OBJECT_CODE_VERSION), SRC, EA, self.exe,
            compile_object, lambda keys: self.facts))
        self.object = "O1"
        self.assertEqual(self.take(old)[0], ["proven"])  # admission: the same form
        body = rt_proven.shipped_body(SRC, EA, f"F_{TAG}", None)
        got = rt_proven.restamp(dict(old, symex_object_sha256="O1"), compile_object, body)
        self.assertEqual((got["object_sha256"], got["object_code_version"], got["symex_object_sha256"]),
                         ("O3", link.OBJECT_CODE_VERSION, "O3"))
        self.assertEqual(rt_proven.restamp(dict(old, symex_object_sha256="O0"), compile_object, body)
                         ["symex_object_sha256"], "O0")  # symex made on another object: as it was
        self.assertIsNone(rt_proven.restamp(now, compile_object, body))  # the form now already
        forms[2] = "O2"
        self.assertIsNone(rt_proven.restamp(old, compile_object, body))  # its code changed: a check again decides
        self.assertIn("object code is another", rt_proven.object_holds(old, SRC, EA, self.exe, compile_object,
                                                                       lambda keys: self.facts))

    def test_a_record_without_an_object_as_before(self):
        rec = self.record()
        for k in ("object_sha256", "facts", "facts_sha256", "rule_version", "original_sha256", "original_size"):
            rec.pop(k)
        self.assertIn("proven on another program", self.take(rec)[1][0][1])


class KeepPolicy(ObjectBound):
    """rt_proven.keep_reason, proven_static.py's and static_proofs.py's keep: a record stands without a check again
    exactly while admission would take it (object_why) - the checker's bytes, the headers' text, the journal and the
    compiler do not count; a record not proven is checked again for a rule enabled since that selects it"""

    def record(self, **kw):  # the source's path as proven_static.py writes it
        return super().record(**{"source": (self.round / "src" / f"{TAG}.cpp").as_posix(), **kw})

    def why(self, r, **kw):
        src = self.round / "src" / f"{TAG}.cpp"
        return rt_proven.keep_reason(r, src, src.read_text(encoding="utf-8"), EA, self.exe,
                                     lambda body, deps, ea, version=None: self.object, lambda keys: self.facts, **kw)

    def test_kept_whatever_the_checker_headers_journal_and_compiler(self):
        self.assertIsNone(self.why(self.record()))
        self.assertIsNone(self.why(self.record(tool_sha256="new", header_sha256="new", journal_sha256="new",
                                               compiler_version="20.0")))

    def test_what_admission_holds_it_to(self):
        self.assertEqual(self.why(None), "new")
        self.assertEqual(self.why(self.record(), again=True), "again")
        self.assertEqual(self.why(self.record(source_sha256="0" * 64)), "source")
        self.assertEqual(self.why(self.record(source="elsewhere.cpp")), "source")
        self.assertEqual(self.why(self.record(original_sha256="0" * 64)), "original")
        self.assertEqual(self.why(self.record(rule_version=1)), "unsound")
        self.assertEqual(self.why(self.record(object_sha256=None)), "unbound")
        self.object = "O2"
        self.assertEqual(self.why(self.record()), "object")
        self.object, self.facts = "O1", "F2"
        self.assertEqual(self.why(self.record()), "facts")
        self.assertEqual(self.why(self.record(verdict="not proven")), "facts")

    def test_a_records_obligations_go_to_the_facts_reader(self):
        # C2: facts_values (equiv_static.MONOTONE) are handed to facts_now, by keep and admission alike
        seen = []
        values = {'["closed_world", "EDX"]': [[0, 1, 2, 3]]}
        r = self.record(facts_values=values)
        src = self.round / "src" / f"{TAG}.cpp"
        rt_proven.keep_reason(r, src, src.read_text(encoding="utf-8"), EA, self.exe,
                              lambda body, deps, ea, version=None: self.object,
                              lambda keys, made=None: seen.append(made) or self.facts)
        self.assertEqual(seen, [values])
        self.assertIsNone(self.why(self.record()))  # none: a reader of keys alone, as before

    def test_a_record_past_its_time_keeps_its_refusal_for_a_rule(self):
        """round 8: 32 records past 300 s lost their why, so no later rule could select them"""
        rule = types.SimpleNamespace(name="r", version=2, selects=lambda r: "EDX" in r.get("why", ""))
        was = self.record(verdict="not proven", why="EDX, which a caller may read", rules={})
        late = rt_proven.over_time_record(dict(self.record(verdict="out of scope", why=rt_proven.BUDGET + "more than 300 s"),
                                               rules={"r": 1}), was)
        self.assertEqual(late["former"]["why"], was["why"])
        self.assertEqual(self.why(late, rules=[rule]), "new-rule:r")  # a version of the rule since it ran
        self.assertIsNone(self.why(dict(late, rules={"r": 2}), rules=[rule]))  # it ran with it: the same check, as long
        self.assertIsNone(self.why(dict(late, former=dict(late["former"], why="EAX")), rules=[rule]))  # not its kind
        self.assertIsNone(self.why(dict(late, rules={"r": 2}), rules=[rule], unproven=True))  # (--unproven: as before)
        # no refusal kept: nothing to select by, as before
        bare = self.record(verdict="out of scope", why=rt_proven.BUDGET + "more than 300 s")
        self.assertIsNone(self.why(bare, rules=[rule]))
        # the next record past its time keeps the first refusal, not its own why
        again = rt_proven.over_time_record(self.record(verdict="out of scope", why=rt_proven.BUDGET + "more than 900 s"), late)
        self.assertEqual(again["former"]["why"], was["why"])
        # a proof, a partial record, a record of no object: no refusal to keep
        for r in (self.record(), self.record(verdict="out of scope", partial=True), dict(was, object_sha256=None)):
            self.assertNotIn("former", rt_proven.over_time_record({"why": rt_proven.BUDGET}, r))
        self.assertEqual(rt_proven.as_last_checked(was), was)
        self.assertEqual(rt_proven.as_last_checked(late)["verdict"], "not proven")

    def test_a_refusal_that_does_not_hold_binds_nothing(self):
        """bound, its old facts would refuse the record in Unproven too, and check it again at every run for its limit"""
        was = self.record(verdict="not proven", why="Z3: unknown", facts=["k"], facts_sha256="F9", rule_version=3)
        late = self.record(verdict="out of scope", why=rt_proven.BUDGET + "x")
        got = rt_proven.over_time_record(late, was, holds=lambda f: False)
        self.assertEqual(got["former"]["why"], "Z3: unknown")
        self.assertNotEqual(got.get("facts_sha256"), "F9")
        self.assertFalse(rt_proven.not_refuted(got))
        self.assertEqual(rt_proven.over_time_record(late, was, holds=lambda f: True)["facts_sha256"], "F9")
        # a process that died: asked again as one past its time, its refusal kept as well
        died = dict(late, why=rt_proven.DIED)
        self.assertEqual(self.why(died, budget=True), "budget")
        self.assertIsNone(self.why(died))

    def test_a_refusal_of_another_object_binds_nothing(self):
        was = self.record(verdict="not proven", why="Z3: unknown", facts=["k"], facts_sha256="F9", rule_version=3)
        late = dict(self.record(verdict="out of scope", why=rt_proven.BUDGET + "x"), object_sha256="O9")
        got = rt_proven.over_time_record(late, was)
        self.assertEqual(got["former"]["object_sha256"], was["object_sha256"])  # still read by a selector
        self.assertEqual(got["object_sha256"], "O9")
        self.assertNotEqual(got.get("facts_sha256"), "F9")
        same = rt_proven.over_time_record(self.record(verdict="out of scope", why=rt_proven.BUDGET + "x"), was)
        self.assertEqual((same["facts"], same["facts_sha256"], same["rule_version"]), (["k"], "F9", 3))

    def test_errors_budget_and_rules(self):
        rule = types.SimpleNamespace(name="r", version=2, selects=lambda r: "EDX" in r.get("why", ""))
        self.assertEqual(self.why(self.record(verdict="error")), "error")
        self.assertEqual(self.why(self.record(verdict="out of scope", partial=True)), "error")
        late = self.record(verdict="out of scope", why=rt_proven.BUDGET + "more than 300 s")
        self.assertIsNone(self.why(late))
        self.assertEqual(self.why(late, budget=True), "budget")
        # the same check with the same limit is not run again; a longer one is; a stop before the check says nothing
        self.assertIsNone(self.why(late, budget=True, limit=300))
        self.assertEqual(self.why(late, budget=True, limit=600), "budget")
        early = dict(late, why=rt_proven.BUDGET + "more than 300 s before the check")
        self.assertEqual(self.why(early, budget=True, limit=300), "budget")
        # what it ran on changed: checked again, --budget or not (review of 842ea8b)
        self.assertEqual(self.why(dict(late, original_sha256="0" * 64)), "original")
        self.object = "O2"
        self.assertEqual(self.why(late), "object")
        self.object, self.facts = "O1", "F2"
        self.assertEqual(self.why(late), "facts")
        self.facts = "F1"
        # past its time before its compile was done: not known what it is of - only when asked
        self.assertIsNone(self.why(dict(late, object_sha256=None)))
        self.assertEqual(self.why(dict(late, object_sha256=None), budget=True), "budget")
        no = self.record(verdict="not proven", why="EDX, which a caller may read")
        self.assertEqual(self.why(no, rules=[rule]), "new-rule:r")
        self.assertEqual(self.why(dict(no, rules={"r": 1}), rules=[rule]), "new-rule:r")  # a version of it since
        self.assertIsNone(self.why(dict(no, rules={"r": 2}), rules=[rule]))  # checked with it already
        self.assertIsNone(self.why(dict(no, why="EAX"), rules=[rule]))  # not its kind
        self.assertIsNone(self.why(self.record(why="EDX"), rules=[rule]))  # a proof stands: a rule only adds
        self.assertIsNone(self.why(no))
        self.assertEqual(self.why(no, unproven=True), "unproven")
        self.assertIsNone(self.why(self.record(), unproven=True))
        # refused before the check (no function in the text): the text alone decided it
        self.assertIsNone(self.why(self.record(verdict="out of scope", object_sha256=None, tool_sha256=None)))


class SymexReused(unittest.TestCase):
    """rt_proven.symex_reusable: equiv_symex's verdict stands for the same object code against the same original,
    by the symex rules now and no fewer seconds - not by the bytes of its files"""

    def test_by_object_original_rules_and_seconds(self):
        r = {"symex": {"symex": "proven"}, "object_sha256": "O", "original_sha256": "A",
             "symex_tool_sha256": "old tool"}
        self.assertTrue(rt_proven.symex_reusable(r, "O", "A", 60, 1))  # a record of before the fields: rules 1, 60 s
        self.assertFalse(rt_proven.symex_reusable(r, "O2", "A", 60, 1))
        self.assertFalse(rt_proven.symex_reusable(r, "O", "A2", 60, 1))
        self.assertFalse(rt_proven.symex_reusable(r, "O", "A", 120, 1))
        self.assertFalse(rt_proven.symex_reusable(dict(r, symex=None), "O", "A", 60, 1))
        now = dict(r, symex_rules=2, symex_object_sha256="O3", symex_seconds=120)
        self.assertTrue(rt_proven.symex_reusable(now, "O3", "A", 120, 2))
        self.assertFalse(rt_proven.symex_reusable(now, "O", "A", 60, 1))  # its own object, not the proof's
        self.assertFalse(rt_proven.symex_reusable(now, "O3", "A", 60, 3))  # rules raised since


class ObjectBoundOtherKinds(Solution):
    """step 3 for the other kinds: an equivalence on snapshots and a static proof held by their object code (D4); an
    LTCG match of another rttypes.h matched again (D3)"""

    def test_an_equivalence_by_its_object(self):
        rec = {"addr": f"0x{TAG}", "name": "F", "verdict": "equivalent", "source_sha256": SHA, "header_sha256": "X",
               "binary_sha256": "X", "snapshots_sha256": "S", "blocks": "3/3", "object_sha256": "O",
               "rule_version": equiv_static.RULES}
        self.write("verified_equiv.jsonl", rec)
        ctx = dict(CTX, snapshots_sha256=lambda ea: "S")
        for why, want in ((None, ["equiv"]), ("its object code is another now", [])):
            rt_vs.import_admitted(self.out, self.match, {EA}, ctx, lambda ea, src: False, kind=rt_vs.EQUIV,
                                  object_check=lambda r, text, why=why: why)
            self.assertEqual(self.files(), want, why)
        ctx = dict(CTX, snapshots_sha256=lambda ea: "T")  # other snapshots: the object does not save it
        rt_vs.import_admitted(self.out, self.match, {EA}, ctx, lambda ea, src: False, kind=rt_vs.EQUIV,
                              object_check=lambda r, text: None)
        self.assertEqual(self.files(), [])

    def test_a_static_proof_by_its_object(self):
        src = self.round / "src" / f"{TAG}.cpp"
        self.write("static_proofs.jsonl", {"addr": f"0x{TAG}", "source": str(src), "source_sha256": SHA,
                                           "verdict": "proven", "object_sha256": "O", "rule_version": equiv_static.RULES},
                   where=self.match)
        got = rt_vs.static_proofs(self.match, self.out, "B", "19.0", "J", object_check=lambda r, text: None)
        self.assertEqual(got, {EA: SHA})
        why = {}
        self.assertEqual(rt_vs.static_proofs(self.match, self.out, "B", "19.0", "J", why=why,
                                             object_check=lambda r, text: "its object code is another now"), {})
        self.assertEqual(why[EA], "its object code is another now")

    def ltcg(self, rematch):
        self.write("verified.jsonl", {"addr": f"0x{TAG}", "name": "F", "verdict": "match", "mode": "ltcg",
                                      "source_sha256": SHA, "header_sha256": "X", "binary_sha256": "B",
                                      "glue": {"ok": True}})
        notes = []
        with mock.patch.object(rt_vs, "ltcg_glue", lambda r, hdr, nn, keep_of, naming=None: ([], [f"RT_SELF_{TAG}"])):
            taken = rt_vs.import_ltcg(self.out, self.match, {EA}, "H", set(), notes, binary_sha="B", rematch=rematch)
        return taken, self.files(), notes

    def test_an_ltcg_match_of_another_header_matched_again(self):
        self.assertEqual(self.ltcg(lambda ea, src, r: (True, {"ok": True}))[:2], ({EA}, ["ltcg"]))
        taken, files, notes = self.ltcg(lambda ea, src, r: (False, "differ: 3 bytes"))
        self.assertEqual((taken, files), (set(), []))
        self.assertIn("run again with the types header now: differ", notes[0][1])
        self.assertEqual(self.ltcg(None)[1], [])  # nothing to match it with: as before

    def test_ltcg_matched_again_at_once(self):
        """LTCG matches run again one by one were most of a run after a change of the headers: the same answers, asked
        at once"""
        asked = []

        def rematch(ea, src, r):
            raise AssertionError("one by one")

        def many(items):
            asked.extend(t[0] for t in items)
            return [(True, {"ok": True}) for _ in items]
        rematch.many = many
        self.assertEqual(self.ltcg(rematch)[:2], ({EA}, ["ltcg"]))
        self.assertEqual(asked, [EA])
        rematch.many = lambda items: [(False, "differ: 3 bytes") for _ in items]
        taken, files, notes = self.ltcg(rematch)
        self.assertEqual((taken, files), (set(), []))
        self.assertIn("run again with the types header now: differ", notes[0][1])

    def test_ltcg_candidate_answers_are_the_threads(self):
        """the verdict's `exported` came from an attribute of a function: on threads another function's"""
        import threading
        import rt_match
        got = {}

        def one(v):
            rt_match._LTCG.exported = v
            start.wait()
            got[v] = rt_match._LTCG.exported
        start = threading.Barrier(2)
        ts = [threading.Thread(target=one, args=(v,)) for v in (True, False)]
        [x.start() for x in ts]
        [x.join() for x in ts]
        self.assertEqual(got, {True: True, False: False})


class StaticProofs(Solution):
    """match/static_proofs.jsonl: a partial equivalence (its verdict ran some of the original's blocks) proven on
    every path by equiv_static - promoted to Release"""

    def record(self, **kw):
        deps = ["gen/rttypes.h", "include/rt_replace.h"]
        r = {"addr": f"0x{TAG}", "source_sha256": SHA, "deps": deps,
             "header_sha256": rt_proven.header_sha256(self.out, deps), "verdict": "proven",
             "tool_sha256": rt_proven.tool_sha256(), "binary_sha256": "B", "compiler_version": "19.0",
             "journal_sha256": "J"}
        r.update(kw)
        return {k: v for k, v in r.items() if v is not None}

    def proofs(self, rec, why=None):
        self.write("static_proofs.jsonl", rec, where=self.match)
        return rt_vs.static_proofs(self.match, self.out, "B", "19.0", "J", why=why)

    def test_in_context(self):
        self.assertEqual(self.proofs(self.record()), {EA: SHA})
        self.assertEqual(self.proofs(self.record(verdict="not proven")), {})

    def test_each_field_another_or_missing(self):
        for k in ("tool_sha256", "binary_sha256", "compiler_version", "journal_sha256", "header_sha256", "deps"):
            for v in ("X", None) if k != "deps" else (["gen/gone.h"], None):
                self.assertEqual(self.proofs(self.record(**{k: v})), {}, (k, v))

    def test_a_proof_without_the_program_compiler_and_journals_promotes_nothing(self):
        """what static_proofs.py recorded before R06 (the checker and the folders' sha256): no promotion, said why"""
        why = {}
        old = {"addr": f"0x{TAG}", "source_sha256": SHA, "header_sha256": "H", "verdict": "proven",
               "tool_sha256": rt_proven.tool_sha256()}
        self.assertEqual(self.proofs(old, why), {})
        self.assertIn("no binary_sha256 in the record", why[EA])


class Proven(Solution):
    """match/proven_static.jsonl - import_proven: proven -> src/proven, not proven -> src/unproven/static"""

    def setUp(self):
        super().setUp()
        self.deps = ["gen/rttypes.h", "include/rt_replace.h"]
        self.body = rt_proven.shipped_body(SRC, EA, f"F_{TAG}", None)

    def record(self, **kw):
        r = {"addr": f"0x{TAG}", "name": "F", "round": str(self.round), "source": str(self.round / "src" / f"{TAG}.cpp"),
             "source_sha256": SHA, "binary_sha256": "B", "compiler_version": "19.0", "journal_sha256": "J",
             "deps": self.deps, "header_sha256": rt_proven.header_sha256(self.out, self.deps),
             "body_sha256": rt_proven.sha(self.body), "verdict": "proven", "why": "",
             "tool_sha256": rt_proven.tool_sha256()}
        r.update(kw)
        return {k: v for k, v in r.items() if v is not None}

    def take(self, rec, journal="J", frameless=()):
        self.write(rt_proven.RECORDS, rec, where=self.match)
        p, u, notes = rt_proven.import_proven(self.out, self.match, {EA}, set(), "B", "19.0", (), rt_vs.matched_path,
                                              journal=journal, project=self.tmp / "proj", frameless=frameless)
        return self.files(), notes

    def test_proven(self):
        self.assertEqual(self.take(self.record())[0], ["proven"])

    def test_proven_without_the_frame_it_is_built_with(self):
        """built with its C++ EH frame, proven compiled without it: Unproven; out of scope (equiv_static takes no
        frame) is Unproven as ever"""
        self.assertEqual(self.take(self.record(), frameless={EA})[0], ["unproven/static"])
        self.assertIn("without the C++ EH frame", (self.out / "src").joinpath(
            *next((self.out / "src").rglob(f"{TAG}*.cpp")).relative_to(self.out / "src").parts).read_text(
            encoding="utf-8").split("\n", 1)[0])
        self.assertEqual(self.take(self.record(verdict="out of scope", why="FS"), frameless={EA})[0],
                         ["unproven/static"])

    def test_not_proven(self):
        self.assertEqual(self.take(self.record(verdict="not proven", why="x"))[0], ["unproven/static"])

    def test_each_field_another_or_missing(self):
        for k, other in (("binary_sha256", "X"), ("compiler_version", "X"), ("journal_sha256", "X"),
                         ("tool_sha256", "X"), ("header_sha256", "X"), ("body_sha256", "X"), ("deps", None)):
            for v in (other, None):
                files, notes = self.take(self.record(**{k: v}))
                self.assertEqual(files, [], (k, v, notes))

    def test_journals_not_given_is_no_release(self):
        self.assertNotIn("proven", self.take(self.record(), journal=None)[0])

    def ingame_bad(self, *cols):
        (self.match / rt_proven.INGAME_BAD).write_text("addr\tname\tgroup\twhy" + ("\tbody_sha256" if len(cols) > 4
                                                                                   else "") + "\n"
                                                       + "\t".join(cols) + "\n", encoding="utf-8")

    def test_ingame_bad_by_address(self):
        self.ingame_bad(f"0x{TAG}", "F", "g1", "crashes")
        self.assertEqual(self.take(self.record(verdict="not proven", why="x"))[0], [])
        self.assertEqual(self.take(self.record())[0], ["proven"])  # a proof outranks the bisection

    def test_ingame_bad_of_another_text(self):
        """a row with body_sha256 is of that shipped text: another text of the function is not kept out by it"""
        self.ingame_bad(f"0x{TAG}", "F", "g1", "crashes", "0" * 64)
        self.assertEqual(self.take(self.record(verdict="not proven", why="x"))[0], ["unproven/static"])
        self.ingame_bad(f"0x{TAG}", "F", "g1", "crashes", rt_proven.sha(self.body))
        self.assertEqual(self.take(self.record(verdict="not proven", why="x"))[0], [])


class AdmissionLog(Solution):
    """gen/admission.jsonl: a line per Decision the importers made and carried out - not guessed from the files under
    src/ or their first lines; rt vsproj --only proven makes its own kinds' lines again"""

    def rows(self):
        p = self.out / "gen" / rt_vs.ADMISSION
        return [json.loads(ln) for ln in p.read_text(encoding="utf-8").splitlines()]

    def ltcg_record(self, **kw):
        r = {"addr": f"0x{TAG}", "name": "F", "verdict": "match", "mode": "ltcg", "source_sha256": SHA,
             "binary_sha256": "B", "glue": {"ok": True}}
        r.update(kw)
        return r

    def test_rows_are_the_decisions(self):
        self.write("verified.jsonl", self.ltcg_record())  # no header_sha256: Unproven (policy 2)
        decisions = []
        with mock.patch.object(rt_vs, "ltcg_glue", lambda r, hdr, nn, keep_of, naming=None: ([], [f"RT_SELF_{TAG}"])):
            rt_vs.import_ltcg(self.out, self.match, {EA}, "H", set(), [], binary_sha="B", decisions_out=decisions)
        stray = self.out / "src" / "matched" / "Global" / "00c09000_X.cpp"  # a file no decision made: no row
        stray.parent.mkdir(parents=True)
        stray.write_text(f"// X (0x00c09000): ... source sha256 {SHA}\n", encoding="utf-8")
        rt_vs.write_admission(self.out, decisions)
        (row,) = self.rows()
        self.assertEqual((row["addr"], row["kind"], row["decision"], row["codes"], row["admission_policy"]),
                         (f"0x{TAG}", "unproven/ltcg", "unproven", ["context-missing:header_sha256"], 2))
        self.assertEqual(row["evidence"], f"{self.round / 'verified.jsonl'}:1")
        self.assertEqual(row["artifact_sha256"], SHA)  # the code built: here the source as verified
        self.assertIn("to Unproven: no header_sha256 in the record", row["reasons"][0])

    def test_only_proven_keeps_the_other_rows(self):
        from retools.rewrite.evidence import Decision, reason
        rt_vs.write_admission(self.out, [Decision(EA, "matched", "release", (reason("match", "match"),), "x:1", 2),
                                         Decision(0x00405000, "proven", "release", (), "y:1", 2)])
        rt_vs.write_admission(self.out, [Decision(0x00405000, "proven", "refuse",
                                                  (reason("source-changed", "the source changed since proven"),),
                                                  "y:2", 2)], only=rt_vs.PROVEN_KINDS)
        got = {(r["addr"], r["kind"], r["decision"]) for r in self.rows()}
        self.assertEqual(got, {(f"0x{TAG}", "matched", "release"), ("0x00405000", "proven", "refuse")})


class EditedCopy(Solution):
    """a copy in src/matched, src/equiv, src/unproven, src/unproven/matched or src/unproven/equiv edited in the
    solution (agreed: as the emptied folders'): moved to src/user_kept, not built - an edited text proves nothing,
    and a release under the sha256 its first line names would be another text's; the tool's copy is made again
    where its record holds, and the kept file is a user_kept refusal"""

    def test_kept_out_of_the_build(self):
        r = {"addr": f"0x{TAG}", "name": "F", "verdict": "match", "mode": "object", "source_sha256": SHA,
             "header_sha256": "H", "binary_sha256": "B"}
        self.write("verified.jsonl", r)
        rt_vs.import_matched(self.out, self.match, {EA}, dict(CTX), None)
        (f,) = list((self.out / "src" / "matched").rglob("*.cpp"))
        f.write_text(f.read_text(encoding="utf-8") + "// my fix\n", encoding="utf-8")
        decisions = []
        rt_vs.import_matched(self.out, self.match, {EA}, dict(CTX), None, decisions_out=decisions)
        (d,) = decisions
        self.assertEqual((d.decision, d.reasons[0].code, d.artifact), ("release", "match", SHA))
        self.assertFalse(f.read_text(encoding="utf-8").endswith("// my fix\n"))  # the tool's copy again
        kept = self.out / "src" / "user_kept" / f.relative_to(self.out / "src")
        self.assertTrue(kept.read_text(encoding="utf-8").endswith("// my fix\n"))
        self.assertEqual([(k.addr, k.kind, k.decision) for k in rt_vs.kept_decisions(self.out)],
                         [(EA, "user_kept", "refuse")])

    def test_each_kept_folder(self):
        for kind, rec in ((rt_vs.EQUIV, "verified_equiv.jsonl"), (rt_vs.UNPROVEN, "verified_equiv.jsonl"),
                          (rt_vs.MATCHED_UNPROVEN, "verified.jsonl"), (rt_vs.EQUIV_UNPROVEN, "verified_equiv.jsonl")):
            f = self.out / "src" / kind["dir"] / "Global" / f"{TAG}_F.cpp"
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text("// by hand\nRT_REPLACE(0x00401000, Mine);\n", encoding="utf-8")
            rt_vs.import_matched(self.out, self.match, {EA}, None, None, kind=kind)
            self.assertFalse(f.exists(), kind["dir"])
            self.assertTrue((self.out / "src" / "user_kept" / f.relative_to(self.out / "src")).exists(), kind["dir"])


class OrderReviewed(unittest.TestCase):
    def test_rows_with_a_reason_only(self):
        # match/ltcg_order_reviewed.tsv: a hand check of an LTCG round source's parameter order, bound to its text
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / rt_proven.ORDER_REVIEWED).write_text(
                "addr\tname\tsource_sha256\twhy\n0x00401000\tF\taa\tECX a, stack b\n0x00402000\tG\tbb\t\n",
                encoding="utf-8")
            self.assertEqual(rt_proven.ltcg_order_reviewed(d), {0x00401000: "aa"})
        # ... bound to the parameter list: a body edited keeps the review, another order or name does not
        one = rt_proven.parameters_sha("int F(int a,  int b)\n{\n\treturn a;\n}\n", "F")
        self.assertEqual(one, rt_proven.parameters_sha("int F(int a, int b)\n{\n\treturn b;\n}\n", "F"))
        self.assertNotEqual(one, rt_proven.parameters_sha("int F(int b, int a)\n{\n\treturn a;\n}\n", "F"))
        self.assertIsNone(rt_proven.parameters_sha("int G(int a)\n{\n\treturn a;\n}\n", "F"))
        # a source's own entry: of a member too (else rt_r_ is defined twice, and no C++ anywhere)
        self.assertEqual(rt_proven.own_replace("RT_REPLACE(0x00401000, RT_MEMBER(A::F));\n", 0x00401000), "A::F")
        self.assertEqual(rt_proven.own_replace("RT_REPLACE(0x00401000, F_hook);\n", 0x00401000), "F_hook")


class Shadowed(unittest.TestCase):
    def test_an_edited_wave_source_said(self):
        """an equivalence wave's source edited after its equivalent run: a round's twin stands for the function -
        rt_proven.shadowed names it; the same source unedited is no warning"""
        with tempfile.TemporaryDirectory() as d:
            m = Path(d)
            for sub, text in (("round5", "round"), ("equiv_w1", SRC)):
                (m / sub / "src").mkdir(parents=True)
                (m / sub / "src" / f"{TAG}.cpp").write_text(text, encoding="utf-8")
            (m / "equiv_w1" / "verified_equiv.jsonl").write_text(json.dumps(
                {"addr": f"0x{TAG}", "verdict": "equivalent", "source_sha256": SHA}) + "\n", encoding="utf-8")
            self.assertEqual(rt_proven.candidates(m)[EA][1], m / "equiv_w1" / "src" / f"{TAG}.cpp")
            self.assertEqual(rt_proven.shadowed(m), {})
            (m / "equiv_w1" / "src" / f"{TAG}.cpp").write_text(SRC + "//\n", encoding="utf-8")
            self.assertEqual(rt_proven.shadowed(m), {EA: (m / "equiv_w1" / "src" / f"{TAG}.cpp",
                                                          m / "round5" / "src" / f"{TAG}.cpp")})
            out = io.StringIO()
            self.assertEqual(rt_proven.warn_shadowed(m, out=out), 1)
            self.assertIn("round5", out.getvalue())


class ProvenStays(unittest.TestCase):
    def test_a_proven_text_is_not_swapped_by_a_wave_refused_or_run(self):
        """a rerun of the equivalences that refuses waves by their static audit (no approval yet): their proven sources
        lost the run that chose them and round sources were checked instead - not proven. A proven text stays the
        function's source while it is as proven; edited, the rule before takes over"""
        with tempfile.TemporaryDirectory() as d:
            m = Path(d)
            wave = m / "equiv_w3" / "src" / f"{TAG}.cpp"
            for sub, text in (("round5", "round"), ("equiv_w3", SRC)):
                (m / sub / "src").mkdir(parents=True)
                (m / sub / "src" / f"{TAG}.cpp").write_text(text, encoding="utf-8")
            (m / "equiv_w3" / "verified_equiv.jsonl").write_text(json.dumps(
                {"addr": f"0x{TAG}", "verdict": "refused", "why": "static audit review", "source_sha256": SHA}) + "\n",
                encoding="utf-8")
            self.assertEqual(rt_proven.candidates(m)[EA][1], m / "round5" / "src" / f"{TAG}.cpp")  # (no record)
            (m / rt_proven.RECORDS).write_text(json.dumps(
                {"addr": f"0x{TAG}", "verdict": "proven", "source": str(wave), "source_sha256": SHA}) + "\n",
                encoding="utf-8")
            self.assertEqual(rt_proven.candidates(m)[EA][1], wave)
            wave.write_text(SRC + "//\n", encoding="utf-8")  # edited: not the text proven
            self.assertEqual(rt_proven.candidates(m)[EA][1], m / "round5" / "src" / f"{TAG}.cpp")
            wave.write_text(SRC, encoding="utf-8")
            (m / rt_proven.RECORDS).write_text(json.dumps(
                {"addr": f"0x{TAG}", "verdict": "not proven", "source": str(wave), "source_sha256": SHA}) + "\n",
                encoding="utf-8")
            self.assertEqual(rt_proven.candidates(m)[EA][1], m / "round5" / "src" / f"{TAG}.cpp")  # not proven

    def test_a_newer_source_kept_out_is_said_and_listed_replaces_it(self):
        """a fix of a proven function in a new round (after a behaviour audit): the proven text stays and the
        newer source is not checked - WARNING with both files (warn_shadowed: proven_static, rt vsproj); listed in
        match/source_fresh.txt the rule takes the newer one, its own check decides"""
        import os
        with tempfile.TemporaryDirectory() as d:
            m = Path(d)
            old, new = m / "round4" / "src" / f"{TAG}.cpp", m / "round_fix" / "src" / f"{TAG}.cpp"
            for f, text in ((old, SRC), (new, SRC + "// fixed\n")):
                f.parent.mkdir(parents=True)
                f.write_text(text, encoding="utf-8")
            os.utime(old, (1_600_000_000, 1_600_000_000))  # the fix is the newer file
            (m / rt_proven.RECORDS).write_text(json.dumps(
                {"addr": f"0x{TAG}", "verdict": "proven", "source": str(old), "source_sha256": SHA}) + "\n",
                encoding="utf-8")
            self.assertEqual(rt_proven.candidates(m)[EA][1], old)
            self.assertEqual(rt_proven.kept_proven(m), {EA: (old, new)})
            out = io.StringIO()
            self.assertEqual(rt_proven.warn_shadowed(m, out=out), 1)
            self.assertIn(f"WARNING 0x{TAG}: round4", out.getvalue())
            self.assertIn("round_fix", out.getvalue())
            self.assertIn(rt_proven.FRESH, out.getvalue())
            (m / rt_proven.FRESH).write_text(f"0x{TAG}  # the fix of round_fix replaces the proven text\n",
                                             encoding="utf-8")
            self.assertEqual(rt_proven.candidates(m)[EA][1], new)
            self.assertEqual(rt_proven.kept_proven(m), {})


class PureDecisions(unittest.TestCase):
    """retools.rewrite.admission.evaluate_admission with proven_static's rules: a Decision from a candidate, a record
    and the solution's context - no file read or written"""

    def decide(self, **kw):
        from retools.rewrite import admission as adm
        from retools.rewrite.evidence import Evidence
        body = rt_proven.shipped_body(SRC, EA, f"F_{TAG}", None)
        r = {"addr": f"0x{TAG}", "name": "F", "round": "round1", "source": "x.cpp", "source_sha256": SHA,
             "binary_sha256": "B", "compiler_version": "19.0", "journal_sha256": "J", "header_sha256": "HD",
             "body_sha256": rt_proven.sha(body), "verdict": "proven", "tool_sha256": "T"}
        r.update(kw)
        rules = rt_proven.proven_rules("T", "B", "19.0", "J", {}, {}, {}, {})
        ctx = adm.Context("proven", frozenset({EA}), frozenset(), frozenset(), None,
                          {"binary_sha256": "B", "header_sha256": "HD", "compiler_version": "19.0",
                           "tool_sha256": "T", "journal_sha256": "J"},
                          ("binary_sha256", "header_sha256", "compiler_version", "tool_sha256", "journal_sha256"),
                          rules)
        with mock.patch("builtins.open", side_effect=AssertionError("a file opened")):
            return adm.evaluate_admission(adm.Candidate(EA, "F", SRC, {"hook": None}),
                                          Evidence("proven_static", EA, r["verdict"], r, "p.jsonl", 7), ctx), body

    def test_release(self):
        d, body = self.decide()
        self.assertEqual((d.decision, d.kind, d.evidence, d.artifact), ("release", "proven", "p.jsonl:7",
                                                                        rt_proven.sha(body)))

    def test_unproven(self):
        d, _ = self.decide(verdict="not proven", why="x")
        self.assertEqual((d.decision, d.kind, d.reasons[0].code), ("unproven", "unproven/static", "not-proven"))

    def test_refusals_with_codes(self):
        self.assertEqual(self.decide(binary_sha256="X")[0].reasons[0].code, "context-other:binary_sha256")
        self.assertEqual(self.decide(journal_sha256=None)[0].reasons[0].code, "context-missing:journal_sha256")
        self.assertEqual(self.decide(source_sha256="0" * 64)[0].reasons[0].code, "source-changed")
        self.assertEqual(self.decide(verdict="error")[0].decision, "skip")


class ProducerHelpers(Solution):
    """what the project's producers take from RETools: a record appended per function with the run's id
    (legacy_records.append: verify_equiv), the context of a proof (rt_proven.proof_context: static_proofs)"""

    def test_append_keeps_what_a_stopped_run_wrote(self):
        from retools.rewrite import legacy_records
        p = self.round / "verified_equiv.jsonl"
        r1, r2 = legacy_records.run_id(), legacy_records.run_id()
        self.assertNotEqual(r1, r2)
        legacy_records.append(p, {"addr": f"0x{TAG}", "verdict": "differs"}, r1)  # then the run stops
        legacy_records.append(p, {"addr": f"0x{TAG}", "verdict": "equivalent"}, r2)
        got = legacy_records.latest(self.match, "verified_equiv.jsonl", keep=lambda r: True)
        self.assertEqual((got[EA][2]["verdict"], got[EA][2]["run"]), ("equivalent", r2))
        self.assertEqual([r["run"] for _, r in legacy_records.lines(p)], [r1, r2])

    def test_a_proof_record_with_this_context_is_promoted(self):
        includes = [str(self.out / "gen" / "rttypes.h"), str(self.out / "include" / "rt_replace.h")]
        (self.tmp / "proj").mkdir(exist_ok=True)
        exe = self.tmp / "x.exe"
        exe.write_bytes(b"MZ")
        ctx = rt_proven.proof_context(self.out, includes, exe, "19.0", self.tmp / "proj")
        self.assertEqual(ctx["deps"], ["gen/rttypes.h", "include/rt_replace.h"])
        self.write("static_proofs.jsonl", {"addr": f"0x{TAG}", "source_sha256": SHA, "verdict": "proven",
                                           "tool_sha256": rt_proven.tool_sha256()} | ctx, where=self.match)
        self.assertEqual(rt_vs.static_proofs(self.match, self.out, ctx["binary_sha256"], "19.0",
                                             ctx["journal_sha256"]), {EA: SHA})


class FastAndFull(Solution):
    """rt vsproj --only proven and the full rt vsproj give the proven step the same inputs: proven_step_inputs of
    gen/ (the full run calls it after writing gen/)"""

    def test_the_fast_path_takes_the_shared_inputs(self):
        gen = self.out / "gen"
        (gen / "functions.tsv").write_text(f"entry\tname\tpatch_bytes\tnot_replaceable\n0x{TAG}\tF\t6\t\n"
                                           "0x00402000\tG\t0\tshort\n", encoding="utf-8")
        exe = self.tmp / "x.exe"
        exe.write_bytes(b"MZ")
        proj = self.tmp / "proj"
        (gen / "rtbuild.json").write_text(json.dumps({"gen_inputs_sha256": rt_proven.gen_inputs_sha256(proj, exe)}),
                                          encoding="utf-8")
        (self.out / "x.vcxproj").write_text("<Project/>", encoding="utf-8")
        seen = []
        stub = types.SimpleNamespace(project_dir=lambda n: proj, RtError=RuntimeError, vcvars_bat=lambda: "none")
        with mock.patch.object(rt_proven, "vsproj_proven", lambda out, rt, cfg, rep, sha, framed, path_of, **k:
                               seen.append((rep, framed, k["frameless"]))), \
                contextlib.redirect_stdout(io.StringIO()):
            rt_vs.vsproj_only_proven({"name": "p", "binary": str(exe)}, types.SimpleNamespace(out=str(self.out)), stub)
        self.assertEqual(seen, [rt_vs.proven_step_inputs(gen, Naming.of_solution(gen.parent))])
        self.assertEqual(seen[0][0], {EA})

    def test_a_run_again_touches_no_file(self):
        """the solution updated in place (retools.rewrite.inplace): a run that makes what is there writes nothing -
        the same bytes and times of every file, src/proven emptied and written again in the stage alone; a source of
        another text changes its file only"""
        gen = self.out / "gen"
        (gen / "functions.tsv").write_text(f"entry\tname\tpatch_bytes\tnot_replaceable\n0x{TAG}\tF\t6\t\n",
                                           encoding="utf-8")
        exe = self.tmp / "x.exe"
        exe.write_bytes(b"MZ")
        proj = self.tmp / "proj"
        (gen / "rtbuild.json").write_text(json.dumps({"gen_inputs_sha256": rt_proven.gen_inputs_sha256(proj, exe)}),
                                          encoding="utf-8")
        (self.out / "x.vcxproj").write_text("<Project/>", encoding="utf-8")
        body = {"F": "// F\n", "G": "// G\n"}

        def proven(out, rt, cfg, rep, sha, framed, path_of, **k):
            rt_proven.clear(out)
            for n, text in body.items():
                p = Path(out) / "src" / "proven" / f"{n}.cpp"
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text, encoding="utf-8", newline="\n")
        stub = types.SimpleNamespace(project_dir=lambda n: proj, RtError=RuntimeError, vcvars_bat=lambda: "none")

        def run():
            with mock.patch.object(rt_proven, "vsproj_proven", proven), contextlib.redirect_stdout(io.StringIO()):
                rt_vs.vsproj_only_proven({"name": "p", "binary": str(exe)}, types.SimpleNamespace(out=str(self.out)),
                                         stub)
            return {p.relative_to(self.out).as_posix(): (p.read_bytes(), p.stat().st_mtime_ns)
                    for p in self.out.rglob("*") if p.is_file()}
        first = run()
        self.assertIn("src/proven/F.cpp", first)
        self.assertEqual(run(), first)
        body["G"] = "// G, another text\n"
        del body["F"]
        third = run()
        self.assertNotIn("src/proven/F.cpp", third)
        self.assertNotEqual(third["src/proven/G.cpp"], first["src/proven/G.cpp"])
        changed = {k for k in third if third[k] != first.get(k)}
        self.assertEqual(changed, {"src/proven/G.cpp", "gen/owned.json", "x.vcxproj.filters"})  # F.cpp out of it
        self.assertFalse(list(self.out.parent.glob(self.out.name + ".rt-stage-*")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
