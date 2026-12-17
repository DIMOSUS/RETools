"""retools.wave without a database and without capstone: the settings with and without rt.json's "wave", the reading of
REPLACE lines and headers (the index by address, the classes printed), conflicts, the split into batches, prototypes
corrected, listings shortened, the guides filled in, COM and method-table prototypes, the registry, an admission of
a small wave into a solution made here, and the cost of transcripts.

    .venv\\Scripts\\python.exe tests\\wave_test.py
"""
import contextlib
import hashlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import pe_fixture  # noqa: E402
import rt  # noqa: E402
from retools.core.naming import Naming  # noqa: E402
from retools.wave import (admit, calltypes, checker, checks, cli, config, cost, database, directx, link,  # noqa: E402
                          packets, registry, select, sources)
from retools.wave.config import WaveConfig, WaveError  # noqa: E402

NM = Naming.of_dict({"prefix": "GAME", "namespace": "game"})
HEADER = """#pragma once
namespace game
{
struct Vtable;

// A list that owns its nodes.
struct NodeList
{
	const Vtable *vtable;
	void *head; // +0x04

	static const Vtable *gameVtable() { return &vtable_00402000; }
	int count() const
	{
		return 1;
	}
	void clear() { clear_00401040(); }
	void destroy(); // 0x00401000

private:
	static const Vtable vtable_00402000;
	void clear_00401040();
};
// see 0x00401080 for the caller
template <class T>
struct Forward;
extern float frameTime_00403000;
}
"""
SOURCE = """// NodeList::destroy (0x00401000)
#include "game_replace.h"
#include "game/core/list.hpp"
namespace game
{
void NodeList::destroy() { clear(); }
}
GAME_REPLACE(0x00401000, GAME_MEMBER(game::NodeList::destroy));
"""
VCXPROJ = """<Project>
  <ItemGroup>
    <ClCompile Include="src\\old.cpp" />
    <ClCompile Include="src\\proven\\*.cpp" />
  </ItemGroup>
</Project>
"""


def quiet(f, *a, **kw):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        r = f(*a, **kw)
    return r, out.getvalue()


class Solution(unittest.TestCase):
    """a solution folder with a program of two sections, no database"""
    WAVE = None

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.sol = self.tmp / "sol"
        NM.write(self.sol)
        self.exe = self.tmp / "game.exe"
        self.exe.write_bytes(pe_fixture.pe32({".text": (b"\xC3" * 0x100, 0x60000020), ".rdata": (b"\0" * 16, 0x40000040),
                                              ".data": (b"\0" * 16, 0xC0000040)}))
        self.write("gen/functions.tsv", "entry\tname\tpatch_bytes\tnot_replaceable\n0x00401000\tFUN_00401000\t6\t\n"
                                        "0x00401040\tFUN_00401040\t6\t\n0x00401080\tf\t6\t\n")
        self.cfg = self.config(self.WAVE)

    def config(self, wave=None, **kw):
        c = {"name": "demo", "program": "game.exe", "binary": str(self.exe)} | ({"wave": wave} if wave is not None else {})
        return WaveConfig(c | kw, self.sol, rt)

    def write(self, rel, text):
        p = self.sol / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="\n")
        return p


class Settings(Solution):
    def test_without_a_section(self):
        c = self.cfg
        self.assertEqual((c.call_trace, c.throw, c.score_global, c.title), (None, None, None, "game.exe"))
        self.assertEqual((c.argv("smoke"), c.argv("release_check"), c.argv("build"), c.guide_section()),
                         (None, None, None, ""))
        self.assertEqual((c.full("A::f"), c.full("game::A::f"), c.bare("::game::A::f")), ("game::A::f",) * 2 + ("A::f",))
        self.assertEqual(c.original_sha256, hashlib.sha256(self.exe.read_bytes()).hexdigest())

    def test_with_a_section(self):
        self.write("docs/waves.md", "# Page\n\nintro\n\n## Agents\n\n- use `helpers.hpp`\n\n## Other\n\nno\n")
        c = self.config({"title": "Game 1.2", "throw": "0x00401040", "guide": "docs/waves.md#Agents",
                         "smoke": {"args": ["{python}", "run.py", "{original}", "{wave}", "{else}"], "timeout": 7}})
        self.assertEqual(c.throw, 0x401040)
        self.assertEqual(c.argv("smoke", "w1"), ([sys.executable, "run.py", str(self.exe), "w1", "{else}"], 7))
        self.assertEqual(c.guide_section(), "\n## This project\n\n- use `helpers.hpp`\n")

    def test_refusals(self):
        for bad in ({"thrown": "0x1"}, {"throw": 5}, {"throw": "00401000"}, {"com": {"dx": 1}}, {"strings": ["cp1251"]}):
            with self.assertRaises(WaveError, msg=bad):
                self.config(bad)
        with self.assertRaises(WaveError):
            self.config({"smoke": "run.py"}).argv("smoke")
        with self.assertRaises(WaveError):
            self.config({"guide": "docs/none.md"}).guide_section()
        with self.assertRaises(WaveError):
            self.cfg.wave("../x")
        with self.assertRaises(WaveError):
            self.cfg.have_wave("w9")

    def test_the_solution_folder(self):
        c = {"name": "demo"}
        self.assertEqual(WaveConfig.of(c, cwd=self.sol).sol, self.sol.resolve())
        with self.assertRaises(WaveError):
            WaveConfig.of(c, cwd=self.tmp)
        own = c | {"wave": {"solution": str(self.sol)}}
        self.assertEqual(WaveConfig.of(own, cwd=self.tmp).sol, self.sol.resolve())
        with self.assertRaises(WaveError):
            WaveConfig.of(own, sol=self.tmp)

    def test_another_projects_solution(self):
        with self.assertRaisesRegex(WaveError, "not of this project"):
            self.config(program="other.exe")

    def test_guides_have_every_value(self):
        values = {"WAVE": "w1", "K": 1, "COUNT": 2, "FIRST": "a", "LAST": "b", "OTHERS": 0, "RANGES": "none", "PACKETS": "p"}
        for name in ("WRITER.md", "REVIEWER.md", "CONSOLIDATE.md", "PROMPT_WRITE.md", "PROMPT_REVIEW.md"):
            text = self.cfg.template(name, **values)
            self.assertNotRegex(text, r"@[A-Za-z_]+@", name)
        self.assertIn("GAME_REPLACE(0x00401260, GAME_MEMBER(game::ListOwner::release));",
                      self.cfg.template("WRITER.md", WAVE="w1"))

    def test_features_that_are_off_say_so(self):
        self.assertIn("no registry yet", quiet(registry.run, self.cfg, "summary")[1])
        self.assertIn("com_interfaces", quiet(directx.outs, self.cfg)[1])
        with self.assertRaises(WaveError):
            directx.interfaces(self.cfg)
        with self.assertRaises(WaveError):
            select.show_classes(self.cfg, scored=True)
        from retools.wave import flow
        self.assertIn("no smoke test", quiet(flow.smoke, self.cfg, "w1")[1])
        self.assertIn("no release check", quiet(flow.release_check, self.cfg, "w1")[1])

    def test_release_check(self):
        from retools.wave import flow
        prog = self.write("say.py", "import sys\nsys.stdout.write(open(sys.argv[1]).read())\nsys.exit(int(sys.argv[2]))\n")
        (self.sol / "build").mkdir(exist_ok=True)

        def check(text, rc, report="json"):
            said = self.write("said.txt", text)
            c = self.config({"release_check": {"args": ["{python}", str(prog), str(said), str(rc)]}
                             | ({"report": report} if report else {})})
            return quiet(flow.release_check, c, "w1")[1]

        doc = lambda v, *checks: json.dumps({"verdict": v, "checks": [{"check": "c", "verdict": x, "stdout": '"verdict":'
                                                                       ' "passed"'} for x in checks]}, indent=2)
        self.assertIn("exit 0, 3 passed, 0 other", check(f"starting\n{doc('passed', 'passed', 'passed')}\ndone\n", 0))
        self.assertIn("2 passed", check('{"verdict": "passed"}\nnote\n{"verdict":"passed"}\n', 0))
        self.assertIn("exit 0", check('{"verdict": "failed"}\n', 0, "exit"))  # the exit code alone
        self.assertIn("exit 0 (", check("all good\n", 0, None))  # no report printed: the exit code
        for text in (doc("failed"), '{"verdict": "passed"}\n{"verdict": "pa'):  # a report printed: it decides
            with self.subTest(auto=text), self.assertRaises(WaveError):
                check(text, 0, None)
        for text, rc in ((doc("failed"), 0), (doc("passed", "timed_out"), 0), (doc("passed"), 1), ("", 0),
                         ("no report\n", 0), (doc("passed", "passed")[:-20], 0), ('{"verdict": "passed",}\n', 0),
                         ('{"checks": []}\n', 0), ('{"verdict": "passed"}\n{"verdict": "pa', 0)):
            with self.subTest(text=text, rc=rc), self.assertRaises(WaveError):
                check(text, rc)
        for report in (None, "exit"):
            with self.assertRaises(WaveError):
                check("", 1, report)
        with self.assertRaisesRegex(WaveError, "report 'xml'"):
            check("", 0, "xml")

    def test_command_line(self):
        a = cli.parser().parse_args(["--solution", "x", "try", "w1", "3", "0x401000"])
        self.assertEqual((a.solution, a.cmd, a.wave, a.k, a.only), ("x", "try", "w1", 3, ["0x401000"]))
        a = cli.parser().parse_args(["packets", "w1", "--review", "2", "--only", "0x1,0x2"])
        self.assertEqual((a.review, checks.keys(a.only)), (2, {"0x00000001", "0x00000002"}))

    def test_through_rt(self):
        (self.tmp / "projects" / "demo").mkdir(parents=True)
        (self.tmp / "projects" / "demo" / "rt.json").write_text(json.dumps({"binary": str(self.exe), "program": "game.exe"}))
        with unittest.mock.patch.object(rt, "PROJECTS", self.tmp / "projects"):
            rc, said = quiet(rt.main, ["-p", "demo", "wave", "--solution", str(self.sol), "registry", "summary"])
            self.assertEqual((rc, said[:15]), (0, "no registry yet"))
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = rt.main(["-p", "demo", "wave", "--solution", str(self.sol), "check", "w9"])
            self.assertEqual((rc, "rt: wave check: no wave w9" in err.getvalue()), (1, True))


class Sources(Solution):
    def test_replacements(self):
        text = ("GAME_REPLACE(0x00401000, GAME_MEMBER(game::List<game::Item<0x88>>::at));\n"
                "  GAME_REPLACE( 0x401040 , ::game::run );\n// GAME_REPLACE(0x00401080, no);\n"
                "GAME_REPLACE(0x004010c0, &f);\nOTHER_REPLACE(0x00401100, g);\n")
        self.assertEqual(sources.replacements(text, NM), [(0x401000, "game::List<game::Item<0x88>>::at"),
                                                          (0x401040, "game::run"), (0x4010C0, "")])

    def test_replaced(self):
        self.write("src/core/list/destroy.cpp", SOURCE)
        self.write("src/matched/Core/00401040.cpp", "int f() { return 1; }")
        self.write("src/user_kept/x.cpp", "GAME_REPLACE(0x00401080, f);")
        self.assertEqual(sorted(sources.replaced(NM, self.cfg.src)), [0x401000, 0x401040])
        self.assertEqual(sources.entries_by_name(NM, self.cfg.src), {"game::NodeList::destroy": 0x401000})
        self.write("build/waves/w1/src/a.cpp", "GAME_REPLACE(0x00401080, game::f);")
        self.assertEqual(select.taken(self.cfg, "w1"), {0x401000, 0x401040})
        self.assertIn(0x401080, select.taken(self.cfg, "w2"))

    def test_header_index(self):
        self.write("include/game/core/list.hpp", HEADER)
        self.write("include/game_replace.h", "// GAME_REPLACE(0x00401080, impl)\n#define X 0x00401080\n")
        h = packets.headers(self.cfg)
        self.assertEqual(h.at[0x401000], ("NodeList", "void destroy();", "game/core/list.hpp"))
        self.assertEqual(h.at[0x401040][1], "void clear() { clear_00401040(); }")
        self.assertEqual(h.at[0x403000], (None, "extern float frameTime_00403000;", "game/core/list.hpp"))
        self.assertNotIn(0x401080, h.at)  # a comment of its own, and the header of the macros
        self.assertEqual(list(h.classes), ["NodeList"])

    def test_class_text(self):
        self.write("include/game/core/list.hpp", HEADER)
        t = packets.headers(self.cfg).text("NodeList")
        self.assertTrue(t.startswith("// game: game/core/list.hpp\n// A list that owns its nodes.\nstruct NodeList\n{"))
        self.assertIn("\tint count() const;\n\tvoid clear()", t)  # the body of several lines left out
        self.assertNotIn("return 1", t)
        self.assertTrue(t.endswith("\n};"))

    def test_the_waves_copy_comes_first(self):
        self.write("include/game/core/list.hpp", HEADER)
        self.write("build/waves/w1/include/game/core/list.hpp", HEADER.replace("void *head;", "Node *head;"))
        self.assertIn("Node *head;", packets.headers(self.cfg, "w1").text("NodeList"))
        self.assertIn("void *head;", packets.headers(self.cfg).text("NodeList"))
        self.assertEqual(sources.duplicate_types(self.cfg, self.cfg.wave("w1")), {})

    def test_conflicts(self):
        self.write("include/game/core/list.hpp", HEADER)
        self.write("src/ui/run.cpp", "GAME_REPLACE(0x00401080, game::run);")
        w = self.cfg.wave("w1")
        self.assertEqual(sources.conflicts(self.cfg, w), [])
        self.write("build/waves/w1/include/game/ui/menu.hpp",
                   "struct NodeList\n{\n\tvoid reset_00401040();\n\tvoid start_00401080();\n};\n")
        self.assertEqual(sources.duplicate_types(self.cfg, w), {"NodeList": ["game/core/list.hpp", "game/ui/menu.hpp"]})
        got = sources.conflicts(self.cfg, w)
        self.assertEqual([x.split(":")[0] for x in got], ["0x00401040", "0x00401080"])
        self.assertIn("bound under 2 names", got[0])
        self.assertIn("src/ui/run.cpp reconstructs it as game::run", got[1])

    def test_headers_of(self):
        self.write("include/a.hpp", '#include "b.hpp"\n#include <windows.h>\n')
        self.write("include/b.hpp", '#include "a.hpp"\n#include "game.h"\n')
        got = sources.headers_of('#include "a.hpp"', [self.cfg.include])
        self.assertEqual(sorted(got), ["a.hpp", "b.hpp"])

    def test_linker_names(self):
        self.assertEqual(checker.qualified("?destroy@NodeList@game@@QAEXXZ"), "game::NodeList::destroy")
        self.assertEqual([checker.qualified(x) for x in ("_run@8", "@f@4", "??0A@@QAE@XZ", "?at@?$L@H@@QAEXXZ")],
                         ["run", "f", None, None])
        a = checker.SolutionAliases({"_memset": 1}, {"game::NodeList::destroy": 0x401000})
        self.assertEqual((a.get("_memset"), a.get("?destroy@NodeList@game@@QAEXXZ"), a.get("_none", 7), a.used),
                         (1, 0x401000, 7, {0x401000}))
        self.assertEqual(sources.canonical("game::List<struct game::Item, int>::at"), "game::List<game::Item,int>::at")


class Checks(Solution):
    """the runs over many, the checker's processes replaced by records"""

    def setUp(self):
        super().setUp()
        self.a = self.write("build/waves/w1/src/a.cpp", SOURCE)
        self.write("build/waves/w1/batch_01.jsonl", '{"addr": "0x00401000", "size": 9}\n{"addr": "0x00401040", "size": 9}\n')

    def test_the_hash_is_of_the_text_checked(self):
        c = object.__new__(checker.Checker)
        before = config.sha256(self.a)
        c._check = lambda *a: self.a.write_text("edited") and {"verdict": "proven"}
        self.assertEqual(c.check(0x401000, self.a)["source_sha256"], before)

    def test_a_check_that_breaks_is_one_error(self):
        c = object.__new__(checker.Checker)
        c._check = unittest.mock.Mock(side_effect=RecursionError("deep"))
        r = c.check(0x401000, self.a)
        self.assertEqual((r["verdict"], r["why"]), ("error", "the check broke: RecursionError: deep"))

    def test_try_writes_the_report(self):
        self.write("build/waves/w1/notes_1.jsonl", '{"addr": "0x00401000", "note": "a bug"}\n')
        rec = {"addr": "0x00401000", "verdict": "not proven", "why": "x", "diff": ["p", "q"]}
        with unittest.mock.patch.object(checks, "prove_many", return_value=[rec]):
            _, said = quiet(checks.try_batch, self.cfg, "w1", 1)
        r = config.rows(self.sol / "build/waves/w1/report_1.jsonl")
        self.assertEqual([(x["claim"], x["note"]) for x in r], [("not proven", "a bug"), ("gave_up", "not written")])
        self.assertEqual(r[0]["name"], "game::NodeList::destroy")
        self.assertIn("    A: p\n    B: q\nnot written yet: 0x00401040", said)

    def test_verify_lists_false_claims(self):
        self.write("build/waves/w1/report_1.jsonl", '{"addr": "0x00401000", "claim": "proven"}\n')
        rec = {"addr": "0x00401000", "verdict": "not proven", "source_sha256": "s"}
        with unittest.mock.patch.object(checks, "prove_many", return_value=[rec]):
            false, said = quiet(checks.verify, self.cfg, "w1")
        self.assertEqual((len(false), "FALSE CLAIM 0x00401000" in said), (1, True))
        self.assertEqual(config.rows(self.sol / "build/waves/w1/verdicts.jsonl")[0]["claim"], "proven")


class Renew(Solution):
    """a proof is checked again only when its code or the facts it read moved: the compiler and the database replaced"""

    def setUp(self):
        super().setUp()
        self.write("include/game/core/list.hpp", HEADER)
        self.src = self.write("src/core/destroy.cpp", SOURCE)
        self.binding = registry.proof_binding(self.cfg, "src/core/destroy.cpp", config.sha256(self.src),
                                              checks.header_hashes(self.cfg, SOURCE), "19", "t")
        for d in ("evidence", "build"):
            (self.sol / d).mkdir(exist_ok=True)
        config.write_rows(registry.records_path(self.cfg), [
            {"entry": "0x00401000", "status": "graph_proven", "context": "x", "proof_binding": self.binding}])
        self.code, self.facts = {0x500000: b"\x90\xc3"}, "F"
        c = self.checker = object.__new__(checker.Checker)
        c.cfg, c.rt, c.prog = self.cfg, None, unittest.mock.Mock()
        c.source = unittest.mock.Mock()
        c.static = unittest.mock.Mock()
        c.static.unsound.return_value = None
        c.static.facts_sha256.side_effect = lambda *a: self.facts
        c.E = unittest.mock.Mock(EquivError=ValueError)
        c.build = lambda ea, source, text: (self.built(), None)
        self.checked = []

    def built(self):
        return unittest.mock.Mock(code=self.code, placed=(0x500000, 0x500002))

    def proofs(self, verdict="proven"):
        def many(cfg, pairs, *a, **kw):
            self.checked += [ea for ea, _ in pairs]
            return [{"addr": f"0x{ea:08x}", "verdict": verdict, "source_sha256": config.sha256(src), "tool_sha256": "new",
                     "inputs": {"code_sha256": checker.code_sha256(self.built()), "facts": [], "facts_sha256": self.facts}}
                    for ea, src in pairs]
        return many

    def run_(self, fn, verdict="proven", **kw):
        self.checked.clear()
        with unittest.mock.patch.object(checks, "Checker", lambda cfg: self.checker), \
                unittest.mock.patch.object(checks, "prove_many", self.proofs(verdict)):
            return quiet(fn, self.cfg, **kw)[0], list(self.checked)

    def test_only_what_moved(self):
        self.assertEqual(self.run_(checks.reprove), (True, [0x401000]))  # nothing kept of the proof yet
        self.assertEqual(self.run_(checks.reprove), (True, []))
        self.assertEqual(self.run_(checks.reprove, every=True), (True, [0x401000]))
        self.facts = "G"
        self.assertEqual(self.run_(checks.reprove), (True, [0x401000]))
        self.code = {0x500000: b"\x91\xc3"}
        self.assertEqual(self.run_(checks.reprove), (True, [0x401000]))
        self.assertEqual(self.run_(checks.reprove), (True, []))
        self.checker.static.unsound.return_value = "a rule"
        self.assertEqual(self.run_(checks.reprove), (True, [0x401000]))

    def test_a_proof_lost_stays_lost(self):
        self.run_(checks.reprove)
        self.code = {0x500004: b"\x90\xc3"}  # the same bytes elsewhere
        for _ in range(2):
            self.assertEqual(self.run_(checks.reprove, "not proven"), (False, [0x401000]))

    def test_a_header_of_the_same_code_is_bound_without_a_check(self):
        self.run_(checks.reprove)
        self.write("include/game/core/list.hpp", HEADER + "// more\n")
        self.assertEqual(self.run_(checks.rebind, apply=True), (True, []))
        b = config.rows(registry.records_path(self.cfg))[0]["proof_binding"]
        self.assertEqual(b, self.binding | {"headers": checks.header_hashes(self.cfg, SOURCE)})
        self.write("include/game/core/list.hpp", HEADER + "// other\n")
        self.code = {0x500000: b"\x91\xc3"}
        self.assertEqual(self.run_(checks.rebind, "not proven", apply=True), (False, [0x401000]))
        self.assertEqual(config.rows(registry.records_path(self.cfg))[0]["proof_binding"], b)
        self.assertEqual(self.run_(checks.rebind, apply=True), (True, [0x401000]))
        self.assertIn("tool_sha256 new", config.rows(registry.records_path(self.cfg))[0]["proof_binding"]["checker"])

    def test_rebind_checks_facts_and_rules_without_a_header_change(self):
        self.run_(checks.reprove)
        before = registry.records_path(self.cfg).read_bytes()
        self.assertEqual(self.run_(checks.rebind, apply=True), (True, []))
        self.facts = "G"  # a callee's prototype changed in the database, no header did
        self.assertEqual(self.run_(checks.rebind, "not proven", apply=True), (False, [0x401000]))
        self.assertEqual(registry.records_path(self.cfg).read_bytes(), before)
        self.facts = "F"
        self.checker.static.unsound.return_value = "a rule"  # revoked since the proof
        self.assertEqual(self.run_(checks.rebind, "not proven", apply=True), (False, [0x401000]))
        self.assertEqual(registry.records_path(self.cfg).read_bytes(), before)
        self.checker.static.unsound.return_value = None
        self.assertEqual(self.run_(checks.rebind, apply=True), (True, []))


WORKER = """import json, os, sys
for ln in sys.stdin:
    r = json.loads(ln)
    if r["addr"].endswith("bad"):
        sys.exit("a crash")
    print("noise")
    print(json.dumps({"addr": r["addr"], "verdict": "proven", "pid": os.getpid()}), flush=True)
"""


class Labels(Solution):
    def test_unlabelled(self):
        self.write("gen/asm/public.inc", "PUBLIC L00401000\nPUBLIC L00402000\nPUBLIC L00403000\n")
        self.write("w/src/a.cpp", "extern int all_00402000; // was all_00402008\nextern char text_00402001[];\nint unknown_0x00402004;")
        self.write("w/include/game/a.hpp", "void far_00900000();\n")
        self.assertEqual(link.unlabelled(self.cfg, self.sol / "w"), {("text_00402001", 0x402000, 1): "w/src/a.cpp"})


class Queue(Solution):
    """prove_many's processes: a small program answering in the checker's place"""

    def many(self, entries, program=WORKER, **kw):
        p, popen = self.write("worker.py", program), subprocess.Popen
        with unittest.mock.patch.object(checker.subprocess, "Popen",
                                        lambda cmd, **k: popen([sys.executable, str(p)], **k)):
            return quiet(checker.prove_many, self.cfg, [(ea, "none.cpp") for ea in entries], **kw)

    def test_every_entry_once(self):
        got, _ = self.many(range(0x1000, 0x1028), jobs=3)
        self.assertEqual([int(r["addr"], 16) for r in got], list(range(0x1000, 0x1028)))
        self.assertLessEqual(len({r["pid"] for r in got}), 3)

    def test_a_crash_loses_one_entry(self):
        entries = [0x1000, 0x2bad, 0x1001, 0x1002]
        with self.assertRaisesRegex(WaveError, "without a record for 0x00002bad: a crash"):
            self.many(entries, jobs=1)
        got, said = self.many(entries, jobs=1, partial=True)
        self.assertEqual((len(got), "0x00002bad" in said), (3, True))

    def test_a_checker_that_cannot_start(self):
        with self.assertRaisesRegex(WaveError, "no bridge"):
            self.many([1, 2, 3], "import sys\nsys.exit('no bridge')", jobs=2)


class Batches(unittest.TestCase):
    ROWS = [{"addr": f"0x{0x401000 + 0x10 * k:08x}", "size": 16, "blockers": b}
            for k, b in enumerate(([], ["icall"], [], ["stackaddr"], [], []))]

    def got(self, kind, start="0", spans=(), per_batch=2, count=99):
        starts = select.parse_starts(start)
        return [[int(r["addr"], 16) & 0xFF for r in g] for g in select.split(list(self.ROWS), kind, starts, spans,
                                                                            per_batch, count)]

    def test_one_start(self):
        self.assertEqual(self.got("cohort", count=3), [[0, 0x10], [0x20]])

    def test_a_batch_per_start(self):
        self.assertEqual(self.got("cohort", "0x401010,0x401020"), [[0x10, 0x20], [0x30, 0x40]])

    def test_spans_are_taken_whole(self):
        self.assertEqual(self.got("cohort", "0x401000..0x401020"), [[0, 0x10, 0x20]])
        self.assertEqual(self.got("cohort", "0x401010..0x401018+0x401040..0x401050,0x401020"),
                         [[0x10, 0x40, 0x50], [0x20, 0x30]])
        for bad in ("0x401020..0x401000", "0x401000+0x401010..0x401020", "x"):
            with self.assertRaises(WaveError):
                select.parse_starts(bad)

    def test_easiest_first(self):
        self.assertEqual(self.got("any", per_batch=6), [[0, 0x20, 0x40, 0x50, 0x30, 0x10]])

    def test_a_class_takes_its_members_first(self):
        self.assertEqual(self.got("class", spans=[(0x401000, 0x401050, {0x401020, 0x401050})], per_batch=3),
                         [[0, 0x20, 0x50]])

    def test_own_span(self):
        found = {1: {"slots": [0x401000, 0x401020, 0x409000], "stores": {0x401040: 1}},
                 2: {"slots": [0x409000, 0x402100], "stores": {0x408000: 1}}}
        self.assertEqual(select.own_span(found, 1), (0x401000, 0x401040, {0x401000, 0x401020, 0x401040}))
        self.assertEqual(select.own_span(found, 2), (0x408000, 0x408000, {0x408000}))

    def test_review_groups(self):
        self.assertEqual(packets.groups_by_size([5, 5, 5, 5, 20], lambda x: x, 2), [[5, 5, 5, 5], [20]])
        self.assertEqual(packets.groups_by_size([1], lambda x: x, 4), [[1]])

    def test_parts(self):
        parts = packets.parts_of(["a" * 30000, "b" * 30000, "c"])
        self.assertEqual([p[0] for p in parts], ["a", "b"])
        self.assertTrue(parts[1].endswith("\nc\n"))

    def test_prototype(self):
        got = database.corrected("int __thiscall f(int s04, int s08)", {"s08": "float"}, False, True)
        self.assertEqual(got, "void __thiscall f(int s04, float s08)")
        self.assertEqual(database.corrected("int __cdecl A::f()", {}, True, True), "int __cdecl A::f()")
        self.assertTrue(database.eax_unread({"used": 0, "unused": 2, "unclear": 0}))
        self.assertFalse(database.eax_unread({"used": 0, "unused": 2, "unclear": 1}))

    def test_compact(self):
        text = ("run:\n  0x00401000  8b442404    MOV EAX,dword ptr [ESP + 0x4]  ; FUN_00402000\nLAB_00401004:\n"
                "  0x10001004  d9442404    FLD float ptr [ESP + 0x4]\nx ::override:: y\n")
        gap = "  0x00401000  55  PUSH EBP\n  0x00401001  ffe0  JMP EAX\nLAB_00401010:\n  0x00401010  c3  RET\n"
        self.assertEqual(packets.holes(gap), [(3, 0x401003, 0x401010)])
        self.assertEqual(packets.compact(text), "run:\n401000 MOV EAX,[ESP + 0x4]\nL401004:\n"
                                                "10001004 FLD float [ESP + 0x4]")


class CallTypes(Solution):
    SDK = """DECLARE_INTERFACE_(IThing8, IUnknown)
{
    STDMETHOD(QueryInterface)(THIS_ REFIID riid, void** ppvObj) PURE;
    STDMETHOD_(ULONG,AddRef)(THIS) PURE;
    STDMETHOD(SetScale)(THIS_ DWORD Index,float Scale,CONST RECT* pRect,BOOL) PURE;
};
"""

    def test_sdk_interface(self):
        s = directx.interface(self.SDK, "IThing8")
        self.assertEqual(s["+0x0"]["prototype"], "long __stdcall QueryInterface(void *This, void *riid, void **ppvObj)")
        self.assertEqual(s["+0x4"], {"name": "AddRef", "prototype": "unsigned int __stdcall AddRef(void *This)", "words": 1})
        self.assertEqual(s["+0x8"]["prototype"],
                         "long __stdcall SetScale(void *This, unsigned int Index, float Scale, void *pRect, int arg3)")
        self.assertIsNone(directx.interface(self.SDK, "IOther"))

    def test_wrappers(self):
        w = directx.wrappers({"IThing": 0, "IThing8": 0, "IPad8A": 0}, {"Mine": "IThing"})
        self.assertEqual((w["Thing"], w["Pad"], w["IThing"], w["Mine"]), ("IThing8", "IPad8A", "IThing", "IThing"))

    def test_out_parameters(self):
        desc = "long __stdcall {}(void *This, void *pDesc)"
        ifaces = {"IDirect3DTexture8": {"+0x0": {"name": "LockRect", "prototype": "long __stdcall LockRect(void *This, int a)"}},
                  "IDirect3DDevice8": {"+0x0": {"name": "GetViewport", "prototype": desc.format("GetViewport")},
                                       "+0x4": {"name": "SetViewport", "prototype": desc.format("SetViewport")}}}
        out, _ = directx.out_rows(ifaces, [("0x00401000", "long  __stdcall callsite(void * This, int a)"),
                                           ("0x00401010", desc.format("callsite"))])
        self.assertEqual([r[:3] for r in out], [("0x00401000", "pLockedRect", 8)])  # two methods that differ: neither

    def test_types(self):
        self.write("include/game/scene.hpp",
                   "struct Node\n{\n\tThing *thing; // +0x14\n};\nstruct Scene : public Base\n{\n\tNode node; // +0x08\n"
                   "\tNode *nodes[2]; // +0x40\n};\nstruct Base\n{\n\tNode *first; // +0x04\n};\n"
                   "extern Scene *scene_00403000;\n")
        self.write("src/scene/run.cpp", "GAME_REPLACE(0x00401000, GAME_MEMBER(game::Scene::run));")
        m = calltypes.Model([self.cfg.include], [self.cfg.src], NM)
        for origin, want in (("this->[+0x1c]", "Thing"), ("this->[+0x44]->[+0x14]", "Thing"), ("this->[+0x4]", "Node"),
                             ("DAT_00403000 (0x00403000)->[+0x40]", "Node"), ("this->[+0x30]", None),
                             ("this->[EAX]", None), ("EDX", None)):
            self.assertEqual(m.resolve(origin, 0x401000), want, origin)

    def test_method_tables(self):
        self.write("include/game/menu.hpp",
                   "struct BaseVtable\n{\n\tvoid (__thiscall *destroy)(Base *self, uint32_t flags);\n\tvoid *unused;\n};\n"
                   "struct MenuVtable\n{\n\tBaseVtable base;\n\tbool (__thiscall *hit)(\n\t\tMenu *self, double x, Point *p);\n"
                   "\tint (__stdcall *by_value)(Point p);\n};\nstruct Menu\n{\n\tconst MenuVtable *vtable;\n};\n")
        t = calltypes.vtables([self.cfg.include], NM)["Menu"]
        self.assertEqual(sorted(t), ["+0x0", "+0x8"])
        self.assertEqual((t["+0x8"]["prototype"], t["+0x8"]["words"]),
                         ("bool __thiscall callsite(void * this, double a1, void * a2)", 3))
        self.assertEqual(calltypes.vtables([self.cfg.include], NM, skip={"Menu"}), {})


class Admission(Solution):
    """a wave of two checked sources, one proven and one accepted in review, into the solution"""

    def setUp(self):
        super().setUp()
        self.write("game.vcxproj", VCXPROJ)
        self.write("build/waves/w1/include/game/core/list.hpp", HEADER)
        self.a = self.write("build/waves/w1/src/core/list/destroy.cpp", SOURCE)
        self.b = self.write("build/waves/w1/src/core/list/clear.cpp", SOURCE.replace("0x00401000", "0x00401040"))
        self.verdicts([self.row("0x00401000", self.a, "proven"), self.row("0x00401040", self.b, "not proven")])

    def row(self, addr, src, verdict, **kw):
        return {"addr": addr, "name": "f", "source": src.as_posix(), "verdict": verdict, "needs": [], "compiler": "19",
                "source_sha256": config.sha256(src), "tool_sha256": "t"} | kw

    def verdicts(self, rows):
        config.write_rows(self.sol / "build/waves/w1/verdicts.jsonl", rows)

    def review(self, k, outcome="accepted", findings=(), src=None, sha=None):
        config.write_rows(self.sol / f"build/waves/w1/review_{k}.jsonl", [
            {"addr": "0x00401040", "source_sha256": sha or config.sha256(src or self.b), "outcome": outcome,
             "checked": "all", "limitations": "none", "findings": list(findings)}])

    def test_admit(self):
        self.review(1, "follow_up", ["x"], sha="0" * 64)  # of an older text
        self.review(2)
        self.review(10)
        ok, said = quiet(admit.admit, self.cfg, "w1")
        self.assertTrue(ok)
        self.assertIn("2 file(s), 2 entr(ies) admitted, 1 new header(s)", said)
        self.assertEqual((self.sol / "src/core/list/destroy.cpp").read_bytes(), self.a.read_bytes())
        r = registry.load(self.cfg)
        self.assertEqual([registry.level(r.records.get(k)) for k in r.known], ["proven", "reviewed", "unverified"])
        self.assertEqual([p["reviewer"] for p in r.records["0x00401040"]["adversarial_review"]["passes"]],
                         ["wave w1 reviewer 2", "wave w1 reviewer 10"])
        self.assertEqual(list(r.records["0x00401000"]["proof_binding"]["headers"]), ["include/game/core/list.hpp"])
        project = (self.sol / "game.vcxproj").read_text()
        self.assertIn('    <ClCompile Include="src\\core\\list\\clear.cpp" />\n', project)
        self.assertIn("2 file(s)".replace("2", "0"), quiet(admit.admit, self.cfg, "w1")[1])  # nothing twice
        self.assertIn("reviewed\t1", quiet(registry.run, self.cfg, "summary")[1])
        # a header that changed since the proof makes the registry invalid until it is proven again
        self.write("include/game/core/list.hpp", HEADER + "\n")
        with self.assertRaisesRegex(WaveError, "changed since the proof"):
            registry.load(self.cfg)

    def test_a_partial_record_gives_way(self):
        self.cfg.evidence.mkdir(exist_ok=True)
        row = {"entry": "0x00401000", "status": "partial", "context": "found"}
        config.write_rows(registry.records_path(self.cfg), [row])
        self.assertIn("1 file(s)", quiet(admit.admit, self.cfg, "w1")[1])
        self.assertEqual([r["status"] for r in config.rows(registry.records_path(self.cfg))], ["graph_proven"])

    def test_a_write_that_stops_leaves_the_old_registry(self):
        self.cfg.evidence.mkdir(exist_ok=True)
        path = registry.records_path(self.cfg)
        config.write_rows(path, [{"entry": "0x00401080", "status": "partial", "context": "found"}])
        before, write = path.read_bytes(), Path.write_text

        def half(p, text, *a, **kw):  # the registry's text stops half-way
            if path.name not in p.name:
                return write(p, text, *a, **kw)
            write(p, text[:len(text) // 2], *a, **kw)
            raise OSError("disk full")

        with unittest.mock.patch.object(Path, "write_text", half), self.assertRaises(OSError):
            quiet(admit.admit, self.cfg, "w1")
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual([p.name for p in path.parent.glob("*.tmp")], [])
        with unittest.mock.patch.object(Path, "write_text", half), self.assertRaises(OSError):
            config.write_rows(path, [{"entry": "0x00401000"}] * 10)
        self.assertEqual(path.read_bytes(), before)

    def test_land_again_after_any_step_stops(self):
        from retools.wave import flow
        self.review(1)
        steps = {"rebind": (checks, "rebind"), "build": (flow, "build"), "release": (flow, "release_check"),
                 "registry": (registry, "run"), "names": (database, "names"), "smoke": (flow, "smoke"),
                 "inputs": (admit, "keep_inputs")}
        path, mine = registry.records_path(self.cfg), self.sol / "src/core/list/destroy.cpp"
        for which in steps:
            stop = which
            def stopping(name, f):
                def go(*a, **kw):
                    if name == stop:
                        raise WaveError(f"{name} failed")
                    return f(*a, **kw) if name == "inputs" else True
                return go

            with contextlib.ExitStack() as s:
                for name, (m, attr) in steps.items():
                    s.enter_context(unittest.mock.patch.object(m, attr, stopping(name, getattr(m, attr))))
                with self.subTest(stop=stop), self.assertRaisesRegex(WaveError, f"{stop} failed"):
                    quiet(flow.land, self.cfg, "w1")
                text = mine.read_text() + "// the user's edit\n"
                mine.write_text(text)
                stop = None
                quiet(flow.land, self.cfg, "w1")
            got = [r["entry"] for r in config.rows(path)]
            # a copy edited before its record was written is the user's: kept, and its entry stays in the wave
            self.assertEqual(sorted(got), ["0x00401040"] if which == "inputs" else ["0x00401000", "0x00401040"])
            self.assertEqual(mine.read_text(), text)
            self.assertEqual((self.sol / "game.vcxproj").read_text().count("clear.cpp"), 1)
            for r in config.rows(path):
                self.assertNotIn("Release build", r["context"])
            shutil.rmtree(self.sol / "src")
            path.unlink()
            self.write("game.vcxproj", VCXPROJ)

    def test_not_reviewed_stays(self):
        _, said = quiet(admit.admit, self.cfg, "w1", dry=True)
        self.assertIn("clear.cpp: kept in the wave (not every entry proven or accepted in review: 0x00401040", said)
        self.assertFalse((self.sol / "src").exists())

    def test_a_review_of_another_text_does_not_count(self):
        self.review(1)
        self.b.write_text(self.b.read_text() + "// edited\n")
        self.verdicts([self.row("0x00401040", self.b, "not proven")])
        self.assertIn("0 file(s)", quiet(admit.admit, self.cfg, "w1", dry=True)[1])

    def test_a_finding_is_not_lifted_by_another_acceptance(self):
        for found, accepts in ((1, 2), (2, 1)):
            for p in self.sol.glob("build/waves/w1/review_*.jsonl"):
                p.unlink()
            self.review(found, "follow_up", [{"what": "a store missing", "evidence": "0x401044"}])
            self.review(accepts)
            self.assertEqual(admit.accepted_reviews(self.cfg.wave("w1")), {})
            said = quiet(admit.admit, self.cfg, "w1", dry=True)[1]
            self.assertIn(f"clear.cpp: kept in the wave (a review's finding stands: 0x00401040 (reviewer {found}))", said)
            self.assertIn("1 file(s)", said)
        self.review(1, "accepted", [{"what": "x", "evidence": "y"}])  # accepted with a finding is a finding
        self.review(2)
        self.assertEqual(admit.accepted_reviews(self.cfg.wave("w1")), {})

    def test_a_finding_on_an_older_text_does_not_block(self):
        self.review(1, "follow_up", ["x"], sha="0" * 64)
        self.review(2)
        self.assertIn("2 file(s)", quiet(admit.admit, self.cfg, "w1", dry=True)[1])

    def test_a_broken_review_line_stops_it(self):
        (self.sol / "build/waves/w1/review_1.jsonl").write_text('{"addr": "0x00401040", "outcome": "acc')
        with self.assertRaises(json.JSONDecodeError):
            quiet(admit.admit, self.cfg, "w1", dry=True)

    def test_changed_after_the_check(self):
        self.a.write_text(SOURCE + "// edited\n")
        self.assertIn("the source changed after the check", quiet(admit.admit, self.cfg, "w1", dry=True)[1])

    def test_needs(self):
        self.verdicts([self.row("0x00401000", self.a, "proven", needs=["0x00401040"])])
        self.assertIn("needs 0x00401040, not admitted", quiet(admit.admit, self.cfg, "w1", dry=True)[1])
        self.write("src/clear.cpp", "GAME_REPLACE(0x00401040, game::clear);")
        self.assertIn("1 file(s)", quiet(admit.admit, self.cfg, "w1", dry=True)[1])

    def test_a_changed_header_stops_it(self):
        self.write("include/game/core/list.hpp", HEADER + "// old\n")
        self.write("src/old.cpp", '#include "game/core/list.hpp"\n')
        ok, said = quiet(admit.admit, self.cfg, "w1")
        self.assertFalse(ok)
        self.assertIn("check again with it first: src/old.cpp", said)
        with self.assertRaisesRegex(WaveError, "moved on"):  # no record of what the wave started from
            quiet(admit.admit, self.cfg, "w1", take_headers=True)
        self.assertFalse((self.sol / "src/core").exists())
        self.write("build/waves/w1/include_base.json", json.dumps(
            {"game/core/list.hpp": config.sha256(self.sol / "include/game/core/list.hpp")}))
        self.assertTrue(quiet(admit.admit, self.cfg, "w1", take_headers=True)[0])
        self.assertEqual((self.sol / "include/game/core/list.hpp").read_text(), HEADER)

    def test_an_old_wave_does_not_undo_a_header(self):
        admit.record_base(self.cfg, self.cfg.wave("w1"))
        self.write("include/game/core/list.hpp", HEADER + "// landed later\n")
        with self.assertRaisesRegex(WaveError, "moved on"):
            quiet(admit.admit, self.cfg, "w1", take_headers=True)
        self.assertIn("landed later", (self.sol / "include/game/core/list.hpp").read_text())
        self.assertTrue(quiet(admit.admit, self.cfg, "w1", take_headers=True, force_headers=True)[0])

    def test_a_broken_admission_goes_on(self):
        (self.sol / "game.vcxproj").write_text("<Project/>")
        with self.assertRaises(WaveError):
            quiet(admit.admit, self.cfg, "w1")
        self.assertFalse((self.sol / "src").exists())  # nothing copied
        self.write("game.vcxproj", VCXPROJ)
        self.write("src/core/list/destroy.cpp", SOURCE)  # copied, but never recorded
        self.assertIn("1 file(s)", quiet(admit.admit, self.cfg, "w1")[1])
        self.assertEqual(list(registry.load(self.cfg).records), ["0x00401000"])

    def test_framed(self):
        self.write("gen/framed.txt", "0x00401000\n")
        self.assertIn("it needs a C++ EH frame", quiet(admit.admit, self.cfg, "w1", dry=True)[1])

    def test_items_of_several_lines(self):
        item = '    <ClCompile Include="src\\a.cpp">\n      <X>1</X>\n    </ClCompile>\n'
        self.write("game.vcxproj", f"<Project>\n{item}</Project>\n")
        admit.add_to_project(self.cfg, ["src/b.cpp"])
        self.assertEqual((self.sol / "game.vcxproj").read_text(),
                         f'<Project>\n    <ClCompile Include="src\\b.cpp" />\n{item}</Project>\n')

    def test_wildcard_items(self):
        admit.add_to_project(self.cfg, ["src/proven/a.cpp", "src/proven/sub/b.cpp", "src/old.cpp"])
        text = (self.sol / "game.vcxproj").read_text()
        self.assertNotIn("a.cpp", text)
        self.assertEqual((text.count("b.cpp"), text.count("old.cpp")), (1, 1))


class Cost(Solution):
    def test_report(self):
        self.write("build/waves/w1/batch_01.jsonl", '{"addr": "0x00401000", "size": 100}\n')
        use = {"input_tokens": 100, "cache_creation_input_tokens": 80, "cache_read_input_tokens": 1000, "output_tokens": 20}
        lines = [{"message": {"role": "user", "content": "Read build/waves/w1/prompts/1.md"}},
                 {"message": {"id": "m", "role": "assistant", "usage": use,
                              "content": [{"type": "tool_use", "id": "t", "name": "Bash",
                                           "input": {"command": "rt.cmd -p x wave try w1 1"}}]}},
                 {"message": {"id": "m", "role": "assistant", "usage": use, "content": []}},  # the same message again
                 {"message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t",
                                                           "content": "x" * 400}]}}]
        config.write_rows(self.tmp / "agent.jsonl", lines)
        config.write_rows(self.tmp / "other.jsonl", [{"message": {"role": "user", "content": "hello"}}])
        t = cost.transcript(self.tmp / "agent.jsonl", "w1")
        self.assertEqual((t["role"], t["k"], t["turns"], cost.equivalent(t["usage"])), ("writer", 1, 1, 400))
        self.assertEqual(list(t["filled"]), ["checker runs"])
        self.assertIn("4 per byte of original code", quiet(cost.report, self.cfg, "w1", self.tmp)[1])


if __name__ == "__main__":
    unittest.main(verbosity=2)
