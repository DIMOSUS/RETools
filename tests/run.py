r"""RETools' tests by one command: the suites of the profiles (or the suites) named, each in a process of its own with
a temporary folder of its own, and what came of them - test cases, scenarios, skips with their reasons, known failures.

    .venv\Scripts\python.exe tests\run.py [profile|suite ...] [-k PATTERN] [-v] [-j N] [--keep] [--list] [--doctor]

Profiles: core (nothing to install: the default), analysis (the static/symbolic/concrete checkers; pypcode, z3,
unicorn), ghidra, msvc, dotnet, debugger. all - every profile. A suite is named by itself too (`run.py static
symex`); integration only so: it is the long end-to-end test on a copy of a database (tests/integration.py).

A suite needs capabilities (`--doctor` lists them): one missing for a suite selected is an error of the run, before
anything runs - not a green run of what was there. Skips inside a suite (a class's own skipUnless) are counted and
listed with their reasons. KNOWN below and @unittest.expectedFailure are the known failures: counted apart; one that
passes fails the run (the mark goes with the fix). -k keeps the unittest suites' tests whose names contain PATTERN
(the scenario suites are left out then).

Exit 0 - every test passed (the known failures failing as known); 1 - a failure; 2 - nothing selected, a name not
known, a capability missing.
"""
import argparse
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent
PROFILES = ("core", "analysis", "ghidra", "msvc", "dotnet", "debugger")


@dataclass
class Suite:
    name: str
    file: str
    profiles: tuple
    needs: tuple = ()
    kind: str = "unittest"  # or "scenarios": a program printing "ok ..." / "FAIL ..." lines, exit 0 when all ok
    args: tuple = ()
    env: dict = field(default_factory=dict)
    manual: bool = False  # selected only by its name


SUITES = [
    Suite("unit", "unit_test.py", ("core",)),
    Suite("naming", "naming_test.py", ("core",)),
    Suite("libmatch", "libmatch_test.py", ("msvc",), ("msvc",)),
    Suite("match", "match_test.py", ("core",)),
    Suite("git_lock", "git_lock_test.py", ("core",), ("git",)),
    Suite("decomp_diff", "decomp_diff_test.py", ("core",)),
    Suite("static_check", "static_check_test.py", ("core",)),
    Suite("bridge_cache", "bridge_cache_test.py", ("core",)),
    Suite("resources", "resources_test.py", ("core",)),
    Suite("resources_concrete", "resources_consumers_test.py", ("analysis",), ("unicorn",)),
    Suite("imports", "imports_test.py", ("core",)),
    Suite("formats", "formats_test.py", ("core",)),
    Suite("rsrc", "rsrc_test.py", ("core",)),
    Suite("bytes", "bytes_test.py", ("core",)),
    Suite("pe64", "pe64_test.py", ("core",)),
    Suite("unpack", "unpack_test.py", ("debugger",), ("windows",)),
    Suite("runtime", "runtime_test.py", ("msvc", "debugger"), ("msvc", "windows")),
    Suite("rtti", "rtti_test.py", ("msvc",), ("msvc",)),
    Suite("renderdoc", "rd_test.py", ("core",)),
    Suite("link", "link_test.py", ("core",)),
    Suite("abi", "abi_test.py", ("core",)),
    Suite("tool_files", "tool_files_test.py", ("core",)),
    Suite("rules", "rules_test.py", ("core",)),
    Suite("contract_field", "contract_field_test.py", ("core",)),
    Suite("inplace", "inplace_test.py", ("core",)),
    Suite("vsproj_report", "vsproj_report_test.py", ("core",)),
    Suite("context", "context_test.py", ("analysis",), ("unicorn",)),
    Suite("admission", "admission_test.py", ("core",)),
    Suite("buildplan", "buildplan_test.py", ("core",)),
    Suite("wave", "wave_test.py", ("core",)),
    Suite("wave_code", "wave_code_test.py", ("analysis",), ("capstone",)),
    Suite("pair", "pair_test.py", ("analysis",), ("capstone",)),
    Suite("reach", "reach_test.py", ("analysis",), ("capstone",)),
    Suite("compile", "compile_test.py", ("msvc",), ("msvc",)),
    Suite("compile_check", "compile_check_test.py", ("msvc",), ("msvc",)),
    Suite("eh", "eh_test.py", ("msvc",), ("msvc",)),
    Suite("proven_review", "proven_review_test.py", ("core",)),
    Suite("static", "static_test.py", ("analysis",), ("pypcode", "z3")),
    Suite("symex", "symex_test.py", ("analysis",), ("pypcode", "z3")),
    Suite("equiv", "equiv_test.py", ("msvc", "debugger"), ("unicorn", "msvc")),
    Suite("proven", "proven_test.py", ("msvc",), ("pypcode", "z3", "unicorn", "msvc")),
    Suite("net", "net_test.py", ("dotnet",), ("dotnet", "netkit")),
    Suite("callsites", "callsites.py", ("ghidra",), ("ghidra", "ghidra_projects"), kind="scenarios"),
    Suite("replay", "replay_test.py", ("ghidra",), ("ghidra", "ghidra_projects")),
    Suite("abi_bridge", "abi_bridge_test.py", ("ghidra",), ("ghidra", "ghidra_projects")),
    Suite("revision", "revision_test.py", ("ghidra",), ("ghidra", "ghidra_projects")),
    Suite("collector", "collector_exceptions.py", ("debugger", "msvc"), ("msvc", "windows"), kind="scenarios"),
    Suite("integration", "integration.py", ("ghidra",), ("ghidra", "ghidra_projects", "selftest"), kind="scenarios",
          manual=True),
]

# suites needing these run one at a time: a database project's copy, the debugger's target
ALONE = {"ghidra_projects", "selftest", "windows"}

# known failures: (suite, Class.test) -> why. Each one stays listed until it passes - then the run fails, so that the
# entry goes. Not skips: the test runs every time.
KNOWN = {}


# ---------------------------------------------------------------- capabilities
def _module(name):
    return lambda: (True, name) if importlib.util.find_spec(name) else (False, f"no Python module {name} in .venv")


def _rt():
    sys.path.insert(0, str(ROOT))
    import rt
    return rt


def _ghidra():
    rt = _rt()
    if not rt.HEADLESS.exists():
        return False, f"no {rt.HEADLESS} (setup.cmd)"
    return (True, str(rt.GHIDRA)) if rt.JDK.exists() else (False, f"no {rt.JDK} (setup.cmd)")


def _ghidra_projects():
    rt = _rt()
    dotted = [p for p in rt.PROJECTS.resolve().parts if p.startswith(".")]
    if dotted:  # GhidraURL: "Path element starting with '.' is not permitted"
        return False, f"{rt.PROJECTS.resolve()} has a '.'-element ({dotted[0]}): Ghidra refuses projects there"
    return True, str(rt.PROJECTS)


def _msvc():
    rt = _rt()
    if not rt.VSWHERE.exists():
        return False, "no vswhere: Visual Studio is not installed"
    vs = subprocess.run([str(rt.VSWHERE), "-latest", "-products", "*", "-requires",
                         "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"],
                        capture_output=True, text=True).stdout.strip()
    return (True, vs) if vs else (False, "no Visual Studio with the C++ tools")


def _netkit():
    p = ROOT / "tools" / "netkit" / "netkit.dll"
    return (True, str(p)) if p.exists() else (False, f"no {p} (rt net setup)")


def _selftest():
    p = ROOT / "projects" / "selftest" / "rt.json"
    return (True, str(p)) if p.exists() else (False, f"no {p} (setup.cmd --selftest)")


def _which(exe):
    return lambda: (True, shutil.which(exe)) if shutil.which(exe) else (False, f"no {exe} on PATH")


CAPABILITIES = {
    "git": _which("git"),
    "windows": lambda: (sys.platform == "win32", sys.platform),
    "pypcode": _module("pypcode"),
    "capstone": _module("capstone"),
    "z3": _module("z3"),
    "unicorn": _module("unicorn"),
    "ghidra": _ghidra,
    "ghidra_projects": _ghidra_projects,
    "msvc": _msvc,
    "dotnet": _which("dotnet"),
    "netkit": _netkit,
    "selftest": _selftest,
}


def capability(name, cache={}):
    if name not in cache:
        try:
            cache[name] = CAPABILITIES[name]()
        except Exception as e:  # a probe that breaks says so, it does not pass
            cache[name] = (False, f"{type(e).__name__}: {e}")
    return cache[name]


# ---------------------------------------------------------------- a unittest suite in its own process
class Recorder(unittest.TextTestResult):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.passed = []

    def addSuccess(self, test):
        super().addSuccess(test)
        self.passed.append(test)


def child(file, out, pattern):
    """run.py --child: the suite's tests, the outcome as JSON into out"""
    sys.path[:0] = [str(TESTS), str(ROOT)]
    name = Path(file).stem
    spec = importlib.util.spec_from_file_location(name, TESTS / file)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    loader = unittest.TestLoader()
    if pattern:
        loader.testNamePatterns = [f"*{pattern}*"]
    suite = loader.loadTestsFromModule(mod)
    r = unittest.TextTestRunner(stream=sys.stderr, verbosity=2, resultclass=Recorder).run(suite)

    def tid(t):  # Class.test (subtests: their parent's id and the subtest's description)
        s = t.id()
        return s[len(name) + 1:] if s.startswith(name + ".") else s

    def why(tb):  # the exception's first line: after the last frame (its "File" line and the code under it)
        lines = tb.splitlines()
        last = max((k for k, ln in enumerate(lines) if ln.startswith('  File "')), default=-1)
        rest = [ln for ln in lines[last + 1:] if ln and not ln.startswith(" ")]
        return rest[0][:300] if rest else (lines[-1][:300] if lines else "")
    Path(out).write_text(json.dumps({
        "selected": suite.countTestCases(), "run": r.testsRun, "passed": [tid(t) for t in r.passed],
        "failures": [[tid(t), why(tb)] for t, tb in r.failures],
        "errors": [[tid(t), why(tb)] for t, tb in r.errors],
        "skipped": [[tid(t), why_] for t, why_ in r.skipped],
        "expected": [[tid(t), why(tb)] for t, tb in r.expectedFailures],
        "unexpected": [tid(t) for t in r.unexpectedSuccesses]}), encoding="utf-8")
    return 0


# ---------------------------------------------------------------- the run
def select(names, pattern):
    by_name = {s.name: s for s in SUITES}
    names = names or ["core"]
    unknown = [n for n in names if n not in PROFILES and n not in by_name and n != "all"]
    if unknown:
        print(f"run.py: not a profile or a suite: {', '.join(unknown)} (profiles: {', '.join(PROFILES)}, all; "
              f"suites: {', '.join(by_name)})")
        return None
    out = []
    for s in SUITES:
        if s.name in names or not s.manual and ("all" in names or any(p in names for p in s.profiles)):
            out.append(s)
    if pattern:
        out = [s for s in out if s.kind == "unittest"]
    return out


def run_suite(s, work, pattern, verbose):
    """-> dict: the outcome; the suite's output in work/<name>.log"""
    tmp = work / s.name / "tmp"
    tmp.mkdir(parents=True)
    env = {**os.environ, **s.env, "TMP": str(tmp), "TEMP": str(tmp), "TMPDIR": str(tmp), "PYTHONIOENCODING": "utf-8"}
    log = work / f"{s.name}.log"
    res = work / f"{s.name}.json"
    if s.kind == "unittest":
        pat = pattern or (s.args[1] if s.args[:1] == ("-k",) else None)
        cmd = [sys.executable, str(Path(__file__).resolve()), "--child", s.file, str(res)]
        cmd += ["-k", pat] if pat else []
    else:
        cmd = [sys.executable, str(TESTS / s.file), *s.args]
    t0 = time.time()
    with open(log, "w", encoding="utf-8", errors="replace") as f:
        p = subprocess.Popen(cmd, cwd=str(ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, encoding="utf-8", errors="replace")
        for ln in p.stdout:
            f.write(ln)
            if verbose:
                print("    " + ln, end="")
        rc = p.wait()
    out = {"suite": s.name, "kind": s.kind, "rc": rc, "seconds": time.time() - t0, "log": str(log)}
    if s.kind == "unittest":
        if not res.exists():
            out.update(selected=0, run=0, broken=f"the suite did not run (exit {rc})")
            return out
        out.update(json.loads(res.read_text(encoding="utf-8")))
    else:
        text = log.read_text(encoding="utf-8", errors="replace")
        oks = len(re.findall(r"^ok\b", text, re.M))
        fails = re.findall(r"^FAIL\b.*$", text, re.M)
        out.update(selected=oks + len(fails), run=oks + len(fails), scenarios_failed=fails)
    return out


def judge(o, pattern):
    """(failed lines, known lines) of an outcome; KNOWN taken into account. A suite -k leaves no test of is not a
    failure (the run is, when -k leaves none at all)"""
    bad, known = [], []
    if o.get("broken"):
        return [o["broken"]], []
    if pattern and o["selected"] == 0:
        return [], []
    for t, exc in o.get("failures", []) + o.get("errors", []):
        why = KNOWN.get((o["suite"], t.split(" ")[0]))
        if why:
            known.append(f"{t}: {why} - now: {exc[:200]}")
        else:
            bad.append(f"{t}: {exc}")
    for t, exc in o.get("expected", []):  # how it fails: a known failure failing another way is worth seeing
        known.append(f"{t}: @expectedFailure - {exc[:200]}")
    for t in o.get("unexpected", []):
        bad.append(f"{t}: passes - an expected failure no longer fails: take the mark away")
    for t in o.get("passed", []):
        if (o["suite"], t) in KNOWN:
            bad.append(f"{t}: passes - a known failure (KNOWN in tests/run.py) no longer fails: take it out")
    bad += [f"scenario {x}" for x in o.get("scenarios_failed", [])]
    if o["kind"] == "scenarios" and o["rc"] != 0 and not o.get("scenarios_failed"):
        bad.append(f"exit {o['rc']} (see the log)")
    if o["run"] == 0:
        bad.append("no test ran")
    return bad, known


def doctor():
    width = max(map(len, CAPABILITIES))
    for n in CAPABILITIES:
        ok, what = capability(n)
        print(f"{'ok ' if ok else '-- '} {n:<{width}}  {what}")
    print()
    for s in SUITES:
        miss = [n for n in s.needs if not capability(n)[0]]
        print(f"{s.name:<14} {'/'.join(s.profiles) + (' (by name only)' if s.manual else ''):<34} "
              + ("ready" if not miss else "needs " + ", ".join(miss)))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0], formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("names", nargs="*", help="profiles or suites (default: core)")
    ap.add_argument("-k", dest="pattern", help="only the unittest tests whose names contain this")
    ap.add_argument("-v", "--verbose", action="store_true", help="the suites' output as it comes")
    ap.add_argument("--keep", action="store_true", help="keep the run's folder (logs, temporary files)")
    ap.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 4, help="suites at once (default: every CPU)")
    ap.add_argument("--list", action="store_true", help="the suites selected and what they need; nothing runs")
    ap.add_argument("--doctor", action="store_true", help="the capabilities here and the suites ready to run")
    ap.add_argument("--child", nargs=2, help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    if a.child:
        return child(a.child[0], a.child[1], a.pattern)
    sys.path.insert(0, str(TESTS))
    if a.doctor:
        return doctor()
    suites = select(a.names, a.pattern)
    if suites is None:
        return 2
    if not suites:
        print("run.py: no suite selected" + (" (-k leaves the scenario suites out)" if a.pattern else ""))
        return 2
    missing = [(s.name, n, capability(n)[1]) for s in suites for n in s.needs if not capability(n)[0]]
    if a.list or missing:
        for s in suites:
            print(f"{s.name:<14} {s.file:<26} needs: {', '.join(s.needs) or '-'}")
    if missing:
        print("\nrun.py: a capability the selected suites need is missing - nothing was run:")
        for s, n, why in missing:
            print(f"  {s}: {n} - {why}")
        return 2
    if a.list:
        return 0
    work = Path(tempfile.mkdtemp(prefix="rt-tests-"))
    print(f"run.py: {len(suites)} suites; logs in {work}")
    t0 = time.time()

    def one(s):
        o = run_suite(s, work, a.pattern, a.verbose)
        bad, known = judge(o, a.pattern)
        o["bad"], o["known"] = bad, known
        unit = "tests" if s.kind == "unittest" else "scenarios"
        print(f"  {s.name:<14} {o['run']:>4} {unit:<9} {len(o.get('skipped', [])):>3} skipped "
              f"{len(known):>2} known  {'FAIL' if bad else 'ok  '} {o['seconds']:6.1f} s", flush=True)
        return o
    # each suite is a process with a temporary folder of its own; those sharing something outside it, one at a time,
    # after the others. -v: the suites' output would interleave
    alone = [s for s in suites if a.verbose or a.jobs == 1 or set(s.needs) & ALONE]
    with ThreadPoolExecutor(max_workers=a.jobs) as pool:
        together = {s.name: f for s, f in ((s, pool.submit(one, s)) for s in suites if s not in alone)}
        done = {name: f.result() for name, f in together.items()}
    done.update({s.name: one(s) for s in alone})
    outcomes = [done[s.name] for s in suites]
    failed = any(o["bad"] for o in outcomes)
    print(f"run.py: {time.time() - t0:.1f} s")
    if a.pattern and not any(o["selected"] for o in outcomes):
        print(f"run.py: -k {a.pattern} selects no test in {', '.join(s.name for s in suites)}")
        shutil.rmtree(work, ignore_errors=True)
        return 2
    tests = sum(o["run"] for o in outcomes if o["kind"] == "unittest")
    scen = sum(o["run"] for o in outcomes if o["kind"] == "scenarios")
    skips = [(o["suite"], t, why) for o in outcomes for t, why in o.get("skipped", [])]
    known = [(o["suite"], k) for o in outcomes for k in o["known"]]
    if skips:
        print("\nskipped:")
        for why in sorted({w for _, _, w in skips}):
            which = [f"{s}.{t}" for s, t, w in skips if w == why]
            print(f"  {len(which)} - {why}: {', '.join(which[:4])}{' ...' if len(which) > 4 else ''}")
    if known:
        print("\nknown failures (still failing):")
        for s, k in known:
            print(f"  {s}: {k}")
    if failed:
        print("\nFAILED:")
        for o in outcomes:
            for b in o["bad"]:
                print(f"  {o['suite']}: {b}")
            if o["bad"]:
                print(f"    log: {o['log']}")
    print(f"\n{tests} tests, {scen} scenarios in {len(outcomes)} suites; {len(skips)} skipped, {len(known)} known "
          f"failures; {'FAILED' if failed else 'OK'}")
    if a.keep or failed:
        print(f"run.py: the run's folder kept: {work}")
    else:
        shutil.rmtree(work, ignore_errors=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
