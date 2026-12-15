"""The check a wave runs on a source (Checker): RETools equiv_static.check_linked of one replacement against the original
entry - the value graph, every path without an exception - and the runs over many (prove_many: parallel processes).

The source is a file as it goes into src/: the solution's replace header, its own headers, the function and its
<P>_REPLACE line (one entry of several is checked at a time). equiv_source.build makes it as the solution does: the
solution's folders and flags, linked by hand at the original image base, the entry the solution's jump; a function of
gen/framed.txt gets its C++ EH frame. A wave's include/ comes before the solution's.

The checker reads the argument layout and the result from the database: a function needs its prototype first (rt wave
prototypes). A callee without one is called with arguments nothing compares - after prototypes were set in bulk, prove
again (rt wave reprove)."""
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from retools.wave import sources
from retools.wave.config import ROOT, WaveError, write_rows

BUDGET_S = 240  # wall-clock seconds one check may take: past it, out of scope
EXIT = {"proven": 0, "proven-float": 0, "not proven": 3}


def qualified(sym):
    """the qualified name of a linker symbol: an MSVC-decorated C++ one (?name@Class@ns@@... -> ns::Class::name; None
    for operators, special members and templates) or a C one (_name, _name@8, @name@8)"""
    if sym.startswith("?"):
        head = sym[1:].split("@@", 1)[0]
        if not head or head[0] in "?$" or "?" in head or "$" in head:
            return None
        return "::".join(reversed(head.split("@")))
    m = re.fullmatch(r"[_@]?([A-Za-z_]\w*?)(?:@\d+)?", sym)
    return m.group(1) if m else None


class SolutionAliases(dict):
    """the CRT aliases, and for a symbol nothing else names: the original entry of the solution's function of that
    qualified name. A caller is checked against the original callee, the callee's own replacement on its own - so one
    reconstructed function calls another by its C++ name. used: the entries resolved so - the source ships only with
    their replacements"""

    def __init__(self, base, entries):
        super().__init__(base)
        self.entries, self.used = entries, set()

    def get(self, key, default=None):
        got = super().get(key)
        if got is not None:
            return got
        q = qualified(key)
        ea = self.entries.get(q) if q else None
        if ea is None:
            return default
        self.used.add(ea)
        return ea


def source_tree(source):
    """the src/ folder a source lies in (a wave's or the solution's), else the source's folder"""
    p = Path(source).resolve()
    return next((q for q in p.parents if q.name == "src"), p.parent)


class Checker:
    """the bridge, the original program and the CRT aliases, set up once for any number of checks (the first takes
    a minute or more: the closed world)"""

    def __init__(self, cfg):
        import equiv_mutate
        import equiv_source
        import equiv_static
        import rt_equiv
        from retools.rewrite import buildplan
        self.cfg, self.rt = cfg, cfg.rt
        self.source, self.static, self.E = equiv_source, equiv_static, rt_equiv
        self.bridge = cfg.bridge()
        self.aliases = equiv_mutate.crt_aliases(self.bridge.call("funclist"), str(cfg.binary),
                                                extra=cfg.cfg.get("crt_aliases"))
        self.inc = equiv_source.headers(cfg.sol)
        self.prog = equiv_static.Program(str(cfg.binary), cfg.project_dir, self.bridge)
        getattr(self.prog.bridge, "pin", bool)()  # a check after the database moved is no verdict
        self.framed = buildplan.framed(cfg.sol)

    def compiler(self):
        return self.source.compiler_version(self.rt)

    def check(self, addr, source, budget_s=None):
        """{"addr", "name", "source", "source_sha256", "verdict", "why"?, "diff"?, "needs", "seconds", ...} of one
        source; the SHA-256 is of the bytes checked. A check that breaks is an error of this function only"""
        raw = Path(source).read_bytes()
        rec = {"addr": f"0x{addr:08x}", "name": None, "source": Path(source).as_posix(),
               "source_sha256": hashlib.sha256(raw).hexdigest()}
        try:
            return rec | self._check(addr, Path(source), raw.decode("utf-8").replace("\r\n", "\n"), budget_s)
        except Exception as e:  # noqa: BLE001  (a recursion limit, memory, the bridge: the other checks go on)
            return rec | {"verdict": "error", "why": f"the check broke: {type(e).__name__}: {str(e)[:300]}"}

    def _check(self, addr, source, text, budget_s):
        t0, nm = time.time(), self.cfg.naming
        f = self.bridge.call("resolve", at=hex(addr)).get("function") or {}
        rec = {"name": f.get("name")}
        if not f or int(f["entry"], 16) != addr:
            return rec | {"verdict": "error", "why": "not a function's entry in the database"}
        if addr not in {ea for ea, _ in sources.replacements(text, nm)}:
            return rec | {"verdict": "error", "why": f"the source has no {nm.replace}(0x{addr:08x}, ...) line"}
        try:
            tree = source_tree(source)  # a wave's src/: its own headers and functions
            own = tree.parent / "include"
            inc = ([own] if own.is_dir() and tree.parent != self.cfg.sol else []) + list(self.inc)
            # a source waiting in a wave counts too: an admitted header may declare its function, and the link takes
            # the program's own code for it (rt wave pending), as the check does
            aliases = SolutionAliases(self.aliases, {**sources.entries_by_name(nm, *self.cfg.wave_sources()),
                                                     **sources.entries_by_name(nm, self.cfg.src, tree)})
            built = self.source.build(text, addr, inc, aliases, self.rt, eh=addr in self.framed)
        except self.E.EquivError as e:
            errors = [ln.split("): ", 1)[-1] for ln in str(e).splitlines() if " error " in ln]
            why = "the source does not compile: " + "; ".join(errors) if errors else str(e)
            return rec | {"verdict": "error", "why": why[:400]}
        rec["needs"] = [f"0x{ea:08x}" for ea in sorted(aliases.used - {addr})]
        rec["compile_seconds"] = round(time.time() - t0, 2)
        res = self.static.check_linked(self.prog, built.code, built.placed, addr, budget_s=budget_s or BUDGET_S)
        rec |= {k: res[k] for k in ("verdict", "why", "diff", "exactly", "by_formula", "contract_wider", "tool_sha256")
                if res.get(k)}
        rec["seconds"] = round(time.time() - t0, 2)
        return rec


def prove(cfg, pairs, budget=None, as_json=False):
    """the checks of (entry, source) pairs in this process, printed as they come; the worst verdict's exit code"""
    t0 = time.time()
    checker = Checker(cfg)
    compiler = checker.compiler() if as_json else None
    if not as_json:
        print(f"ready in {time.time() - t0:.1f} s", flush=True)
    worst = 0
    for ea, source in pairs:
        rec = checker.check(ea, Path(source).resolve(), budget)
        worst = max(worst, EXIT.get(rec["verdict"], 2))
        if as_json:
            print(json.dumps(rec | {"compiler": compiler}, ensure_ascii=False), flush=True)
            continue
        print(f"{rec['addr']} {rec.get('name')}: {rec['verdict']} ({rec.get('seconds', 0)} s)", flush=True)
        if rec.get("why"):
            print(f"  why: {rec['why']}")
        for d in rec.get("diff") or []:
            print(f"  {d[:300]}")
    return worst


def prove_many(cfg, pairs, jobs=4, budget=None, said=lambda rec: None, partial=False):
    """the records of (entry, source) pairs, checked by `jobs` processes; said(record) as each comes. A process that
    ends early, or is stopped after far more time than its checks may take, is an error - no verdict is missing
    silently; with partial the lost entries are printed and the other records returned"""
    parts = [p for p in (pairs[k::jobs] for k in range(jobs)) if p]

    def run(part):
        with tempfile.TemporaryDirectory(prefix="rt-wave-") as d:
            todo = Path(d) / "pairs.jsonl"
            write_rows(todo, [{"addr": f"0x{ea:08x}", "source": str(src)} for ea, src in part])
            cmd = [sys.executable, str(ROOT / "rt.py"), "-p", cfg.project, "wave", "--solution", str(cfg.sol), "prove",
                   "--pairs", str(todo), "--json"] + (["--budget", str(budget)] if budget else [])
            got = []
            with open(Path(d) / "err.txt", "w+", encoding="utf-8", errors="replace") as err:
                p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=err, text=True, encoding="utf-8",
                                     errors="replace")
                stop = threading.Timer(900 + len(part) * ((budget or BUDGET_S) + 120), p.kill)
                stop.start()
                for ln in p.stdout:
                    if ln.startswith("{"):
                        got.append(json.loads(ln))
                        said(got[-1])
                p.wait()
                stop.cancel()
                err.seek(0)
                return got, err.read().strip()[-400:]

    out, lost, why = [], {f"0x{ea:08x}" for ea, _ in pairs}, []
    with ThreadPoolExecutor(max(1, len(parts))) as ex:
        for got, err in ex.map(run, parts):
            out += got
            why += [err] if err else []
    lost -= {r["addr"] for r in out}
    if lost:
        text = (f"a checker process ended without a record for {', '.join(sorted(lost))}: "
                + (" | ".join(why) or "no message"))
        if not partial:
            raise WaveError(text)
        print(text)
    return sorted(out, key=lambda r: r["addr"])
