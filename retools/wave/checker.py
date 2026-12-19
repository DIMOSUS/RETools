"""The check a wave runs on a source (Checker): RETools equiv_static.check_linked of one replacement against the original
entry - the value graph, every path without an exception - and the runs over many (prove_many: parallel processes).

The source is a file as it goes into src/: the solution's replace header, its own headers, the function and its
<P>_REPLACE line (one entry of several is checked at a time). equiv_source.build makes it as the solution does: the
solution's folders and flags, linked by hand at the original image base, the entry the solution's jump; a function of
gen/framed.txt gets its C++ EH frame. A wave's include/ comes before the solution's.

The checker reads the argument layout and the result from the database: a function needs its prototype first (rt wave
prototypes). A callee without one is called with arguments nothing compares - after prototypes were set in bulk, prove
again (rt wave reprove).

What a verdict rests on is the linked code, the facts of the database the check read and the original: a proof keeps
them (inputs_of), and while a source still gives the same code and the facts read the same, the proof holds without a
check (Checker.moved) - however its headers' text changed."""
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from retools.wave import sources
from retools.wave.config import ROOT, WaveError

BUDGET_S = 240  # wall-clock seconds one check may take: past it, out of scope
START_S = 900  # a process's first check may wait for the program's closed world
JOBS = max(1, (os.cpu_count() or 1) * 3 // 4)  # checks at once
GIVE_UP_GB, STOP_GB = 4, 9  # a check past the first is told to end; a process past the second ends itself
INPUTS = ("facts", "facts_sha256", "facts_values", "rule_version", "rules", "tool_sha256")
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


def undecorated(sym, flags):
    """the system's undecoration of a symbol (dbghelp), None where there is none"""
    try:
        import ctypes
        undecorate = ctypes.WinDLL("dbghelp").UnDecorateSymbolName
    except (ImportError, AttributeError, OSError):
        return None
    out = ctypes.create_string_buffer(4096)
    undecorate.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32]
    n = undecorate(sym.encode(), out, len(out), flags)
    return out.value.decode("latin1") if n and not out.value.startswith(b"?") else None


def template_name(sym):
    """the canonical qualified name of a decorated member of a class template (sources.canonical), None for any other
    symbol and where the system has no undecorator"""
    if not sym.startswith("?") or "?$" not in sym:
        return None
    try:
        import ctypes
        undecorate = ctypes.WinDLL("dbghelp").UnDecorateSymbolName
    except (ImportError, AttributeError, OSError):
        return None
    out = ctypes.create_string_buffer(4096)
    undecorate.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32]
    n = undecorate(sym.encode(), out, len(out), 0x1000)  # UNDNAME_NAME_ONLY
    return sources.canonical(out.value.decode("latin1")) if n and not out.value.startswith(b"?") else None


class SolutionAliases(dict):
    """the CRT aliases, and for a symbol nothing else names: the original entry of the solution's function of that
    qualified name. A caller is checked against the original callee, the callee's own replacement on its own - so one
    reconstructed function calls another by its C++ name. used: the entries resolved so - the source ships only with
    their replacements"""

    def __init__(self, base, entries, overloads=None):
        super().__init__(base)
        self.entries, self.used, self.templates = entries, set(), None
        self.overloads = overloads or {}

    def get(self, key, default=None):
        got = super().get(key)
        if got is not None:
            return got
        q = qualified(key)
        ea = self.entries.get(q) if q else None
        if ea is None and q and self.overloads and key.startswith("?"):  # one overload of a member: by its parameters
            full = undecorated(key, 0)
            ea = self.overloads.get((sources.canonical(q), sources.parameter_types(full or "")))
        if ea is None and (q := template_name(key)):
            if self.templates is None:
                self.templates = {sources.canonical(k): v for k, v in self.entries.items() if "<" in k}
            ea = self.templates.get(q)
        if ea is None:
            return default
        self.used.add(ea)
        return ea


def code_sha256(built):
    """SHA-256 of all the checker sees of a source: the linked bytes with their addresses - calls and data resolved -,
    the range placed and the string literals"""
    h = hashlib.sha256(json.dumps(list(built.placed)).encode())
    for part in (built.code, getattr(built.code, "literals", None) or {}):
        h.update(b"|")
        for at in sorted(part):
            h.update(b"%x:%s;" % (at, bytes(part[at]).hex().encode()))
    return h.hexdigest()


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
        self.names = {}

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
            built, aliases = self.build(addr, source, text)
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
        if rec["verdict"] == "proven":
            rec["inputs"] = {"code_sha256": code_sha256(built)} | {k: res[k] for k in INPUTS if k in res}
        return rec

    def build(self, addr, source, text):
        """(the source compiled and linked as the solution does, the aliases its link used)"""
        nm, tree = self.cfg.naming, source_tree(source)  # a wave's src/: its own headers and functions
        own = tree.parent / "include"
        inc = ([own] if own.is_dir() and tree.parent != self.cfg.sol else []) + list(self.inc)
        if tree not in self.names:
            # a source waiting in a wave counts too: an admitted header may declare its function, and the link takes
            # the program's own code for it (rt wave pending), as the check does
            self.names[tree] = {**sources.entries_by_name(nm, *self.cfg.wave_sources()),
                                **sources.entries_by_name(nm, self.cfg.src, tree)}
        if (tree, "overloads") not in self.names:
            self.names[(tree, "overloads")] = {**sources.overloads(nm, *self.cfg.wave_sources()),
                                               **sources.overloads(nm, self.cfg.src, tree)}
        aliases = SolutionAliases(self.aliases, self.names[tree], self.names[(tree, "overloads")])
        return self.source.build(text, addr, inc, aliases, self.rt, eh=addr in self.framed), aliases

    def moved(self, proofs, jobs=JOBS):
        """{entry: why it needs a check, None while its proof holds} of (entry, source, the inputs of its proof): it
        holds while the source gives the code that was proven, the facts of the database read as they did and no rule
        it used was found unsound since. Compiles only"""
        def code(p):
            ea, source, made = p
            if not made:
                return "no inputs of its proof are kept yet"
            try:
                built, _ = self.build(ea, Path(source), sources.read(source).replace("\r\n", "\n"))
            except self.E.EquivError as e:
                return f"it does not build: {' '.join(str(e).split())[:200]}"
            return None if code_sha256(built) == made["code_sha256"] else "its code changed"

        if any(made for _, _, made in proofs):
            self.source.cl_env(self.rt)  # once, before the threads
        with ThreadPoolExecutor(jobs) as ex:
            out = dict(zip((ea for ea, _, _ in proofs), ex.map(code, proofs)))
        for ea, _, made in proofs:
            if out[ea] is None:
                out[ea] = self.static.unsound(made) or (
                    None if self.static.facts_sha256(self.prog.protos, self.prog.bridge, made["facts"],
                                                     made.get("facts_values")) == made["facts_sha256"]
                    else "the database's facts changed")
        return out


def unbuilt(cfg, pairs, include, jobs=JOBS):
    """[(source, what the compiler or the link says)] of the (entry, source) pairs that do not build with the headers of
    include before the solution's"""
    c = Checker(cfg)
    c.inc = [Path(include), *c.inc]

    def one(p):
        try:
            c.build(p[0], Path(p[1]), sources.read(p[1]).replace("\r\n", "\n"))
        except c.E.EquivError as e:
            why = " ".join(str(e).split())
            # a symbol with no address the solution itself defines (a linked library's function): the source builds,
            # only this one-source link against the original cannot place it - nothing a header broke
            if re.fullmatch(r".*no address for [^ ]+", why) and not re.search(r"no address for \S*_[0-9A-Fa-f]{8}\b", why):
                return None
            return p[1], why
        return None

    c.source.cl_env(c.rt)  # once, before the threads
    with ThreadPoolExecutor(jobs) as ex:
        return [x for x in ex.map(one, pairs) if x]


def asked(lines):
    """the (entry, source) pairs of JSON lines, each when it is asked for (prove_many's queue)"""
    for ln in lines:
        if ln.strip():
            r = json.loads(ln)
            yield int(r["addr"], 16), r["source"]


def memory_gb():
    """what this process has committed, in GB; 0 where the system does not say"""
    try:
        import ctypes
        kernel = ctypes.WinDLL("kernel32")
    except (ImportError, AttributeError, OSError):
        return 0
    counters = (ctypes.c_size_t * 10)()  # PROCESS_MEMORY_COUNTERS: two DWORDs, then sizes; [8] is PagefileUsage
    kernel.GetCurrentProcess.restype = ctypes.c_void_p
    kernel.K32GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
    if not kernel.K32GetProcessMemoryInfo(kernel.GetCurrentProcess(), counters, ctypes.sizeof(counters)):
        return 0
    return counters[8 if ctypes.sizeof(ctypes.c_size_t) == 8 else 8] / (1 << 30)


def watch_memory(checker, now):
    """a thread that keeps one check from taking the machine's memory: past GIVE_UP_GB the check's deadline is now,
    past STOP_GB (a term or a solver query that never looks at it) its record is printed and the process ends"""
    def run():
        while True:
            time.sleep(1)
            gb = memory_gb()
            if gb > GIVE_UP_GB and checker.static.DEADLINE[0] is not None:
                checker.static.DEADLINE[0] = 1.0
            if gb > STOP_GB and now:
                ea, source = now[0]
                print(json.dumps({"addr": f"0x{ea:08x}", "name": None, "source": Path(source).as_posix(),
                                  "source_sha256": hashlib.sha256(Path(source).read_bytes()).hexdigest(),
                                  "verdict": "out of scope", "why": f"the check took more than {STOP_GB} GB of memory",
                                  "last": True}), flush=True)
                os._exit(3)
    threading.Thread(target=run, daemon=True).start()


def prove(cfg, pairs, budget=None, as_json=False):
    """the checks of (entry, source) pairs in this process, printed as they come; the worst verdict's exit code"""
    t0 = time.time()
    checker = Checker(cfg)
    compiler = checker.compiler() if as_json else None
    if not as_json:
        print(f"ready in {time.time() - t0:.1f} s", flush=True)
    worst, now = 0, []
    if as_json:
        watch_memory(checker, now)
    for ea, source in pairs:
        now[:] = [(ea, Path(source).resolve())]
        rec = checker.check(ea, Path(source).resolve(), budget)
        now.clear()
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


def prove_many(cfg, pairs, jobs=JOBS, budget=None, said=lambda rec: None, partial=False):
    """the records of (entry, source) pairs, checked by `jobs` processes that take the next one from a common queue, the
    longest sources first; said(record) as each comes. A process that ends early, or is stopped after far more time
    than its check may take, loses that entry and another goes on - no verdict is missing silently: an error, or with
    partial the lost entries printed and the other records returned"""
    size = lambda p: Path(p[1]).stat().st_size if Path(p[1]).is_file() else 0
    todo, lock = deque(sorted(pairs, key=size, reverse=True)), threading.Lock()
    cmd = [sys.executable, str(ROOT / "rt.py"), "-p", cfg.project, "wave", "--solution", str(cfg.sol), "prove",
           "--pairs", "-", "--json"] + (["--budget", str(budget)] if budget else [])
    out, why = [], []

    def ask(p, pair, limit):
        stop = threading.Timer(limit, p.kill)
        stop.start()
        try:
            p.stdin.write(json.dumps({"addr": f"0x{pair[0]:08x}", "source": str(pair[1])}) + "\n")
            p.stdin.flush()
            return next((json.loads(ln) for ln in p.stdout if ln.startswith("{")), None)
        except OSError:
            return None
        finally:
            stop.cancel()

    def work():
        answered = True
        while answered and todo:  # (a process that never answers is not started again)
            answered = False
            with tempfile.TemporaryFile("w+", encoding="utf-8", errors="replace") as err:
                p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err, text=True,
                                     encoding="utf-8", errors="replace")
                try:
                    while True:
                        with lock:
                            pair = todo.popleft() if todo else None
                        if pair is None:
                            return
                        rec = ask(p, pair, (0 if answered else START_S) + (budget or BUDGET_S) + 120)
                        if rec is None:
                            break
                        answered = True
                        last = rec.pop("last", False)
                        with lock:
                            out.append(rec)
                            said(rec)
                        if last:  # (it ended itself: the next entry goes to a new process)
                            break
                finally:
                    try:
                        p.stdin.close()
                    except OSError:
                        pass
                    p.wait()
                    p.stdout.close()
                err.seek(0)
                why.append(err.read().strip()[-400:])

    n = max(1, min(jobs, len(pairs)))
    with ThreadPoolExecutor(n) as ex:
        for done in [ex.submit(work) for _ in range(n)]:
            done.result()
    lost = {f"0x{ea:08x}" for ea, _ in pairs} - {r["addr"] for r in out}
    if lost:
        text = (f"a checker process ended without a record for {', '.join(sorted(lost))}: "
                + (" | ".join(x for x in why if x) or "no message"))
        if not partial:
            raise WaveError(text)
        print(text)
    return sorted(out, key=lambda r: r["addr"])
