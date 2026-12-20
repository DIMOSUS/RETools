"""RETools: a Ghidra project served to the command line and to AI agents (see README.md).

    rt new <name> <binary> [--lang x86:LE:32:default] [--cspec windows] [--no-analysis]
    rt attach <name> --dir <ghidra project dir> --gpr <project name> --program <program> [--journal <csv>]
    rt use <name>                      default project (or env RT_PROJECT, or -p <name>)
    rt list | status
    rt start | stop                    the bridge (queries start it themselves)
    rt info
    rt decomp <addr|name> [--timeout S] pseudo-C (decompiler limit, default 60 s)
    rt dis <addr|name> [-n N]          a function, or N instructions from the address
    rt xrefs <addr|name> [--from | --from-function]
    rt callers | callees <addr|name>
    rt resolve <addr|name>             what is there: function+offset, symbol, comments
    rt data <addr|name>                defined data and its value
    rt functions [regex] [--named] [-l N]
    rt names [regex] [--user] [-l N]
    rt strings [regex] [-l N] [--no-refs]
    rt bytes <addr|name> [-n LEN]
    rt search "8B 4C 24 ?? E8" [-l N]
    rt rename <addr|name> <New::name> [--label|--func] [-c comment] [--dry]   (a function's comment: plate)
    rt comment <addr|name> <text> [--type pre|eol|post|plate|repeatable] [--append] [--dry]
    rt undo [--list] [--id ID]         take back the newest rename/comment request (or ID): checked, journal fixed
    rt insn <regex> [--at func] [-l N] instructions whose text matches ("CMP .*,0x20$"), in a function or all
    rt find <regex> [-l N]             the findings in the base: comments, signatures, struct fields
    rt note <addr> hypothesis|verified|question <text> [--evidence a,b]   why a name: kept in notes.jsonl
    rt notes [regex]                   the notes; summary shows a function's own
    rt health                          versions, program identity, journal, undo history
    rt header <out.h> [--types R] [--funcs R] [--globals R] [--no-adapters] [--archives]   types, functions, globals,
                                       register-convention adapters (x86); functions as
                                       `Name_addr` / `using Name_fn = ret (conv *)(args)` (named ones; --funcs "" none)
    rt match <addr> <file.cpp> [--cl DIR] [--flags F] [--json]   does the C++ compile to the function byte for byte
    rt libmatch <lib|obj> [--exe P] [--member RE] [--min-bytes N] [--json F] [--apply [--create]]   the functions that
                                       are a static library's, byte for byte with consistent relocations (libmatch.py)
                                       (the tool's verdict, logged to match/runs.jsonl; rt_match.py)
                       [--ltcg [--link DIR] [--defs F]... [--stubs F]...]   cl /GL + link /LTCG with the callees'
                                       bodies and globals as context (an LTCG object of the program)
    rt pair match <source> [--source-funcs F] [--funcs F] [--library NS,..] [--out DIR]   the functions and globals
                                       of another build (project <source>) paired with this one's (rt_pair.py)
    rt pair diff <source> --source-export D --export D   the pairs classed by their decompilations (RtExportDecomp)
    rt pair port <source> [--strict]   <source>'s journals (names, plates, signatures, call sites, data, types)
                                       carried over by the pairs, for rt apply after a review
    rt unpack run EXE --oep A --out DIR | iat DIR | build DIR -o OUT.exe   a packed 32-bit program run to its
                                       original entry point, dumped, its imports rebuilt, made an exe again
    rt reach <solution> [--config Release|Unproven] [-o reach.tsv] [--why A]   which of the original's code the
                                       build can still run: per function replaced, live (and how), dead (rt_reach.py)
    rt ptrtables [--min 2] [--funcs F] [-o F]   runs of function entries in the data sections (4-byte pointers, 8 in
                                       x64): vtables without RTTI, callback tables, their unnamed methods (rt_bytes.py)
    rt bytepatch IN OUT TABLE [ID ...]  byte patches (id, address, old, new) onto a copy, each checked against the
                                       old bytes first; one that does not find them refuses the run
    rt proxy DLL --payload hook.dll [--exe game.exe] --out DIR [--build]   a proxy for a system DLL the program
                                       loads from its folder: exports passed on, your DLL loaded (runtime/: hooks,
                                       a crash log to build into it)
    rt watch --launch CMD | --name EXE | --pid N [--log F]   exceptions, debug output and the exit code, as a
                                       debugger from outside
    rt rsrc list|strings|put-strings|extract [FILE] ...   a PE file's resources (default the project's binary):
                                       the string tables out to a TSV and back in, icons and version as files
    rt pair gaps <source>              candidates for the unpaired functions by the object files' order
    rt pair shifts <source> [--min-votes N]   where struct layouts moved, by the pairs' field offsets
    rt vsproj <dir> [--force]         a Visual Studio solution: the program from its MASM export (byte for byte) and
                                       C++ in place of functions, one at a time (rt_vs.py); --only proven: just
                                       src/proven and src/unproven/static again, on gen/ of the last full run
    rt equiv capture <addr...> | --targets F --launch "cmd" | --pid N [--max M] [--patience P] [--budget B] [--seconds S]
                                       snapshots at the functions' entries in the running program (rt_equiv.py)
    rt equiv list [addr...]            the snapshots taken, by function and how their runs ended
    rt equiv boundary                  the table of calls out (imports, call sites' prototypes) made again
    rt equiv run <addr> [--exe NEW | --src F [--sol D]] [--json]   the original and the new code on every snapshot:
                                       equivalent / differs (the first difference) / inconclusive
    rt equiv mutate <addr> [--src F] [--limit N]   the check's strength: faults put in the verified source one at a
                                       time, compiled, run against the snapshots - the share found
    rt funclist <out.txt>              every function: entry, extent, first byte, name, flags (for coverage tools)
    rt mark <addr> todo|rewritten|verified|skip [--where file:line] [--by run,run] [--note text]
    rt progress [--status S] [regex] [--scan DIR]   counts and entries; --scan: "RT: verified 0x4DD510 by r3" tags
    rt coverage import <run> <file> [--format auto|text|drcov] [--module NAME]
    rt coverage [list] | of <addr> | stats [run]   which runs entered which functions
    rt sig <addr|name> "<C prototype>"            registers: "int __usercall f@<eax>(int a@<ecx>, Foo *p)"
    rt settype <addr|name> "<type>"
    rt mkfunc <addr> [name]
    rt vtbltype <vtable> <Class>       <Class>Vtbl from the slot functions (each with its convention), set as the
                                       class's first field: icalls proves calls through <Class> *
    rt code <addr>                     disassemble without a function: code no flow reaches (after a call that
                                       does not return, helpers nothing calls), journaled
    rt icalls <func|call> | --all [-r REGEX] [--convention __stdcall|__cdecl] [--csv file] [--apply]
                                       indirect calls: existing overrides, PUSH-word suggestions and ambiguity reasons
    rt callsig <call> ["<prototype>"] [--replace|--clear]   Ghidra Override Signature, journaled per call site
    rt abi <addr> | --all [-r R] [--unsigned] [--tsv f] [--csv f --min high]   the calling convention the code
                                       shows: input registers (liveness, callers that set them), stack slots, RET N,
                                       EAX used after the call -> a prototype; --csv: a signature journal for rt apply;
                                       --conflicts: set signatures the code contradicts, merged with its placement
    rt deps [ns] [--depth N] [-l N]     subsystems (namespaces): calls between them, globals they share; with ns:
                                       its entries from outside, what it calls outside, the globals it shares
    rt cases <func|jmp> [--names T --base N] [--table T --count N --index I] [--apply [--prefix NS]]   the cases of
                                       its switches: value, target, a name from a string-pointer table, what each calls;
                                       --apply: labels on the targets, targets outside the function joined (journaled)
    rt gaps [--min N] [--code] [-l N]  executable ranges outside every function: instructions, data, undefined,
                                       padding, the entry a mkfunc would take, references to the start
    rt merge <addr> <parent> | --data  a function that is a piece of <parent> (split tail, switch case): removed,
                                       the parent's body recomputed; --data: removed and its bytes cleared
    rt declare "<C declarations>"      struct/typedef/enum into the program (or -f file.h)
    rt type <name>                     a type's layout (program, else Windows/C archives)
    rt summary <addr|name>             a function without its C: signature, callers, callees, strings, globals
    rt vtable <addr|Class::vftable>    the slots of a vftable: offset, target, function
    rt read <addr> [u8|i8|u16|i16|u32|i32|u64|f32|f64|ptr|str] [-n N]   values (ptr: with names)
    rt field <Struct> <offset> "<type>" <name> [-c comment] [--size N]  one field; the struct made / grown as needed
    rt typeimport <name>               copy a type from Ghidra's Windows/C archives
    rt apply <file>... [--journal]     names CSV (address,kind,name,comment; kind func|label|comment) and the
                                       journal's other files (_types.h, _data.csv, _signatures.csv, _comments.csv),
                                       applied in that order whatever the order given
    rt export <csv> [--all]            user names (or every non-default name) to a CSV
    rt script <Script.java> [args...]  run a headless script on the project (bridge must be stopped)
    rt net ... | rt xnb ...            .NET / XNA / MonoGame games, no Ghidra: rt net -h (rt_net.py)
    rt fx dump|build ...               MonoGame effects (MGFX): dump a game's, build from HLSL: rt fx -h (rt_fx.py)
Addresses: 0x401000, 401000, FUN_00401000, a symbol, Class::method.
"""
import argparse
import csv
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TOOLS = ROOT / "tools"
GHIDRA = TOOLS / "ghidra_12.1.4_PUBLIC"
JDK = TOOLS / "jdk-21.0.12.1+1"
SCRIPTS = ROOT / "ghidra_scripts"
PROJECTS = ROOT / "projects"
CURRENT = ROOT / ".current"
HEADLESS = GHIDRA / "support" / "analyzeHeadless.bat"
START_TIMEOUT = 180  # s: opening an analysed program takes 4-10 s (20 thousand functions); an import is `rt new`


class RtError(Exception):
    pass


# ---------------------------------------------------------------- projects
def project_dir(name):
    return PROJECTS / name


def load_project(name):
    f = project_dir(name) / "rt.json"
    if not f.exists():
        known = ", ".join(sorted(p.name for p in PROJECTS.glob("*") if (p / "rt.json").exists())) or "none"
        raise RtError(f"no project '{name}' (known: {known}); see 'rt new' / 'rt attach'")
    cfg = json.loads(f.read_text(encoding="utf-8"))
    cfg["name"] = name
    return cfg


def save_project(name, cfg):
    d = project_dir(name)
    d.mkdir(parents=True, exist_ok=True)
    cfg = {k: v for k, v in cfg.items() if k != "name"}
    (d / "rt.json").write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")


def default_project(explicit=None):
    if explicit:
        return explicit
    if os.environ.get("RT_PROJECT"):
        return os.environ["RT_PROJECT"]
    if CURRENT.exists():
        n = CURRENT.read_text(encoding="utf-8").strip()
        if n:
            return n
    raise RtError("no project chosen: rt use <name>, -p <name> or env RT_PROJECT")


def ghidra_env():
    env = dict(os.environ)
    env["JAVA_HOME"] = str(JDK)
    env["PATH"] = str(JDK / "bin") + os.pathsep + env.get("PATH", "")
    return env


def headless(cfg, extra, log=None, background=False):
    cmd = [str(HEADLESS), cfg["ghidra_dir"], cfg["ghidra_project"]] + extra
    kw = dict(env=ghidra_env(), cwd=str(ROOT))
    if background:
        flags = 0x00000200 | 0x08000000  # CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW (cmd dies when detached)
        out = open(log, "w", encoding="utf-8", errors="replace")
        return subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                creationflags=flags, **kw)
    return subprocess.run(cmd, **kw).returncode


# ---------------------------------------------------------------- bridge
def state_file(cfg):
    return project_dir(cfg["name"]) / "bridge.state.json"


def _read_state(cfg):
    f = state_file(cfg)
    if not f.exists():
        return None
    try:
        return json.loads(f.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


# a reply may take long: a big function's decompilation, a batch of thousands of names
CALL_TIMEOUT = float(os.environ.get("RT_TIMEOUT", "600"))


class Bridge:
    def __init__(self, cfg, state):
        self.cfg, self.state = cfg, state
        self.last_rev = None  # the database's modification number of the last answer (None: an older bridge)
        self.last_abi_rev = None  # its abi_rev: moved with rev but by a comment (None: a bridge without it)
        self.sock = socket.create_connection(("127.0.0.1", state["port"]), timeout=10)
        self.rf = None
        try:
            self.sock.settimeout(CALL_TIMEOUT)
            self.rf = self.sock.makefile("r", encoding="utf-8", newline="\n")
        except Exception:
            self.close()
            raise

    def call(self, op, rpc_timeout=None, **args):
        """args go to the bridge as they are (decomp's own "timeout" among them); rpc_timeout is how long
        this client waits for the reply - never shorter than an operation's own limit."""
        args = {k: v for k, v in args.items() if v is not None}
        wait = rpc_timeout or CALL_TIMEOUT
        if isinstance(args.get("timeout"), (int, float)):
            passes = 2 if op == "callsig" and args.get("verify") else 1
            wait = max(wait, passes * args["timeout"] + 30)
        req = {"token": self.state["token"], "op": op, "args": args}
        self.sock.settimeout(wait)
        try:
            self.sock.sendall((json.dumps(req, ensure_ascii=False) + "\n").encode("utf-8"))
            line = self.rf.readline()
        except socket.timeout:
            # a late reply would answer the next request: drop the connection
            self.close()
            raise RtError(f"no answer to '{op}' in {wait:.0f} s (RT_TIMEOUT); connection dropped")
        if not line:
            raise RtError("the bridge closed the connection (see projects/<name>/bridge.log)")
        resp = json.loads(line)
        if not resp.get("ok"):
            raise RtError(resp.get("error", "error"))
        self.last_rev = resp.get("rev")
        self.last_abi_rev = resp.get("abi_rev")
        return resp.get("result")

    def close(self):
        for x in (self.rf, self.sock):  # the reader holds the socket open too
            try:
                if x is not None:
                    x.close()
            except OSError:
                pass


def _serves_other(cfg, st):
    """-> what the running bridge serves when that is not the database rt.json names (a project re-attached
    while its bridge ran), else None. A bridge older than these state fields is not checked."""
    same = os.path.normcase(os.path.abspath(st.get("ghidra_dir", cfg["ghidra_dir"]))) == \
        os.path.normcase(os.path.abspath(cfg["ghidra_dir"]))
    if same and st.get("ghidra_project", cfg["ghidra_project"]) == cfg["ghidra_project"] and \
            st.get("program", cfg["program"]) == cfg["program"]:
        return None
    return f"{st.get('ghidra_dir')}\\{st.get('ghidra_project')}.gpr : {st.get('program')}"


def _pid_alive(pid):
    """the process exists and has not exited (never signals it: os.kill on Windows terminates)"""
    if not isinstance(pid, int) or pid <= 0:
        return False
    if os.name == "nt":
        import ctypes
        k = ctypes.windll.kernel32
        h = k.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return False
        try:
            code = ctypes.c_ulong()
            return bool(k.GetExitCodeProcess(h, ctypes.byref(code))) and code.value == 259  # STILL_ACTIVE
        finally:
            k.CloseHandle(h)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def try_connect(cfg, check=True):
    """check: refuse a live bridge that serves another database than rt.json names - its writes would go there.
    stop_bridge passes False: stopping that bridge is the way out."""
    st = _read_state(cfg)
    if not st:
        return None
    try:
        b = Bridge(cfg, st)
    except (OSError, ValueError, KeyError):
        return None
    try:
        b.call("ping", rpc_timeout=10)
    except (OSError, RtError, ValueError):
        b.close()
        if not _pid_alive(st.get("pid")):
            return None
        # alive but not answering (a long operation or a collection pause in the JVM): taking it for dead would
        # remove its state file and start a second Ghidra that the project lock refuses, the first one orphaned
        try:
            b = Bridge(cfg, st)
            b.call("ping", rpc_timeout=CALL_TIMEOUT)
        except (OSError, RtError, ValueError) as e:
            b.close()
            raise RtError(f"the bridge of '{cfg['name']}' (pid {st.get('pid')}) is running but does not answer "
                          f"({e}); wait for it or end that process") from None
    other = _serves_other(cfg, st) if check else None
    if other:
        b.close()
        raise RtError(f"the bridge of '{cfg['name']}' serves {other}, not the database in its rt.json "
                      f"({cfg['ghidra_dir']}\\{cfg['ghidra_project']}.gpr : {cfg['program']}): rt -p {cfg['name']} stop")
    return b


class StartLock:
    """One starter per project: clients cold-starting together (two MCP servers, CLI + agent) would each
    launch Ghidra on one database. The lock is an OS byte-range lock - released when its process dies."""

    def __init__(self, cfg):
        self.path = project_dir(cfg["name"]) / "bridge.start.lock"
        self.f = None

    def __enter__(self):
        import msvcrt
        self.f = open(self.path, "a+b")
        t0 = time.time()
        while True:
            try:
                self.f.seek(0)
                msvcrt.locking(self.f.fileno(), msvcrt.LK_NBLCK, 1)
                return self
            except OSError:
                if time.time() - t0 > START_TIMEOUT:
                    self.f.close()
                    raise RtError(f"another client has been starting the bridge for {START_TIMEOUT} s")
                time.sleep(0.3)

    def __exit__(self, *exc):
        import msvcrt
        try:
            self.f.seek(0)
            msvcrt.locking(self.f.fileno(), msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
        self.f.close()


def start_bridge(cfg, quiet=False):
    b = try_connect(cfg)
    if b:
        return b
    with StartLock(cfg):
        b = try_connect(cfg)  # whoever held the lock may have started it meanwhile
        return b if b else _launch(cfg, quiet)


def _launch(cfg, quiet):
    st = state_file(cfg)
    if st.exists():
        st.unlink()
    journal = cfg.get("journal") or "-"
    log = project_dir(cfg["name"]) / "bridge.log"
    extra = ["-process", cfg["program"], "-noanalysis", "-scriptPath", str(SCRIPTS),
             "-postScript", "RtBridge.java", str(st), journal]
    if not quiet:
        print(f"rt: starting the Ghidra bridge for '{cfg['name']}' (log: {log})", file=sys.stderr)
    proc = headless(cfg, extra, log=log, background=True)
    t0 = time.time()
    while time.time() - t0 < START_TIMEOUT:
        if st.exists():
            b = try_connect(cfg)
            if b:
                if not quiet:
                    print(f"rt: bridge ready in {time.time() - t0:.0f} s", file=sys.stderr)
                return b
        if proc.poll() is not None:
            tail = log.read_text(encoding="utf-8", errors="replace").splitlines()[-25:]
            raise RtError("the bridge exited:\n" + "\n".join(tail))
        time.sleep(0.5)
    raise RtError(f"the bridge did not start in {START_TIMEOUT} s (see {log})")


def connect(name, autostart=True, quiet=False):
    cfg = load_project(name)
    b = try_connect(cfg)
    if b or not autostart:
        return b
    return start_bridge(cfg, quiet=quiet)


def set_aside_history(cfg):
    """A project re-attached to another database: what belonged to the old one (undo history, notes, progress,
    coverage, a journal kept in the project folder) moves to <project>/replaced-<time>/ - replayed or undone
    against the new database it would hit other functions. -> the folder, or None if there was nothing."""
    d = project_dir(cfg["name"])
    j = Path(cfg.get("journal") or d / "names.csv")
    picked = [d / n for n in ("undo.jsonl", "notes.jsonl", "progress.json", "coverage")]
    if j.parent.resolve() == d.resolve():
        picked += list(d.glob(j.stem + ".csv")) + list(d.glob(j.stem + "_*")) + list(d.glob(j.stem + "*.undo-bak"))
    picked = [p for p in dict.fromkeys(picked) if p.exists()]
    if not picked:
        return None
    to = d / f"replaced-{time.strftime('%Y%m%d-%H%M%S')}"
    to.mkdir()
    for p in picked:
        p.replace(to / p.name)
    return to


def stop_bridge(cfg):
    b = try_connect(cfg, check=False)
    if not b:
        return False
    try:
        b.call("shutdown", rpc_timeout=120)  # waits for a running operation
    except (RtError, OSError):
        pass
    b.close()
    t0 = time.time()
    while state_file(cfg).exists() and time.time() - t0 < 60:
        time.sleep(0.3)
    return True


# ---------------------------------------------------------------- CSV names
# ---------------------------------------------------------------- journals
# What the bridge writes and `rt apply` reads back (the order is the order of applying):
#   <stem>_types.h          C declarations                      -> declare
#   names (<journal>)       address,kind,name,comment           -> rename (func|label), comment (pre)
#   <stem>_data.csv         address,type                        -> settype
#   <stem>_signatures.csv   address,function,prototype          -> signature
#   <stem>_comments.csv     address,type,text                   -> comment (eol|post|plate|repeatable)
#   <stem>_callsites.csv    address,prototype                   -> callsig (empty prototype: clear override)
def journal_kind(path):
    if str(path).lower().endswith((".h", ".hpp")):
        return "types"
    with open(path, encoding="utf-8-sig") as f:
        for ln in f:
            if ln.strip() and not ln.lstrip().startswith("#"):
                head = [c.strip().lower() for c in next(csv.reader([ln]))]
                break
        else:
            return "names"
    return {("address", "type"): "data", ("address", "prototype"): "callsites", ("address", "function", "prototype"): "signatures",
            ("address", "type", "text"): "comments"}.get(tuple(head), "names")


APPLY_ORDER = {"types": 0, "names": 1, "data": 2, "signatures": 3, "comments": 4, "callsites": 5}


def csv_records(lines):
    """Physical lines -> CSV records, skipping blank and '#' lines only between records: inside a quoted field
    (a multi-line comment) they are text. A record ends where its quotes balance ("" inside a field is even)."""
    rec = ""
    for ln in lines:
        if not rec and (not ln.strip() or ln.lstrip().startswith("#")):
            continue
        rec += ln
        if rec.count('"') % 2 == 0:
            yield rec
            rec = ""
    if rec:
        yield rec  # an unclosed quote: csv.reader reads it as far as it goes


def journal_items(path, log=False, delta=0):
    """-> [(key, {op, args})] for one journal file. delta: added to every hex address (rt apply --rebase);
    an address given as a symbol name stays as it is."""
    kind = journal_kind(path)
    if kind == "types":
        text = Path(path).read_text(encoding="utf-8-sig")
        return [(f"{path}", {"op": "declare", "args": {"c": text, "log": log}})] if text.strip() else []
    with open(path, encoding="utf-8-sig", newline="") as f:
        lines = list(csv_records(f))
    out = []
    for r in csv.reader(lines):
        if not r or r[0].strip().lower() == "address":
            continue
        r += [""] * (4 - len(r))
        at = r[0].strip()
        if delta and re.fullmatch(r"(0x)?[0-9a-fA-F]+", at):
            at = f"0x{int(at, 16) + delta:08x}"
        if kind == "data":
            out.append((f"{at} {r[1]}", {"op": "settype", "args": {"at": at, "type": r[1], "log": log}}))
        elif kind == "signatures" and r[1].strip() == "keepregs":  # registers the function keeps ("" none)
            args = {"at": at, "regs": r[2], "log": log} if r[2].strip() else {"at": at, "clear": True, "log": log}
            out.append((f"{at} keepregs", {"op": "keepregs", "args": args}))
        elif kind == "signatures" and r[1].strip() == "vtbltype":  # a class's vtable type, after the signatures
            out.append((f"{at} vtbltype {r[2]}", {"op": "vtbltype", "args": {"at": at, "name": r[2].strip(), "log": log}}))
        elif kind == "signatures":
            out.append((f"{at} {r[1]}", {"op": "signature", "args": {"at": at, "prototype": r[2], "log": log, "exact": True}}))
        elif kind == "callsites":
            args = {"at": at, "log": log, "replace": True}
            args.update({"prototype": r[1]} if r[1].strip() else {"clear": True})
            out.append((f"{at} callsig", {"op": "callsig", "args": args}))
        elif kind == "comments":
            out.append((f"{at} {r[1]}", {"op": "comment", "args": {"at": at, "type": r[1], "text": r[2], "log": log}}))
        else:
            k, name, comment = r[1].strip() or "func", r[2].strip(), r[3]
            if k == "comment":
                out.append((f"{at} comment", {"op": "comment", "args": {"at": at, "text": comment, "type": "pre", "log": log}}))
            elif k == "func" and not name:
                out.append((f"{at} mkfunc", {"op": "mkfunc", "args": {"at": at, "log": log}}))
            elif k == "code":  # code outside every function, disassembled where no flow reaches
                out.append((f"{at} code", {"op": "code", "args": {"at": at, "log": log}}))
            elif k == "flow":  # name: a case target the switch's JMP reaches
                to = name
                if delta and re.fullmatch(r"(0x)?[0-9a-fA-F]+", to):
                    to = f"0x{int(to, 16) + delta:08x}"
                out.append((f"{at} flow", {"op": "flow", "args": {"at": at, "to": to, "log": log}}))
            elif k == "callref":  # name: the function a call through a pointer reaches
                to = name
                if delta and re.fullmatch(r"(0x)?[0-9a-fA-F]+", to):
                    to = f"0x{int(to, 16) + delta:08x}"
                out.append((f"{at} callref", {"op": "callref", "args": {"at": at, "to": to, "log": log}}))
            elif k == "fixup":  # name: the call fixup ("" none), comment: its p-code when the program installs it
                args = {"at": at, "name": name, "log": log}
                args.update({"body": comment} if comment else {})
                args.update({} if name else {"clear": True})
                out.append((f"{at} fixup", {"op": "fixup", "args": args}))
            elif k in ("ref", "noref"):  # name: the address an operand holds, comment: the operand's index
                to = name
                if delta and re.fullmatch(r"(0x)?[0-9a-fA-F]+", to):
                    to = f"0x{int(to, 16) + delta:08x}"
                out.append((f"{at} {k}", {"op": "dataref", "args": {"at": at, "to": to, "operand": int(comment or -1),
                                                                   "clear": k == "noref", "log": log}}))
            elif k == "merge":  # name: the parent's address, or "data"
                if name == "data":
                    out.append((f"{at} merge", {"op": "merge", "args": {"at": at, "data": True, "log": log}}))
                else:
                    if delta and re.fullmatch(r"(0x)?[0-9a-fA-F]+", name):
                        name = f"0x{int(name, 16) + delta:08x}"
                    out.append((f"{at} merge", {"op": "merge", "args": {"at": at, "parent": name, "log": log}}))
            elif k in ("func", "label"):
                args = {"at": at, "name": name, "kind": k, "log": log}
                if comment:
                    args["comment"] = comment
                out.append((f"{at} {name}", {"op": "rename", "args": args}))
            # other kinds: notes, not applied
    return out


def icalls_summary(rows):
    groups = {}
    for row in rows:
        key = row["entry"]
        g = groups.setdefault(key, {"entry": key, "function": row["function"], "calls": 0,
                                   "ready": 0, "resolved": 0, "ambiguous": 0, "overridden": 0, "reasons": {}})
        g["calls"] += 1
        g[row["status"]] = g.get(row["status"], 0) + 1
        for reason in set(row.get("reasons", [])):
            g["reasons"][reason] = g["reasons"].get(reason, 0) + 1
    for g in groups.values():
        g["reasons"] = dict(sorted(g["reasons"].items(), key=lambda p: (-p[1], p[0])))
    return sorted(groups.values(), key=lambda g: int(g["entry"], 16))


VSWHERE = Path("C:/Program Files (x86)/Microsoft Visual Studio/Installer/vswhere.exe")
# nothing the linker adds on its own: no debug directory, no tool-version or volatile-metadata records, no relocations
ASM_LINK = ("/NODEFAULTLIB /ENTRY:start /SUBSYSTEM:WINDOWS /FIXED "
            "/NOCOFFGRPINFO /EMITTOOLVERSIONINFO:NO /EMITVOLATILEMETADATA:NO")


def vcvars_bat():
    """the current Visual Studio's vcvarsall.bat (retools.platform.msvc), RtError without one"""
    from retools.platform import msvc
    try:
        return msvc.vcvars_bat()
    except msvc.ToolchainError as e:
        raise RtError(str(e)) from None


def pe_sections(path):
    """{name: (rva, virtual size, raw bytes)} of a PE file (the raw data as in the file)"""
    from retools.formats import pe
    d = Path(path).read_bytes()
    return {s.name("utf-8", "replace"): (s.rva, s.vsize, s.file_bytes(d)) for s in pe.parse(d).sections}


def pe_alignment(path):
    """(SectionAlignment, FileAlignment) of a PE32 image"""
    from retools.formats import pe
    lay = pe.parse(Path(path).read_bytes())
    return lay.section_alignment, lay.file_alignment


def layout_problems(orig, rebuilt):
    """what keeps the rebuilt image from having the original's layout: a section missing, added, at another RVA, or
    smaller in memory (more is the file's own padding: Ghidra's block is the larger of raw and virtual size)"""
    o, n = pe_sections(orig), pe_sections(rebuilt)
    p = [f"{name}: missing" for name in o if name not in n]
    p += [f"{name}: not in the original" for name in n if name not in o]
    for name, (va, vs, _) in o.items():
        if name in n:
            va2, vs2, _ = n[name]
            if va2 != va:
                p.append(f"{name}: at rva {va2:#x}, the original {va:#x}")
            if vs2 < vs:
                p.append(f"{name}: virtual size {vs2:#x}, the original {vs:#x}")
    return p


def compare_sections(orig, rebuilt, base, show=20):
    """every section of orig against rebuilt, over its initialized part: differing runs as (va, orig, rebuilt);
    layout: what differs in the section table (identical needs both empty)"""
    o, n = pe_sections(orig), pe_sections(rebuilt)
    out = {"sections": [], "differ": 0, "layout": layout_problems(orig, rebuilt)}
    for name, (va, vs, raw) in o.items():
        row = {"name": name, "rva": hex(va)}
        if name not in n:
            row["missing"] = True
            out["sections"].append(row)
            out["differ"] += min(vs, len(raw))
            continue
        va2, vs2, raw2 = n[name]
        size = min(vs, len(raw))
        a, c = raw[:size], raw2[:size].ljust(size, b"\0")
        runs = []
        if va2 != va:
            row["rebuilt_rva"] = hex(va2)
        if a != c:
            for i in range(size):
                if a[i] != c[i]:
                    if runs and i <= runs[-1][1] + 4:
                        runs[-1][1] = i
                    else:
                        runs.append([i, i])
        row.update(compared=size, differ=sum(e - s + 1 for s, e in runs), runs=len(runs),
                   first=[{"va": hex(base + va + s), "orig": a[s:e + 1][:16].hex(), "rebuilt": c[s:e + 1][:16].hex()}
                          for s, e in runs[:show]])
        out["differ"] += row["differ"] + (1 if va2 != va else 0)
        out["sections"].append(row)
    return out


def pe_take_header(orig, rebuilt, own_entry=False):
    """the rebuilt image's optional header gets the original's loader fields - versions, subsystem, stack/heap,
    DLL characteristics and every data directory but the certificates and the relocations (the sections sit at
    the same RVAs, so RVA-based tables stay valid); image base, sizes and section table stay its own; the entry point
    the original's unless own_entry (the code moved: the linker's, from the label)"""
    o, n = bytearray(Path(orig).read_bytes()), bytearray(Path(rebuilt).read_bytes())
    po, pn = (int.from_bytes(d[0x3c:0x40], "little") for d in (o, n))
    oo, on = po + 24, pn + 24
    if o[oo:oo + 2] != b"\x0b\x01" or n[on:on + 2] != b"\x0b\x01":
        raise RtError("pe_take_header: PE32 images only")
    bad = layout_problems(orig, rebuilt)
    if own_entry:  # a shifted layout: the code section is larger, still before the next one
        bad = [x for x in bad if "virtual size" not in x]
    if bad:  # the original's RVAs (entry, imports, resources, TLS) would point elsewhere in this image
        raise RtError("the rebuilt image's sections are not where the original's are: " + "; ".join(bad))
    n[pn + 22:pn + 24] = o[po + 22:po + 24]                      # file characteristics
    if not own_entry:
        n[on + 16:on + 20] = o[oo + 16:oo + 20]                  # entry point (an RVA: the sections did not move)
    n[on + 40:on + 56] = o[oo + 40:oo + 56]                      # OS / image / subsystem versions, Win32VersionValue
    n[on + 68:on + 96] = o[oo + 68:oo + 96]                      # subsystem .. NumberOfRvaAndSizes
    n[on + 96:on + 224] = o[oo + 96:oo + 224]                    # data directories
    for k in (4, 5):                                             # certificates (a file offset), base relocations
        n[on + 96 + 8 * k:on + 104 + 8 * k] = bytes(8)
    n[on + 64:on + 68] = bytes(4)                                # checksum
    Path(rebuilt).write_bytes(bytes(n))


def shift_check(orig, shifted, base, points):
    """a layout-shifted image against the original, outside the code section: every differing word must be an address
    in the code moved by 16 bytes per shift point at or before it - anything else changed that should not have"""
    o, n = pe_sections(orig), pe_sections(shifted)
    code = min(o.items(), key=lambda kv: kv[1][0])  # .text: the first section
    lo, hi = base + code[1][0], base + code[1][0] + code[1][1]
    pts = sorted(points)
    moved, other = 0, []
    for name, (va, vs, raw) in o.items():
        if name == code[0] or name not in n:
            continue
        a, c = raw[:min(vs, len(raw))], n[name][2]
        i = 0
        while i < len(a):
            if i < len(c) and a[i] == c[i]:
                i += 1
                continue
            ok = False
            for s in range(i - min(i, 3), i + 1):  # the word holding this byte starts up to 3 bytes earlier
                if s + 4 > len(a) or s + 4 > len(c):
                    continue
                v, v2 = (int.from_bytes(x[s:s + 4], "little") for x in (a, c))
                if lo <= v < hi and v2 != v and v2 - v == 16 * sum(1 for p in pts if p <= v):
                    ok, i = True, s + 4
                    moved += 1
                    break
            if not ok:
                other.append(f"{base + va + i:#010x} {name}")
                i += 1
    return {"moved": moved, "other": other[:200], "others": len(other)}


def asm_cli(cfg, b, a):
    """rt asm <dir> [--build]: the program as a MASM project; --build assembles and links it at the image base and
    compares every section with the project's binary"""
    out = Path(a.out).resolve()
    res = b.call("export_asm", out=str(out), comments=not a.no_comments, shift=a.shift, rpc_timeout=3600)
    print(f"{res['units']} code units, {res['labels']} labels; references as labels: {res['abs']} absolute, "
          f"{res['rva']} RVA, {res['rel32']} rel32, {res['rel8']} rel8; not in the bytes: {res['unmatched']}; "
          f"address-like values without a reference: {res['loose']}; pointers whose bytes read as text: "
          f"{res.get('text_like', 0)} (export.json) -> {out / 'program.asm'}")
    shift = res.get("shift_points", [])
    if a.shift:
        print(f"layout shift: 16 bytes before {len(shift)} functions ({shift[0]} .. {shift[-1]})" if shift else
              "layout shift: no room")
    if not (a.build or a.base or a.shift):
        return 0
    base = int(b.call("info")["image_base"], 16)
    at = int(a.base, 16) if a.base else base
    exe = "rebuilt.exe" if at == base else f"rebased_{at:08x}.exe"
    if shift:
        exe = f"shifted_{len(shift)}.exe" if at == base else f"shifted_{len(shift)}_{at:08x}.exe"
    sa, fa = pe_alignment(cfg["binary"])  # the original's section and file alignment: its sections' RVAs
    # a section's uninitialized tail is a section of its own in the object (not in the file): merged back at its end
    merge = "".join(f" /MERGE:{k}={v}" for k, v in res.get("merges", {}).items())
    cmd = (f'call "{vcvars_bat()}" x86 >nul && ml /nologo /c /coff /Foprogram.obj program.asm >ml.log && '
           f"link /nologo {ASM_LINK}{merge} /ALIGN:{sa} /FILEALIGN:{fa} /BASE:{at:#x} /OUT:{exe} program.obj >link.log")
    r = subprocess.run(f'cmd /s /c "{cmd}"', cwd=out, env={**os.environ, "VSLANG": "1033"})
    if r.returncode:
        logs = "".join((out / f).read_text(errors="replace") for f in ("ml.log", "link.log") if (out / f).exists())
        raise RtError("build failed:\n" + "\n".join(logs.splitlines()[:40]))
    if at != base or shift:
        # nothing to compare byte for byte: every address moved. What runs is the test - if the layout is the original's
        pe_take_header(cfg["binary"], out / exe, own_entry=bool(shift))
        if shift and at == base:
            chk = shift_check(cfg["binary"], out / exe, base, [int(x, 16) for x in shift])
            (out / "shift_check.json").write_text(json.dumps(chk, indent=1), encoding="utf-8")
            print(f"  data sections: {chk['moved']} words are code addresses moved by the shift, "
                  f"{len(chk['other'])} other differences (shift_check.json)")
        print(f"built at {at:#x}: {out / exe} (the original's loader fields taken; run it next to the original)")
        return 0
    cmp = compare_sections(cfg["binary"], out / "rebuilt.exe", base)
    # the whole file past the headers (the linker's own: DOS stub, Rich record, time stamp, versions)
    fo, fr = Path(cfg["binary"]).read_bytes(), (out / "rebuilt.exe").read_bytes()
    hdr = int.from_bytes(fo[int.from_bytes(fo[0x3c:0x40], "little") + 24 + 60:][:4], "little")  # SizeOfHeaders
    cmp["file"] = {"size": len(fr), "original_size": len(fo), "headers": hdr,
                   "differ_past_headers": sum(1 for x, y in zip(fo[hdr:], fr[hdr:]) if x != y) + abs(len(fo) - len(fr))}
    print(f"  file: {len(fr)} bytes (the original {len(fo)}), past the {hdr:#x} bytes of headers "
          f"{cmp['file']['differ_past_headers']} differ")
    for p in cmp["layout"]:
        print("  layout: " + p)
    if cmp["layout"]:
        cmp["differ"] += len(cmp["layout"])
    (out / "compare.json").write_text(json.dumps(cmp, indent=1), encoding="utf-8")
    for s in cmp["sections"]:
        print(f"  {s['name']}: " + ("missing in the rebuild" if s.get("missing") else
              f"{s['compared']} bytes compared, {s['differ']} differ in {s['runs']} runs"
              + (f", at rva {s['rebuilt_rva']} instead of {s['rva']}" if "rebuilt_rva" in s else "")))
        for f in s.get("first", [])[:5]:
            print(f"     {f['va']}  orig {f['orig']}  rebuilt {f['rebuilt']}")
    print("identical" if cmp["differ"] == 0 else
          f"DIFFERENT: {cmp['differ'] - len(cmp['layout'])} bytes, {len(cmp['layout'])} layout problems (compare.json)")
    return 0 if cmp["differ"] == 0 else 3


def journal_set(cfg):
    """the project's journal files that exist, in the order rt apply replays them (cfg["journal"] and its siblings:
    retools.core.resources)"""
    from retools.core import resources
    return resources.ProjectResources(Path(cfg["journal"]).parent, cfg["journal"]).existing("replayed")


def dump_load(path):
    """a dump_state dump as {kind: {key: value}}"""
    d = {k: {} for k in ("func", "sym", "cmt", "data", "dtype", "code", "ref")}
    for ln in open(path, encoding="utf-8"):
        o = json.loads(ln)
        k = o.pop("k")
        if k == "func":
            d[k][o["entry"]] = o
        elif k == "sym":
            d[k][(o["addr"], o["name"])] = o
        elif k == "cmt":
            d[k][(o["addr"], o["type"])] = o["text"]
        elif k == "data":
            d[k][o["addr"]] = (o["type"], o["len"])
        elif k == "dtype":
            d[k][o["path"]] = (o["len"], o["desc"])
        elif k == "code":
            d[k][o["addr"]] = o["len"]
        elif k == "ref":
            d[k][(o["from"], o["op"], o["to"])] = True
    return d


# data types a database gets on its own: arrays at the root (char[44]) and the empty placeholders rt sig makes
INCIDENTAL_TYPE = re.compile(r"^/[^/]+\[\d+\]$|^/rt_auto/")


def dump_compare(a, b, show=8):
    """(report lines, differences) of two dumps: a the working database, b the rebuild"""
    rep, total = [], 0
    a["usym"] = {k: v for k, v in a["sym"].items() if v["source"] == "USER_DEFINED"}
    b["usym"] = {k: v for k, v in b["sym"].items() if v["source"] == "USER_DEFINED"}
    for title, kind, fields in (("Functions", "func", ["name", "body", "sig", "cc", "custom", "storage", "purge", "thunk", "fixup"]),
                                ("Symbols (USER_DEFINED)", "usym", None), ("Symbols (all non-default)", "sym", None),
                                ("Comments", "cmt", None), ("Defined data", "data", None), ("Data types", "dtype", None),
                                ("Code outside functions", "code", None), ("Data references", "ref", None)):
        ea, eb = a[kind], b[kind]
        only_a = sorted(set(ea) - set(eb), key=str)
        only_b = sorted(set(eb) - set(ea), key=str)
        both = set(ea) & set(eb)
        if kind == "dtype":  # what Ghidra makes by itself is no difference
            only_a = [k for k in only_a if not INCIDENTAL_TYPE.search(k)]
            only_b = [k for k in only_b if not INCIDENTAL_TYPE.search(k)]
        rep.append(f"\n## {title}\n- in both: {len(both)}; only in the working db: {len(only_a)}; only in the rebuild: {len(only_b)}")
        n = len(only_a) + len(only_b)
        for f in fields or [None]:
            bad = sorted((k for k in both if (ea[k].get(f) != eb[k].get(f) if f else ea[k] != eb[k])), key=str)
            n += len(bad)
            rep.append(f"- {'`' + f + '`' if f else 'value'} differs: {len(bad)}")
            for k in bad[:show]:
                va, vb = (ea[k].get(f), eb[k].get(f)) if f else (ea[k], eb[k])
                rep.append(f"  - {k}: `{str(va)[:150]}` vs `{str(vb)[:150]}`")
        for lab, lst, src in (("only in the working db", only_a, ea), ("only in the rebuild", only_b, eb)):
            for k in lst[:show]:
                v = src[k]
                rep.append(f"  - {lab}: {k} `{str(v.get('name', v) if isinstance(v, dict) else v)[:120]}`")
        total += n
    return rep, total


def remove_tree(d, tries=20):
    """a temporary project's folder, once the processes that held its files (a bridge exiting) let go"""
    d = Path(d)
    assert d.resolve().parent == PROJECTS.resolve() and d.name.startswith("_")
    for _ in range(tries):
        shutil.rmtree(d, ignore_errors=True)
        if not d.exists():
            return
        time.sleep(0.5)
    print(f"rt: could not remove {d} (still in use); remove it later", file=sys.stderr)


def sha256_of(path):
    from retools.rewrite.ownership import sha
    return sha(path)


def rebuild_check(cfg, a):
    """rt rebuild-check: every journal replayed on a fresh import of the project's binary, then both databases
    dumped (dump_state, through their bridges) and compared: functions, signatures and storage, symbols, comments, data, types.
    The fresh import (Ghidra's auto-analysis: most of the time) is kept in <project>/golden and copied the next time,
    while the binary's SHA-256 matches; --fresh imports again (and renews the copy).
    Exit 0 identical, 3 different; the report goes to <project>/rebuild_check.md (or --out)"""
    tmp = "_rebuild_" + cfg["name"].lstrip("_")
    if project_dir(tmp).exists():
        if (project_dir(tmp) / "rt.json").exists():
            raise RtError(f"{project_dir(tmp)} exists (a previous check kept or interrupted): remove it first")
        remove_tree(project_dir(tmp))  # what a bridge still held when the last check cleaned up (its log)
    journals = journal_set(cfg)
    if not journals:
        raise RtError("no journal to replay")
    work = project_dir(tmp) / "check"
    golden = project_dir(cfg["name"]) / "golden"
    sha = sha256_of(cfg["binary"])
    meta = golden / "golden.json"
    have = meta.exists() and json.loads(meta.read_text(encoding="utf-8")).get("sha256") == sha
    try:
        if have and not a.fresh:
            print(f"rt: the import kept in {golden} (rt rebuild-check --fresh imports again)")
            g = json.loads(meta.read_text(encoding="utf-8"))
            shutil.copytree(golden / "ghidra", project_dir(tmp) / "ghidra")
            save_project(tmp, {"ghidra_dir": str(project_dir(tmp) / "ghidra"), "ghidra_project": g["ghidra_project"],
                               "program": cfg["program"], "binary": cfg["binary"],
                               "journal": str(project_dir(tmp) / "names.csv")})
        else:
            if main(["new", tmp, cfg["binary"]]) != 0:
                raise RtError("the fresh import failed")
            # the import as it came out of the analysis, before any journal: the next checks start from it
            if golden.exists():
                shutil.rmtree(golden)
            shutil.copytree(project_dir(tmp) / "ghidra", golden / "ghidra")
            meta.write_text(json.dumps({"sha256": sha, "ghidra_project": tmp, "binary": cfg["binary"],
                                        "made": time.strftime("%Y-%m-%d %H:%M")}, indent=1), encoding="utf-8")
        if main(["-p", tmp, "apply", *map(str, journals)]) != 0:
            raise RtError("replaying the journals failed")
        work.mkdir(parents=True, exist_ok=True)
        dumps = []
        for p in (cfg["name"], tmp):  # through each one's bridge: the working database may be in use by others
            out = work / f"{p}.jsonl"
            pc = load_project(p)
            br = start_bridge(pc, quiet=True)
            try:
                try:
                    br.call("dump_state", out=str(out), rpc_timeout=3600)
                except RtError as e:
                    if "unknown op" not in str(e):
                        raise
                    br.close()  # a bridge started before this RETools: restart it once (its clients reconnect)
                    stop_bridge(pc)
                    br = start_bridge(pc, quiet=True)
                    br.call("dump_state", out=str(out), rpc_timeout=3600)
            finally:
                br.close()
            dumps.append(out)
        rep, total = dump_compare(dump_load(dumps[0]), dump_load(dumps[1]))
        report = Path(a.out) if a.out else project_dir(cfg["name"]) / "rebuild_check.md"
        head = (f"# {cfg['name']}: working database vs rebuilt from the journals\n\n"
                f"{time.strftime('%Y-%m-%d %H:%M')}; journals: {', '.join(p.name for p in journals)}. "
                f"Verdict: {'identical' if total == 0 else f'{total} differences'}\n")
        report.write_text(head + "\n".join(rep) + "\n", encoding="utf-8")
        print("\n".join(ln for ln in rep if ln.startswith("##") or "differs: " in ln and not ln.endswith(": 0")
                        or ln.startswith("- in both") and "only in the working db: 0; only in the rebuild: 0" not in ln))
        print(("identical" if total == 0 else f"DIFFERENT: {total}") + f" -> {report}")
        return 0 if total == 0 else 3
    finally:
        if (project_dir(tmp) / "rt.json").exists():
            stop_bridge(load_project(tmp))
        if not a.keep and project_dir(tmp).exists():
            remove_tree(project_dir(tmp))
        if CURRENT.exists() and CURRENT.read_text(encoding="utf-8").strip() == tmp:
            CURRENT.write_text(cfg["name"], encoding="utf-8")


def icalls_cli(cfg, b, a):
    """Collect a reviewed plan, report function boundaries, then optionally verify each write transactionally."""
    if bool(a.at) == bool(a.all):
        raise RtError("icalls: a function/call address, or --all")
    if a.verify and not a.apply:
        raise RtError("icalls --verify requires --apply")
    rows, start = [], None
    while True:
        page = b.call("icalls", at=a.at, regex=a.regex, convention=a.convention, iface=a.iface,
                      argc=a.argc, start=start, limit=200)
        rows.extend(page["items"])
        if not page["truncated"]:
            break
        start = page["next"]
    ready = [r for r in rows if r["status"] == "ready"]
    if a.apply and not ready and not (a.convention or a.iface):
        raise RtError("icalls --apply: no proved COM candidates; review and choose --iface or --convention explicitly")
    result = {"items": [] if a.summary else rows, "functions": icalls_summary(rows), "calls": len(rows),
              "ready": len(ready), "resolved": sum(r["status"] == "resolved" for r in rows),
              "ambiguous": sum(r["status"] == "ambiguous" for r in rows),
              "overridden": sum(r["status"] == "overridden" for r in rows)}
    exported = ready
    if a.apply and a.verify:
        done, failed, rejected, accepted = 0, 0, 0, []
        verification = []
        by_function = {g["entry"]: g for g in result["functions"]}
        # the ready calls of one function together: one fixed while its neighbours keep the decompiler's guessed
        # purge can leave the stack off; the whole set is applied and verified at once (callsig_group)
        per_function = {}
        for r in ready:
            per_function.setdefault(r["entry"], []).append(r)
        for entry, rs in per_function.items():
            group = by_function[entry]
            try:
                if len(rs) == 1:
                    res = b.call("callsig", at=rs[0]["address"], prototype=rs[0]["suggested"], verify=True, timeout=a.timeout)
                else:
                    res = b.call("callsig_group", items=[{"at": r["address"], "prototype": r["suggested"]} for r in rs],
                                 timeout=a.timeout)
            except (RtError, OSError) as e:
                failed += len(rs)
                group["failed"] = group.get("failed", 0) + len(rs)
                verification.extend({"address": r["address"], "error": str(e)} for r in rs)
                continue
            for r in rs:
                verification.append({"address": r["address"], "group": len(rs), **res})
            if res.get("rolled_back"):
                rejected += len(rs)
                group["rejected"] = group.get("rejected", 0) + len(rs)
            else:
                n = len(rs) if len(rs) > 1 else int(bool(res.get("changed")))
                done += n
                group["applied"] = group.get("applied", 0) + n
                accepted.extend(rs)
        result.update(applied=done, failed=failed, rejected=rejected, verification=verification)
        exported = accepted  # a verified export never silently includes rejected candidates
    elif a.apply:
        pairs = [(r["address"], {"op": "callsig", "args": {"at": r["address"], "prototype": r["suggested"]}}) for r in ready]
        done, failed = apply_items(b, pairs)
        result.update(applied=done, failed=failed)
    if a.csv:
        info = b.call("info")
        with open(a.csv, "w", encoding="utf-8", newline="") as f:
            f.write(f"# program {info['program']} sha256 {info.get('sha256') or '?'} base {info['image_base']}\n")
            w = csv.writer(f, lineterminator="\n")
            w.writerow(["address", "prototype"])
            w.writerows((r["address"], r["suggested"]) for r in exported)
    print(json.dumps(result, indent=1, ensure_ascii=False))
    return 1 if result.get("failed") or result.get("rejected") else 0


ABI_FIELDS = ("entry", "name", "confidence", "suggested", "signature", "signature_source", "stack_purge",
              "input_registers", "stack_inputs", "callers_set", "doubtful_registers", "eax_after_call", "conflicts",
              "merged", "error")
CONF_RANK = {"high": 3, "medium": 2, "low": 1}


def abi_cli(b, a, cfg=None):
    """rt abi: one function shown, or every function (pages from the bridge) to a table and/or a signature journal"""
    if a.at and not a.all:
        r = b.call("abi", at=a.at, timeout=a.timeout)
        print(json.dumps({k: r[k] for k in ABI_FIELDS if k in r}, indent=1, ensure_ascii=False))
        return 0
    if not a.all:
        raise RtError("abi: an address, or --all [-r REGEX]")
    rows, start = [], None
    while True:
        page = b.call("abi", regex=a.regex, unsigned=a.unsigned, signed=a.conflicts, start=start, limit=200,
                      timeout=a.timeout)
        rows += page["items"]
        print(f"\r{len(rows)} functions", end="", file=sys.stderr, flush=True)
        if not page["truncated"]:
            break
        start = page["next"]
    print(file=sys.stderr)
    if a.tsv:
        with open(a.tsv, "w", encoding="utf-8", newline="") as f:
            w = csv.writer(f, delimiter="\t", lineterminator="\n")
            w.writerow(ABI_FIELDS)
            for r in rows:
                w.writerow([json.dumps(r[k], ensure_ascii=False) if isinstance(r.get(k), (dict, list)) else r.get(k, "")
                            for k in ABI_FIELDS])
    reviewed = 0
    if a.conflicts:  # signatures the code contradicts: the merged prototype (their names and types kept)
        rows = [r for r in rows if r.get("conflicts")]
        # conflicts someone checked against the code and found the prototype right: <project>/abi_reviewed.csv
        # (address,function,conflicts,why) - kept out while the conflicts are exactly those
        known = abi_reviewed(cfg)
        left = [r for r in rows if known.get(addr_key(r["entry"])) != "; ".join(r["conflicts"])]
        reviewed, rows = len(rows) - len(left), left
        taken = [{**r, "suggested": r["merged"]} for r in rows if CONF_RANK[r["confidence"]] >= CONF_RANK[a.min]]
    else:
        taken = [r for r in rows if "suggested" in r and CONF_RANK[r["confidence"]] >= CONF_RANK[a.min]
                 and (a.replace or r["signature_source"] in ("DEFAULT", "ANALYSIS"))]
    if a.csv:
        info = b.call("info")
        with open(a.csv, "w", encoding="utf-8", newline="") as f:
            f.write(f"# program {info['program']} sha256 {info.get('sha256') or '?'} base {info['image_base']}\n")
            w = csv.writer(f, lineterminator="\n")
            w.writerow(["address", "function", "prototype"])
            for r in taken:
                w.writerow([r["entry"], r["name"], r["suggested"]])
    by = {}
    for r in rows:
        by[r.get("confidence", "error")] = by.get(r.get("confidence", "error"), 0) + 1
    print(f"{len(rows)} functions: " + ", ".join(f"{k} {v}" for k, v in sorted(by.items()))
          + (f"; {len(taken)} suggestions -> {a.csv}" if a.csv else "")
          + (f"; {reviewed} reviewed as right (abi_reviewed.csv)" if reviewed else ""))
    return 0


def abi_reviewed(cfg):
    """{address: the conflicts text} of <project>/abi_reviewed.csv"""
    p = project_dir(cfg["name"]) / "abi_reviewed.csv" if cfg else None
    if not p or not p.exists():
        return {}
    return {addr_key(r["address"]): r["conflicts"] for r in csv.DictReader(
        (ln for ln in open(p, encoding="utf-8") if not ln.startswith("#")))}


def addr_key(at):
    """a journal address as one key whatever its spelling (0x00401000, 401000); a name stays as it is"""
    return int(at, 16) if re.fullmatch(r"(0x)?[0-9a-fA-F]+", str(at)) else str(at)


def merged_away(items):
    """addresses whose function the names journal merges away and does not create again later: the signature
    journal (applied after the names) still holds their old prototype, which would land on the parent now
    containing the address"""
    alive = {}
    for f, pairs in items.items():
        if journal_kind(f) != "names":
            continue
        for _, it in pairs:
            at = addr_key(it["args"]["at"])
            if it["op"] == "merge":
                alive[at] = False
            elif it["op"] == "mkfunc" or (it["op"] == "rename" and it["args"].get("kind") == "func"):
                alive[at] = True
    return {at for at, ok in alive.items() if not ok}


def apply_items(b, pairs, chunk=500, group=None):
    """In batches: one save per batch on the bridge side, a failed item leaves nothing of itself.
    group: one undo id for every batch (one "rt undo --id" takes them all back)."""
    done = failed = 0
    for i in range(0, len(pairs), chunk):
        part = pairs[i:i + chunk]
        res = b.call("batch", items=[it for _, it in part], group=group)
        if res.get("journal_error"):
            print(f"  journal: {res['journal_error']}", file=sys.stderr)
        for (key, _), r in zip(part, res["results"]):
            if r["ok"]:
                done += 1
            else:
                failed += 1
                print(f"  {key}: {r['error']}", file=sys.stderr)
    return done, failed


# ---------------------------------------------------------------- identity and notes
# "# program <name, spaces allowed> sha256 <64 hex or ?> base <address>" ("// " in a .h): the bridge's identity()
IDENTITY_START = re.compile(r"^\s*(?:#|//)\s*program\s")
IDENTITY = re.compile(r"^\s*(?:#|//)\s*program (.+) sha256 ([0-9a-fA-F]{64}|\?)(?: base (\S+))?\s*$")


def journal_identity(path):
    """(program, sha256, image base or None) of the identity line a journal starts with; None - an older journal
    without one. A line that starts like one but does not parse is an error, not an older journal."""
    with open(path, encoding="utf-8-sig") as f:
        for _, ln in zip(range(5), f):
            if not IDENTITY_START.match(ln):
                continue
            m = IDENTITY.match(ln.rstrip("\r\n"))
            if not m or (m.group(3) and not re.fullmatch(r"(0x)?[0-9a-fA-F]+", m.group(3))):
                raise RtError(f"{path}: a broken identity line: {ln.strip()!r}")
            return m.group(1), m.group(2).lower(), m.group(3)
    return None


NOTE_STATUS = ("hypothesis", "verified", "question")


def notes_path(cfg):
    return project_dir(cfg["name"]) / "notes.jsonl"


def read_notes(cfg):
    p = notes_path(cfg)
    if not p.exists():
        return []
    return [json.loads(ln) for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]


def add_note(cfg, b, at, status, text, evidence):
    r = b.call("resolve", at=at)
    note = {"at": r["address"], "name": r.get("name"), "status": status, "text": text,
            "evidence": [e.strip() for e in (evidence or "").split(",") if e.strip()],
            "time": time.strftime("%Y-%m-%d %H:%M:%S")}
    with open(notes_path(cfg), "a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(note, ensure_ascii=False) + "\n")
    return note


def retools_version():
    try:
        return subprocess.run(["git", "-C", str(ROOT), "describe", "--always", "--dirty"], capture_output=True,
                              text=True, timeout=10).stdout.strip() or "?"
    except (OSError, subprocess.SubprocessError):
        return "?"


def health(cfg, b):
    h = b.call("health")
    h["retools"] = retools_version()
    h["python"] = sys.version.split()[0]
    h["rt_project"] = cfg["name"]
    h["call_timeout_s"] = CALL_TIMEOUT
    h["start_timeout_s"] = START_TIMEOUT
    h["notes"] = len(read_notes(cfg))
    return h


def doctor(cfg, a):
    """rt doctor [--prune-cache]: the bridge cache's files the running bridge does not use (none running: all of
    them) - listed; deleted with --prune-cache"""
    import bridge_cache
    st = _read_state(cfg)
    instance = st.get("instance") if st and _pid_alive(st.get("pid")) else None
    old = bridge_cache.unused_files(project_dir(cfg["name"]), instance)
    total = 0
    for f, why in old:
        size = f.stat().st_size
        total += size
        print(f"{f}  {size // 1024} KB  {time.strftime('%Y-%m-%d %H:%M', time.localtime(f.stat().st_mtime))}  {why}")
        if a.prune_cache:
            for x in (f, f.with_name(f.name + "-wal"), f.with_name(f.name + "-shm")):
                try:
                    x.unlink()
                except FileNotFoundError:
                    pass
                except OSError as e:
                    print(f"  not deleted: {x}: {e}")
    print(f"bridge cache: {len(old)} file(s) not in use, {total // 1024} KB" +
          (" - deleted" if a.prune_cache and old else " (rt doctor --prune-cache deletes them)" if old else ""))
    return 0


# ---------------------------------------------------------------- progress of a rewrite
PROGRESS_STATUS = ("todo", "rewritten", "verified", "skip")
# a tag in source code: "RT: rewritten 0x4DD510" / "RT: verified 0x4DD510 by ab_night,r3" (any comment syntax)
PROGRESS_TAG = re.compile(r"RT:\s*(todo|rewritten|verified|skip)\s+(0x[0-9A-Fa-f]+)(?:\s+by\s+([\w.,-]+))?")


def progress_path(cfg):
    return project_dir(cfg["name"]) / "progress.json"


def read_progress(cfg):
    p = progress_path(cfg)
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def write_progress(cfg, prog):
    p = progress_path(cfg)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(prog, indent=1, ensure_ascii=False, sort_keys=True), encoding="utf-8")
    os.replace(tmp, p)


def mark(cfg, b, at, status, where=None, by=None, note=None):
    r = b.call("resolve", at=at)
    if "function" not in r:
        raise RtError(f"{at}: not in a function")
    entry = r["function"]["entry"]
    prog = read_progress(cfg)
    e = prog.get(entry, {})
    e.update({"name": r["function"]["name"], "status": status, "time": time.strftime("%Y-%m-%d %H:%M:%S")})
    if where:
        e["where"] = where
    if by:
        e["by"] = sorted(set(e.get("by", [])) | {x.strip() for x in by.split(",") if x.strip()})
    if note:
        e["note"] = note
    prog[entry] = e
    write_progress(cfg, prog)
    return {entry: e}


def scan_progress(cfg, b, folder):
    """the RT: tags in the files under folder -> progress.json (a tag wins over a mark of the same function)"""
    found, bad = 0, []
    prog = read_progress(cfg)
    for path in Path(folder).rglob("*"):
        if not path.is_file() or path.suffix.lower() not in (".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".inc", ".py",
                                                             ".java", ".cs", ".rs", ".go", ".asm", ".txt", ".md"):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for n, line in enumerate(text.splitlines(), 1):
            for m in PROGRESS_TAG.finditer(line):
                status, at, by = m.group(1), m.group(2), m.group(3)
                try:
                    r = b.call("resolve", at=at)
                except RtError as e:
                    bad.append(f"{path}:{n}: {e}")
                    continue
                if "function" not in r:
                    bad.append(f"{path}:{n}: {at} is not in a function")
                    continue
                entry = r["function"]["entry"]
                e = prog.get(entry, {})
                e.update({"name": r["function"]["name"], "status": status, "where": f"{path}:{n}"})
                if by:
                    e["by"] = sorted(set(e.get("by", [])) | set(by.split(",")))
                prog[entry] = e
                found += 1
    write_progress(cfg, prog)
    return found, bad


def progress_report(cfg, b, status=None, regex=None):
    prog = read_progress(cfg)
    funcs = b.call("funclist")
    total = sum(1 for f in funcs if f[4] != "t")  # thunks are not code of their own
    counts = {s: 0 for s in PROGRESS_STATUS}
    for e in prog.values():
        counts[e.get("status", "todo")] = counts.get(e.get("status", "todo"), 0) + 1
    runs = coverage_runs(cfg)
    rows, doubts = [], []
    rx = re.compile(regex, re.I) if regex else None
    for entry, e in sorted(prog.items()):
        if status and e.get("status") != status:
            continue
        if rx and not rx.search(e.get("name", "") + " " + entry):
            continue
        rows.append({"entry": entry, **e})
        # "verified by" a coverage run that never ran the function: the check did not test it
        for by in e.get("by", []):
            if by in runs and entry not in runs[by]:
                doubts.append(f"{entry} {e.get('name')}: verified by '{by}', but that run never entered it")
    done = counts.get("rewritten", 0) + counts.get("verified", 0)
    return {"functions": total, "counts": counts,
            "rewritten_or_verified_pct": round(100.0 * done / total, 2) if total else 0.0,
            "doubts": doubts, "entries": rows}


# ---------------------------------------------------------------- coverage: which runs entered a function
def coverage_dir(cfg):
    return project_dir(cfg["name"]) / "coverage"


RUN_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,79}")


def run_file(cfg, run, ext):
    """projects/<p>/coverage/<run><ext>: a run's name is a file name inside that folder, nothing else"""
    if not isinstance(run, str) or not RUN_NAME.fullmatch(run) or run.endswith("."):
        raise RtError(f"run name {run!r}: letters, digits, _ . - (1..80, not starting with . or -)")
    d = coverage_dir(cfg).resolve()
    p = (d / f"{run}{ext}").resolve()
    if p.parent != d:
        raise RtError(f"run name {run!r}: outside {d}")
    return p


def coverage_runs(cfg):
    """run name -> the set of function entries it entered"""
    out = {}
    d = coverage_dir(cfg)
    if d.exists():
        for p in sorted(d.glob("*.json")):
            try:
                out[p.stem] = set(json.loads(p.read_text(encoding="utf-8"))["functions"])
            except (OSError, ValueError, KeyError):
                pass
    return out


def read_coverage_file(path, fmt, module, image_base):
    """addresses (ints) from a text list ("0x401000", "401000", "module+0x1000") or a drcov log (DynamoRIO)"""
    raw = Path(path).read_bytes()
    if fmt == "auto":
        fmt = "drcov" if raw.startswith(b"DRCOV VERSION") else "text"
    if fmt == "text":
        out = []
        for line in raw.decode("utf-8", "replace").splitlines():
            s = line.split("#", 1)[0].strip()
            if not s:
                continue
            tok = s.split()[0].split(",")[0]
            if "+" in tok:  # module+offset
                mod, off = tok.rsplit("+", 1)
                if module and mod.lower() != module.lower():
                    continue
                out.append(image_base + int(off, 16))
            else:
                out.append(int(tok, 16))
        return out
    # drcov: text header, a module table, then "BB Table: N bbs" and N records {u32 start (module offset), u16 size,
    # u16 module id} - binary, or text lines "module[ id]: 0x..., size" in the text form
    marker = raw.find(b"BB Table:")
    if marker < 0:
        raise RtError(f"{path}: no 'BB Table' - not a drcov log")
    header = raw[:marker].decode("utf-8", "replace").splitlines()
    mod_ids, columns = [], None
    for ln in header:
        if ln.startswith("Columns:"):
            columns = [c.strip() for c in ln.split(":", 1)[1].split(",")]
            continue
        if columns and ln.strip() and ln.strip()[0].isdigit():
            vals = [v.strip() for v in ln.split(",")]
            rec = dict(zip(columns, vals))
            p = rec.get("path", vals[-1])
            if module is None or Path(p).name.lower() == module.lower():
                mod_ids.append(int(rec.get("id", vals[0])))
    if not mod_ids:
        raise RtError(f"{path}: module {module} not in the drcov module table")
    line_end = raw.index(b"\n", marker)
    count = int(raw[marker:line_end].split(b":")[1].split()[0])
    body = raw[line_end + 1:]
    out = []
    if body[:6] == b"module":  # the text form
        for ln in body.decode("utf-8", "replace").splitlines():
            m = re.match(r"module\[\s*(\d+)\]:\s*(0x[0-9a-fA-F]+)", ln)
            if m and int(m.group(1)) in mod_ids:
                out.append(image_base + int(m.group(2), 16))
    else:
        import struct
        for i in range(min(count, len(body) // 8)):
            start, _size, mod = struct.unpack_from("<IHH", body, 8 * i)
            if mod in mod_ids:
                out.append(image_base + start)
    return out


def coverage_import(cfg, b, run, path, fmt="auto", module=None):
    target = run_file(cfg, run, ".json")
    info = b.call("info")
    image_base = int(info["image_base"], 16)
    addrs = sorted(set(read_coverage_file(path, fmt, module or info["program"], image_base)))
    entries, outside = set(), 0
    for i in range(0, len(addrs), 5000):
        for e in b.call("containing", addrs=[f"0x{x:X}" for x in addrs[i:i + 5000]]):
            if e:
                entries.add(e)
            else:
                outside += 1
    target.parent.mkdir(parents=True, exist_ok=True)
    rec = {"run": run, "source": str(Path(path).resolve()), "addresses": len(addrs), "outside_functions": outside,
           "functions": sorted(entries), "program": info["program"], "sha256": info.get("sha256"),
           "time": time.strftime("%Y-%m-%d %H:%M:%S")}
    target.write_text(json.dumps(rec, indent=1), encoding="utf-8")
    total = sum(1 for f in b.call("funclist") if f[4] != "t")
    return {"run": run, "addresses": len(addrs), "functions": len(entries), "of": total,
            "outside_functions": outside}


def coverage_collect(cfg, b, run, launch=None, pid=None, cwd=None, seconds=None, kill=False, module=None):
    """run a program (or attach to one) under the debugger of cov_collect.py, then import what it entered"""
    import cov_collect
    out = run_file(cfg, run, ".txt")
    info = b.call("info")
    out.parent.mkdir(parents=True, exist_ok=True)
    out = str(out)
    funcs = [(int(e[0], 16), e[2]) for e in b.call("funclist") if e[4] != "t" and e[2] >= 0]
    c = cov_collect.Collector(funcs, module or info["program"], int(info["image_base"], 16), out, seconds, kill,
                              log=lambda s: print(s, file=sys.stderr))
    r = c.launch(launch, cwd) if launch else c.attach(pid)
    res = coverage_import(cfg, b, run, out, "text")
    res["collector"] = r
    return res


def coverage_of(cfg, entry):
    return sorted(r for r, fs in coverage_runs(cfg).items() if entry in fs)


def summary_plus(cfg, b, **args):
    """the bridge's summary + what lives next to the base: notes, the rewrite's progress, the runs that entered it"""
    res = b.call("summary", **args)
    notes = notes_in(cfg, res["entry"], res["size"])
    if notes:
        res["notes"] = notes
    p = read_progress(cfg).get(res["entry"])
    if p:
        res["progress"] = p
    runs = coverage_of(cfg, res["entry"])
    if runs or coverage_runs(cfg):
        res["entered_in_runs"] = runs
    return res


def notes_in(cfg, entry, size):
    """the notes on a function's addresses [entry, entry + size)"""
    lo = int(entry, 16)
    return [n for n in read_notes(cfg) if lo <= int(n["at"], 16) < lo + max(size, 1)]


# ---------------------------------------------------------------- output
def show(op, res):
    if op == "decomp":
        print(f"// {res['name']} @ {res['entry']} ({res['size']} bytes)")
        if res.get("warning"):
            print(f"// WARNING: {res['warning']}")
        print(res["c"].rstrip())
    elif op == "dis":
        print(res["text"].rstrip())
    elif isinstance(res, dict) and set(res) == {"items", "truncated"}:  # a list op's page
        show(op, res["items"])
        if res["truncated"]:
            print("... more: raise --limit", file=sys.stderr)
    elif isinstance(res, list) and res and isinstance(res[0], dict):
        keys = list(res[0].keys())
        for r in res:
            print("  ".join(str(r.get(k, "")) if not isinstance(r.get(k), list) else
                            "[" + "; ".join(map(str, r[k])) + "]" for k in keys))
    else:
        if isinstance(res, dict) and res.get("journal_error"):
            print(f"rt: saved, but the journal was not written: {res['journal_error']}", file=sys.stderr)
        print(json.dumps(res, indent=1, ensure_ascii=False))


# ---------------------------------------------------------------- CLI
def main(argv=None):
    # piped output (agents, grep, files) in UTF-8, not the ANSI code page; a console keeps its own,
    # and a character it lacks must not kill the output
    for stream in (sys.stdout, sys.stderr):
        try:
            if stream.isatty():
                stream.reconfigure(errors="replace")
            else:
                stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] in ("net", "xnb"):  # .NET / XNA games: no Ghidra project (rt_net.py)
        import rt_net
        return rt_net.main(argv)
    if argv and argv[0] == "fx":  # MonoGame effects: dump / build from HLSL (rt_fx.py)
        import rt_fx
        return rt_fx.main(argv[1:])
    ap = argparse.ArgumentParser(prog="rt", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-p", "--project")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("new"); s.add_argument("name"); s.add_argument("binary")
    s.add_argument("--lang"); s.add_argument("--cspec"); s.add_argument("--no-analysis", action="store_true")
    s.add_argument("--journal", help="names journal CSV (default projects/<name>/names.csv)")
    s = sub.add_parser("attach"); s.add_argument("name"); s.add_argument("--dir", required=True)
    s.add_argument("--gpr", required=True); s.add_argument("--program", required=True); s.add_argument("--journal")
    s.add_argument("--force", action="store_true", help="replace an existing project of this name")
    s = sub.add_parser("use"); s.add_argument("name")
    sub.add_parser("list"); sub.add_parser("status"); sub.add_parser("start"); sub.add_parser("stop")
    sub.add_parser("info"); sub.add_parser("save")
    s = sub.add_parser("doctor", help="the project's derived files no longer used: the bridge cache's files of "
                       "another bridge start or of the older scheme (bridge_cache.py); no bridge needed")
    s.add_argument("--prune-cache", action="store_true", help="delete those cache files")
    s = sub.add_parser("decomp"); s.add_argument("at")
    s.add_argument("--timeout", type=int, help="decompiler limit, s (default 60)")
    for c in ("resolve", "data", "callers", "callees"):
        s = sub.add_parser(c); s.add_argument("at")
    s = sub.add_parser("dis"); s.add_argument("at"); s.add_argument("-n", "--count", type=int, default=0)
    s = sub.add_parser("xrefs"); s.add_argument("at"); s.add_argument("-l", "--limit", type=int, default=200)
    g = s.add_mutually_exclusive_group(); g.add_argument("--from", dest="dfrom", action="store_true")
    g.add_argument("--from-function", action="store_true")
    s = sub.add_parser("functions"); s.add_argument("regex", nargs="?", default=".*")
    s.add_argument("--named", action="store_true"); s.add_argument("-l", "--limit", type=int, default=200)
    s = sub.add_parser("names"); s.add_argument("regex", nargs="?", default=".*")
    s.add_argument("--user", action="store_true"); s.add_argument("-l", "--limit", type=int, default=200)
    s = sub.add_parser("strings"); s.add_argument("regex", nargs="?", default=".*")
    s.add_argument("-l", "--limit", type=int, default=100); s.add_argument("--no-refs", action="store_true")
    s = sub.add_parser("bytes"); s.add_argument("at"); s.add_argument("-n", "--len", type=int, default=64)
    s = sub.add_parser("search"); s.add_argument("pattern"); s.add_argument("-l", "--limit", type=int, default=50)
    s.add_argument("--start")
    s = sub.add_parser("rename"); s.add_argument("at"); s.add_argument("name"); s.add_argument("-c", "--comment")
    s.add_argument("--dry", action="store_true", help="only show what would change")
    g = s.add_mutually_exclusive_group(); g.add_argument("--label", action="store_true"); g.add_argument("--func", action="store_true")
    s = sub.add_parser("comment"); s.add_argument("at"); s.add_argument("text")
    s.add_argument("--type", default="pre", choices=["pre", "eol", "post", "plate", "repeatable"])
    s.add_argument("--append", action="store_true"); s.add_argument("--dry", action="store_true")
    s = sub.add_parser("undo"); s.add_argument("--list", action="store_true"); s.add_argument("--id")
    s.add_argument("--force", action="store_true", help="undo the base even if the journal lacks the request's lines")
    s = sub.add_parser("insn"); s.add_argument("regex"); s.add_argument("--at"); s.add_argument("-l", "--limit", type=int, default=100)
    s = sub.add_parser("find"); s.add_argument("regex"); s.add_argument("-l", "--limit", type=int, default=100)
    s = sub.add_parser("dataref", help="an instruction operand that is an address: a data reference to it (journaled)")
    s.add_argument("at"); s.add_argument("to")
    s.add_argument("--op", dest="operand", type=int, help="operand index (default: the one holding to)")
    s.add_argument("--clear", action="store_true", help="the value is no address (a colour, a mask): its reference removed")
    sub.add_parser("health")
    s = sub.add_parser("note"); s.add_argument("at"); s.add_argument("status", choices=NOTE_STATUS); s.add_argument("text")
    s.add_argument("--evidence", help="addresses that back it, comma-separated")
    s = sub.add_parser("notes"); s.add_argument("regex", nargs="?", default="")
    s = sub.add_parser("header"); s.add_argument("out"); s.add_argument("--types", default=".*")
    s.add_argument("--globals", default=".*", help="named globals as references (regex; \"\" none)")
    s.add_argument("--no-adapters", action="store_true", help="no _call / RT_HOOK_ adapters for register conventions")
    s.add_argument("--funcs", default=".*"); s.add_argument("--archives", action="store_true")
    s.add_argument("--cxx03", action="store_true", help="C++03 for the program's own compiler: types, the functions "
                   "and globals declared with their addresses (rt_header03.py) - what rt match and rt vsproj share")
    s = sub.add_parser("asm", help="the program as a MASM project; --build: assemble, link, compare with the binary")
    s.add_argument("out"); s.add_argument("--build", action="store_true")
    s.add_argument("--base", help="build at another image base (hex) instead: every address must move with it")
    s.add_argument("--shift", type=int, default=0, help="build with 16 bytes before N functions spread over the code "
                   "(the room before the next section): every reference to code must follow")
    s.add_argument("--no-comments", action="store_true", help="no listing line per code unit")
    s = sub.add_parser("libmatch", help="the program's functions a static library's objects give byte for byte (libmatch.py)")
    s.add_argument("lib"); s.add_argument("--exe"); s.add_argument("--member", help="only members whose name matches")
    s.add_argument("--min-bytes", type=int, default=8, help="fixed bytes a function needs to be searched by itself")
    s.add_argument("--json"); s.add_argument("--apply", action="store_true", help="name the matched functions")
    s.add_argument("--create", action="store_true", help="with --apply: also make a function where none is")
    s = sub.add_parser("match", help="does a C++ source compile to the function byte for byte (rt_match.py)")
    s.add_argument("at"); s.add_argument("file")
    s.add_argument("--cl", help='folder of the cl.exe to use ("modern": the current Visual Studio\'s)')
    s.add_argument("--flags", help="compiler flags (default rt.json match_flags, else rt_match.DEFAULT_FLAGS)")
    s.add_argument("--json", action="store_true", help="the whole verdict as JSON")
    s.add_argument("--keep", help="compile in this folder and keep it")
    s.add_argument("--ltcg", action="store_true", help="compile /GL, link /LTCG into a DLL with the context, compare "
                   "the function taken from it (an LTCG object of the program)")
    s.add_argument("--link", help="--ltcg: folder of link.exe (default rt.json match_link)")
    s.add_argument("--defs", action="append", help="--ltcg: a context source compiled /GL (callees' bodies, globals' "
                   "definitions); repeatable")
    s.add_argument("--stubs", action="append", help="--ltcg: a context source compiled without /GL; repeatable")
    s = sub.add_parser("vsproj", help="a Visual Studio solution: the program from the MASM export, C++ replacing functions")
    s.add_argument("out"); s.add_argument("--force", action="store_true", help="write the project files again (src/ never)")
    s.add_argument("--fresh", action="store_true", help="no cached snapshot verdict: every snapshot run (before a release)")
    s.add_argument("--only", choices=["proven"], help="proven: only src/proven and src/unproven/static again (seconds; "
                   "reuses gen/ of the last full run, refused when the database's journals changed since)")
    s = sub.add_parser("compile-check", help="every source of a solution (rt vsproj) compiled as the solution "
                       "compiles it, against its gen/ as it is now: a verdict per file; no database, no proof")
    s.add_argument("out", help="the solution folder")
    s.add_argument("--sources", nargs="+", help="these .cpp files instead of the solution's src/**/*.cpp")
    s.add_argument("--jobs", type=int, help="compiles at a time (default: the processors)")
    s.add_argument("--json", action="store_true", help="every verdict as a JSON line")
    s = sub.add_parser("wave", add_help=False, help="rebuilding functions as C++ by waves of agents: packets, checks, "
                       "admission (retools/wave; rt wave -h)")
    s = sub.add_parser("unpack", help="a packed 32-bit program unpacked by running it to its original entry point: "
                       "dump, import table, exe (rt_unpack.py)")
    s.add_argument("action", choices=["run", "iat", "build"])
    s.add_argument("target", help="run: the exe; iat, build: the folder of run")
    s.add_argument("--oep", help="run: the original entry point (hex)")
    s.add_argument("-o", "--out", help="run: the folder for dump.bin and state.json; build: the new exe")
    s.add_argument("--args", help="run: the program's command line after its name")
    s.add_argument("--cwd", help="run: its working folder (default the exe's)")
    s.add_argument("--seconds", type=float, default=60.0, help="run: give up after (default 60)")
    s.add_argument("--wait-bytes", help="run: arm the breakpoint only once these bytes (hex) are at the OEP")
    s.add_argument("--range", help="iat: the IAT as START-END (hex) instead of the largest run of import pointers")
    s.add_argument("--slot", action="append", help="build: SLOT=function (or =#ordinal) for a slot iat left "
                   "unresolved; repeatable")
    s.add_argument("--add-import", action="append", help="build: dll!function imported first (a hook DLL); repeatable")
    s.add_argument("--laa", action="store_true", help="build: large address aware (4 GB under 64-bit Windows)")
    s.add_argument("--keep-dir", action="append", help="build: a data directory index kept besides the resources")
    s = sub.add_parser("reach", help="which of the original's code can still run in a solution of rt vsproj: "
                       "functions replaced, live (and how), dead (rt_reach.py)")
    s.add_argument("solution", help="the solution folder (gen/asm, src/, build/<config>/obj)")
    s.add_argument("--config", default="Release", choices=["Release", "Unproven"])
    s.add_argument("-o", "--out", help="reach.tsv: per function its status and how it is reached")
    s.add_argument("--why", action="append", help="the chain from a root to this address (hex); repeatable")
    s.add_argument("--root", action="append", help="another root (hex): a callback the program gets from outside")
    s.add_argument("--binary", help="the original (default the project's)")
    s = sub.add_parser("ptrtables", help="tables of code pointers in the binary by their shape: vtables without RTTI, "
                       "callback tables, their unnamed methods (rt_bytes.py)")
    s.add_argument("--min", type=int, default=2, help="the shortest run of function entries taken (default 2)")
    s.add_argument("--funcs", help="the function list from a file instead of the bridge")
    s.add_argument("-o", "--out", help="the TSV (default stdout)")
    s = sub.add_parser("bytepatch", help="byte patches (id, address, old, new) onto a copy of an exe, each checked "
                       "against the old bytes first (rt_bytes.py)")
    s.add_argument("input"); s.add_argument("output"); s.add_argument("table")
    s.add_argument("ids", nargs="*", help="only these patches (default every row)")
    s = sub.add_parser("proxy", help="a proxy DLL for a system DLL a 32-bit program loads from its folder: exports "
                       "passed on, your DLL loaded into it (rt_proxy.py; runtime/ has the hook and crash-log sources)")
    s.add_argument("dll", help="the system DLL to stand in for (version.dll, winmm.dll, dinput8.dll, ...)")
    s.add_argument("--payload", help="your DLL, loaded from the proxy's folder")
    s.add_argument("--exe", help="load the payload only into this program (its file name)")
    s.add_argument("--out", help="the folder for the .cpp, .def (and .dll)")
    s.add_argument("--build", action="store_true", help="compile it with the current Visual Studio (x86, or amd64)")
    s.add_argument("--force", action="store_true", help="write one for a KnownDLL anyway")
    s.add_argument("--x64", action="store_true", help="for a 64-bit program: System32's DLL, ml64 stubs, amd64 build")
    s = sub.add_parser("watch", help="a program watched from outside as a debugger: exceptions, debug output, exit "
                       "code (rt_watch.py)")
    s.add_argument("--launch", help="a command line to start under the debugger")
    s.add_argument("--cwd", help="--launch: its working folder")
    s.add_argument("--name", help="attach to the program of this file name once it runs")
    s.add_argument("--pid", type=int, help="attach to this process")
    s.add_argument("--wait", type=float, default=120.0, help="--name: wait for it this long (default 120 s)")
    s.add_argument("--delay", type=float, default=0.0, help="--name: attach this long after it is seen")
    s.add_argument("--seconds", type=float, help="detach after (the program runs on)")
    s.add_argument("--log", help="also append the lines to this file")
    s.add_argument("--modules", action="store_true", help="also the DLLs loaded and unloaded")
    s = sub.add_parser("rsrc", help="a PE file's resources: list, string tables out and back in, icons and the "
                       "version block as files (rt_rsrc.py)")
    s.add_argument("action", choices=["list", "strings", "put-strings", "extract"])
    s.add_argument("file", nargs="?", help="the exe or DLL (default the project's binary)")
    s.add_argument("tsv", nargs="?", help="put-strings: the strings (id, language, text), as rt rsrc strings writes")
    s.add_argument("-o", "--out", help="strings: the TSV; put-strings: the new file; extract: the folder")
    s.add_argument("--lang", help="put-strings: the language (hex, 0419) of a block the file does not have yet")
    s.add_argument("--codepage", type=int, help="extract: the .rc's code page (default the version's translation)")
    s.add_argument("--force", action="store_true", help="put-strings: write a file with an overlay anyway")
    s = sub.add_parser("pair", help="another build of the program (a project of its own): functions and globals paired, "
                       "the pairs compared by decompilation (rt_pair.py)")
    s.add_argument("action", choices=["match", "diff", "port", "gaps", "shifts"])
    s.add_argument("source", help="the project of the other build, the one names come from")
    s.add_argument("--out", help="the folder of the results (default projects/<project>/pair/<source>)")
    s.add_argument("--source-funcs", help="match: the source's function list from a file (rt functions -l N output, "
                   "or RtExportDecomp's functions.tsv) instead of its bridge")
    s.add_argument("--funcs", help="match: the project's function list from a file instead of its bridge")
    s.add_argument("--source-exe", help="match: the source's image (default its rt.json binary)")
    s.add_argument("--exe", help="match: the project's image (default rt.json binary)")
    s.add_argument("--library", help="namespaces of library code, comma-separated (Crt,Stl): match leaves them out "
                   "of the share of paired functions, diff leaves their pairs out")
    s.add_argument("--source-export", help="diff: RtExportDecomp's export of the source")
    s.add_argument("--export", help="diff: RtExportDecomp's export of the project")
    s.add_argument("--pairs", help="diff, port, gaps, shifts: a pairs.tsv (default <out>/pairs.tsv; its globals.tsv "
                   "next to it)")
    s.add_argument("--min-votes", type=int, default=2, help="shifts: pairs that must agree on a shift (default 2)")
    s.add_argument("--strict", action="store_true", help="port: only the pairs of tier medium (an anchor, or a "
                   "neighbour in address order)")
    s.add_argument("--no-callsites", action="store_true", help="port: no call-site prototypes (they need capstone "
                   "and both function lists)")
    s = sub.add_parser("equiv", help="snapshots at function entries of the running program, for the equivalence sandbox (rt_equiv.py)")
    s.add_argument("action", choices=["capture", "list", "boundary", "run", "mutate", "fuzz", "input", "derive", "static"]); s.add_argument("args", nargs="*")
    s.add_argument("--src", help="run: a solution source (its REPLACE line) compiled here as the new code; mutate: the source to mutate (default: the latest round's verified one)")
    s.add_argument("--limit", type=int, help="mutate: at most this many mutants")
    s.add_argument("--exe", help="run, static: the exe with the new code (default: <binary>_vs.exe next to the binary)")
    s.add_argument("--sol", help="run --src: the solution folder (its gen/ and include/; default rt.json solution)")
    s.add_argument("--json", action="store_true", help="run, static: the whole result as JSON")
    s.add_argument("--launch", help="capture: a command line to start under the debugger")
    s.add_argument("--pid", type=int, help="capture: a running process to attach to")
    s.add_argument("--cwd"); s.add_argument("--seconds", type=float); s.add_argument("--kill", action="store_true")
    s.add_argument("--max", type=int, default=20, help="capture: snapshots kept per function (default 20)")
    s.add_argument("--targets", help="capture: a file of addresses, one per line ('#' comments)")
    s.add_argument("--budget", type=float, default=10.0,
                   help="capture: seconds of emulation per function in all; a heavy one is left alone after them (10)")
    s.add_argument("--patience", type=int, default=500,
                   help="capture: hits with nothing new before a function is left alone (default 500)")
    s.add_argument("--all", action="store_true", help="fuzz, derive: every function with snapshots")
    s.add_argument("--levels", type=int, default=1, help="derive --all: callees of callees, this many levels (1)")
    s.add_argument("--tries", type=int, default=600, help="fuzz: inputs tried per function (default 600)")
    s.add_argument("--fresh", action="store_true", help="fuzz: drop the fuzzer's inputs of the functions first")
    s.add_argument("--base", help="input: the snapshot (or input) the input is made from")
    s.add_argument("--set", action="append", help="input: ADDR[:SIZE]=VALUE or argN[:SIZE]=VALUE (int, f32:, f64:, bytes:); repeatable")
    s.add_argument("--reg", action="append", help="input: REG=VALUE; repeatable")
    s.add_argument("--keep", action="store_true", help="input: write it beside the function's inputs (syn_adv_*)")
    s.add_argument("--reads", action="store_true", help="input: what the original reads on the base - the values an input may replace")
    s.add_argument("--no-inputs", action="store_true", help="run: the game's snapshots only, not the inputs made from them")
    s = sub.add_parser("rebuild-check", help="fresh import + every journal, compared with the working database")
    s.add_argument("--keep", action="store_true", help="keep the rebuilt project (projects/_rebuild_<name>)")
    s.add_argument("--fresh", action="store_true", help="import again instead of the kept import (<project>/golden)")
    s.add_argument("--out", help="the report (default: <project>/rebuild_check.md)")
    s = sub.add_parser("funclist"); s.add_argument("out")
    s = sub.add_parser("mark"); s.add_argument("at"); s.add_argument("status", choices=PROGRESS_STATUS)
    s.add_argument("--where"); s.add_argument("--by"); s.add_argument("--note")
    s = sub.add_parser("progress"); s.add_argument("regex", nargs="?"); s.add_argument("--status", choices=PROGRESS_STATUS)
    s.add_argument("--scan", help="a folder of source code with RT: tags")
    s = sub.add_parser("coverage"); s.add_argument("action", nargs="?", default="list", choices=["list", "import", "of", "stats", "collect"])
    s.add_argument("args", nargs="*"); s.add_argument("--format", default="auto", choices=["auto", "text", "drcov"])
    s.add_argument("--module")
    s.add_argument("--launch", help="collect: a command line to start under the collector")
    s.add_argument("--pid", type=int, help="collect: a running process to attach to")
    s.add_argument("--cwd"); s.add_argument("--seconds", type=float); s.add_argument("--kill", action="store_true")
    s = sub.add_parser("sig"); s.add_argument("at"); s.add_argument("prototype")
    s = sub.add_parser("settype"); s.add_argument("at"); s.add_argument("type")
    s = sub.add_parser("declare"); s.add_argument("c", nargs="?"); s.add_argument("-f", "--file")
    s = sub.add_parser("type"); s.add_argument("name")
    s = sub.add_parser("summary"); s.add_argument("at"); s.add_argument("-l", "--limit", type=int, default=80)
    s = sub.add_parser("vtable"); s.add_argument("at"); s.add_argument("-l", "--limit", type=int, default=512)
    s = sub.add_parser("read"); s.add_argument("at"); s.add_argument("type", nargs="?", default="u32")
    s.add_argument("-n", "--count", type=int, default=1)
    s = sub.add_parser("field"); s.add_argument("struct"); s.add_argument("offset", type=lambda v: int(v, 0))
    s.add_argument("type"); s.add_argument("name"); s.add_argument("-c", "--comment"); s.add_argument("--size", type=lambda v: int(v, 0))
    s = sub.add_parser("typeimport"); s.add_argument("name")
    s = sub.add_parser("mkfunc"); s.add_argument("at"); s.add_argument("name", nargs="?")
    s = sub.add_parser("callref", help="a call through a pointer reaches this function: a computed-call reference "
                       "and the function's prototype as the call's override (journaled)")
    s.add_argument("at"); s.add_argument("to")
    s = sub.add_parser("code", help="disassemble from an address without a function (code no flow reaches; journaled)")
    s.add_argument("at")
    s = sub.add_parser("fixup", help="calls of a function replaced by p-code in the decompiler (a call fixup): a "
                       "compiler specification's by name, or --body FILE: one installed in the program (journaled)")
    s.add_argument("at"); s.add_argument("name", nargs="?", default="")
    s.add_argument("--body", help="file with the p-code (SLEIGH semantics) of a new fixup")
    s.add_argument("--clear", action="store_true", help="no fixup")
    s = sub.add_parser("keepregs", help="the function keeps these registers (never writes them or restores them): its "
                       "calls stop clobbering them in the decompiler, by a model <convention>_rt_keep_<regs> "
                       "installed in the program (journaled with the signatures)")
    s.add_argument("at"); s.add_argument("regs", nargs="?", default="", help='"ECX EDX"')
    s.add_argument("--clear", action="store_true", help="back to the standard convention")
    s = sub.add_parser("vtbltype", help="<Class>Vtbl from a vtable's functions (their conventions), the class's first "
                       "field; rt icalls then proves calls through <Class> * (journaled with the signatures)")
    s.add_argument("at"); s.add_argument("name")
    s = sub.add_parser("gaps"); s.add_argument("--min", type=int, default=1, help="ranges of at least N bytes")
    s.add_argument("--code", action="store_true", help="only ranges with instructions or non-padding undefined bytes")
    s.add_argument("-l", "--limit", type=int, default=200)
    s = sub.add_parser("icalls"); s.add_argument("at", nargs="?")
    s.add_argument("--all", action="store_true"); s.add_argument("-r", "--regex", default=".*")
    s.add_argument("--convention", choices=["__stdcall", "__cdecl"], help="explicit assumption for reviewed calls")
    s.add_argument("--iface", help="known COM interface (requires vtable + matching this); overrides missing types")
    s.add_argument("--argc", type=int, help="explicit number of stack words for one exact CALL, including COM this")
    s.add_argument("--summary", action="store_true", help="per-function counts/reasons, omit individual call details")
    s.add_argument("--verify", action="store_true", help="with --apply: reject changes that worsen decompilation metrics")
    s.add_argument("--timeout", type=int, default=60, help="verification decompiler timeout per function")
    s.add_argument("--csv", help="ready suggestions as an address,prototype journal; review before apply")
    s.add_argument("--apply", action="store_true", help="apply ready candidates, leaving ambiguous/existing overrides alone")
    s = sub.add_parser("callsig"); s.add_argument("at"); s.add_argument("prototype", nargs="?")
    s.add_argument("--clear", action="store_true"); s.add_argument("--replace", action="store_true")
    s.add_argument("--verify", action="store_true"); s.add_argument("--timeout", type=int, default=60)
    s = sub.add_parser("abi"); s.add_argument("at", nargs="?")
    s.add_argument("--all", action="store_true", help="every function (with -r: those whose name matches)")
    s.add_argument("-r", "--regex", default=".*"); s.add_argument("--unsigned", action="store_true",
                                                               help="only functions whose signature nobody set")
    s.add_argument("--tsv", help="every result as a table"); s.add_argument("--csv", help="the suggestions as a signature journal for rt apply")
    s.add_argument("--min", choices=["high", "medium", "low"], default="high", help="--csv: the lowest confidence taken")
    s.add_argument("--replace", action="store_true", help="--csv: also functions whose signature was set by someone")
    s.add_argument("--conflicts", action="store_true",
                   help="only functions whose set signature the code contradicts; --csv: the merged prototypes "
                        "(the code's placement, the signature's names and types)")
    s.add_argument("--timeout", type=int, default=30, help="decompiler seconds per function")
    s = sub.add_parser("deps"); s.add_argument("ns", nargs="?", help="one group in detail")
    s.add_argument("--depth", type=int, default=1, help="namespace parts that make a group")
    s.add_argument("-l", "--limit", type=int, default=30)
    s = sub.add_parser("cases"); s.add_argument("at", help="the function, or one switch's JMP")
    s.add_argument("--names", help="a table of string pointers: case v is named by entry v+base")
    s.add_argument("--base", type=int, default=0); s.add_argument("--table"); s.add_argument("--count", type=int)
    s.add_argument("--index", help="a byte table: case v jumps through table[index[v]]")
    s.add_argument("--apply", action="store_true", help="label every target, join targets outside the function")
    s.add_argument("--prefix", help="the labels' namespace (default: the function's)")
    s = sub.add_parser("merge"); s.add_argument("at"); g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("parent", nargs="?"); g.add_argument("--data", action="store_true")
    s = sub.add_parser("apply"); s.add_argument("csv", nargs="+"); s.add_argument("--journal", action="store_true",
                                                                              help="also append to the journal")
    s.add_argument("--force", action="store_true", help="apply a journal of another program (its sha256 or image base differs)")
    s.add_argument("--rebase", action="store_true",
                   help="a journal written with another image base: move its addresses to the program's (same RVA)")
    s = sub.add_parser("export"); s.add_argument("csv"); s.add_argument("--all", action="store_true")
    s = sub.add_parser("script"); s.add_argument("script"); s.add_argument("args", nargs="*")
    s.add_argument("--analyze", action="store_true", help="let Ghidra auto-analyse before the script")

    k = 2 if argv[:1] in (["-p"], ["--project"]) else int(bool(argv) and argv[0].startswith(("-p", "--project=")))
    if argv[k:k + 1] == ["wave"]:  # what follows is its own parser's (retools/wave/cli.py), options first too
        a = ap.parse_args(argv[:k + 1])
        a.rest = argv[k + 1:]
    else:
        a = ap.parse_args(argv)
    try:
        return run(a)
    except RtError as e:
        print(f"rt: {e}", file=sys.stderr)
        return 1


def run(a):
    c = a.cmd
    if c == "new":
        binary = Path(a.binary).resolve()
        if not binary.exists():
            raise RtError(f"no file {binary}")
        d = project_dir(a.name)
        if (d / "rt.json").exists():
            raise RtError(f"project '{a.name}' exists")
        (d / "ghidra").mkdir(parents=True, exist_ok=True)
        cfg = {"name": a.name, "ghidra_dir": str(d / "ghidra"), "ghidra_project": a.name, "program": binary.name,
               "binary": str(binary), "journal": a.journal or str(d / "names.csv")}
        extra = ["-import", str(binary)]
        if a.lang:
            extra += ["-processor", a.lang]
        if a.cspec:
            extra += ["-cspec", a.cspec]
        if a.no_analysis:
            extra += ["-noanalysis"]
        else:  # the analysis must not depend on how busy the machine is (decompiler time limits)
            extra += ["-scriptPath", str(ROOT / "ghidra_scripts"), "-preScript", "RtAnalysisOptions.java"]
        print(f"rt: importing {binary.name}{'' if a.no_analysis else ' and auto-analysing (minutes for big files)'}")
        rc = headless(cfg, extra)
        if rc != 0:
            raise RtError(f"analyzeHeadless failed ({rc})")
        save_project(a.name, cfg)
        if not CURRENT.exists():
            CURRENT.write_text(a.name, encoding="utf-8")
        print(f"rt: project '{a.name}' ready")
        return 0
    if c == "attach":
        d = Path(a.dir).resolve()
        if not (d / (a.gpr + ".gpr")).exists():
            raise RtError(f"no {a.gpr}.gpr in {d}")
        new = {"ghidra_dir": str(d), "ghidra_project": a.gpr, "program": a.program,
               "journal": str(Path(a.journal).resolve()) if a.journal else str(project_dir(a.name) / "names.csv")}
        if (project_dir(a.name) / "rt.json").exists():
            if not a.force:
                raise RtError(f"project '{a.name}' exists; rt attach --force replaces it (stops its bridge; the "
                              f"history of another database is moved aside)")
            old = load_project(a.name)
            stop_bridge(old)  # its connections end with it: no client keeps writing to the old database
            if _serves_other(old, new):
                moved = set_aside_history(old)
                if moved:
                    print(f"rt: history of the old database -> {moved}")
        save_project(a.name, new)
        print(f"rt: project '{a.name}' -> {d}\\{a.gpr}.gpr : {a.program}")
        return 0
    if c == "use":
        load_project(a.name)
        CURRENT.write_text(a.name, encoding="utf-8")
        return 0
    if c in ("list", "status"):
        cur = CURRENT.read_text(encoding="utf-8").strip() if CURRENT.exists() else ""
        for p in sorted(PROJECTS.glob("*/rt.json")):
            cfg = load_project(p.parent.name)
            up = try_connect(cfg, check=False)
            if up:
                up.close()
                if _serves_other(cfg, up.state):
                    up = None
                    print(f"  {cfg['name']}: its bridge serves another database than rt.json - rt -p {cfg['name']} stop")
            print(f"{'*' if cfg['name'] == cur else ' '} {cfg['name']:16} {'running' if up else 'stopped':8} "
                  f"{cfg['program']}  [{cfg['ghidra_dir']}]")
        return 0

    if c == "bytepatch":  # files only
        import rt_bytes
        return rt_bytes.bytepatch_cli(a, sys.modules[__name__])
    if c == "proxy":  # files only
        import rt_proxy
        return rt_proxy.proxy_cli(a, sys.modules[__name__])
    if c == "watch":  # a process only
        import rt_watch
        return rt_watch.watch_cli(a, sys.modules[__name__])
    if c == "unpack":  # files and a process: no project, no bridge
        import rt_unpack
        return rt_unpack.unpack_cli(a, sys.modules[__name__])
    if c == "rsrc":  # a file: the project only for its binary when none is given; no bridge
        import rt_rsrc
        return rt_rsrc.rsrc_cli(a, sys.modules[__name__],
                                None if a.file else load_project(default_project(a.project)))
    if c == "compile-check":  # files only: no project, no bridge
        import rt_vs
        return rt_vs.compile_check_cli(None, a, sys.modules[__name__])
    name = default_project(a.project)
    cfg = load_project(name)
    if c == "stop":
        print("stopped" if stop_bridge(cfg) else "not running")
        return 0
    if c == "doctor":
        return doctor(cfg, a)
    if c == "rebuild-check":
        return rebuild_check(cfg, a)
    if c == "wave":  # its commands start the bridge when they need it
        from retools.wave import cli
        return cli.main(cfg, a.rest, sys.modules[__name__])
    if c == "reach":  # files only: the solution and the project's binary
        import rt_reach
        return rt_reach.reach_cli(cfg, a, sys.modules[__name__])
    if c == "ptrtables":  # the bridge only for the function list when no file gives it
        import rt_bytes
        return rt_bytes.ptrtables_cli(cfg, a, sys.modules[__name__])
    if c == "pair":  # starts the bridges only for the function lists not given as files
        import rt_pair
        return rt_pair.pair_cli(cfg, a, sys.modules[__name__])
    if c == "script":
        running = try_connect(cfg, check=False)
        if running:
            running.close()
            raise RtError("the bridge holds the project: rt stop first")
        sp = Path(a.script).resolve()
        extra = ["-process", cfg["program"], "-scriptPath", str(sp.parent), "-postScript", sp.name] + a.args
        if not a.analyze:
            extra.insert(2, "-noanalysis")
        return headless(cfg, extra)
    b = start_bridge(cfg)
    if c == "start":
        print(f"running: {name}")
        return 0
    try:
        if c == "apply":
            info = b.call("info")
            sha = (info.get("sha256") or "").lower()
            base = int(info["image_base"], 16)
            shift = {}  # file -> what to add to its addresses (--rebase)
            for f in a.csv:
                ident = journal_identity(f)
                if not ident:
                    continue
                if ident[1] != "?" and sha and ident[1] != sha and not a.force:
                    raise RtError(f"{f} is a journal of {ident[0]} (sha256 {ident[1][:12]}...), the project's program "
                                  f"is {sha[:12]}... - addresses of another build; --force to apply anyway")
                jbase = int(ident[2], 16) if ident[2] else None
                if jbase is not None and jbase != base:
                    if a.rebase:
                        shift[f] = base - jbase
                    elif not a.force:
                        raise RtError(f"{f} was written with the image base at 0x{jbase:X}, the project's program is at "
                                      f"0x{base:X}: --rebase moves its addresses by that much, --force applies them as they are")
            failed = 0
            files = sorted(a.csv, key=lambda f: APPLY_ORDER[journal_kind(f)])  # types before names before ...
            group = f"apply-{time.strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"  # the undo id of the whole apply
            items = {f: journal_items(f, log=a.journal, delta=shift.get(f, 0)) for f in files}
            gone = merged_away(items)
            for f in files:
                todo = items[f]
                if journal_kind(f) == "signatures":
                    todo = [p for p in todo if not addr_key(p[1]["args"]["at"]) in gone]
                    if len(todo) < len(items[f]):
                        print(f"{f}: {len(items[f]) - len(todo)} signature(s) of functions merged away skipped")
                d, fl = apply_items(b, todo, group=group)
                print(f"{f} ({journal_kind(f)}): {d} applied, {fl} failed"
                      + (f" (rebased by {shift[f]:+#x})" if f in shift else ""))
                failed += fl
            if any(r["id"] == group for r in b.call("undo", list=True)):
                print(f"undo id: {group} (rt undo --id {group}: its renames and comments; "
                      f"signatures, types and declarations are not undone)")
            return 1 if failed else 0
        if c == "export":
            rows = b.call("names", user=not a.all, limit=10_000_000)["items"]
            with open(a.csv, "w", encoding="utf-8", newline="") as f:
                w = csv.writer(f)
                w.writerow(["address", "kind", "name", "comment"])
                for r in rows:
                    w.writerow([r["address"], r["kind"], r["name"], ""])
            print(f"{len(rows)} names -> {a.csv}")
            return 0
        op, args = {
            "info": ("info", {}),
            "save": ("save", {}),
            "decomp": ("decomp", {"at": getattr(a, "at", None), "timeout": getattr(a, "timeout", None)}),
            "resolve": ("resolve", {"at": getattr(a, "at", None)}),
            "data": ("data", {"at": getattr(a, "at", None)}),
            "callers": ("callers", {"at": getattr(a, "at", None)}),
            "callees": ("callees", {"at": getattr(a, "at", None)}),
        }.get(c, (None, None))
        if op is None:
            if c == "dis":
                op, args = "dis", {"at": a.at, "count": a.count}
            elif c == "xrefs":
                op, args = "xrefs", {"at": a.at, "limit": a.limit,
                                     "dir": "from" if a.dfrom else "from_function" if a.from_function else "to"}
            elif c == "functions":
                op, args = "functions", {"regex": a.regex, "named": a.named, "limit": a.limit}
            elif c == "names":
                op, args = "names", {"regex": a.regex, "user": a.user, "limit": a.limit}
            elif c == "strings":
                op, args = "strings", {"regex": a.regex, "limit": a.limit, "refs": not a.no_refs}
            elif c == "bytes":
                op, args = "bytes", {"at": a.at, "len": a.len}
            elif c == "search":
                op, args = "search", {"pattern": a.pattern, "limit": a.limit, "from": a.start}
            elif c == "rename":
                op, args = "rename", {"at": a.at, "name": a.name, "comment": a.comment,
                                      "kind": "label" if a.label else "func" if a.func else "auto", "dry": a.dry or None}
            elif c == "comment":
                op, args = "comment", {"at": a.at, "text": a.text, "type": a.type, "append": a.append,
                                       "dry": a.dry or None}
            elif c == "undo":
                op, args = "undo", {"list": a.list or None, "id": a.id, "force": a.force or None}
            elif c == "insn":
                op, args = "insn", {"regex": a.regex, "at": a.at, "limit": a.limit}
            elif c == "find":
                op, args = "find", {"regex": a.regex, "limit": a.limit}
            elif c == "dataref":
                op, args = "dataref", {"at": a.at, "to": a.to, "operand": a.operand, "clear": a.clear}
            elif c == "health":
                show("health", health(cfg, b))
                return 0
            elif c == "header" and a.cxx03:  # rt_header03.py
                import rt_header03
                res = b.call("export_c", types=a.types, functions=a.funcs, archives=a.archives or None,
                             globals=a.globals, adapters=False)
                from retools.core.naming import Naming
                text, nf, ng = rt_header03.convert(res["c"], b.call("health").get("identity", ""), res,
                                                   naming=Naming.of_config(cfg))
                Path(a.out).write_text(text, encoding="utf-8", newline="\n")
                print(f"{res['types']} types, {nf} functions, {ng} globals (C++03) -> {a.out}")
                return 0
            elif c == "header":
                res = b.call("export_c", types=a.types, functions=a.funcs, archives=a.archives or None,
                             globals=a.globals, adapters=not a.no_adapters)
                Path(a.out).write_text(res["c"], encoding="utf-8", newline="\n")
                print(f"{res['types']} types, {res['functions']} functions, {res['globals']} globals, "
                      f"{res['adapters']} adapters -> {a.out}")
                return 0
            elif c == "funclist":
                fl = b.call("funclist")
                with open(a.out, "w", encoding="utf-8", newline="\n") as f:
                    f.write("# entry extent first_byte flags name - rt funclist of " + b.call("health")["identity"] + "\n")
                    for e in fl:
                        f.write(f"{e[0]} {e[1]} {e[2]} {e[4] or '-'} {e[3]}\n")
                print(f"{len(fl)} functions -> {a.out}")
                return 0
            elif c == "mark":
                show("mark", mark(cfg, b, a.at, a.status, a.where, a.by, a.note))
                return 0
            elif c == "progress":
                if a.scan:
                    found, bad = scan_progress(cfg, b, a.scan)
                    print(f"{found} RT: tags read from {a.scan}", file=sys.stderr)
                    for x in bad:
                        print("  " + x, file=sys.stderr)
                show("progress", progress_report(cfg, b, a.status, a.regex))
                return 0
            elif c == "coverage":
                if a.action == "import":
                    if len(a.args) != 2:
                        raise RtError("coverage import <run> <file>")
                    show("coverage", coverage_import(cfg, b, a.args[0], a.args[1], a.format, a.module))
                elif a.action == "collect":
                    if len(a.args) != 1 or not (a.launch or a.pid):
                        raise RtError('coverage collect <run> --launch "<command>" | --pid N [--seconds S] [--kill]')
                    res = coverage_collect(cfg, b, a.args[0], a.launch, a.pid, a.cwd, a.seconds, a.kill, a.module)
                    show("coverage", res)
                    if res["collector"].get("error"):
                        return 1  # what was entered before the stop is imported all the same
                elif a.action == "of":
                    if len(a.args) != 1:
                        raise RtError("coverage of <addr>")
                    r = b.call("resolve", at=a.args[0])
                    entry = r.get("function", {}).get("entry")
                    show("coverage", {"function": r.get("function"), "runs": coverage_of(cfg, entry) if entry else []})
                elif a.action == "stats":
                    runs = coverage_runs(cfg)
                    total = sum(1 for f in b.call("funclist") if f[4] != "t")
                    pick = a.args or list(runs)
                    union = set().union(*[runs[r] for r in pick if r in runs]) if pick else set()
                    show("coverage", {"functions": total, "runs": {r: len(runs[r]) for r in pick if r in runs},
                                      "entered_by_any": len(union)})
                else:
                    d = coverage_dir(cfg)
                    show("coverage", [json.loads(p.read_text(encoding="utf-8")) | {"functions": None}
                                      for p in sorted(d.glob("*.json"))] if d.exists() else [])
                return 0
            elif c == "note":
                show("note", add_note(cfg, b, a.at, a.status, a.text, a.evidence))
                return 0
            elif c == "notes":
                rx = re.compile(a.regex, re.I)
                show("notes", [n for n in read_notes(cfg) if rx.search(json.dumps(n, ensure_ascii=False))])
                return 0
            elif c == "sig":
                op, args = "signature", {"at": a.at, "prototype": a.prototype}
            elif c == "settype":
                op, args = "settype", {"at": a.at, "type": a.type}
            elif c == "declare":
                text = Path(a.file).read_text(encoding="utf-8") if a.file else a.c
                if not text:
                    raise RtError("declare: C text or -f file")
                op, args = "declare", {"c": text}
            elif c == "summary":
                show("summary", summary_plus(cfg, b, at=a.at, limit=a.limit))
                return 0
            elif c == "vtable":
                op, args = "vtable", {"at": a.at, "limit": a.limit}
            elif c == "read":
                op, args = "read", {"at": a.at, "type": a.type, "count": a.count}
            elif c == "field":
                op, args = "field", {"struct": a.struct, "offset": a.offset, "type": a.type, "name": a.name,
                                     "comment": a.comment, "size": a.size}
            elif c in ("type", "typeimport"):
                op, args = c, {"name": a.name}
            elif c == "mkfunc":
                op, args = "mkfunc", {"at": a.at, "name": a.name}
            elif c == "code":
                op, args = "code", {"at": a.at}
            elif c == "callref":
                op, args = "callref", {"at": a.at, "to": a.to}
            elif c == "keepregs":
                if not a.clear and not a.regs.strip():
                    raise RtError('keepregs <at> "ECX EDX" | keepregs <at> --clear')
                op, args = "keepregs", ({"at": a.at, "clear": True} if a.clear else {"at": a.at, "regs": a.regs})
            elif c == "fixup":
                if not a.clear and not a.name:
                    raise RtError("fixup <at> <name> [--body FILE] | fixup <at> --clear")
                op, args = "fixup", ({"at": a.at, "clear": True} if a.clear else {"at": a.at, "name": a.name})
                if a.body and not a.clear:
                    args["body"] = Path(a.body).read_text(encoding="utf-8").strip()
            elif c == "vtbltype":
                op, args = "vtbltype", {"at": a.at, "name": a.name}
            elif c == "gaps":
                res = b.call("gaps", min=a.min, code=a.code, limit=a.limit)
                show("gaps", {"items": res["items"], "truncated": res["truncated"]})
                t = res["total"]
                print(f"outside functions: {t['bytes']} bytes in {t['ranges']} ranges shown by the filter; padding "
                      f"{t['padding']}, data {t['data']}, undefined {t['undefined']}, instructions {t['instruction_bytes']}",
                      file=sys.stderr)
                return 0
            elif c == "icalls":
                return icalls_cli(cfg, b, a)
            elif c == "asm":
                return asm_cli(cfg, b, a)
            elif c == "libmatch":  # libmatch.py
                import libmatch
                return libmatch.libmatch_cli(cfg, b, a, sys.modules[__name__])
            elif c == "match":  # rt_match.py
                import rt_match
                return rt_match.match_cli(cfg, b, a, sys.modules[__name__])
            elif c == "equiv":  # rt_equiv.py, equiv_capture.py
                import rt_equiv
                return rt_equiv.equiv_cli(cfg, b, a, sys.modules[__name__])
            elif c == "vsproj":  # rt_vs.py
                import rt_vs
                return rt_vs.vsproj_cli(cfg, b, a, sys.modules[__name__])
            elif c == "callsig":
                if a.clear and a.prototype:
                    raise RtError("callsig: prototype or --clear, not both")
                op, args = "callsig", {"at": a.at, "prototype": a.prototype, "clear": a.clear or None,
                                       "replace": a.replace or None, "verify": a.verify or None, "timeout": a.timeout}
                if a.verify:
                    if not (a.prototype or a.clear):
                        raise RtError("callsig --verify requires a prototype or --clear")
                    res = b.call(op, **args)
                    show(op, res)
                    return 1 if res.get("rolled_back") else 0
            elif c == "abi":
                return abi_cli(b, a, cfg)
            elif c == "deps":
                res = b.call("deps", ns=a.ns, depth=a.depth, limit=a.limit)
                if a.ns:
                    print(f"{res['group']}: {res['functions']} functions, {res['bytes']} bytes")
                    print(f"entries (called from other groups): {res['entries_total']}")
                    for e in res["entries"]:
                        print(f"  {e['entry']}  {e['name']}  {e['calls']}  <- {', '.join(e['from'])}")
                    print(f"calls out to {res['calls_out_to_total']} functions of other groups:")
                    for x in res["calls_out_to"]:
                        print(f"  {x}")
                    print(f"globals: {res['globals']}, shared with other groups: {res['globals_shared_total']}")
                    for g in res["globals_shared"]:
                        print(f"  {g}")
                else:
                    print(f"{'group':24} {'funcs':>5} {'bytes':>7} {'in':>5} {'out':>5} {'glob':>5} {'shared':>6}  from / to")
                    for g in res["groups"]:
                        print(f"{g['group'][:24]:24} {g['functions']:>5} {g['bytes']:>7} {g['calls_in']:>5} {g['calls_out']:>5} "
                              f"{g['globals']:>5} {g['globals_shared']:>6}  {'; '.join(g['from'][:3])} / {'; '.join(g['to'][:3])}")
                    if res["truncated"]:
                        print("... more: raise --limit", file=sys.stderr)
                return 0
            elif c == "cases":
                args = {k: v for k, v in {"at": a.at, "names": a.names, "base": a.base, "table": a.table, "count": a.count,
                                          "index": a.index, "apply": a.apply, "prefix": a.prefix}.items() if v not in (None, False)}
                res = b.call("cases", **args)
                for s in res["switches"]:
                    print(f"switch {s['switch']}: {len(s['cases'])} cases" + (" (count guessed: no bound check; --count)" if s.get("count_guessed") else ""))
                    for c in s["cases"]:
                        print(f"  {c['value']:>5}  {c['target']}{'' if c['in_function'] else ' (outside)'}  {c.get('name', '')}"
                              f"  {'; '.join(c['calls'])}")
                if a.apply:
                    print(f"labelled {res['labelled']}, joined {res['joined']}")
                return 0
            elif c == "merge":
                op, args = "merge", ({"at": a.at, "data": True} if a.data else {"at": a.at, "parent": a.parent})
        if c == "callers":
            res = b.call(op, **args)
            show("callers", res["functions"])
            if res["sites"]:
                print("call sites: " + " ".join(res["sites"]))
            return 0
        show(op, b.call(op, **args))
        return 0
    finally:
        b.close()


if __name__ == "__main__":
    sys.exit(main())
