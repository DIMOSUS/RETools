r"""rt watch: a program watched from outside as a debugger until it ends - every exception it raises (code, address
as module+offset, first or second chance, thread), its debug output strings, the DLLs it loads (--modules) and its
exit code. It sees the deaths a log inside the program cannot: fail-fast, heap corruption, stack overflow, a crash
inside the program's own crash handler. Nothing of ours goes into the program.

    rt watch --launch "C:\Game\game.exe -window" [--cwd D]       started under the debugger
    rt watch --name game.exe [--wait 120] [--delay 8]            attached once it runs (--delay: after its start
                                                                 checks for a debugger are done)
    rt watch --pid N
    [--log watch.log] [--seconds S] [--modules]

Ctrl+C or --seconds: the debugger detaches and the program runs on. A program that checks for a debugger sees one.
32- and 64-bit programs. Standard library (ctypes; cov_collect's Debug API)."""
import ctypes
import struct
import subprocess
import sys
import time
from pathlib import Path

CREATE_THREAD, EXIT_THREAD, UNLOAD_DLL, OUTPUT_DEBUG_STRING, RIP = 2, 4, 7, 8, 9
NAMES = {0xC0000005: "access violation", 0xC000001D: "illegal instruction", 0xC0000094: "integer divide by zero",
         0xC00000FD: "stack overflow", 0xC0000374: "heap corruption", 0xC0000409: "fail fast (stack buffer overrun)",
         0xE06D7363: "C++ exception", 0x80000003: "breakpoint", 0x4000001F: "breakpoint (WOW64)",
         0xC0000096: "privileged instruction", 0xC000008C: "array bounds", 0x406D1388: "thread name",
         0xC0000135: "DLL not found", 0xC0000139: "entry point not found", 0xC0000142: "DLL initialization failed"}


class Watcher:
    def __init__(self, log_path=None, seconds=None, modules=False, out=print):
        import cov_collect as dbg
        self.d, self.k = dbg, dbg.k32
        self.seconds, self.show_modules, self.out = seconds, modules, out
        self.log = open(log_path, "a", encoding="utf-8") if log_path else None
        self.proc = self.pid = None
        self.modules = {}  # base -> (name, size)
        self.system_bps = set()
        self.wow64 = self.launched = False
        self.counts = {}
        self.exit_code = None

    def line(self, text):
        s = f"{time.strftime('%H:%M:%S')} {text}"
        self.out(s)
        if self.log:
            self.log.write(s + "\n")
            self.log.flush()

    def read(self, addr, n):
        buf = ctypes.create_string_buffer(n)
        got = ctypes.c_size_t()
        if not self.k.ReadProcessMemory(self.proc, addr, buf, n, ctypes.byref(got)):
            return None
        return buf.raw[:got.value]

    def size_of(self, base):
        head = self.read(base, 0x400)
        try:
            pe_at = struct.unpack_from("<I", head, 0x3C)[0]
            return struct.unpack_from("<I", head, pe_at + 24 + 56)[0]  # SizeOfImage (PE32 and PE32+ alike)
        except (struct.error, TypeError):
            return 0

    def where(self, addr):
        for b, (name, size) in self.modules.items():
            if b <= addr < b + size:
                return f"0x{addr:08x} ({name}+0x{addr - b:x})"
        return f"0x{addr:08x}"

    def run(self):
        d, k = self.d, self.k
        ev = ctypes.create_string_buffer(176)
        t0, ended = time.time(), False
        try:
            while True:
                if self.seconds is not None and time.time() - t0 > self.seconds:
                    self.line("time is up: detaching (the program runs on)")
                    break
                if not k.WaitForDebugEvent(ev, 500):
                    continue
                code, pid, tid = struct.unpack_from("<III", ev, 0)
                status = d.DBG_CONTINUE
                if code == d.CREATE_PROCESS_DEBUG_EVENT:
                    hfile, hproc, _, base = struct.unpack_from("<QQQQ", ev, 16)
                    self.proc = hproc
                    w = ctypes.c_int()
                    k.IsWow64Process(hproc, ctypes.byref(w))
                    self.wow64 = bool(w.value)
                    name = Path(d.path_of(hfile)).name or "the program"
                    if hfile:
                        k.CloseHandle(hfile)
                    self.modules[base] = (name, self.size_of(base))
                    self.line(f"process {pid}: {name} at 0x{base:08x}")
                elif code == d.LOAD_DLL_DEBUG_EVENT:
                    hfile, base = struct.unpack_from("<QQ", ev, 16)
                    name = Path(d.path_of(hfile)).name
                    if hfile:
                        k.CloseHandle(hfile)
                    self.modules[base] = (name, self.size_of(base))
                    if self.show_modules:
                        self.line(f"loaded {name} at 0x{base:08x}")
                elif code == UNLOAD_DLL:
                    m = self.modules.pop(struct.unpack_from("<Q", ev, 16)[0], None)
                    if m and self.show_modules:
                        self.line(f"unloaded {m[0]}")
                elif code == OUTPUT_DEBUG_STRING:
                    at, unicode, n = struct.unpack_from("<QHH", ev, 16)
                    raw = self.read(at, n * (2 if unicode else 1)) or b""
                    text = raw.decode("utf-16-le" if unicode else "mbcs", "replace").rstrip("\0\r\n")
                    self.line(f"debug output, thread {tid}: {text}")
                elif code == RIP:
                    err, kind = struct.unpack_from("<II", ev, 16)
                    self.line(f"RIP: error {err}, type {kind}")
                elif code == d.EXCEPTION_DEBUG_EVENT:
                    exc = struct.unpack_from("<I", ev, 16)[0]
                    addr = struct.unpack_from("<Q", ev, 32)[0]
                    nparams = struct.unpack_from("<I", ev, 40)[0]
                    info = struct.unpack_from("<2Q", ev, 48) if nparams >= 2 else (0, 0)
                    first = struct.unpack_from("<I", ev, 168)[0] != 0
                    # the system's own breakpoints, once each: the loader's (or the attach's), and WOW64's for a
                    # 32-bit program started here; every other int3 is the program's - to its handlers
                    system = first and exc not in self.system_bps and (
                        exc == d.EXCEPTION_BREAKPOINT or (exc == d.STATUS_WX86_BREAKPOINT and self.wow64 and self.launched))
                    if system:
                        self.system_bps.add(exc)
                    else:
                        status = d.DBG_EXCEPTION_NOT_HANDLED
                        self.counts[exc] = self.counts.get(exc, 0) + 1
                        what = NAMES.get(exc, "")
                        extra = ""
                        if exc == 0xC0000005 and nparams >= 2:
                            extra = f", {'executing' if info[0] == 8 else 'writing' if info[0] else 'reading'} " \
                                    f"0x{info[1]:08x}"
                        if not first or self.counts[exc] <= 20 or exc not in (0xE06D7363, 0x406D1388):
                            self.line(f"exception 0x{exc:08x}{' ' + what if what else ''} at {self.where(addr)}"
                                      f"{extra}, thread {tid}, "
                                      f"{'first chance' if first else 'SECOND CHANCE: unhandled, the program ends'}")
                elif code == d.EXIT_PROCESS_DEBUG_EVENT:
                    self.exit_code = struct.unpack_from("<I", ev, 16)[0]
                    what = NAMES.get(self.exit_code, "")
                    self.line(f"exited with code {self.exit_code} (0x{self.exit_code:08x}{' ' + what if what else ''})")
                    ended = True
                    k.ContinueDebugEvent(pid, tid, d.DBG_CONTINUE)
                    break
                k.ContinueDebugEvent(pid, tid, status)
        except KeyboardInterrupt:
            self.line("interrupted: detaching (the program runs on)")
        finally:
            if not ended and self.pid:
                k.DebugActiveProcessStop(self.pid)
            summary = ", ".join(f"0x{c:08x} x{n}" for c, n in sorted(self.counts.items()))
            self.line(f"exceptions: {summary or 'none'}")
            if self.log:
                self.log.close()
        return self.exit_code

    def launch(self, cmdline, cwd=None):
        d, k = self.d, self.k
        pi = d.create_debugged(cmdline, cwd)  # as the caller, should the game's manifest ask for elevation
        self.launched = True
        k.CloseHandle(pi.hThread)
        k.CloseHandle(pi.hProcess)
        self.pid = pi.dwProcessId
        k.DebugSetProcessKillOnExit(False)
        return self.run()

    def attach(self, pid):
        if not self.k.DebugActiveProcess(pid):
            raise self.d.err(f"DebugActiveProcess {pid}")
        self.pid = pid
        self.k.DebugSetProcessKillOnExit(False)
        return self.run()


def find_pid(name, wait, delay, out):
    t0 = time.time()
    while True:
        r = subprocess.run(["tasklist", "/FO", "CSV", "/NH", "/FI", f"IMAGENAME eq {name}"], capture_output=True,
                           text=True, errors="replace")
        rows = [ln.split('","') for ln in r.stdout.splitlines() if ln.startswith('"')]
        if rows:
            pid = int(rows[0][1])
            if delay:
                out(f"{name} is running (pid {pid}): attaching in {delay:.0f} s")
                time.sleep(delay)
            return pid
        if time.time() - t0 > wait:
            return None
        time.sleep(0.5)


def watch_cli(a, rt):
    w = Watcher(a.log, a.seconds, a.modules)
    try:
        if a.launch:
            code = w.launch(a.launch, a.cwd)
        elif a.pid:
            code = w.attach(a.pid)
        elif a.name:
            pid = find_pid(a.name, a.wait, a.delay, w.out)
            if pid is None:
                raise rt.RtError(f"watch: no {a.name} started in {a.wait:.0f} s")
            code = w.attach(pid)
        else:
            raise rt.RtError("watch: --launch CMD, --name EXE or --pid N")
    except OSError as e:
        raise rt.RtError(f"watch: {e}") from e
    return 0 if code in (None, 0) else 4
