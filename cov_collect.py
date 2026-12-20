"""Code coverage of any Windows program, without code of ours inside it: a debugger (the Windows Debug API) puts a
one-shot int3 on every function entry of a module (the list comes from the Ghidra base: rt funclist), and on the
first entry of each puts the byte back, notes it and lets it run. 32-bit (WOW64) and 64-bit targets; the module may
load anywhere (ASLR): addresses are rebased from Ghidra's image base to where it loaded and back.

Used by `rt coverage collect` (it imports the result). Standalone:
    cov_collect.py --funclist F --module NAME --image-base 0x400000 --out OUT (--launch "cmd" [--cwd D] | --pid N)
                   [--seconds S] [--kill]
Notes: a packed module's code is not there at the start - its first bytes differ and nothing is watched (attach later
with --pid, or analyse the unpacked image); a program that checks for a debugger may behave otherwise; if this script
dies while attached, the int3s left in the target end it (the bytes are put back on every normal stop).
"""
import argparse
import ctypes
import ctypes.wintypes as wt
import os
import struct
import sys
import time

k32 = ctypes.WinDLL("kernel32", use_last_error=True)

DEBUG_ONLY_THIS_PROCESS = 0x2
INFINITE_WAIT_MS = 500
DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED = 0x00010002, 0x80010001
EXCEPTION_BREAKPOINT, STATUS_WX86_BREAKPOINT = 0x80000003, 0x4000001F
EXCEPTION_SINGLE_STEP, STATUS_WX86_SINGLE_STEP = 0x80000004, 0x4000001E
EXCEPTION_DEBUG_EVENT, CREATE_PROCESS_DEBUG_EVENT, EXIT_PROCESS_DEBUG_EVENT, LOAD_DLL_DEBUG_EVENT = 1, 3, 5, 6
THREAD_ACCESS = 0x0008 | 0x0010 | 0x0040  # get/set context, query information
PAGE_EXECUTE_READWRITE = 0x40
PAGE = 0x1000
WOW64_CONTEXT_CONTROL, AMD64_CONTEXT_CONTROL = 0x00010001, 0x00100001
WOW64_EIP, AMD64_RIP, AMD64_FLAGS_AT = 184, 0xF8, 0x30

assert struct.calcsize("P") == 8, "run with a 64-bit Python (it debugs 32- and 64-bit programs)"

for name, res, args in [
    ("WaitForDebugEvent", wt.BOOL, [ctypes.c_void_p, wt.DWORD]),
    ("ContinueDebugEvent", wt.BOOL, [wt.DWORD, wt.DWORD, wt.DWORD]),
    ("DebugActiveProcess", wt.BOOL, [wt.DWORD]),
    ("DebugActiveProcessStop", wt.BOOL, [wt.DWORD]),
    ("DebugSetProcessKillOnExit", wt.BOOL, [wt.BOOL]),
    ("ReadProcessMemory", wt.BOOL, [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]),
    ("WriteProcessMemory", wt.BOOL, [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]),
    ("VirtualProtectEx", wt.BOOL, [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wt.DWORD, ctypes.POINTER(wt.DWORD)]),
    ("FlushInstructionCache", wt.BOOL, [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t]),
    ("OpenThread", wt.HANDLE, [wt.DWORD, wt.BOOL, wt.DWORD]),
    ("OpenProcess", wt.HANDLE, [wt.DWORD, wt.BOOL, wt.DWORD]),
    ("CloseHandle", wt.BOOL, [wt.HANDLE]),
    ("IsWow64Process", wt.BOOL, [wt.HANDLE, ctypes.POINTER(wt.BOOL)]),
    ("Wow64GetThreadContext", wt.BOOL, [wt.HANDLE, ctypes.c_void_p]),
    ("Wow64SetThreadContext", wt.BOOL, [wt.HANDLE, ctypes.c_void_p]),
    ("GetThreadContext", wt.BOOL, [wt.HANDLE, ctypes.c_void_p]),
    ("SetThreadContext", wt.BOOL, [wt.HANDLE, ctypes.c_void_p]),
    ("GetFinalPathNameByHandleW", wt.DWORD, [wt.HANDLE, wt.LPWSTR, wt.DWORD, wt.DWORD]),
    ("TerminateProcess", wt.BOOL, [wt.HANDLE, wt.UINT]),
]:
    f = getattr(k32, name)
    f.restype, f.argtypes = res, args


class STARTUPINFO(ctypes.Structure):
    _fields_ = [("cb", wt.DWORD), ("lpReserved", wt.LPWSTR), ("lpDesktop", wt.LPWSTR), ("lpTitle", wt.LPWSTR),
                ("dwX", wt.DWORD), ("dwY", wt.DWORD), ("dwXSize", wt.DWORD), ("dwYSize", wt.DWORD),
                ("dwXCountChars", wt.DWORD), ("dwYCountChars", wt.DWORD), ("dwFillAttribute", wt.DWORD),
                ("dwFlags", wt.DWORD), ("wShowWindow", wt.WORD), ("cbReserved2", wt.WORD),
                ("lpReserved2", ctypes.c_void_p), ("hStdInput", wt.HANDLE), ("hStdOutput", wt.HANDLE),
                ("hStdError", wt.HANDLE)]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [("hProcess", wt.HANDLE), ("hThread", wt.HANDLE), ("dwProcessId", wt.DWORD), ("dwThreadId", wt.DWORD)]


k32.CreateProcessW.restype = wt.BOOL
k32.CreateProcessW.argtypes = [wt.LPCWSTR, wt.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, wt.BOOL, wt.DWORD,
                               ctypes.c_void_p, wt.LPCWSTR, ctypes.POINTER(STARTUPINFO),
                               ctypes.POINTER(PROCESS_INFORMATION)]


def err(what):
    return OSError(f"{what}: Windows error {ctypes.get_last_error()}")


def create_debugged(cmdline, cwd=None):
    """PROCESS_INFORMATION of a program started under this process as its debugger (DEBUG_ONLY_THIS_PROCESS). An old
    game's manifest (or Windows' installer detection) may ask for elevation - error 740: it runs as the caller instead
    (RunAsInvoker added to a __COMPAT_LAYER of the caller's own, which the child inherits; the caller's layers kept)"""
    si = STARTUPINFO()
    si.cb = ctypes.sizeof(si)
    pi = PROCESS_INFORMATION()
    old = os.environ.get("__COMPAT_LAYER")
    layers = (old or "").split()
    os.environ["__COMPAT_LAYER"] = " ".join(layers + ([] if "RunAsInvoker" in layers else ["RunAsInvoker"]))
    try:
        ok = k32.CreateProcessW(None, ctypes.create_unicode_buffer(cmdline), None, None, False, DEBUG_ONLY_THIS_PROCESS,
                                None, cwd, ctypes.byref(si), ctypes.byref(pi))
    finally:
        if old is None:
            os.environ.pop("__COMPAT_LAYER", None)
        else:
            os.environ["__COMPAT_LAYER"] = old
    if not ok:
        raise err("CreateProcess")
    return pi


def path_of(h):
    buf = ctypes.create_unicode_buffer(1024)
    n = k32.GetFinalPathNameByHandleW(h, buf, 1024, 0)
    return buf.value if n else ""


def read_funclist(path):
    out = []  # (entry, first byte)
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.startswith("#"):
                continue
            p = line.split()
            if len(p) < 4 or "t" in p[3]:
                continue  # thunks: a jmp to code of their own
            if int(p[2]) < 0:
                continue
            out.append((int(p[0], 16), int(p[2])))
    return out


class Collector:
    def __init__(self, funcs, module, image_base, out, seconds=None, kill=False, log=print):
        self.funcs, self.module, self.image_base = funcs, module.lower(), image_base
        self.out, self.seconds, self.kill, self.log = out, seconds, kill, log
        self.proc = None
        self.pid = None
        self.wow64 = False
        self.load_base = None
        self.armed = {}  # address in the target -> its byte
        self.restored = set()  # our int3s already taken out (another thread's hit on one may still be on its way)
        self.system_bps = set()  # the system's own first breakpoints seen: the loader's (and WOW64's), an attach's
        self.hits = []  # (address in Ghidra's image base, seconds since the start)
        self.skipped = 0
        self.unreadable = 0  # functions on pages the target does not let us read or write
        self.error = None  # why collecting stopped early: a breakpoint that could not be taken out cleanly
        self.total = 0
        self.t0 = time.time()
        self.last_write = 0.0

    # ---- memory
    def read(self, addr, n):
        buf = ctypes.create_string_buffer(n)
        got = ctypes.c_size_t()
        if not k32.ReadProcessMemory(self.proc, addr, buf, n, ctypes.byref(got)):
            return None
        return buf.raw[:got.value]

    def read_byte(self, addr):
        r = self.read(addr, 1)
        return r[0] if r else None

    def write_byte(self, addr, b):
        old = wt.DWORD()
        k32.VirtualProtectEx(self.proc, addr, 1, PAGE_EXECUTE_READWRITE, ctypes.byref(old))
        ok = k32.WriteProcessMemory(self.proc, addr, ctypes.byref(ctypes.c_ubyte(b)), 1, None)
        k32.VirtualProtectEx(self.proc, addr, 1, old.value, ctypes.byref(wt.DWORD()))
        return ok

    def arm(self, base):
        self.load_base = base
        delta = base - self.image_base
        pages = {}  # page -> its bytes, or None: read page by page, a gap between sections fails only its own page
        for entry, first in self.funcs:
            at = entry + delta
            page = at & ~(PAGE - 1)
            if page not in pages:
                pages[page] = self.read(page, PAGE)
            image = pages[page]
            if image is None or len(image) < PAGE:
                self.unreadable += 1
                continue
            if image[at - page] != first:
                self.skipped += 1
                continue
            if self.write_byte(at, 0xCC):
                self.armed[at] = first
            else:
                self.unreadable += 1
        if self.funcs and not any(pages.values()):
            raise err("reading the module")
        self.total = len(self.armed)
        k32.FlushInstructionCache(self.proc, None, 0)
        self.log(f"cov: {len(self.armed)} functions watched in {self.module} at 0x{base:X} "
                 f"({self.skipped} skipped: their first byte differs; {self.unreadable} on pages not readable or writable)")

    def disarm_all(self):
        left = [at for at, b in list(self.armed.items()) if not self.write_byte(at, b)]
        if left:  # not a quiet detach: the result carries it (exit 1)
            msg = (f"{len(left)} breakpoints could not be taken out (first at 0x{left[0]:X}): "
                   f"the program ends if it reaches one")
            self.log("cov: " + msg)
            self.error = f"{self.error}; {msg}" if self.error else msg
        self.armed = {at: self.armed[at] for at in left}
        if self.proc:
            k32.FlushInstructionCache(self.proc, None, 0)

    # ---- the instruction pointer of a thread back on the int3's address
    def rewind(self, tid, at):
        th = k32.OpenThread(THREAD_ACCESS, False, tid)
        if not th:
            return False
        try:
            if self.wow64:
                ctx = ctypes.create_string_buffer(716)
                struct.pack_into("<I", ctx, 0, WOW64_CONTEXT_CONTROL)
                if not k32.Wow64GetThreadContext(th, ctx):
                    return False
                struct.pack_into("<I", ctx, WOW64_EIP, at)
                return bool(k32.Wow64SetThreadContext(th, ctx))
            raw = ctypes.create_string_buffer(1232 + 16)
            off = (-ctypes.addressof(raw)) % 16  # CONTEXT is 16-byte aligned
            ptr = ctypes.addressof(raw) + off
            ctypes.memmove(ptr + AMD64_FLAGS_AT, struct.pack("<I", AMD64_CONTEXT_CONTROL), 4)
            if not k32.GetThreadContext(th, ptr):
                return False
            ctypes.memmove(ptr + AMD64_RIP, struct.pack("<Q", at), 8)
            return bool(k32.SetThreadContext(th, ptr))
        finally:
            k32.CloseHandle(th)

    def on_breakpoint(self, exc, tid, addr):
        """-> how to continue a breakpoint event. Ours: continuing needs the original byte back and the thread on it
        again, else the program would run from inside an instruction - a failure sets self.error (collecting stops)
        and the breakpoint goes to the program unhandled (its handler, or the end of it - not a run on broken code)."""
        b = self.armed.get(addr)  # it leaves armed only once its byte is back: disarm_all retries it otherwise
        if b is not None or (addr in self.restored and self.read_byte(addr) != 0xCC):
            ok = b is None or self.write_byte(addr, b)
            if b is not None:
                k32.FlushInstructionCache(self.proc, addr, 1)
                if ok:
                    del self.armed[addr]
            if not (ok and self.rewind(tid, addr)):
                self.error = (f"0x{addr:X}: the breakpoint could not be taken out (Windows error "
                              f"{ctypes.get_last_error()}); collecting stopped")
                self.log("cov: " + self.error)
                return DBG_EXCEPTION_NOT_HANDLED
            if b is not None:  # else a second thread was on it before we took it out
                self.restored.add(addr)
                self.hits.append((addr - self.load_base + self.image_base, time.time() - self.t0))
            return DBG_CONTINUE
        if exc not in self.system_bps:
            # the first of each kind: the loader's (and WOW64's) after the start, the attach's thread
            self.system_bps.add(exc)
            return DBG_CONTINUE
        return DBG_EXCEPTION_NOT_HANDLED

    def on_single_step(self, tid, addr):
        """a trace trap: none is ours here (a subclass that steps a thread over a breakpoint takes its own)"""
        return DBG_EXCEPTION_NOT_HANDLED

    def finished(self):
        """nothing left to watch: the loop ends (and detaches) - never, for coverage"""
        return False

    def save(self, force=False):
        if not force and time.time() - self.last_write < 2.0:
            return
        self.last_write = time.time()
        tmp = self.out + ".tmp"
        with open(tmp, "w", encoding="utf-8", newline="\n") as f:
            f.write(f"# rt coverage collect: {self.module}, {self.total} functions watched, "
                    f"{len(self.hits)} entered\n# address order seconds\n")
            for i, (a, t) in enumerate(self.hits):
                f.write(f"0x{a:08X} {i} {t:.3f}\n")
        os.replace(tmp, self.out)

    # ---- the debug loop
    def launch(self, cmdline, cwd=None):
        si = STARTUPINFO()
        si.cb = ctypes.sizeof(si)
        pi = PROCESS_INFORMATION()
        if not k32.CreateProcessW(None, ctypes.create_unicode_buffer(cmdline), None, None, False,
                                  DEBUG_ONLY_THIS_PROCESS, None, cwd, ctypes.byref(si), ctypes.byref(pi)):
            raise err("CreateProcess")
        k32.CloseHandle(pi.hThread)
        self.pid = pi.dwProcessId
        self.own = pi.hProcess
        return self.loop()

    def attach(self, pid):
        if not k32.DebugActiveProcess(pid):
            raise err(f"DebugActiveProcess {pid}")
        self.pid = pid
        self.own = None
        return self.loop()

    def loop(self):
        k32.DebugSetProcessKillOnExit(False)
        ev = ctypes.create_string_buffer(176)
        exited = False
        try:
            while True:
                if self.seconds is not None and time.time() - self.t0 > self.seconds or self.finished():
                    break
                if not k32.WaitForDebugEvent(ev, INFINITE_WAIT_MS):
                    self.save()
                    continue
                code, pid, tid = struct.unpack_from("<III", ev, 0)
                status = DBG_CONTINUE
                if code == CREATE_PROCESS_DEBUG_EVENT:
                    hfile, hproc, _hthread, base = struct.unpack_from("<QQQQ", ev, 16)
                    self.proc = hproc
                    w = wt.BOOL()
                    k32.IsWow64Process(hproc, ctypes.byref(w))
                    self.wow64 = bool(w.value)
                    name = os.path.basename(path_of(hfile)).lower()
                    if hfile:
                        k32.CloseHandle(hfile)
                    if name == self.module:
                        self.arm(base)
                elif code == LOAD_DLL_DEBUG_EVENT:
                    hfile, base = struct.unpack_from("<QQ", ev, 16)
                    name = os.path.basename(path_of(hfile)).lower()
                    if hfile:
                        k32.CloseHandle(hfile)
                    if name == self.module and self.load_base is None:
                        self.arm(base)
                elif code == EXCEPTION_DEBUG_EVENT:
                    exc = struct.unpack_from("<I", ev, 16)[0]
                    addr = struct.unpack_from("<Q", ev, 32)[0]
                    status = DBG_EXCEPTION_NOT_HANDLED  # not ours: the program's handlers decide (its own int3 too)
                    if exc in (EXCEPTION_BREAKPOINT, STATUS_WX86_BREAKPOINT):
                        status = self.on_breakpoint(exc, tid, addr)
                        if self.error:
                            k32.ContinueDebugEvent(pid, tid, status)
                            break
                    elif exc in (EXCEPTION_SINGLE_STEP, STATUS_WX86_SINGLE_STEP):
                        status = self.on_single_step(tid, addr)
                elif code == EXIT_PROCESS_DEBUG_EVENT:
                    exited = True
                    k32.ContinueDebugEvent(pid, tid, DBG_CONTINUE)
                    break
                k32.ContinueDebugEvent(pid, tid, status)
        except KeyboardInterrupt:
            pass
        finally:
            if not exited:
                self.disarm_all()
                if self.kill and self.proc:
                    k32.TerminateProcess(self.proc, 1)
                k32.DebugActiveProcessStop(self.pid)
            self.save(force=True)
        r = {"entered": len(self.hits), "watched": self.total, "skipped": self.skipped,
             "unreadable": self.unreadable, "exited": exited, "out": self.out}
        if self.error:
            r["error"] = self.error
        return r


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--funclist", required=True)
    ap.add_argument("--module", required=True)
    ap.add_argument("--image-base", required=True, type=lambda v: int(v, 0))
    ap.add_argument("--out", required=True)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--launch")
    g.add_argument("--pid", type=int)
    ap.add_argument("--cwd")
    ap.add_argument("--seconds", type=float)
    ap.add_argument("--kill", action="store_true")
    a = ap.parse_args()
    c = Collector(read_funclist(a.funclist), a.module, a.image_base, a.out, a.seconds, a.kill)
    r = c.launch(a.launch, a.cwd) if a.launch else c.attach(a.pid)
    print(r)
    return 1 if r.get("error") else 0


if __name__ == "__main__":
    sys.exit(main())
