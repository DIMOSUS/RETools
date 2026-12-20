r"""rt unpack: a packed 32-bit program unpacked by running it - stopped at its original entry point (OEP) with a
hardware breakpoint once the packer has put the code back and loaded the imports, its image dumped, the import table
rebuilt from the loaded DLLs' exports, and an exe made of it whose every address is the original's.

    rt unpack run EXE --oep 0x45A2C0 --out DIR [--args "..."] [--cwd D] [--seconds 60] [--wait-bytes 558BEC]
        runs EXE under a debugger (nothing of ours inside it), DR0 = OEP on every thread; at the hit: DIR\dump.bin
        (the image from its base, SizeOfImage of the header in memory), DIR\state.json (base, OEP, registers, the
        modules loaded and their files), then the process is ended - no code of the program's own has run.
        --wait-bytes: arm only once these bytes are at the OEP (a packer that runs a stub there first)
    rt unpack iat DIR [--range 0x4B6000-0x4B6420]
        every slot of the IAT (default: the largest run of pointers into the DLLs' exports) named by the exports of
        the modules loaded at the OEP, forwarders and API sets followed -> DIR\iat.json; slots none explains (a
        packer's own hook) are listed: name them for build with --slot
    rt unpack build DIR -o OUT.exe [--slot 0x4B6088=GetProcAddress] [--add-import hook.dll!Init] [--laa]
                                   [--keep-dir 9]
        the image as an exe: the sections as the header in memory has them (read, write, execute), a new section
        with the import descriptors whose IATs are the original slots (every `call [slot]` keeps working), the entry
        point = OEP, no relocations (the image base fixed), only the resource directory kept (--keep-dir N another).
        --add-import: a DLL the loader maps first (its DllMain runs before the program); --laa: large address aware

Where the OEP is: the packer's last jump (Ghidra on the packed exe), or the entry of the original code a debugger
reaches first. 32-bit targets; a packer that detects debuggers or clears debug registers is out of reach of this one.
Standard library (ctypes) and retools.formats.pe."""
import ctypes
import json
import os
import struct
import time
from pathlib import Path

from retools.formats import pe

SA, FA = 0x1000, 0x200
WOW64_CONTEXT_SIZE = 716
WOW64_CONTEXT_DEBUG, WOW64_CONTEXT_FULL = 0x00010010, 0x0001001F  # i386 | debug; control integer segments fp debug
DR0, DR6, DR7 = 0x04, 0x14, 0x18
REGS = {"edi": 0x9C, "esi": 0xA0, "ebx": 0xA4, "edx": 0xA8, "ecx": 0xAC, "eax": 0xB0, "ebp": 0xB4, "eip": 0xB8,
        "eflags": 0xC0, "esp": 0xC4}
CREATE_THREAD, EXIT_THREAD, UNLOAD_DLL = 2, 4, 7
# DLLs the system's own exports live in, behind the ones a program imports by name: a slot both explain is the latter's
INTERNAL = {"kernelbase.dll", "ntdll.dll", "gdi32full.dll", "win32u.dll", "ucrtbase.dll", "msvcp_win.dll",
            "combase.dll", "sechost.dll", "bcryptprimitives.dll", "rpcrt4.dll", "kernel.appcore.dll"}
API_SET_HOSTS = ["kernelbase.dll", "ntdll.dll", "ucrtbase.dll", "kernel32.dll", "advapi32.dll", "sechost.dll",
                 "user32.dll", "gdi32.dll", "gdi32full.dll", "combase.dll", "msvcp_win.dll", "shlwapi.dll", "ole32.dll"]


class UnpackError(Exception):
    pass


def hexint(s):
    return int(s, 16) if isinstance(s, str) else s


# ---------------------------------------------------------------- run: stop at the OEP, dump
class OepRunner:
    def __init__(self, oep, out, seconds=60.0, wait_bytes=None, log=print):
        import cov_collect as dbg  # the Debug API through ctypes (64-bit Python, WOW64 targets)
        self.d, self.k = dbg, dbg.k32
        self.oep, self.out, self.seconds, self.wait, self.log = oep, Path(out), seconds, wait_bytes, log
        self.proc = self.pid = self.base = None
        self.threads = {}  # tid -> handle (the debugger's: not ours to close)
        self.modules = {}  # base -> path
        self.armed_ok = False  # the 32-bit contexts exist (after WOW64's first breakpoint)
        self.seen_bp = set()
        self.entry = self.entry_byte = None  # our int3 on the program's entry point, and the byte it replaced
        self.exceptions = []  # (code, address, last chance) of the program's own exceptions
        self.result = None

    def situation(self):
        """where the threads are and the program's last exceptions - why the OEP was not reached"""
        self.modules.setdefault(self.base, "the program")
        k = self.k
        k.SuspendThread.argtypes, k.ResumeThread.argtypes = [ctypes.c_void_p], [ctypes.c_void_p]
        at = []
        for tid, th in list(self.threads.items())[:8]:
            k.SuspendThread(th)
            ctx = self.context(th, WOW64_CONTEXT_FULL)
            k.ResumeThread(th)
            if ctx:
                eip = struct.unpack_from("<I", ctx, REGS["eip"])[0]
                dr7 = struct.unpack_from("<I", ctx, DR7)[0]
                at.append(f"{tid}: {self.where(eip)}{'' if dr7 & 1 else ' (breakpoint gone)'}")
        last = "; ".join(f"0x{c:08x} at {self.where(a)}{' (second chance)' if second else ''}"
                         for c, a, second in self.exceptions[-4:])
        return f"threads at {', '.join(at) or '?'}" + (f"; its last exceptions: {last}" if last else "")

    def where(self, addr):
        """module+offset of an address"""
        for b, p in sorted(self.modules.items(), reverse=True):
            if b <= addr:
                return f"{Path(p).name}+0x{addr - b:x}"
        return f"0x{addr:08x}"

    def read(self, addr, n):
        buf = ctypes.create_string_buffer(n)
        got = ctypes.c_size_t()
        if not self.k.ReadProcessMemory(self.proc, addr, buf, n, ctypes.byref(got)):
            return None
        return buf.raw[:got.value]

    def context(self, th, flags):
        ctx = ctypes.create_string_buffer(WOW64_CONTEXT_SIZE)
        struct.pack_into("<I", ctx, 0, flags)
        return ctx if self.k.Wow64GetThreadContext(th, ctx) else None

    def arm(self, th, eip=None):
        """DR0 = OEP, execute, length 1, local (and EIP = eip: a thread put back on an int3 of ours); True when it
        holds"""
        ctx = self.context(th, WOW64_CONTEXT_DEBUG | WOW64_CONTEXT_FULL)
        if ctx is None:
            return False
        if eip is None and struct.unpack_from("<I", ctx, DR0)[0] == self.oep \
                and struct.unpack_from("<I", ctx, DR7)[0] & 1:
            return True
        struct.pack_into("<I", ctx, DR0, self.oep)
        dr7 = struct.unpack_from("<I", ctx, DR7)[0] & ~0x000F0003  # L0/G0 and RW0/LEN0 of DR0 only
        struct.pack_into("<I", ctx, DR7, dr7 | 1)
        if eip is not None:
            struct.pack_into("<I", ctx, REGS["eip"], eip)
        return bool(self.k.Wow64SetThreadContext(th, ctx))

    def write_byte(self, addr, b):
        k, old = self.k, ctypes.c_ulong()
        k.VirtualProtectEx(self.proc, addr, 1, 0x40, ctypes.byref(old))  # PAGE_EXECUTE_READWRITE
        ok = k.WriteProcessMemory(self.proc, addr, ctypes.byref(ctypes.c_ubyte(b)), 1, None)
        k.VirtualProtectEx(self.proc, addr, 1, old.value, ctypes.byref(ctypes.c_ulong()))
        k.FlushInstructionCache(self.proc, addr, 1)
        return ok

    def plant_entry_int3(self):
        """an int3 on the program's entry point: debug registers set at the loader's breakpoint do not survive its
        return (the thread's context is put back as it was), set at a breakpoint of ours they do"""
        head = self.read(self.base, 0x1000)
        self.entry = self.base + pe.parse(head).entry_rva
        first = self.read(self.entry, 1)
        if first and self.write_byte(self.entry, 0xCC):
            self.entry_byte = first[0]

    def arm_all(self):
        if not self.armed_ok:
            return
        if self.wait is not None and self.read(self.oep, len(self.wait)) != self.wait:
            return
        for th in self.threads.values():
            self.arm(th)

    def module_size(self, base):
        head = self.read(base, 0x1000) or b""
        try:
            return pe.parse(head).size_of_image
        except (pe.PeError, struct.error):
            return 0

    def module_exports(self, base):
        """the exports of a module as it lies in memory (the very DLL the program got, whatever is on disk later):
        [[ordinal, name, rva, forwarder]]"""
        head = self.read(base, 0x1000)
        try:
            lay = pe.parse(head)
        except (pe.PeError, struct.error, TypeError):
            return []
        pages = {}

        def read(rva, n):
            if rva < 0 or rva + n > lay.size_of_image:
                raise ValueError("outside the module")
            out = b""
            for p in range(rva & ~0xFFF, rva + n, 0x1000):
                if p not in pages:
                    pages[p] = self.read(base + p, 0x1000)
                if pages[p] is None or len(pages[p]) < 0x1000:
                    raise ValueError("an unreadable page")
                out += pages[p]
            o = rva - (rva & ~0xFFF)
            return out[o:o + n]
        try:
            return [list(e) for e in pe.exports_of(read, lay.directory(pe.DIR_EXPORT))]
        except (ValueError, struct.error):
            return []

    def dump(self, tid):
        head = self.read(self.base, 0x1000)
        lay = pe.parse(head)
        size = lay.size_of_image
        img, bad = bytearray(size), 0
        for off in range(0, size, 0x1000):
            page = self.read(self.base + off, 0x1000)
            if page is None or len(page) < 0x1000:
                bad += 1
            else:
                img[off:off + 0x1000] = page
        self.out.mkdir(parents=True, exist_ok=True)
        (self.out / "dump.bin").write_bytes(bytes(img))
        ctx = self.context(self.threads[tid], WOW64_CONTEXT_FULL)
        regs = {r: f"0x{struct.unpack_from('<I', ctx, o)[0]:08x}" for r, o in REGS.items()} if ctx else {}
        mods = [{"base": f"0x{b:08x}", "size": f"0x{self.module_size(b):x}", "path": p}
                for b, p in sorted(self.modules.items())]
        state = {"base": f"0x{self.base:08x}", "oep": f"0x{self.oep:08x}", "size_of_image": f"0x{size:x}",
                 "unreadable_pages": bad, "thread": tid, "registers": regs, "modules": mods}
        (self.out / "state.json").write_text(json.dumps(state, indent=1), encoding="utf-8")
        ex = {f"0x{b:08x}": self.module_exports(b) for b in sorted(self.modules)}
        (self.out / "exports.json").write_text(json.dumps(ex), encoding="utf-8")
        self.result = state
        self.log(f"OEP 0x{self.oep:08x} reached in thread {tid}: image 0x{self.base:08x}..0x{self.base + size:08x} "
                 f"dumped ({bad} unreadable pages), {len(mods)} modules; {self.out}")

    def launch(self, cmdline, cwd=None):
        d, k = self.d, self.k
        si = d.STARTUPINFO()
        si.cb = ctypes.sizeof(si)
        pi = d.PROCESS_INFORMATION()
        # an old game's manifest (or Windows' installer detection) may ask for elevation: run it as the caller
        # instead (error 740 otherwise) - the child inherits this variable
        old = os.environ.get("__COMPAT_LAYER")
        os.environ["__COMPAT_LAYER"] = "RunAsInvoker"
        try:
            ok = k.CreateProcessW(None, ctypes.create_unicode_buffer(cmdline), None, None, False,
                                  d.DEBUG_ONLY_THIS_PROCESS, None, cwd, ctypes.byref(si), ctypes.byref(pi))
        finally:
            if old is None:
                os.environ.pop("__COMPAT_LAYER", None)
            else:
                os.environ["__COMPAT_LAYER"] = old
        if not ok:
            raise d.err("CreateProcess")
        k.CloseHandle(pi.hThread)
        own = pi.hProcess
        self.pid = pi.dwProcessId
        k.DebugSetProcessKillOnExit(True)
        ev = ctypes.create_string_buffer(176)
        t0, ended = time.time(), False
        try:
            while True:
                if time.time() - t0 > self.seconds:
                    raise UnpackError(f"the OEP 0x{self.oep:08x} not reached in {self.seconds:.0f} s; "
                                      + self.situation())
                if not k.WaitForDebugEvent(ev, 500):
                    continue
                code, pid, tid = struct.unpack_from("<III", ev, 0)
                status = d.DBG_CONTINUE
                if code == d.CREATE_PROCESS_DEBUG_EVENT:
                    hfile, hproc, hthread, base = struct.unpack_from("<QQQQ", ev, 16)
                    self.proc, self.base, self.threads[tid] = hproc, base, hthread
                    w = ctypes.c_int()
                    k.IsWow64Process(hproc, ctypes.byref(w))
                    if hfile:
                        k.CloseHandle(hfile)
                    if not w.value:
                        raise UnpackError("not a 32-bit program (rt unpack takes WOW64 targets)")
                elif code == CREATE_THREAD:
                    self.threads[tid] = struct.unpack_from("<Q", ev, 16)[0]
                    self.arm_all()
                elif code == EXIT_THREAD:
                    self.threads.pop(tid, None)
                elif code == d.LOAD_DLL_DEBUG_EVENT:
                    hfile, base = struct.unpack_from("<QQ", ev, 16)
                    path = d.path_of(hfile)
                    if hfile:
                        k.CloseHandle(hfile)
                    self.modules[base] = path[4:] if path.startswith("\\\\?\\") else path
                    self.arm_all()
                elif code == UNLOAD_DLL:
                    self.modules.pop(struct.unpack_from("<Q", ev, 16)[0], None)
                elif code == d.EXCEPTION_DEBUG_EVENT:
                    exc = struct.unpack_from("<I", ev, 16)[0]
                    addr = struct.unpack_from("<Q", ev, 32)[0]
                    bp = exc in (d.STATUS_WX86_BREAKPOINT, d.EXCEPTION_BREAKPOINT)
                    if exc in (d.STATUS_WX86_SINGLE_STEP, d.EXCEPTION_SINGLE_STEP) and addr == self.oep:
                        self.dump(tid)
                        k.TerminateProcess(own, 0)
                    elif bp and self.entry_byte is not None and addr == self.entry:
                        self.write_byte(self.entry, self.entry_byte)  # ours: the byte back, the thread on it
                        self.entry_byte = None
                        if self.entry == self.oep:  # not packed after all: the entry is the OEP
                            self.arm(self.threads[tid], eip=self.entry)
                            self.dump(tid)
                            k.TerminateProcess(own, 0)
                        else:
                            self.arm(self.threads[tid], eip=self.entry)
                            self.arm_all()
                    elif bp and exc not in self.seen_bp:
                        self.seen_bp.add(exc)  # the loader's, then WOW64's: from here the 32-bit contexts exist
                        if exc == d.STATUS_WX86_BREAKPOINT:
                            self.armed_ok = True
                            self.plant_entry_int3()
                        self.arm_all()
                    else:
                        status = d.DBG_EXCEPTION_NOT_HANDLED  # the packer's own exceptions: its handlers decide
                        # dwFirstChance follows the 152-byte EXCEPTION_RECORD (64-bit layout)
                        self.exceptions.append((exc, addr, struct.unpack_from("<I", ev, 168)[0] == 0))
                        self.arm_all()
                elif code == d.EXIT_PROCESS_DEBUG_EVENT:
                    self.exit_code = struct.unpack_from("<I", ev, 16)[0]
                    ended = True
                    k.ContinueDebugEvent(pid, tid, d.DBG_CONTINUE)
                    break
                k.ContinueDebugEvent(pid, tid, status)
        finally:
            if not ended:
                k.TerminateProcess(own, 1)
                k.DebugActiveProcessStop(self.pid)
            k.CloseHandle(own)
        if self.result is None:
            code = getattr(self, "exit_code", None)
            why = {0xC0000135: " (a DLL not found)", 0xC0000139: " (an import not found in its DLL)",
                   0xC000007B: " (a DLL of the wrong bitness or a broken image)"}.get(code, "")
            self.modules.setdefault(self.base, "the program")
            last = "; ".join(f"0x{c:08x} at {self.where(a)}{' (second chance)' if second else ''}"
                             for c, a, second in self.exceptions[-4:])
            raise UnpackError(f"the program ended before the OEP 0x{self.oep:08x}"
                              + (f": exit code 0x{code:08x}{why}" if code is not None else "")
                              + (f"; its last exceptions: {last}" if last else ""))
        return self.result


# ---------------------------------------------------------------- iat: name the slots
def disk_path(path):
    """a 32-bit module's file: what a 32-bit process calls System32 is SysWOW64 (System32 holds the 64-bit DLLs)"""
    p = Path(path)
    root = os.environ.get("SystemRoot", r"C:\Windows")
    sys32 = os.path.join(root, "System32").lower()
    if str(p).lower().startswith(sys32 + "\\"):
        q = Path(os.path.join(root, "SysWOW64") + str(p)[len(sys32):])
        if q.exists():
            return q
    return p


def disk_exports(path):
    """the exports of a module's file (an i386 one), or None"""
    try:
        data = disk_path(path).read_bytes()
        lay = pe.parse(data)
        if lay.machine != 0x14C:  # not an i386 module: not what the 32-bit program loaded
            return None
        return pe.exports(lay, data)
    except (OSError, pe.PeError, ValueError, struct.error):
        return None


def export_map(modules, own_base, taken=None):
    """{address: [(module file name, name or None, ordinal)]} of the modules' exports at their load addresses,
    forwarded exports at their targets'. taken {base: exports}: what run read in memory (else the files on disk -
    right only while the system's DLLs are the ones the dump was made with)"""
    tables, forwards, addr = {}, [], {}
    for m in modules:
        base = hexint(m["base"])
        if base == own_base or base > 0xFFFFFFFF:  # the program itself; WOW64's own 64-bit ntdll (out of its reach)
            continue
        ex = (taken or {}).get(f"0x{base:08x}")
        if not ex:
            ex = disk_exports(m["path"])
        if not ex:
            continue
        name = Path(m["path"]).name
        byname, byord = {}, {}  # -> an address, or ("fwd", the forwarder string)
        for ordinal, fname, rva, fwd in ex:
            v = ("fwd", fwd) if fwd else base + rva
            if fwd:
                forwards.append((name, fname, ordinal, fwd))
            else:
                addr.setdefault(v, []).append((name, fname, ordinal))
            byord[ordinal] = v
            if fname:
                byname[fname] = v
        tables[name.lower()] = (byname, byord)

    def resolve(target, depth=0):
        """a forwarder's address, through chains of them (kernel32 -> an API set -> kernelbase -> ntdll)"""
        dll, _, func = target.partition(".")
        dll = dll.lower()
        hosts = API_SET_HOSTS if dll.startswith(("api-ms-", "ext-ms-")) else [dll if dll.endswith(".dll")
                                                                              else dll + ".dll"]
        for h in hosts:
            if h in tables:
                byname, byord = tables[h]
                v = byord.get(int(func[1:])) if func.startswith("#") else byname.get(func)
                if isinstance(v, tuple):
                    v = resolve(v[1], depth + 1) if depth < 8 else None
                if v:
                    return v
        return None
    for name, fname, ordinal, fwd in forwards:
        va = resolve(fwd)
        if va:
            addr.setdefault(va, []).append((name, fname, ordinal))
    return addr


def find_iat(img, base, known):
    """(start, end) of the largest run of dwords that are export addresses, single zeros between DLL groups; one
    value no export explains between two that are (a slot a packer hooked) stays inside the run"""
    n = len(img) // 4
    vals = struct.unpack_from(f"<{n}I", img, 0)

    def inside(k, zeros):
        v = vals[k]
        if v in known:
            return True
        if v == 0:
            return zeros < 1
        return 0 < k < n - 1 and vals[k - 1] in known and vals[k + 1] in known
    best, k = None, 0
    while k < n:
        if vals[k] in known:
            s, e, zeros = k, k, 0
            while k < n and inside(k, zeros):
                zeros = zeros + 1 if vals[k] == 0 else 0
                if vals[k]:
                    e = k
                k += 1
            cnt = sum(1 for j in range(s, e + 1) if vals[j])
            if best is None or cnt > best[2]:
                best = (s, e + 2, cnt)  # through the group's terminating zero
        k += 1
    if best is None:
        raise UnpackError("no pointer into the loaded DLLs' exports in the image: is this the dump at the OEP?")
    return base + 4 * best[0], base + 4 * best[1]


def name_slots(img, base, start, end, known):
    """the IAT's groups: [{"dll", "start", "entries": [{"slot", "value", "name", "ordinal"}]}]; a slot no export of
    its group's DLL explains has name and ordinal None (and its candidates)"""
    groups, cur = [], None
    for va in range(start, end, 4):
        v = struct.unpack_from("<I", img, va - base)[0]
        if v == 0:
            if cur:
                groups.append(cur)
            cur = None
            continue
        cur = cur or {"start": va, "slots": []}
        cur["slots"].append((va, v, known.get(v, [])))
    if cur:
        groups.append(cur)
    out = []
    for g in groups:
        votes = {}
        for _, _, cands in g["slots"]:
            for m in {c[0] for c in cands}:
                votes[m] = votes.get(m, 0) + 1
        top = max(votes.values(), default=0)
        best = sorted((m for m, c in votes.items() if c == top), key=lambda m: (m.lower() in INTERNAL, m.lower()))
        dll = best[0] if best else None
        entries = []
        for va, v, cands in g["slots"]:
            mine = [c for c in cands if dll and c[0].lower() == dll.lower()]
            named = [c for c in mine if c[1]]
            c = (named or mine or [None])[0]
            e = {"slot": f"0x{va:08x}", "value": f"0x{v:08x}", "name": c[1] if c else None,
                 "ordinal": c[2] if c else None}
            if c is None:
                e["candidates"] = [f"{m}!{n or '#' + str(o)}" for m, n, o in cands]
            entries.append(e)
        out.append({"dll": dll, "start": f"0x{g['start']:08x}", "entries": entries})
    return out


def iat(out, rng=None, log=print):
    out = Path(out)
    state = json.loads((out / "state.json").read_text(encoding="utf-8"))
    img = (out / "dump.bin").read_bytes()
    base = hexint(state["base"])
    taken = None
    if (out / "exports.json").exists():
        taken = json.loads((out / "exports.json").read_text(encoding="utf-8"))
    else:
        log("no exports.json (a dump not made by rt unpack run): the DLLs' exports from the files on disk - right "
            "only on the system the dump was made on")
    known = export_map(state["modules"], base, taken)
    start, end = (hexint(x) for x in rng.split("-")) if rng else find_iat(img, base, known)
    groups = name_slots(img, base, start, end, known)
    unresolved = [e for g in groups for e in g["entries"] if e["name"] is None and e["ordinal"] is None]
    (out / "iat.json").write_text(json.dumps({"iat_start": f"0x{start:08x}", "iat_end": f"0x{end:08x}",
                                              "groups": groups}, indent=1), encoding="utf-8")
    for g in groups:
        log(f"{g['start']}  {g['dll'] or '?':20} {len(g['entries']):4} slots")
    log(f"IAT 0x{start:08x}..0x{end:08x}: {len(groups)} DLLs, {sum(len(g['entries']) for g in groups)} slots, "
        f"unresolved {len(unresolved)}")
    for e in unresolved[:20]:
        log(f"  unresolved slot {e['slot']} = {e['value']} (candidates: {', '.join(e['candidates']) or 'none'}) "
            f"- name it: --slot {e['slot']}=<function>")
    return groups, unresolved


def unpack_cli(a, rt):
    try:
        if a.action == "run":
            if not (a.target and a.oep and a.out):
                raise UnpackError("rt unpack run EXE --oep ADDR --out DIR")
            exe = Path(a.target).resolve()
            cmd = f'"{exe}"' + (f" {a.args}" if a.args else "")
            OepRunner(hexint(a.oep), a.out, a.seconds, bytes.fromhex(a.wait_bytes) if a.wait_bytes else None) \
                .launch(cmd, a.cwd or str(exe.parent))
        elif a.action == "iat":
            _, unresolved = iat(a.target, a.range)
            return 0 if not unresolved else 3
        else:
            if not a.out:
                raise UnpackError("rt unpack build DIR -o OUT.exe")
            slots = dict(s.split("=", 1) for s in a.slot or [])
            build(a.target, a.out, slots, a.add_import or [], a.laa, [int(x) for x in a.keep_dir or []])
    except (UnpackError, OSError, ValueError, KeyError) as e:
        raise rt.RtError(f"unpack: {e}") from e
    return 0


# ---------------------------------------------------------------- build: the exe
def align(v, a):
    return (v + a - 1) // a * a


def build(out, exe, slots=None, add_imports=(), laa=False, keep_dirs=(), log=print):
    out = Path(out)
    state = json.loads((out / "state.json").read_text(encoding="utf-8"))
    data = json.loads((out / "iat.json").read_text(encoding="utf-8"))
    img = bytearray((out / "dump.bin").read_bytes())
    base, oep = hexint(state["base"]), hexint(state["oep"])
    slots = {hexint(k): v for k, v in (slots or {}).items()}
    lay = pe.parse(bytes(img[:0x1000]))
    if not lay.is_pe32:
        raise UnpackError("the dump's header is not a PE32 one")
    secs = sorted(lay.sections, key=lambda s: s.rva)
    if not secs:
        raise UnpackError("the dump's header has no sections")
    new_rva = align(len(img), SA)
    groups = data["groups"]
    ndesc = len(groups) + len(add_imports) + 1
    blob = bytearray(20 * ndesc)

    def put(b, a=2):
        while len(blob) % a:
            blob.append(0)
        o = len(blob)
        blob.extend(b)
        return new_rva + o
    descs, total = [], 0
    for spec in add_imports:  # first: the loader maps it before the program's own DLLs
        dll, _, fn = spec.partition("!")
        if not dll or not fn:
            raise UnpackError(f"--add-import {spec!r}: dll!function")
        name_rva = put(dll.encode() + b"\0")
        hint = put(b"\0\0" + fn.encode() + b"\0")
        ilt = put(struct.pack("<II", hint, 0), 4)
        own_iat = put(struct.pack("<II", hint, 0), 4)
        descs.append((ilt, name_rva, own_iat))
    for g in groups:
        if not g["dll"]:
            raise UnpackError(f"IAT group at {g['start']}: no DLL explains its slots (rt unpack iat --range?)")
        name_rva = put(g["dll"].encode() + b"\0")
        thunks = []
        for e in g["entries"]:
            slot = hexint(e["slot"])
            name = slots.get(slot, e["name"])
            if isinstance(name, str) and name.startswith("#"):
                thunks.append(0x80000000 | int(name[1:]))
            elif name:
                thunks.append(put(b"\0\0" + name.encode() + b"\0"))
            elif e["ordinal"] is not None:
                thunks.append(0x80000000 | e["ordinal"])
            else:
                raise UnpackError(f"slot {e['slot']} (= {e['value']}) unresolved: --slot {e['slot']}=<function>")
        ilt = put(struct.pack(f"<{len(thunks) + 1}I", *thunks, 0), 4)
        first = hexint(g["start"]) - base
        for i, t in enumerate(thunks):  # the loader writes the addresses over them; until then the names
            struct.pack_into("<I", img, first + 4 * i, t)
        struct.pack_into("<I", img, first + 4 * len(thunks), 0)  # the group's end (iat leaves a zero after each)
        descs.append((ilt, name_rva, first))
        total += len(thunks)
    for i, (ilt, name_rva, ft) in enumerate(descs):
        struct.pack_into("<IIIII", blob, 20 * i, ilt, 0, 0, name_rva, ft)

    # the file: the sections' bytes (trailing zeros left to the loader's zero fill), then the new one
    hdr = bytearray(img[:secs[0].rva])
    fh = lay.pe_offset + 4
    opt = fh + 20
    sec_tab = opt + struct.unpack_from("<H", hdr, fh + 16)[0]
    nsec = len(secs) + 1
    head_size = align(sec_tab + 40 * nsec, FA)
    if head_size > secs[0].rva:
        raise UnpackError("no room in the headers for another section header")
    raw, chunks, table = head_size, [], []
    for i, s in enumerate(secs):
        vsize = s.vsize or ((secs[i + 1].rva if i + 1 < len(secs) else len(img)) - s.rva)
        body = bytes(img[s.rva:s.rva + vsize]).rstrip(b"\0")
        rsize = align(len(body), FA)
        # the packer's flags say nothing of the original's: read, write, execute; code where the OEP is
        chars = 0xE0000000 | (0x60 if s.rva <= oep - base < s.rva + vsize else 0x40)
        table.append((s.raw_name.ljust(8, b"\0")[:8], vsize, s.rva, rsize, raw if rsize else 0, chars))
        chunks.append(body.ljust(rsize, b"\0"))
        raw += rsize
    irsize = align(len(blob), FA)
    table.append((b".idata2\0", len(blob), new_rva, irsize, raw, 0xC0000040))
    chunks.append(bytes(blob).ljust(irsize, b"\0"))
    struct.pack_into("<H", hdr, fh + 2, nsec)
    if laa:
        struct.pack_into("<H", hdr, fh + 18, struct.unpack_from("<H", hdr, fh + 18)[0] | 0x0020)
    for i, t in enumerate(table):
        struct.pack_into("<8sIIIIIIHHI", hdr, sec_tab + 40 * i, t[0], t[1], t[2], t[3], t[4], 0, 0, 0, 0, t[5])
    struct.pack_into("<I", hdr, opt + 16, oep - base)  # AddressOfEntryPoint
    struct.pack_into("<I", hdr, opt + 56, align(new_rva + len(blob), SA))  # SizeOfImage
    struct.pack_into("<I", hdr, opt + 60, head_size)  # SizeOfHeaders
    struct.pack_into("<I", hdr, opt + 64, 0)  # CheckSum
    dllch = struct.unpack_from("<H", hdr, opt + 70)[0]
    struct.pack_into("<H", hdr, opt + 70, dllch & ~0x0040 & ~0x0100)  # no relocations: no ASLR; no NX (packers' RWX)
    ndirs = struct.unpack_from("<I", hdr, opt + 92)[0]
    keep = {2, *keep_dirs}
    for i in range(min(ndirs, 16)):
        if i not in keep:
            struct.pack_into("<II", hdr, opt + 96 + 8 * i, 0, 0)
    struct.pack_into("<II", hdr, opt + 96 + 8, new_rva, 20 * ndesc)  # IMPORT
    start, end = hexint(data["iat_start"]), hexint(data["iat_end"])
    struct.pack_into("<II", hdr, opt + 96 + 8 * 12, start - base, end - start)  # IAT
    if 2 in keep:  # a resource directory the image does not hold (a packer's leftover) goes too
        r = struct.unpack_from("<I", hdr, opt + 96 + 16)[0]
        if not (r and secs[0].rva <= r < len(img)):
            struct.pack_into("<II", hdr, opt + 96 + 16, 0, 0)
    Path(exe).write_bytes(bytes(hdr[:head_size]) + b"".join(chunks))
    check = Path(exe).read_bytes()
    lay2 = pe.parse(check)
    imps = pe.imports(lay2, check)
    log(f"{exe}: {len(check)} bytes, entry 0x{oep:08x}, {nsec} sections, {len(descs)} DLLs, "
        f"{len(imps)} imports{' + ' + ', '.join(add_imports) if add_imports else ''}{', large address aware' if laa else ''}")
    return lay2, imps
