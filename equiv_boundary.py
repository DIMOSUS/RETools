"""rt_equiv's boundary: what a run does when it leaves the program's code. A call is named - an import by its IAT
slot, a COM method by the database's prototype of the call site (rt icalls), an export of a DLL by the names a
capture took down - and a model of that name stands in for it:
- the heap: an allocator of the emulator's own (deterministic, the same for every run of a snapshot), HeapFree and
  HeapReAlloc/HeapSize of blocks the program had before the snapshot recorded / stopped;
- the thread: TEB fields (last error, thread and process ids, TLS slots), critical sections, Interlocked*, Sleep;
- the clocks: the values the capture read at the snapshot's moment (time stands still in a run);
- the disk: none - CreateFileA/W, FindFirstFile... find nothing (a file to create: access denied);
- the registry: every key there, no value but those the run set (RegSetValueExA, read back by RegQueryValueExA);
- a dialog's controls (SendMessageA): combo boxes, check boxes, trackbars keep what the run put in them;
- devices (Direct3D, DirectSound, DirectInput, effects): a method described as taking values (COM_VALUES) is
  recorded with its arguments and answers S_OK; one given data through pointers (COM_INPUTS: a matrix, constants,
  rectangles, vertices) has those bytes read at the call and recorded after its words (Input), so two runs must
  pass the same data, not only the same address. A few that give something back have a fixed answer (COM_MODELS:
  the device's caps, a surface's description, an effect's handles by name, a sound buffer's status). Any other
  method stops the run: one that gives something back (Lock, Create*, an effect's Begin) - its answer is not in the
  snapshot -, or one whose inputs no model reads.
A string or data a model is given through a pointer (a file's name, a registry value, a combo box item) is recorded
after the words too (Input).
A call with no model goes on as code when there is code there (a DLL's own, fetched like any page: zlib, libxml,
d3dx math, kernelbase's FLS) until a system call, which stops the run. Every model call is recorded (Run.calls): its
name, its stack words, its result - what two runs must do the same.
"""
import struct

HEAP_BASE, HEAP_END = 0xF0000000, 0xFF000000  # the emulator's allocator (no snapshot page is there: checked)
PAGE = 0x1000


class Stop(Exception):
    """a model cannot answer: the run ends here (reason boundary, the message as its detail)"""


class Call:
    """a call at the boundary as a model sees it: its stack words, memory, the return"""

    def __init__(self, emu, uc, name, convention, stack_bytes, run):
        self.emu, self.uc, self.name, self.run = emu, uc, name, run
        self.convention, self.stack_bytes = convention, stack_bytes
        self.esp = emu.reg("esp")
        self.ret_addr = self.u32(self.esp)
        self.inputs = []  # Input: what a model read through pointer arguments, recorded after the words

    def arg(self, i):
        return self.u32(self.esp + 4 + 4 * i)

    def args(self):
        return tuple(self.arg(i) for i in range(self.stack_bytes // 4))

    def u32(self, addr):
        return struct.unpack("<I", self.emu.read(addr, 4))[0]

    def put32(self, addr, v):
        self.emu.write(addr, struct.pack("<I", v & 0xFFFFFFFF))

    def teb(self):
        return self.emu.fs_base

    def done(self, eax=0, edx=None):
        """the callee's return: EAX (EDX), its stack words removed when it is the one that removes them"""
        self.emu.set_reg("eax", eax & 0xFFFFFFFF)
        if edx is not None:
            self.emu.set_reg("edx", edx & 0xFFFFFFFF)
        pops = self.stack_bytes if self.convention in ("__stdcall", "__thiscall") else 0
        self.emu.set_reg("esp", self.esp + 4 + pops)
        self.emu.set_reg("eip", self.ret_addr)
        return eax & 0xFFFFFFFF


class Heap:
    """a bump allocator in the emulator's own range: blocks 16-aligned, each one's size kept; freeing only marks"""

    def __init__(self, emu):
        self.emu, self.next, self.blocks, self.freed = emu, HEAP_BASE, {}, set()

    MAX_BLOCK = 16 << 20  # a larger block is no request of these functions: a size made of garbage (an input's)

    def alloc(self, n, zero=True):
        n = max(n, 1)
        if n > self.MAX_BLOCK:
            raise Stop(f"a block of {n:#x} bytes: larger than the emulator's heap gives")
        at = self.next
        end = at + (n + 15) // 16 * 16
        if end + 16 > HEAP_END:
            raise Stop("the emulator's heap is full")
        self.emu.map_own(at, end)
        if not zero:  # HeapAlloc without HEAP_ZERO_MEMORY: the bytes are whatever - a fixed fill shows reads of them
            self.emu.uc.mem_write(at, b"\xCD" * n)
        self.blocks[at] = n
        self.next = end + 16  # a gap: an overrun of one block does not land in the next
        return at

    def own(self, p):
        return p in self.blocks


def _heap_alloc(c, st):
    return c.done(st.heap.alloc(c.arg(2), zero=bool(c.arg(1) & 0x8)))


def _heap_free(c, st):
    p = c.arg(2)
    if st.heap.own(p):
        st.heap.freed.add(p)
    return c.done(1)


def _heap_realloc(c, st):
    p, n = c.arg(2), c.arg(3)
    if not st.heap.own(p):
        raise Stop(f"HeapReAlloc of 0x{p:08x}, a block of the program's own heap: its size is not known")
    q = st.heap.alloc(n, zero=bool(c.arg(1) & 0x8))
    c.emu.write(q, c.emu.read(p, min(n, st.heap.blocks[p])))
    st.heap.freed.add(p)
    return c.done(q)


def _heap_size(c, st):
    p = c.arg(2)
    if not st.heap.own(p):
        raise Stop(f"HeapSize of 0x{p:08x}, a block of the program's own heap")
    return c.done(st.heap.blocks[p])


def _process_heap(c, st):
    peb = c.u32(c.teb() + 0x30)
    return c.done(c.u32(peb + 0x18))


def _tls_get(c, st):
    i = c.arg(0)
    c.put32(c.teb() + 0x34, 0)  # TlsGetValue clears the last error
    if i < 64:
        return c.done(c.u32(c.teb() + 0xE10 + 4 * i))
    more = c.u32(c.teb() + 0xF94)
    return c.done(c.u32(more + 4 * (i - 64)) if more else 0)


def _tls_set(c, st):
    i, v = c.arg(0), c.arg(1)
    if i < 64:
        c.put32(c.teb() + 0xE10 + 4 * i, v)
    else:
        more = c.u32(c.teb() + 0xF94)
        if not more:
            raise Stop("TlsSetValue of an expansion slot not allocated yet")
        c.put32(more + 4 * (i - 64), v)
    return c.done(1)


def _interlocked(op):
    def model(c, st):
        p = c.arg(0)
        old = c.u32(p)
        new, result = op(old, c)
        c.put32(p, new)
        return c.done(result)
    return model


def _clock(key):
    def model(c, st):
        return c.done(st.clock(key) & 0xFFFFFFFF)
    return model


def _clock64(key):
    def model(c, st):
        p = c.arg(0)
        c.emu.write(p, struct.pack("<Q", st.clock(key)))
        return c.done(1)
    return model


def _const(v):
    def model(c, st):
        return c.done(v)
    return model


def _teb_u32(off):
    def model(c, st):
        return c.done(c.u32(c.teb() + off))
    return model


def _set_last_error(c, st):
    c.put32(c.teb() + 0x34, c.arg(0))
    return c.done(0)


def _cs_init(c, st):
    return c.done(1)


def _fail(result, error):
    """a call that finds nothing (the emulator has no disk, no device): its result, the thread's last error set"""
    def model(c, st):
        c.put32(c.teb() + 0x34, error)
        return c.done(result)
    return model


def _fail_path(result, error, args=(0,), wide=False):
    """_fail of a call given paths (FindFirstFile, DeleteFile...): the strings in args recorded (_string), so two
    calls with other paths are two calls"""
    def model(c, st):
        for k in args:
            _string(c, k, wide)
        c.put32(c.teb() + 0x34, error)
        return c.done(result)
    return model


def _virtual_alloc(c, st):
    """VirtualAlloc(address, size, type, protect): a block of the emulator's heap (an address asked for: refused)"""
    if c.arg(0):
        c.put32(c.teb() + 0x34, 487)  # ERROR_INVALID_ADDRESS
        return c.done(0)
    return c.done(st.heap.alloc(c.arg(1)))


def _co_create_instance(c, st):
    """CoCreateInstance(clsid, outer, context, iid, ppv): the class is not registered - *ppv NULL"""
    if c.arg(4):
        c.put32(c.arg(4), 0)
    return c.done(0x80040154)  # REGDB_E_CLASSNOTREG


def _string(c, arg, wide=False):
    """the string at the pointer in argument arg, its terminator included, recorded (Input "copy"): two runs must
    pass the same text, wherever it is. Its bytes, None for NULL"""
    p = c.arg(arg)
    if not p:
        return None
    if wide:
        n = 0
        while n < 0x1000 and c.emu.read(p + 2 * n, 2) != b"\0\0":
            n += 1
        data = c.emu.read(p, 2 * n + 2)
    else:
        data = c.emu.read(p, _strlen(c, p) + 1)
    c.inputs.append(Input(arg, "copy", data))
    return data


def _create_file(wide):
    """CreateFileA/W(name, access, share, security, disposition, flags, template): no file opens - the emulator has
    no disk (a program's data files, often archives, are what no snapshot holds). INVALID_HANDLE_VALUE; the last
    error ERROR_FILE_NOT_FOUND for an open of an existing file (OPEN_EXISTING, TRUNCATE_EXISTING), else
    ERROR_ACCESS_DENIED (a file to create, a log: nothing may be written). The name is recorded"""
    def model(c, st):
        _string(c, 0, wide)
        c.put32(c.teb() + 0x34, 2 if c.arg(4) in (3, 5) else 5)
        return c.done(M)
    return model


# the registry: every key there (the game's own were when it ran), no value but those a run set - a query of
# another one finds nothing (ERROR_FILE_NOT_FOUND) and the code takes its default. A run's values are its own
# (State.registry), its keys' handles numbered from REG_HANDLE in the order opened. Names and the data set are
# recorded (Input) with the words
REG_HANDLE = 0x200
REG_ROOTS = {0x80000000: "hkcr", 0x80000001: "hkcu", 0x80000002: "hklm", 0x80000003: "hku", 0x80000005: "hkcc"}


def _reg_path(c, st, h, arg):
    """the key's path (lower case) under handle h and the subkey string in argument arg, None for a handle of no key"""
    base = REG_ROOTS.get(h) or st.keys.get(h)
    sub = _string(c, arg)
    if base is None:
        return None
    sub = (sub or b"\0")[:-1].decode("latin-1").strip("\\").lower()
    return base + ("\\" + sub if sub else "")


def _reg_open(path_arg, out_arg, disposition_arg=None):
    """RegOpenKeyExA(key, subkey, options, sam, *result) / RegCreateKeyExA(key, subkey, 0, class, options, sam,
    security, *result, *disposition): a new handle of the key - it exists, REG_OPENED_EXISTING_KEY"""
    def model(c, st):
        path = _reg_path(c, st, c.arg(0), path_arg)
        out = c.arg(out_arg)
        if path is None:
            if out:
                c.put32(out, 0)
            return c.done(6)  # ERROR_INVALID_HANDLE
        h = REG_HANDLE + 4 * st.handles
        st.handles += 1
        st.keys[h] = path
        if out:
            c.put32(out, h)
        if disposition_arg is not None and c.arg(disposition_arg):
            c.put32(c.arg(disposition_arg), 2)
        return c.done(0)
    return model


def _reg_close(c, st):
    h = c.arg(0)
    if h in REG_ROOTS:
        return c.done(0)
    return c.done(0 if st.keys.pop(h, None) is not None else 6)


def _reg_set(c, st):
    """RegSetValueExA(key, name, 0, type, data, size): kept for the run's own queries; the name and data recorded"""
    h, kind, data, n = c.arg(0), c.arg(3), c.arg(4), c.arg(5)
    name = _string(c, 1)
    if n > 0x100000:
        raise Stop(f"{c.name}: {n:#x} bytes of data")
    value = c.emu.read(data, n) if data and n else b""
    if data and n:
        c.inputs.append(Input(4, "copy", value))
    if h not in st.keys and h not in REG_ROOTS:
        return c.done(6)
    path = st.keys.get(h) or REG_ROOTS[h]
    st.registry[(path, (name or b"\0")[:-1].lower())] = (kind, value)
    return c.done(0)


def _reg_query(c, st):
    """RegQueryValueExA(key, name, 0, *type, *data, *size): a value this run set, else ERROR_FILE_NOT_FOUND; a buffer
    too small ERROR_MORE_DATA (the size wanted in *size), as Windows answers"""
    h, ptype, data, psize = c.arg(0), c.arg(3), c.arg(4), c.arg(5)
    name = _string(c, 1)
    if h not in st.keys and h not in REG_ROOTS:
        return c.done(6)
    got = st.registry.get((st.keys.get(h) or REG_ROOTS[h], (name or b"\0")[:-1].lower()))
    if got is None:
        return c.done(2)
    kind, value = got
    if ptype:
        c.put32(ptype, kind)
    if data and psize and c.u32(psize) < len(value):
        c.put32(psize, len(value))
        return c.done(234)  # ERROR_MORE_DATA
    if data and not psize:
        return c.done(998)  # ERROR_NOACCESS: Windows needs the size with the data
    if data:
        c.emu.write(data, value)
    if psize:
        c.put32(psize, len(value))
    return c.done(0)


CB_ERR = 0xFFFFFFFF


def _send_message(c, st):
    """SendMessageA(window, message, wparam, lparam) to a dialog's controls (the launcher's: combo boxes, check
    boxes, trackbars): each window's state is the run's own (State.windows) - a combo box's items, its selection, a
    button's check, a trackbar's position. A control the run did not fill answers as one the game had filled: its
    selection the first item, unchecked, at position 0; its items (count, text, data) are not known - the run stops.
    Strings given (CB_ADDSTRING, WM_SETTEXT, CB_FINDSTRING...) are recorded. Another message stops the run"""
    hwnd, msg, wp, lp = c.args()
    w = st.windows.get(hwnd)
    filled = w is not None and w.get("items") is not None

    def win():
        return st.windows.setdefault(hwnd, {})

    def items():
        if not filled:
            raise Stop(f"{c.name}: message {msg:#x} asks for the items of a control this run did not fill")
        return w["items"]
    if msg == 0x14B:  # CB_RESETCONTENT
        win().update(items=[], sel=M)
        return c.done(0)
    if msg in (0x143, 0x14A):  # CB_ADDSTRING, CB_INSERTSTRING
        text = _string(c, 3) or b"\0"
        if not filled:
            raise Stop(f"{c.name}: an item added to a control this run did not empty (its items are not known)")
        at = len(w["items"]) if msg == 0x143 or wp == M else wp
        if at > len(w["items"]):
            return c.done(CB_ERR)
        w["items"].insert(at, [text, 0])
        return c.done(at)
    if msg == 0x144:  # CB_DELETESTRING
        its = items()
        if wp >= len(its):
            return c.done(CB_ERR)
        del its[wp]
        return c.done(len(its))
    if msg == 0x146:  # CB_GETCOUNT
        return c.done(len(items()))
    if msg == 0x147:  # CB_GETCURSEL
        return c.done(w.get("sel", 0) if w else 0)
    if msg == 0x14E:  # CB_SETCURSEL
        if filled and wp >= len(w["items"]):
            w["sel"] = M
            return c.done(CB_ERR)
        win()["sel"] = wp
        return c.done(wp)
    if msg in (0x150, 0x151, 0x148, 0x149):  # CB_GETITEMDATA, CB_SETITEMDATA, CB_GETLBTEXT, CB_GETLBTEXTLEN
        its = items()
        if wp >= len(its):
            return c.done(CB_ERR)
        if msg == 0x151:
            its[wp][1] = lp
            return c.done(0)
        if msg == 0x150:
            return c.done(its[wp][1])
        if msg == 0x148:
            c.emu.write(lp, its[wp][0])
        return c.done(len(its[wp][0]) - 1)
    if msg in (0x14C, 0x158):  # CB_FINDSTRING, CB_FINDSTRINGEXACT: from the item after wparam, case aside
        want = (_string(c, 3) or b"\0")[:-1].lower()
        its = items()
        start = 0 if wp == M else wp + 1
        for k in list(range(start, len(its))) + list(range(0, min(start, len(its)))):
            t = its[k][0][:-1].lower()
            if t == want or msg == 0x14C and t.startswith(want):
                return c.done(k)
        return c.done(CB_ERR)
    if msg == 0xF0:  # BM_GETCHECK
        return c.done(w.get("check", 0) if w else 0)
    if msg == 0xF1:  # BM_SETCHECK
        win()["check"] = wp
        return c.done(0)
    if msg == 0x400:  # TBM_GETPOS
        return c.done(w.get("pos", 0) if w else 0)
    if msg in (0x405, 0x406, 0x407, 0x408):  # TBM_SETPOS, TBM_SETRANGE, TBM_SETRANGEMIN, TBM_SETRANGEMAX
        if msg == 0x405:
            win()["pos"] = lp
        return c.done(0)
    if msg == 0x0C:  # WM_SETTEXT
        win()["text"] = _string(c, 3) or b"\0"
        return c.done(1)
    if msg == 0x30:  # WM_SETFONT
        return c.done(0)
    raise Stop(f"{c.name}: message {msg:#x} (no model)")


def _reg_delete(c, st):
    """RegDeleteKeyA(key, subkey): the values this run set there go; the key stays (every key is there)"""
    path = _reg_path(c, st, c.arg(0), 1)
    if path is None:
        return c.done(6)
    for k in [k for k in st.registry if k[0] == path or k[0].startswith(path + "\\")]:
        del st.registry[k]
    return c.done(0)


M = 0xFFFFFFFF
MODELS = {
    "HeapAlloc": _heap_alloc, "RtlAllocateHeap": _heap_alloc, "HeapFree": _heap_free, "RtlFreeHeap": _heap_free,
    "HeapReAlloc": _heap_realloc, "HeapSize": _heap_size, "GetProcessHeap": _process_heap,
    "HeapValidate": _const(1),
    "GetLastError": _teb_u32(0x34), "SetLastError": _set_last_error,
    "GetCurrentThreadId": _teb_u32(0x24), "GetCurrentProcessId": _teb_u32(0x20),
    "GetCurrentThread": _const(0xFFFFFFFE), "GetCurrentProcess": _const(0xFFFFFFFF),
    "TlsGetValue": _tls_get, "TlsSetValue": _tls_set,
    "EnterCriticalSection": _const(0), "LeaveCriticalSection": _const(0), "TryEnterCriticalSection": _const(1),
    "InitializeCriticalSection": _const(0), "InitializeCriticalSectionAndSpinCount": _cs_init,
    "DeleteCriticalSection": _const(0),
    "InterlockedIncrement": _interlocked(lambda v, c: (((v + 1) & M),) * 2),
    "InterlockedDecrement": _interlocked(lambda v, c: (((v - 1) & M),) * 2),
    "InterlockedExchange": _interlocked(lambda v, c: (c.arg(1), v)),
    "InterlockedExchangeAdd": _interlocked(lambda v, c: ((v + c.arg(1)) & M, v)),
    "InterlockedCompareExchange": _interlocked(lambda v, c: (c.arg(1) if v == c.arg(2) else v, v)),
    "GetTickCount": _clock("tick"), "timeGetTime": _clock("time"),
    "QueryPerformanceCounter": _clock64("qpc"), "QueryPerformanceFrequency": _clock64("qpf"),
    "Sleep": _const(0), "SwitchToThread": _const(0), "OutputDebugStringA": _const(0), "OutputDebugStringW": _const(0),
    "SetEvent": _const(1), "ResetEvent": _const(1), "CloseHandle": _const(1),
    # the file system: nothing there (ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES, ERROR_ALREADY_EXISTS); the paths
    # recorded
    "FindFirstFileA": _fail_path(M, 2), "FindFirstFileW": _fail_path(M, 2, wide=True), "FindNextFileA": _fail(0, 18),
    "FindNextFileW": _fail(0, 18), "FindClose": _const(1), "CreateDirectoryA": _fail_path(0, 183),
    "DeleteFileA": _fail_path(0, 2), "MoveFileA": _fail_path(0, 2, (0, 1)), "GetFileAttributesA": _fail_path(M, 2),
    "CreateFileA": _create_file(False), "CreateFileW": _create_file(True),
    "VirtualAlloc": _virtual_alloc, "VirtualFree": _const(1),
    "CoCreateInstance": _co_create_instance,
    "RegOpenKeyExA": _reg_open(1, 4), "RegCreateKeyExA": _reg_open(1, 7, 8), "RegCloseKey": _reg_close,
    "RegQueryValueExA": _reg_query, "RegSetValueExA": _reg_set, "RegDeleteKeyA": _reg_delete,
    "SendMessageA": _send_message,
}
# imports by ordinal the database names otherwise: their convention and stack bytes
ORDINALS = {"xinput1_3.dll!#2": ("__stdcall", 8), "xinput1_3.dll!#3": ("__stdcall", 8)}
# by the import's whole name, where the short one says too little (an ordinal)
MODELS_BY_NAME = {
    "xinput1_3.dll!#2": _const(1167), "xinput1_3.dll!#3": _const(1167),  # XInputGetState / SetState: not connected
}
DEFAULT_CLOCK = {"tick": 1_000_000, "time": 1_000_000, "qpc": 10_000_000_000, "qpf": 10_000_000}


class Boundary:
    """names and purges of the calls out: imports {"dll!name" (lower case): (convention, stack bytes)}, call sites
    {CALL address: (name, convention, stack words)} for indirect calls, names {address: "DLL!export"} of code
    outside the image (a capture's); models by name (MODELS, COM_VALUES, COM_INPUTS)"""

    def __init__(self, imports=None, callsites=None, names=None):
        self.imports = {k.lower(): v for k, v in (imports or {}).items()}
        self.callsites = dict(callsites or {})
        self.names = dict(names or {})
        # targets named through a call site of the original, by their address: the new code calls the same method
        # from call sites of its own, which no table knows
        self.learned = {}

    @classmethod
    def from_table(cls, t):
        return cls({k: tuple(v) for k, v in t.get("imports", {}).items()},
                   {int(k, 16): tuple(v) for k, v in t.get("callsites", {}).items()},
                   {int(k, 16): v for k, v in t.get("names", {}).items()})

    def site(self, ret):
        """the call site that returns to ret: CALL reg (2 bytes), [reg+d8] (3), [d32] or [reg+d32] (6), SIB (7)"""
        for n in (2, 3, 6, 7, 4):
            s = self.callsites.get(ret - n)
            if s:
                return s
        return None

    def resolve(self, addr, import_name, ret):
        """(name, convention, stack bytes, kind) of the call that entered addr, or None"""
        if import_name:
            conv, stack = self.imports.get(import_name.lower(), ORDINALS.get(import_name.lower(), ("__stdcall", None)))
            return import_name, conv, stack, "import"
        s = self.site(ret)
        if s:
            name, conv, words = s
            res = name, conv, 4 * words, "method" if "::" in name else "site"
            self.learned.setdefault(addr, res)
            return res
        if addr in self.learned:
            return self.learned[addr]
        if addr in self.names:
            return self.names[addr], "__stdcall", None, "export"
        return None

    @staticmethod
    def model(name, kind):
        short = name.split("!")[-1].split("::")[-1]
        if name.lower() in MODELS_BY_NAME and kind != "method":
            return MODELS_BY_NAME[name.lower()]
        if short in MODELS and kind != "method":
            return MODELS[short]
        if kind == "method":
            if short in ("Release", "AddRef") or name in COM_VALUES:
                return _com_pure(short, None)
            if name in COM_INPUTS:
                return _com_pure(short, COM_INPUTS[name])
            return COM_MODELS.get(name)
        return None


def _com_pure(short, inputs):
    def model(c, st):
        for arg, kind, at, n in inputs(c) if inputs else ():
            if at:  # NULL: the word says it
                c.inputs.append(Input(arg, kind, c.emu.read(at, n)))
        return c.done(1 if short == "AddRef" else 0)
    return model


class Input(tuple):
    """what a method was given through a pointer argument: (argument - 0 is this -, kind - "f32": floats, "raw":
    bytes, "copy": bytes the callee only reads during the call, a string or data it copies (a file's name, a registry
    value), whose address is then no part of the call: B's literal is not where A's is -, the bytes there at the
    call). Recorded after the call's words: two runs must pass the same"""

    def __new__(cls, arg, kind, data):
        return super().__new__(cls, (arg, kind, bytes(data)))

    def __repr__(self):
        return f"<{len(self[2])} bytes of arg {self[0]}: {self[2][:16].hex()}{'...' if len(self[2]) > 16 else ''}>"


def _buf(arg, n, kind="raw"):
    """n bytes (a number, or a function of the call) at the pointer in argument arg"""
    return lambda c: [(arg, kind, c.arg(arg), n(c) if callable(n) else n)]


def _bufs(*parts):
    return lambda c: [x for p in parts for x in p(c)]


def _sized(arg, cap=0x1000):
    """a structure that says its size in its first DWORD (DS3DBUFFER, DIPROPHEADER)"""
    def f(c):
        p = c.arg(arg)
        n = c.u32(p) if p else 0
        if n > cap:
            raise Stop(f"{c.name}: a structure of {n} bytes")
        return [(arg, "raw", p, n)]
    return f


def _waveformat(arg):
    def f(c):
        p = c.arg(arg)
        return [(arg, "raw", p, 18 + (struct.unpack("<H", c.emu.read(p + 16, 2))[0] if p else 0))]
    return f


def _primitive_up(c):
    """DrawPrimitiveUP(this, type, count, data, stride): the vertices of count primitives of the type"""
    t, k = c.arg(1), c.arg(2)
    v = {1: k, 2: 2 * k, 3: k + 1, 4: 3 * k, 5: k + 2, 6: k + 2}.get(t)
    if v is None:
        raise Stop(f"{c.name}: primitive type {t}")
    return [(3, "raw", c.arg(3), v * c.arg(4))]


def _present(c):
    if c.arg(4):
        raise Stop(f"{c.name}: a dirty region (RGNDATA) the model does not read")
    return [(1, "raw", c.arg(1), 16), (2, "raw", c.arg(2), 16)]


def _data_format(c):
    """SetDataFormat(this, DIDATAFORMAT *): the structure, its objects' array, each object's GUID"""
    p = c.arg(1)
    _, obj, _, _, count, objs = struct.unpack("<6I", c.emu.read(p, 24))
    out = [(1, "raw", p, 24), (1, "raw", objs, count * obj)]
    for i in range(count if objs else 0):
        guid = c.u32(objs + i * obj)
        out.append((1, "raw", guid, 16))
    return out


def _property(c):
    """SetProperty(this, REFGUID - a small number for the DIPROP_* ones -, DIPROPHEADER *)"""
    g = c.arg(1)
    return ([(1, "raw", g, 16)] if g > 0xFFFF else []) + _sized(2)(c)


D3D, FX, DS3, DSL, DSB, DI = ("IDirect3DDevice9::", "ID3DXEffect::", "IDirectSound3DBuffer::",
                              "IDirectSound3DListener::", "IDirectSoundBuffer::", "IDirectInputDevice8A::")
# methods whose arguments are values (numbers, handles, objects - an object's identity is its word): recorded with
# their words, S_OK. A method neither here nor in COM_INPUTS has no model: the run stops there (what it was given
# through a pointer would not be compared)
COM_VALUES = {
    *(FX + m for m in ("ApplyParameterBlock", "BeginParameterBlock", "BeginPass", "End", "EndParameterBlock",
                       "EndPass", "SetBool", "SetFloat", "SetInt", "SetTechnique", "SetTexture")),
    "ID3DXRenderToEnvMap::BeginCube", "ID3DXRenderToEnvMap::End",
    *(D3D + m for m in ("BeginScene", "EndScene", "DrawPrimitive", "DrawIndexedPrimitive", "LightEnable",
                        "SetDepthStencilSurface", "SetFVF", "SetIndices", "SetNPatchMode", "SetPixelShader",
                        "SetRenderState", "SetRenderTarget", "SetSamplerState", "SetSoftwareVertexProcessing",
                        "SetStreamSource", "SetTexture", "SetTextureStageState", "SetVertexDeclaration",
                        "SetVertexShader")),
    "IDirect3DSurface9::UnlockRect", "IDirect3DTexture9::UnlockRect", "IDirect3DVertexBuffer9::Unlock",
    "IDirect3DIndexBuffer9::Unlock", "ID3DXMesh::UnlockIndexBuffer", "ID3DXMesh::UnlockVertexBuffer",
    DI + "Acquire", DI + "Unacquire", DI + "SetCooperativeLevel",
    *(DS3 + m for m in ("SetConeOrientation", "SetConeOutsideVolume", "SetMode", "SetPosition", "SetVelocity")),
    *(DSL + m for m in ("CommitDeferredSettings", "SetDistanceFactor", "SetDopplerFactor", "SetOrientation",
                        "SetPosition", "SetRolloffFactor", "SetVelocity")),
    "IDirectSound8::SetCooperativeLevel",
    *(DSB + m for m in ("Play", "SetFrequency", "SetPan", "SetVolume", "Stop")),
    "IAMMultiMediaStream::SetState", "IMediaControl::Stop", "IMediaControl::Pause", "IMediaControl::Run",
    "IAudioData::SetBuffer",  # the buffer the stream fills later: its address, not its bytes
}
# methods given data through pointers: (argument, kind, address, bytes) of each, read at the call and recorded
COM_INPUTS = {
    FX + "SetMatrix": _buf(2, 64, "f32"), FX + "SetVector": _buf(2, 16, "f32"),
    FX + "SetFloatArray": _buf(2, lambda c: 4 * c.arg(3), "f32"),
    FX + "SetMatrixArray": _buf(2, lambda c: 64 * c.arg(3), "f32"),
    FX + "SetVectorArray": _buf(2, lambda c: 16 * c.arg(3), "f32"),
    FX + "SetIntArray": _buf(2, lambda c: 4 * c.arg(3)), FX + "SetBoolArray": _buf(2, lambda c: 4 * c.arg(3)),
    FX + "SetValue": _buf(2, lambda c: c.arg(3)),
    FX + "SetString": lambda c: [(2, "raw", c.arg(2), _strlen(c, c.arg(2)) + 1)],
    D3D + "SetTransform": _buf(2, 64, "f32"), D3D + "MultiplyTransform": _buf(2, 64, "f32"),
    D3D + "SetMaterial": _buf(1, 68, "f32"), D3D + "SetLight": _buf(2, 104), D3D + "SetClipPlane": _buf(2, 16, "f32"),
    D3D + "SetViewport": _buf(1, 24), D3D + "Reset": _buf(1, 56), D3D + "SetGammaRamp": _buf(3, 1536),
    D3D + "Clear": _buf(2, lambda c: 16 * c.arg(1)), D3D + "Present": _present, D3D + "DrawPrimitiveUP": _primitive_up,
    D3D + "SetVertexShaderConstantF": _buf(2, lambda c: 16 * c.arg(3), "f32"),
    D3D + "SetPixelShaderConstantF": _buf(2, lambda c: 16 * c.arg(3), "f32"),
    D3D + "SetVertexShaderConstantI": _buf(2, lambda c: 16 * c.arg(3)),
    D3D + "SetPixelShaderConstantI": _buf(2, lambda c: 16 * c.arg(3)),
    D3D + "SetVertexShaderConstantB": _buf(2, lambda c: 4 * c.arg(3)),
    D3D + "SetPixelShaderConstantB": _buf(2, lambda c: 4 * c.arg(3)),
    DI + "SetDataFormat": _data_format, DI + "SetProperty": _property,
    DS3 + "SetAllParameters": _sized(1),
    DSB + "SetFormat": _waveformat(1), "IAudioData::SetFormat": _waveformat(1),
    "IAudioMediaStream::SetFormat": _waveformat(1),
    DSB + "Unlock": _bufs(_buf(1, lambda c: c.arg(2)), _buf(3, lambda c: c.arg(4))),
}


# methods that give something back, answered the same in every run (State.fx: the handles given, by what was asked).
# Not what the game's device said - a snapshot does not hold it - but the same answer to the same question
FX_HANDLE = 0x0F000000  # D3DXHANDLEs given: never dereferenced by the program, never NULL
# D3DCAPS9 (304 bytes): plausible values of a Direct3D 9 HAL device of shader model 3, one adapter
D3DCAPS9 = (1, 0, 0x00020000, 0x60020000, 0x000003A0, 0x8000000F, 0x1, 0x001BBEF0, 0x001FCEF2, 0x0F732191,
            0xFF, 0x3FFF, 0x3FFF, 0xFF, 0x00084208, 0x0001EC05, 0x03030700, 0x03030700, 0x03030300, 0x3F, 0x3F, 0x1F,
            8192, 8192, 2048, 8192, 8192, 16, 1e10, -1e8, -1e8, 1e8, 1e8, 0.0,
            0x1FF, 0x00100008, 0x03FFFFFF, 8, 8, 0x17B, 8, 8, 4, 8, 8192.0, 0x00FFFFFF, 0x00FFFFFF, 16, 255,
            0xFFFE0300, 256, 0xFFFF0300, 3.4028234663852886e38, 0x51, 0.0, 0, 0, 0, 1, 0x30F, 4, 0x03030300,
            1, 24, 32, 4, 0x1F, 24, 32, 4, 512, 0x03000300, 65535, 65535, 4096, 4096)
D3DCAPS9_BYTES = struct.pack("<" + "".join("f" if isinstance(v, float) else "I" for v in D3DCAPS9), *D3DCAPS9)
assert len(D3DCAPS9_BYTES) == 304
# D3DSURFACE_DESC of every surface and texture level: A8R8G8B8, a surface, no usage, managed, no multisampling,
# 256 x 256 at level 0 (a level's halves on)
SURFACE = (21, 1, 0, 1, 0, 0, 256, 256)


def _out(arg, data):
    """a method that fills a structure at the pointer in argument arg with data (bytes, or a function of the call)"""
    def model(c, st):
        p = c.arg(arg)
        if p:
            c.emu.write(p, data(c) if callable(data) else data)
        return c.done(0)
    return model


def _level_desc(c):
    lv = min(c.arg(1), 31)
    return struct.pack("<8I", *SURFACE[:6], max(SURFACE[6] >> lv, 1), max(SURFACE[7] >> lv, 1))


def _d3d_caps(c):
    """IDirect3D9::GetDeviceCaps(this, adapter, type, caps): the device's, of that adapter and type"""
    return struct.pack("<II", c.arg(1), c.arg(2)) + D3DCAPS9_BYTES[8:]


def _fx_handle(parent, name):
    """GetParameterByName(this, parent, name) / GetTechniqueByName(this, name): a handle of the name (recorded), the
    same one each time it is asked for in a run, another for another name"""
    def model(c, st):
        text = _string(c, name)
        key = (c.arg(0), c.arg(parent) if parent else None, text)
        if key not in st.fx:
            st.fx[key] = FX_HANDLE + 4 * len(st.fx)
        return c.done(st.fx[key])
    return model


COM_MODELS = {
    FX + "GetParameterByName": _fx_handle(1, 2), FX + "GetTechniqueByName": _fx_handle(None, 1),
    D3D + "GetDeviceCaps": _out(1, D3DCAPS9_BYTES), "IDirect3D9::GetDeviceCaps": _out(3, _d3d_caps),
    "IDirect3DSurface9::GetDesc": _out(1, struct.pack("<8I", *SURFACE)),
    "IDirect3DTexture9::GetLevelDesc": _out(2, _level_desc), "IDirect3DCubeTexture9::GetLevelDesc": _out(2, _level_desc),
    DSB + "GetStatus": _out(1, struct.pack("<I", 1)),  # DSBSTATUS_PLAYING: a channel polled is most often still on
}


def _strlen(c, p, cap=0x1000):
    n = 0
    while n < cap and p and c.emu.read(p + n, 1) != b"\0":
        n += 1
    return n


class State:
    """what the boundary keeps through one run"""

    def __init__(self, emu, clock=None):
        self.heap = Heap(emu)
        self.clocks = dict(DEFAULT_CLOCK, **(clock or {}))
        self.reads = {}
        self.handles = 0  # handles given out (REG_HANDLE on)
        self.keys = {}  # registry handle -> its key's path
        self.registry = {}  # (key path, value name) -> (type, data): the values this run set
        self.windows = {}  # window handle -> what SendMessageA set there (items, sel, check, pos, text)
        self.fx = {}  # (effect, parent, name) -> the D3DXHANDLE GetParameterByName / GetTechniqueByName gave

    def clock(self, key):
        """the snapshot's reading, 1 ms on at every call of that clock: a frozen clock would hang a wait for the next
        millisecond (a main loop's frame clock), and the same calls give the same answers in every run"""
        n = self.reads.get(key, 0)
        self.reads[key] = n + 1
        step = max(self.clocks["qpf"] // 1000, 1) if key == "qpc" else 0 if key == "qpf" else 1
        return self.clocks[key] + n * step
