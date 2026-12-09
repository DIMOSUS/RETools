"""rt equiv: does a function do to the program's state what the original does - on inputs taken from the running
program, not on its bytes. A snapshot (registers, the x87/SSE state, the pages a run touched) is taken at a function's
entry; the function runs in an emulator (Unicorn, x86-32) until it returns to its caller, and what it left behind -
return registers, every byte it wrote outside its own frame, the calls it made across the boundary - is compared
between the original and a rebuilt one.

Stage 1 (this file): the emulator - a PE image, pages from a snapshot, the file or a live process, fetched lazily on
the first touch; a run to the return; the writes, the pages touched, the instructions executed. The later
stages: the equiv_*.py modules.
"""
import ctypes
import json
import struct
import sys
import zlib
from pathlib import Path

from unicorn import (UC_ARCH_X86, UC_HOOK_BLOCK, UC_HOOK_CODE, UC_HOOK_INTR, UC_HOOK_MEM_UNMAPPED,
                     UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_FETCH_UNMAPPED, UC_MODE_32, UC_PROT_ALL, Uc,
                     UcError)
from unicorn import x86_const as X

import equiv_boundary as B

PAGE = 0x1000
REGS = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "eip", "eflags"]
UC_REG = {r: getattr(X, "UC_X86_REG_" + r.upper()) for r in REGS}
# the emulator's own page: GDT, the FXSAVE area, the stub that loads and stores it, the stubs that stand for imports.
# 0xFFFF0000 and up is no user address even of a large-address-aware 32-bit process on 64-bit Windows
LINKED = 0xEE000000  # where a source's object is linked by hand (retools.rewrite.link.PLACE): B's own literals
OWN = 0xFFFF0000
OWN_SIZE = 0x4000
GDT, FXAREA, FXSTUB = OWN, OWN + 0x800, OWN + 0xC00
IMPORT_STUBS = OWN + 0x1000  # 4 bytes apart, three pages: one stub per IAT slot
FS_SELECTOR, SS_SELECTOR = 8 | 3, 0x10  # SS: Unicorn's own is a 16-bit one (SP, not ESP)
# the state after FNINIT with MSVC's default control word (53-bit precision, all exceptions masked) and SSE's default
DEFAULT_FXSAVE = struct.pack("<HHBxHIHxxIHxxII", 0x027F, 0, 0, 0, 0, 0, 0, 0, 0x1F80, 0xFFFF).ljust(512, b"\0")


class EquivError(Exception):
    pass


# ---------------------------------------------------------------- the image
class PeImage:
    """a PE32 image as the loader maps it at its preferred base (no relocations applied): headers, sections, zero
    fill; and its imports - the IAT slot of each"""

    def __init__(self, path):
        self.path = str(path)
        from retools.formats import pe
        d = Path(path).read_bytes()
        try:
            lay = pe.parse(d)
        except pe.PeError as e:
            raise EquivError(f"{path}: not a PE32 image ({e})") from e
        if not lay.has_pe_signature or lay.magic != pe.PE32:
            raise EquivError(f"{path}: not a PE32 image")
        self.base, self.size = lay.image_base, lay.size_of_image
        img = bytearray(self.size)
        img[:lay.size_of_headers] = d[:lay.size_of_headers]
        self.sections = []
        for s in lay.sections:  # the raw data mapped, up to the larger of the virtual and raw size
            raw = s.file_bytes(d)
            img[s.rva:s.rva + len(raw)] = raw[:self.size - s.rva]
            self.sections.append((s.name("utf-8", "replace"), self.base + s.rva, s.extent, s.chars))
        self.img = img
        self.imports = []  # (slot address, "dll!name")
        rva, size = lay.directory(pe.DIR_IMPORT)
        while rva and size:
            ilt, _, _, name_rva, iat = struct.unpack_from("<IIIII", img, rva)
            if not name_rva:
                break
            dll = self.cstr(name_rva)
            k = 0
            while True:
                e = int.from_bytes(img[(ilt or iat) + 4 * k:(ilt or iat) + 4 * k + 4], "little")
                if not e:
                    break
                what = f"#{e & 0xFFFF}" if e & 0x80000000 else self.cstr(e + 2)
                self.imports.append((self.base + iat + 4 * k, f"{dll}!{what}"))
                k += 1
            rva += 20
        self.stub_of = {slot: IMPORT_STUBS + 4 * i for i, (slot, _) in enumerate(self.imports)}
        if len(self.imports) * 4 > OWN_SIZE - (IMPORT_STUBS - OWN):
            raise EquivError(f"{path}: {len(self.imports)} imports do not fit the stub pages")

    def cstr(self, rva):
        e = self.img.index(0, rva)
        return self.img[rva:e].decode(errors="replace")

    def contains(self, addr):
        return self.base <= addr < self.base + self.size

    def page(self, addr):
        """the bytes of the page at addr as the loader leaves them, imports bound to the emulator's stubs; None
        outside the image"""
        if not self.contains(addr):
            return None
        off = addr - self.base
        p = bytearray(self.img[off:off + PAGE].ljust(PAGE, b"\0"))
        for slot, stub in self.stub_of.items():
            if addr <= slot < addr + PAGE:
                struct.pack_into("<I", p, slot - addr, stub)
        return bytes(p)


# ---------------------------------------------------------------- where pages come from
class ImageSource:
    name = "image"

    def __init__(self, image):
        self.image = image

    def page(self, addr):
        return self.image.page(addr)


class PagesSource:
    """pages held in memory: a snapshot's, or ones a test lays out"""
    name = "snapshot"

    def __init__(self, pages, name=None):
        self.pages = pages
        if name:
            self.name = name

    def page(self, addr):
        return self.pages.get(addr)


class ProcessSource:
    """the pages of a live process, read when first touched (ReadProcessMemory: the process may run on, a page is
    read once and then held). patches: {address: byte} put over what is read - a debugger's breakpoints taken out"""
    name = "process"
    PROCESS_VM_READ, PROCESS_QUERY_INFORMATION = 0x0010, 0x0400

    def __init__(self, pid=None, handle=None, patches=None):
        self.patches = patches if patches is not None else {}
        self.k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.k32.OpenProcess.restype = ctypes.c_void_p
        self.k32.ReadProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                               ctypes.c_void_p]
        self.own = handle is None
        self.handle = handle or self.k32.OpenProcess(self.PROCESS_VM_READ | self.PROCESS_QUERY_INFORMATION, False,
                                                     pid)
        if not self.handle:
            raise EquivError(f"OpenProcess({pid}): error {ctypes.get_last_error()}")

    def page(self, addr):
        buf = ctypes.create_string_buffer(PAGE)
        got = ctypes.c_size_t()
        if not self.k32.ReadProcessMemory(self.handle, addr, buf, PAGE, ctypes.byref(got)) or got.value != PAGE:
            return None
        if not self.patches:
            return buf.raw
        p = bytearray(buf.raw)
        for a, b in self.patches.items():
            if addr <= a < addr + PAGE:
                p[a - addr] = b
        return bytes(p)

    def close(self):
        if self.own and self.handle:
            self.k32.CloseHandle(ctypes.c_void_p(self.handle))
            self.handle = None


# ---------------------------------------------------------------- snapshots
class Snapshot:
    """the state at a function's entry: registers (eip is the entry, [esp] the return address), the FS base (the
    thread's TEB), the 512-byte FXSAVE image of the x87/SSE state, and pages - those a run of the original touched"""
    MAGIC = b"RTSNAP1\0"

    def __init__(self, regs, fs_base=0, fxsave=DEFAULT_FXSAVE, pages=None, meta=None):
        self.regs = {r: regs.get(r, 0x202 if r == "eflags" else 0) & 0xFFFFFFFF for r in REGS}
        self.fs_base = fs_base
        self.fxsave = bytes(fxsave)
        if len(self.fxsave) != 512:
            raise EquivError("an FXSAVE image is 512 bytes")
        self.pages = dict(pages or {})
        self.meta = dict(meta or {})

    def save(self, path):
        addrs = sorted(self.pages)
        head = json.dumps({"regs": self.regs, "fs_base": self.fs_base, "fxsave": self.fxsave.hex(),
                           "pages": addrs, "meta": self.meta}).encode()
        body = struct.pack("<I", len(head)) + head + b"".join(self.pages[a] for a in addrs)
        Path(path).write_bytes(self.MAGIC + zlib.compress(body, 6))

    @classmethod
    def load(cls, path):
        return cls.from_bytes(Path(path).read_bytes(), path)

    @classmethod
    def from_bytes(cls, d, path="<bytes>"):
        """a snapshot file's bytes (path: for the error only)"""
        if not d.startswith(cls.MAGIC):
            raise EquivError(f"{path}: not a snapshot")
        body = zlib.decompress(d[len(cls.MAGIC):])
        n = struct.unpack_from("<I", body)[0]
        head = json.loads(body[4:4 + n])
        at = 4 + n
        pages = {}
        for a in head["pages"]:
            pages[a] = body[at:at + PAGE]
            at += PAGE
        return cls(head["regs"], head["fs_base"], bytes.fromhex(head["fxsave"]), pages, head["meta"])


def function_blocks(bridge, at):
    """the basic blocks of the function containing at, from the Ghidra base: [(start, end)], end past the block"""
    return [(int(s, 16), int(e, 16)) for s, e in bridge.call("blocks", at=hex(at))["blocks"]]


def extent(blocks):
    """(start, end) over the blocks: the range a run watches"""
    return min(s for s, _ in blocks), max(e for _, e in blocks)


def snapshot_of(entry, run, image):
    """the snapshot a run leaves: the entry's registers and state, and every page it touched - except those the image
    file gives as they are (code, constants); a page that came from a live process is held as it was when first read"""
    pages = {a: d for a, d in run.fetched.items() if d != image.page(a)}
    return Snapshot(entry.regs, entry.fs_base, entry.fxsave, pages, entry.meta)


def f80(data, off=0):
    """an 80-bit x87 value at data[off] as a float (rounded to double)"""
    mant, se = struct.unpack_from("<QH", data, off)
    exp, sign = se & 0x7FFF, -1.0 if se & 0x8000 else 1.0
    if exp == 0x7FFF:
        return sign * float("inf") if mant & 0x7FFFFFFFFFFFFFFF == 0 else float("nan")
    if mant == 0:
        return sign * 0.0
    try:
        return sign * mant * 2.0 ** (exp - 16383 - 63)
    except OverflowError:
        return sign * float("inf")


def st_value(fxsave, i):
    """ST(i) of an FXSAVE image as a float (the 80-bit value rounded to double)"""
    return f80(fxsave, 32 + 16 * i)


def fpu_top(fxsave):
    return (struct.unpack_from("<H", fxsave, 2)[0] >> 11) & 7


def fxsave_now(uc):
    """the x87/SSE state of a machine as it is now, in a hook in the middle of its run: FXSAVE on a copy of its CPU
    (the state as the code has it - control word, MXCSR, the stack's values -, the machine left as it was)"""
    u = Uc(UC_ARCH_X86, UC_MODE_32)
    u.context_restore(uc.context_save())
    u.mem_map(0x1000, 0x2000, UC_PROT_ALL)
    u.mem_write(0x1000, b"\x0F\xAE\x05" + struct.pack("<I", 0x2000))
    u.emu_start(0x1000, 0x1007)
    return bytes(u.mem_read(0x2000, 512))


def gdt_entry(base, limit, access, flags):
    return ((limit & 0xFFFF) | (base & 0xFFFFFF) << 16 | access << 40 | ((limit >> 16) & 0xF) << 48
            | flags << 52 | ((base >> 24) & 0xFF) << 56)


# ---------------------------------------------------------------- a run
class Run:
    """what a run did. reason: return | boundary (a call out no model answers: equiv_boundary) | unmapped (a page
    no source has) | interrupt (a system call or a fault in code outside the image) | fault | limit"""

    def __init__(self):
        self.reason = None
        self.detail = ""
        self.regs = {}
        self.fxsave = b""
        self.writes = {}  # address -> the byte left there (the last value written), outside the run's own frame
        self.frame_writes = 0  # bytes written below the entry ESP: the function's own locals
        self.pages = {}  # page -> the source it came from
        self.fetched = {}  # page -> its bytes when first touched (those of a snapshot's own pages too)
        self.missing = []  # pages no source had
        self.executed = set()  # instruction addresses run inside the watched range
        self.calls = []  # (address, name, stack words, result) in order: models' answers; "code": run as code
        self.heap = {}  # the emulator's heap blocks: address -> size (equiv_boundary.Heap)
        self.floats = {}  # address of a byte written -> 4 | 8: the last store there was a float of that size
        self.min_esp = None  # the lowest ESP at a block's start: the stack the run used is [min_esp, entry ESP)
        self.undefined_reads = []  # (track_stack) stack below the entry ESP read before this run wrote it: garbage

    @property
    def ok(self):
        return self.reason == "return"

    def st0(self):
        return st_value(self.fxsave, 0)

    def covered(self, blocks):
        """(blocks run, blocks): blocks are (start, end) pairs of the function's basic blocks"""
        return sum(1 for s, _ in blocks if s in self.executed), len(blocks)

    def summary(self):
        return {"reason": self.reason, "detail": self.detail,
                "eax": self.regs.get("eax"), "edx": self.regs.get("edx"),
                "writes": len(self.writes), "pages": len(self.pages), "missing": [hex(a) for a in self.missing],
                "calls": [c[1] for c in self.calls]}


FLOAT_PREFIXES = (0x66, 0xF2, 0xF3, 0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x67)


def float_store(code):
    """4 or 8 when the instruction (its bytes) stores floats of that size: x87 FST/FSTP m32 (D9 /2 /3), m64 (DD /2
    /3) - a value of the x87 stack rounded to the format, an arithmetic result. Else 0: what a run stored otherwise
    is bytes, compared exactly - a bit pattern that reads as a float proves no type, and neither does an SSE move
    (MOVSS MOVSD MOVUPS MOVAPS ...: raw bits, a copy of a struct of integers as well)"""
    i = 0
    while i < len(code) and code[i] in FLOAT_PREFIXES:
        i += 1
    op = code[i:i + 2]
    if len(op) < 2:
        return 0
    if op[0] in (0xD9, 0xDD):
        return (4 if op[0] == 0xD9 else 8) if op[1] >> 6 != 3 and (op[1] >> 3) & 7 in (2, 3) else 0
    return 0


class Emulator:
    """one x86-32 machine per run: pages come from the sources in order (the first that has a page wins) when first
    touched. A block outside the image entered from the image's code is a call out (equiv_boundary): a model answers
    it, or the code there runs on (a DLL's own, fetched like any page) - an import with no model on the bare image
    stops the run (its stub is no code)"""

    def __init__(self, image, sources, boundary=None, max_insns=2_000_000, inside=(), seconds=0):
        self.image = image
        self.seconds = seconds  # a wall-clock bound of a run besides max_insns (0: none)
        self.sources = list(sources)
        self.inside = list(inside)  # (start, end) ranges outside the image that are the program's code too
        self.boundary = boundary or B.Boundary()
        self.max_insns = max_insns
        self.import_at = {image.stub_of[slot]: name for slot, name in image.imports}

    def run(self, snap, watch=None, track_stack=False, setup=None, stack_fill=None):
        """run from snap.regs['eip'] until it returns past the entry's [esp]; stack_fill: the byte every byte of the
        stack below the entry ESP holds at the start, not the snapshot's (garbage_aware: what depends on it); watch:
        the function's basic blocks
        [(start, end)] (function_blocks: the start of each one run is recorded - a hook at each start, not at every
        instruction), or (start, end) of a range whose every executed instruction is recorded; setup(uc, run, live): more
        hooks of the caller's (equiv_inputs records what the run reads), before the run starts; live[0] is False
        once the run is over"""
        r = Run()
        uc = Uc(UC_ARCH_X86, UC_MODE_32)
        held = {}  # page -> source name: a snapshot's own pages first, then the sources
        sources = [PagesSource(snap.pages)] + self.sources
        written = set()
        floats, kinds = {}, {}  # a byte's last store when a float's (4, 8); float_store of an instruction's address

        def fetch(page):
            if page in held or OWN <= page < OWN + OWN_SIZE:
                return True
            for s in sources:
                data = s.page(page)
                if s is sources[0]:  # the snapshot's: B's new code over it
                    for o in self.sources:
                        data = o.over(page, data) if hasattr(o, "over") else data
                if data is not None:
                    uc.mem_map(page, PAGE, UC_PROT_ALL)
                    uc.mem_write(page, data)
                    held[page] = s.name
                    r.fetched[page] = data
                    if stack_fill is not None and snap.regs["esp"] - 0x100000 <= page < snap.regs["esp"]:
                        n = min(PAGE, snap.regs["esp"] - page)
                        uc.mem_write(page, bytes([stack_fill]) * n)
                    return True
            if snap.regs["esp"] - 0x100000 <= page < (snap.regs["esp"] & ~(PAGE - 1)):
                # the thread's stack below the entry's page, which no run of the original touched: dead stack, whose
                # bytes nothing may depend on - the new code's frames (an adapter's pushes) may go deeper than the
                # original's did. Zeros; a read of it before a write is garbage (track_stack sees it)
                uc.mem_map(page, PAGE, UC_PROT_ALL)
                if stack_fill is not None:
                    uc.mem_write(page, bytes([stack_fill]) * PAGE)
                held[page] = "stack"
                return True
            return False

        uc.mem_map(OWN, OWN_SIZE, UC_PROT_ALL)
        uc.mem_write(GDT + 8, struct.pack("<QQ", gdt_entry(snap.fs_base, 0xFFFFF, 0xF2, 0x4),
                                          gdt_entry(0, 0xFFFFF, 0x92, 0xC)))
        uc.reg_write(X.UC_X86_REG_GDTR, (0, GDT, 0x18 - 1, 0))
        uc.reg_write(X.UC_X86_REG_SS, SS_SELECTOR)
        uc.reg_write(X.UC_X86_REG_CR4, uc.reg_read(X.UC_X86_REG_CR4) | 0x600)  # OSFXSR, OSXMMEXCPT
        uc.mem_write(IMPORT_STUBS, b"\xC3" * (OWN_SIZE - (IMPORT_STUBS - OWN)))
        fetch(snap.fs_base & ~(PAGE - 1))
        uc.reg_write(X.UC_X86_REG_FS, FS_SELECTOR)
        # the x87/SSE state: FXRSTOR from the emulator's page, and FXSAVE back after the run
        uc.mem_write(FXAREA, snap.fxsave)
        uc.mem_write(FXSTUB, b"\x0F\xAE\x0D" + struct.pack("<I", FXAREA) + b"\x0F\xAE\x05" + struct.pack("<I", FXAREA))
        uc.emu_start(FXSTUB, FXSTUB + 7)

        # imports by the addresses their IAT slots hold: the emulator's stubs on the bare image, the DLLs' own code in
        # a live process or a snapshot of one
        import_at = dict(self.import_at)
        for slot, name in self.image.imports:
            if fetch(slot & ~(PAGE - 1)):
                import_at.setdefault(struct.unpack("<I", uc.mem_read(slot, 4))[0], name)
        # a DLL's page an IAT slot of the snapshot points into, which no source holds (the capture's run did not call
        # that import): a page of RETs, so that a call there is answered by the import's model - or stops, with none
        import_pages = {a & ~(PAGE - 1) for a in import_at if not self.image.contains(a) and not OWN <= a < OWN + OWN_SIZE}

        esp0 = snap.regs["esp"]
        machine = _Machine(uc, fetch, held, snap.fs_base, sources, lambda a: (note_write(a), floats.pop(a, None)))
        state = B.State(machine, snap.meta.get("clock"))
        if not fetch(esp0 & ~(PAGE - 1)):
            raise EquivError(f"the stack page {esp0:#x} is in no source")
        ret = struct.unpack("<I", uc.mem_read(esp0, 4))[0]
        for reg in REGS:
            uc.reg_write(UC_REG[reg], snap.regs[reg])

        live = [True]  # the hooks stand down for the emulator's own stub after the run
        last_code = [None]  # (ESP, return address) of the call out now running as code: its own blocks go on (a
        # jump on to another DLL's code at that ESP is the same call) - until a write of that return slot, the CALL of
        # the next call out at the same ESP

        frame_written = set()

        def note_write(a):
            if esp0 - 0x100000 <= a < esp0:
                r.frame_writes += 1
                if r.min_esp is None or a < r.min_esp:
                    r.min_esp = a  # the lowest stack the run wrote: what it used
                if track_stack:
                    frame_written.add(a)
            else:
                written.add(a)

        def on_unmapped(uc_, access, addr, size, value, _):
            if not live[0]:
                return False
            page = addr & ~(PAGE - 1)
            if fetch(page):
                return True
            if access == UC_MEM_FETCH_UNMAPPED and page in import_pages:
                uc_.mem_map(page, PAGE, UC_PROT_ALL)
                uc_.mem_write(page, b"\xC3" * PAGE)
                held[page] = "import"
                return True
            r.missing.append(page)
            return False

        def on_write(uc_, access, addr, size, value, _):
            if last_code[0] and addr <= last_code[0][0] < addr + size:
                last_code[0] = None  # a CALL put a return address in the slot: the next call out is a call again
            if addr >= OWN or not live[0]:
                return
            eip = uc_.reg_read(X.UC_X86_REG_EIP)
            k = kinds.get(eip)
            if k is None:
                try:
                    k = float_store(bytes(uc_.mem_read(eip, 15)))
                except UcError:  # the instruction ends its page, the next one not mapped
                    k = float_store(bytes(uc_.mem_read(eip, PAGE - (eip & (PAGE - 1)))))
                kinds[eip] = k
            for a in range(addr, addr + size):
                note_write(a)
                if k:
                    floats[a] = k
                else:
                    floats.pop(a, None)

        def program(a):
            return self.image.contains(a) or any(s <= a < e for s, e in self.inside)

        def on_return(uc_, addr, size, _):
            if live[0] and uc_.reg_read(X.UC_X86_REG_ESP) > esp0:
                r.reason = "return"
                uc_.emu_stop()

        def on_block(uc_, addr, size, _):
            # blocks outside the image only (the hook's ranges): a call out is one whose return address is the
            # program's - a DLL's own calls return into the DLL, and the call running as code goes on in its blocks
            if not live[0] or addr == ret or program(addr):
                return
            stub = OWN <= addr < OWN + OWN_SIZE or held.get(addr & ~(PAGE - 1)) == "import"
            esp = uc_.reg_read(X.UC_X86_REG_ESP)
            ret_to = struct.unpack("<I", uc_.mem_read(esp, 4))[0]
            if not program(ret_to) and not stub or (esp, ret_to) == last_code[0]:
                return
            res = self.boundary.resolve(addr, import_at.get(addr), ret_to)
            if res is None:
                if stub:
                    return stop(f"code at {addr:#x}: no import there")
                return  # code with no name: it runs on
            name, conv, stack, kind = res
            model = self.boundary.model(name, kind)
            if model is None:
                if stub or kind == "method":
                    return stop(f"call to {name} (no model)")
                words = machine.words(esp + 4, stack // 4) if stack else ()
                r.calls.append((addr, name, words, "code"))
                last_code[0] = (esp, ret_to)
                return  # runs on as code
            if stack is None:
                return stop(f"call to {name}: its stack words are not known")
            c = B.Call(machine, uc_, name, conv, stack, r)
            words = c.args()
            try:
                result = model(c, state)
            except B.Stop as e:
                return stop(f"call to {name}: {e}")
            r.calls.append((addr, name, words + tuple(c.inputs), result))

        def stop(why):
            r.reason, r.detail = "boundary", why
            uc.emu_stop()

        def on_code(uc_, addr, size, _):
            r.executed.add(addr)

        def on_intr(uc_, intno, _):
            eip = uc_.reg_read(X.UC_X86_REG_EIP)
            last = next((c[1] for c in reversed(r.calls) if c[3] == "code"), None)
            r.reason = "interrupt"
            r.detail = (f"int {intno:#x} at {eip:#x}" + (" (a system call: the WOW64 switch)" if intno == 13 else "")
                        + (f" in {last}" if last and not self.image.contains(eip) else ""))
            uc_.emu_stop()

        uc.hook_add(UC_HOOK_MEM_UNMAPPED, on_unmapped)
        uc.hook_add(UC_HOOK_MEM_WRITE, on_write)

        def on_stack_read(uc_, access, addr, size, value, _):
            if live[0]:
                r.undefined_reads.extend(a for a in range(addr, addr + size) if a not in frame_written)
        if track_stack:
            uc.hook_add(UC_HOOK_MEM_READ, on_stack_read, begin=esp0 - 0x100000, end=esp0 - 1)
        if stack_fill is not None:
            # stack given back (ESP up: a RET, a POP, ADD ESP) is filled too: a callee's slot it never set holds the
            # fill, not what an earlier frame left there - a stale word of the same run shows as garbage as well
            low_esp = [esp0]

            def on_scrub(uc_, addr, size, _):
                if not live[0]:
                    return
                e = uc_.reg_read(X.UC_X86_REG_ESP)
                if e > low_esp[0]:
                    top = min(e, esp0)
                    if top > low_esp[0]:
                        uc_.mem_write(low_esp[0], bytes([stack_fill]) * (top - low_esp[0]))
                low_esp[0] = e

            def on_stack_write(uc_, access, addr, size, value, _):
                if addr < low_esp[0]:  # a CALL's push whose callee a model answers: no instruction there saw ESP
                    low_esp[0] = addr
            uc.hook_add(UC_HOOK_CODE, on_scrub)
            uc.hook_add(UC_HOOK_MEM_WRITE, on_stack_write, begin=esp0 - 0x100000, end=esp0 - 1)
        lo, hi = self.image.base, self.image.base + self.image.size
        uc.hook_add(UC_HOOK_BLOCK, on_block, begin=0, end=lo - 1)
        uc.hook_add(UC_HOOK_BLOCK, on_block, begin=hi, end=0xFFFFFFFF)
        uc.hook_add(UC_HOOK_CODE, on_return, begin=ret, end=ret)
        uc.hook_add(UC_HOOK_INTR, on_intr)
        if watch and isinstance(watch, list):  # the function's blocks: a hook at each one's start
            for s, _ in watch:
                uc.hook_add(UC_HOOK_CODE, on_code, begin=s, end=s)
        elif watch:
            uc.hook_add(UC_HOOK_CODE, on_code, begin=watch[0], end=watch[1] - 1)
        if setup:
            r.fetch = fetch  # a hook of the caller's may bring a page in before it writes there (equiv_symex)
            setup(uc, r, live)
        try:
            uc.emu_start(snap.regs["eip"], 0xFFFFFFFF, timeout=int(self.seconds * 1_000_000), count=self.max_insns)
            if r.reason is None:
                bound = f"{self.max_insns} instructions" + (f" or {self.seconds} s" if self.seconds else "")
                r.reason, r.detail = "limit", f"{bound} without a return"
        except UcError as e:
            if r.reason is None:
                eip = uc.reg_read(X.UC_X86_REG_EIP)
                if r.missing:
                    r.reason, r.detail = "unmapped", f"page {r.missing[-1]:#x} in no source (at {eip:#x})"
                else:
                    r.reason, r.detail = "fault", f"{e} at {eip:#x}"
        r.regs = {reg: uc.reg_read(UC_REG[reg]) for reg in REGS}
        live[0] = False
        uc.emu_start(FXSTUB + 7, FXSTUB + 14)
        r.fxsave = bytes(uc.mem_read(FXAREA, 512))
        kept = sorted(a for a in written if a & ~(PAGE - 1) in held)  # a write that faulted left nothing
        r.writes = dict(zip(kept, self._bytes(uc, kept)))
        r.pages = {p: s for p, s in held.items() if s != "heap"}
        r.heap = dict(state.heap.blocks)
        r.floats = {x: floats[x] for x in kept if x in floats}
        return r

    @staticmethod
    def _bytes(uc, addrs):
        out = []
        i = 0
        while i < len(addrs):  # read runs of consecutive addresses at once
            j = i
            while j + 1 < len(addrs) and addrs[j + 1] == addrs[j] + 1:
                j += 1
            out += uc.mem_read(addrs[i], j - i + 1)
            i = j + 1
        return out


class _Machine:
    """what the boundary's models do to a run's machine: registers, memory (pages fetched as the code would; a model's
    write is a write of the run), the emulator's own heap pages"""

    def __init__(self, uc, fetch, held, fs_base, sources, note_write):
        self.uc, self.fetch, self.held, self.fs_base = uc, fetch, held, fs_base
        self.sources, self.note_write = sources, note_write

    def reg(self, name):
        return self.uc.reg_read(UC_REG[name])

    def set_reg(self, name, v):
        self.uc.reg_write(UC_REG[name], v)

    def _pages(self, addr, n):
        for p in range(addr & ~(PAGE - 1), addr + max(n, 1), PAGE):
            if not self.fetch(p):
                raise B.Stop(f"page 0x{p:08x} is in no source")

    def read(self, addr, n):
        self._pages(addr, n)
        return bytes(self.uc.mem_read(addr, n))

    def words(self, addr, n):
        return struct.unpack(f"<{n}I", self.read(addr, 4 * n))

    def write(self, addr, data):
        self._pages(addr, len(data))
        self.uc.mem_write(addr, bytes(data))
        for a in range(addr, addr + len(data)):
            self.note_write(a)

    def map_own(self, start, end):
        for p in range(start & ~(PAGE - 1), end, PAGE):
            if p in self.held:
                continue
            if any(s.page(p) is not None for s in self.sources):
                raise B.Stop(f"the emulator's heap range meets the program's memory at 0x{p:08x}")
            self.uc.mem_map(p, PAGE, UC_PROT_ALL)
            self.held[p] = "heap"


# ---------------------------------------------------------------- what a function owes its caller: from its prototype
class Spec:
    """a function's contract as its prototype in the journal says it (IDA notation, `rt sig`), read by the ABI model
    (retools.core.abi: `abi`): the result - where (eax, edx:eax, st0, a register of __usercall, none) and how wide
    (char: AL; "high": AH); the stack bytes of its arguments and whether it removes them; the registers it keeps (EBX
    ESI EDI EBP always, those `keepregs` names besides)"""
    REGS32 = {"al": "eax", "ah": "eax", "ax": "eax", "cl": "ecx", "ch": "ecx", "cx": "ecx", "dl": "edx", "dh": "edx",
              "dx": "edx", "bl": "ebx", "bh": "ebx", "bx": "ebx", "si": "esi", "di": "edi", "bp": "ebp"}

    def __init__(self, prototype, keep=(), contract=None):
        from retools.core import abi
        self.prototype = prototype
        # what the original's callers may read after it returns (equiv_contract.Contract.to_json: by the program's
        # code, not the prototype) - compare() compares what of it the prototype's result and kept registers leave
        self.contract = contract
        try:
            self.abi = a = abi.from_prototype(prototype, keep)
        except (ValueError, KeyError) as e:
            raise EquivError(f"a prototype rt_equiv cannot read: {prototype}") from e
        self.convention = a.convention
        if not a.result:
            self.result, self.width = None, 0
        elif a.result[0].kind == "st":
            self.result, self.width = "st0", 10
        elif len(a.result) == 2:
            self.result, self.width = "edx:eax", 8
        else:
            r = a.result[0]
            self.result = r.reg.lower()
            self.width = "high" if r.bit == 8 else {8: 1, 16: 2}.get(r.bits, 4)
        self.stack_bytes = a.stack_bytes()
        self.purges = a.convention in abi.PURGING
        self.keep = ("ebx", "esi", "edi", "ebp") + tuple(r.lower() for r in a.keep)

    def with_contract(self, contract):
        """the same prototype compared with the callers' contract too"""
        import copy
        s = copy.copy(self)
        s.contract = contract
        return s

    def gap(self, contract=None):
        """what a caller may read (contract, default the spec's own) that the prototype's result and the kept
        registers do not cover: ({"eax"|"ecx"|"edx": byte mask}, EFLAGS mask, ST0 read) - all empty when nothing"""
        contract = self.contract if contract is None else contract
        if not contract:
            return {}, 0, False
        contract = contract.to_json() if hasattr(contract, "to_json") else contract  # (equiv_contract.Contract)
        covered = {r: 0xFFFFFFFF for r in self.keep}
        if self.result == "edx:eax":
            covered.update(eax=0xFFFFFFFF, edx=0xFFFFFFFF)
        elif self.result and self.result != "st0":
            covered[self.result] = 0xFF00 if self.width == "high" else (1 << (8 * self.width)) - 1 \
                if self.width in (1, 2) else 0xFFFFFFFF
        regs = {}
        for r, byts in (contract.get("read") or {}).items():
            m = sum(0xFF << (8 * i) for i in byts) & ~covered.get(r.lower(), 0) & 0xFFFFFFFF
            if m:
                regs[r.lower()] = m
        flags = sum(1 << FLAG_BITS[f] for f in contract.get("flags") or () if f in FLAG_BITS)
        return regs, flags, bool(contract.get("st0")) and self.result != "st0"

    def uncovered(self, live, compared):
        """what the callers may read by the contract now (live) that a verdict compared with the contract `compared`
        (None: none - a verdict of before EQUIV_RULES 2) did not compare: ["EDX bytes 0-3", "flags CF ZF", "ST0"]"""
        (lr, lf, ls), (cr, cf, cs) = self.gap(live), self.gap(compared or {"read": {}})
        out = []
        for r, m in sorted(lr.items()):
            m &= ~cr.get(r, 0)
            if m:
                byts = [i for i in range(4) if m >> (8 * i) & 0xFF]
                out.append(f"{r.upper()} bytes {byts[0]}-{byts[-1]}" if byts != [0, 1, 2, 3] else r.upper())
        if lf & ~cf:
            out.append("flags " + " ".join(f for f, bit in FLAG_BITS.items() if (lf & ~cf) >> bit & 1))
        if ls and not cs:
            out.append("ST0")
        return out

    def arg_registers(self):
        """the 32-bit registers the arguments are passed in, in the order of the call"""
        return list(dict.fromkeys(loc.reg.lower() for _, locs in self.abi.call_order() for loc in locs
                                  if loc.kind == "reg"))

    @staticmethod
    def _split(params):
        out, depth, cur = [], 0, ""
        for ch in params:
            if ch == "," and depth == 0:
                out.append(cur)
                cur = ""
                continue
            depth += ch in "(<[" and 1 or (ch in ")>]" and -1 or 0)
            cur += ch
        return out + [cur]


def read_specs(project_dir):
    """{entry: Spec} from the project's journal: the last prototype of each function, its keepregs (project_dir: a
    folder - the default layout - or ProjectResources)"""
    import csv
    from retools.core import resources
    protos, keep = {}, {}
    path = resources.of(project_dir).path("signatures")
    with open(path, encoding="utf-8", newline="") as f:
        for row in csv.reader(ln for ln in f if not ln.startswith("#")):
            if len(row) < 3 or not row[0].startswith("0x"):
                continue
            a = int(row[0], 16)
            if row[1] == "keepregs":
                keep[a] = row[2].split()
            else:
                protos[a] = row[2]
    out = {}
    for a, p in protos.items():
        try:
            out[a] = Spec(p, keep.get(a, ()))
        except EquivError:
            pass
    return out


# ---------------------------------------------------------------- run B: the same image, one function's code new
class ReplacedSource:
    """the original image with one function replaced as the solution's exe has it: the bytes of its extent that
    differ in the new exe (the jump at its entry), and every page of the new exe outside the original's image (the
    solution's section with the C++ code); every other replaced entry of that exe stays the original's"""
    name = "image"

    def __init__(self, orig, new, entry, end):
        self.orig, self.new, self.entry, self.end = orig, new, entry, end
        lo = entry - orig.base
        self.patch = {entry + i: new.img[lo + i] for i in range(end - entry)
                      if new.img[lo + i] != orig.img[lo + i]}
        if not self.patch:
            raise EquivError(f"0x{entry:08x} is not replaced in {new.path}")
        self.code = {entry + i: new.img[lo + i] for i in range(end - entry)}  # all of its extent, as the new exe has it

    def over(self, addr, data):
        """a page of the snapshot with B's code put over it: the program may have changed other bytes of the page
        (a patch, a hook) - the snapshot's page is fetched first, and B must still run the new code"""
        if data is None or not any(addr <= a < addr + PAGE for a in self.code):
            return data
        p = bytearray(data)
        for a, b in self.code.items():
            if addr <= a < addr + PAGE:
                p[a - addr] = b
        return bytes(p)

    def ran(self, run):
        """the pages a run fetched hold B's code where they have it"""
        return all(run.fetched[a & ~(PAGE - 1)][a & (PAGE - 1)] == b for a, b in self.code.items()
                   if a & ~(PAGE - 1) in run.fetched)

    def page(self, addr):
        if not self.orig.contains(addr):
            return self.new.page(addr)
        p = self.orig.page(addr)
        if p is None or not any(addr <= a < addr + PAGE for a in self.patch):
            return p
        p = bytearray(p)
        for a, b in self.patch.items():
            if addr <= a < addr + PAGE:
                p[a - addr] = b
        return bytes(p)


class OverlaySource(ReplacedSource):
    """the original image with bytes of one's own over it (a test's, a mutation's): {address: bytes}"""

    def __init__(self, orig, code):
        self.orig, self.new = orig, orig
        self.patch = {a + i: b for a, data in code.items() for i, b in enumerate(data)}
        self.code = self.patch
        self.own = {a & ~(PAGE - 1) for a in self.patch if not orig.contains(a)}

    def page(self, addr):
        if addr in self.own:  # a page of the overlay's own, outside the image
            p = bytearray(PAGE)
            for a, b in self.patch.items():
                if addr <= a < addr + PAGE:
                    p[a - addr] = b
            return bytes(p)
        return super().page(addr)


def new_only_pages(orig, new):
    """the pages the new exe has beyond the original image: a snapshot holding one of them clashes (once per image)"""
    key = (orig.base, orig.size)
    memo = new.__dict__.setdefault("_new_only", {})
    if key not in memo:
        memo[key] = frozenset(p for p in range(new.base, new.base + new.size, PAGE) if not orig.contains(p))
    return memo[key]


# ---------------------------------------------------------------- comparing two runs
def ulps32(a, b):
    ia, ib = (struct.unpack("<i", struct.pack("<I", x))[0] for x in (a, b))
    ia, ib = (x if x >= 0 else -0x80000000 - x for x in (ia, ib))
    return abs(ia - ib)


def ulps64(a, b):
    ia, ib = (struct.unpack("<q", struct.pack("<Q", x))[0] for x in (a, b))
    ia, ib = (x if x >= 0 else -0x8000000000000000 - x for x in (ia, ib))
    return abs(ia - ib)


def finite32(v):
    return (v >> 23) & 0xFF != 0xFF


def floats_near(x, y, ulps):
    """two Inputs of floats (equiv_boundary.Input "f32") of one argument, each float within `ulps` of the other's"""
    if not (isinstance(x, B.Input) and isinstance(y, B.Input) and x[:2] == y[:2] and x[1] == "f32"
            and len(x[2]) == len(y[2])):
        return False
    for va, vb in zip(struct.unpack(f"<{len(x[2]) // 4}I", x[2][:len(x[2]) // 4 * 4]),
                      struct.unpack(f"<{len(y[2]) // 4}I", y[2][:len(y[2]) // 4 * 4])):
        if va != vb and not (finite32(va) and finite32(vb) and ulps32(va, vb) <= ulps and va >> 31 == vb >> 31):
            return False
    return x[2][len(x[2]) // 4 * 4:] == y[2][len(y[2]) // 4 * 4:]


def st0_bits(fx):
    return fx[32:42]


FLAG_BITS = {"CF": 0, "PF": 2, "AF": 4, "ZF": 6, "SF": 7, "OF": 11}  # EFLAGS: the flags equiv_contract names
DF_BIT = 10


class Verdict:
    """one snapshot: equivalent | differs (the first difference, and all of them) | inconclusive (why)"""

    def __init__(self, verdict, why="", diffs=(), near=()):
        self.verdict, self.why, self.diffs, self.near = verdict, why, list(diffs), list(near)

    def as_dict(self):
        return {"verdict": self.verdict, "why": self.why, "differences": self.diffs[:20], "float_near": len(self.near)}


SCN_CODE, SCN_EXECUTE, SCN_WRITE = 0x20, 0x20000000, 0x80000000


def read_only_data(image, x):
    """x lies in a section of the image that is neither code nor writable (.rdata: the original's literals)"""
    return any(at <= x < at + size and not chars & (SCN_CODE | SCN_EXECUTE | SCN_WRITE)
               for _, at, size, chars in image.sections)


def compare(a, b, spec, esp0, ulps=2, garbage=None, image=None, literals=None):
    """what B left set against what A left: the result (its width), the kept registers and ESP, every byte written
    outside the frame, the return address and the argument words (each block of B's heap read as A's block of the
    same order and size), the calls out in order with their words and results (bytes a model copies - a file's name,
    a registry value - by those bytes, not their address: B's literal is elsewhere). A float within `ulps` of A's is
    noted, not a difference (the order of operations may differ): ST0 of a float result, 4 or 8 bytes of memory both
    runs stored last with a float store of that size (Run.floats); any other bytes are compared exactly.
    garbage (garbage_aware): ({byte: mask}, {register: mask}, {(call, word): mask or None}) - the bits whose value in
    A is stack A never wrote, not compared (None: a word of data, whole). image: the original's PeImage, literals: B's
    string literals (link.Placed.literals) - with both a literal of the original's read-only data and B's own copy of
    it, byte for byte, are one (same_literal); without, every address is compared"""
    g_mem, g_regs, g_calls = garbage or ({}, {}, {})

    def differs_byte(p, q, junk):
        """two bytes (None: not there) differ outside the bits junk marks garbage; a garbage byte whole (0xFF) is
        not compared at all"""
        if junk == 0xFF:
            return False
        if p is None or q is None:
            return p != q
        return bool((p ^ q) & ~junk & 0xFF)
    if not a.ok:
        return Verdict("inconclusive", f"the original: {a.reason} {a.detail}".strip())
    ab, bb = sorted(a.heap.items()), sorted(b.heap.items())
    heap = {}
    for (pa, na), (pb, nb) in zip(ab, bb):
        if na != nb:
            break
        heap[pb] = pa

    def to_a(v):
        for pb, pa in heap.items():
            if pb <= v < pb + b.heap[pb]:
                return pa + (v - pb)
        return v

    lows = [x.min_esp for x in (a, b) if x.min_esp is not None]
    low = min(lows) - 0x100 if lows else esp0  # the stack the runs used, and what a PUSH or a red zone below it takes

    top = esp0 + 4 + spec.stack_bytes  # the return address and the argument words: the function's own too

    def in_frame(v):
        return isinstance(v, int) and low <= v < top

    def word(v):
        """a word as compared: an address in the function's own frame is one (its layout is the compiler's), a
        block of B's heap is A's"""
        return "an address in the frame" if in_frame(v) else to_a(v) if isinstance(v, int) else v

    diffs, near = [], []
    if not b.ok:
        if b.reason == "unmapped":
            return Verdict("inconclusive", f"the new code read a page the snapshot does not hold: {b.detail}")
        diffs.append(f"the new code: {b.reason} {b.detail}".strip())
    def words(ws):
        """a call's words as compared: the address of bytes the callee copies (Input "copy") is none of the call -
        their bytes are, recorded after the words"""
        copied = {x[0] for x in ws if isinstance(x, B.Input) and x[1] == "copy"}
        return tuple("bytes copied" if k in copied else word(w) for k, w in enumerate(ws))

    def same_literal(x, y):
        """B passes an address inside a string literal of its own (`literals`: link.Placed's - a ??_C@ section, the
        literal whole), A the same offset into the original image's read-only data (`image`: no code, not writable)
        whose bytes are the literal's every byte - its NUL and what an embedded NUL leaves after it too: the same
        string given to code the call runs (libxml, zlib), not a difference (a model's string is compared by its
        bytes, Input "copy"). A function's address, a writable object, B's array or structure (no ??_C@), a literal
        with another byte anywhere stay compared (reviews c9790a8, 2737f4b)"""
        if image is None or not literals or not (isinstance(x, int) and isinstance(y, int)) or x >= LINKED:
            return False
        for at, text in literals.items():
            if at <= y < at + len(text):  # the pointer inside it too (zlib keeps next_in past what it read)
                start = x - (y - at)
                return all(read_only_data(image, start + i) for i in (0, len(text) - 1)) and \
                    bytes(image.img[start - image.base:start - image.base + len(text)]) == text
        return False

    # calls out, in order
    for i, (ca, cb) in enumerate(zip(a.calls, b.calls)):
        wa_, wb = words(ca[2]), words(cb[2])
        # floats a method was given (a matrix, constants) within `ulps` of A's: noted, as a float in memory
        wb = list(wb)
        for k, (x, y) in enumerate(zip(wa_, wb)):
            if x != y and (i, k) in g_calls and (g_calls[(i, k)] is None or isinstance(x, int) and
                                                 isinstance(y, int) and not (x ^ y) & ~g_calls[(i, k)] & 0xFFFFFFFF):
                wb[k] = x
            elif x != y and same_literal(x, y):
                wb[k] = x
            elif x != y and floats_near(x, y, ulps):
                near.append(f"call {i + 1}: {ca[1]} arg {x[0]}")
                wb[k] = x
        wb = tuple(wb)
        ra_, rb = word(ca[3]), word(cb[3])
        # the same target is the same call, whatever name each run gave it (one Release of two interfaces' vtables)
        if (ca[1] if ca[0] != cb[0] else None, wa_, ra_) != (cb[1] if ca[0] != cb[0] else None, wb, rb):
            show = lambda ws: tuple(hex(w) if isinstance(w, int) else w for w in ws)  # noqa: E731
            diffs.append(f"call {i + 1}: {ca[1]}{show(wa_)} -> {ra_}, the new code {cb[1]}{show(wb)} -> {rb}")
            break
    else:
        if len(a.calls) != len(b.calls):
            more = a.calls[len(b.calls):] or b.calls[len(a.calls):]
            diffs.append(f"{len(a.calls)} calls out, the new code {len(b.calls)} (first apart: {more[0][1]})")
    if not b.ok:
        return Verdict("differs", diffs[0], diffs)
    def st0(what=""):
        fa, fb = st0_bits(a.fxsave), st0_bits(b.fxsave)
        if fa != fb:
            da, db = st_value(a.fxsave, 0), st_value(b.fxsave, 0)
            if da == da and db == db and ulps64(*(struct.unpack("<Q", struct.pack("<d", x))[0] for x in (da, db))) \
                    <= ulps:
                near.append(f"ST0 {da!r}, the new code {db!r}{what}")
            else:
                diffs.append(f"ST0 {da!r}, the new code {db!r}{what}")
    # the result
    if spec.result == "st0":
        st0()
    elif spec.result:
        regs = ("edx", "eax") if spec.result == "edx:eax" else (spec.result,)
        for r in regs:
            keep = ~g_regs.get(r, 0) & 0xFFFFFFFF  # the bits the original's garbage leaves out of it
            va, vb = a.regs[r] & keep, to_a(b.regs[r]) & keep
            if spec.width == "high":
                va, vb = (va >> 8) & 0xFF, (vb >> 8) & 0xFF
            elif spec.width in (1, 2) and r == spec.result:
                m = (1 << (8 * spec.width)) - 1
                va, vb = va & m, vb & m
            if va != vb:
                diffs.append(f"{r} {va:#x}, the new code {vb:#x}")
    for r in spec.keep + ("esp",):
        if r != spec.result and (a.regs[r] ^ b.regs[r]) & ~g_regs.get(r, 0) & 0xFFFFFFFF:
            diffs.append(f"{r} {a.regs[r]:#x} kept by the original, the new code {b.regs[r]:#x}")
    # what every caller has of it whatever the prototype says: the x87 stack's depth and the direction flag (EQUIV_RULES
    # 2) - a value left on the x87 stack, DF left set
    if fpu_top(a.fxsave) != fpu_top(b.fxsave):
        diffs.append(f"x87 TOP {fpu_top(a.fxsave)}, the new code {fpu_top(b.fxsave)} (a value left on or taken off "
                     f"the x87 stack)")
    g_flags = g_regs.get("eflags", 0)
    if ((a.regs["eflags"] ^ b.regs["eflags"]) & ~g_flags) >> DF_BIT & 1:
        diffs.append(f"DF {a.regs['eflags'] >> DF_BIT & 1}, the new code {b.regs['eflags'] >> DF_BIT & 1}")
    # what a caller of the original may read beyond the prototype (spec.contract: the program's code - a caller
    # may read EAX of a void function): those bytes of EAX ECX EDX, the flags, ST0
    gap_regs, gap_flags, gap_st0 = spec.gap()
    for r, m in sorted(gap_regs.items()):
        m &= ~g_regs.get(r, 0)
        va, vb = a.regs[r], b.regs[r]
        if m == 0xFFFFFFFF and in_frame(va) and in_frame(vb):
            continue  # an address in each one's frame (the compiler's layout): one, as a word in memory is
        if (va ^ to_a(vb)) & m:
            diffs.append(f"{r} {va & m:#x}, the new code {to_a(vb) & m:#x} (bytes a caller of the original may read)")
    if (a.regs["eflags"] ^ b.regs["eflags"]) & gap_flags & ~g_flags:
        apart = (a.regs["eflags"] ^ b.regs["eflags"]) & gap_flags & ~g_flags
        diffs.append("flags " + " ".join(f for f, bit in FLAG_BITS.items() if apart >> bit & 1)
                     + " differ (a caller of the original may test them)")
    if gap_st0 and fpu_top(a.fxsave) == fpu_top(b.fxsave) and a.fxsave[4] >> fpu_top(a.fxsave) & 1:
        st0(" (a caller of the original may read ST0)")  # only where the original leaves a value (as equiv_static)
    # memory
    skip = range(esp0, esp0 + 4 + spec.stack_bytes)
    wa = {x: v for x, v in a.writes.items() if x not in skip}
    wb = {}
    for x, v in b.writes.items():
        if x not in skip:
            wb[to_a(x)] = v
    fa, fb = a.floats, {to_a(x): k for x, k in b.floats.items()}

    def stored_float(w, n):
        return all(fa.get(w + i) == n and fb.get(w + i) == n for i in range(n))
    # a word of B holding a pointer into B's heap: read as the same place in A's
    for x in [x for x in wb if x % 4 == 0 and all(x + i in wb for i in range(4))]:
        v = struct.unpack("<I", bytes(wb[x + i] for i in range(4)))[0]
        t = to_a(v)
        if in_frame(v) and all(x + i in wa for i in range(4)) \
                and in_frame(struct.unpack("<I", bytes(wa[x + i] for i in range(4)))[0]):
            t = struct.unpack("<I", bytes(wa[x + i] for i in range(4)))[0]  # both an address in the frame
        if t == v and all(x + i in wa for i in range(4)):  # A's literal and B's copy of it, kept (zlib's next_in)
            u = struct.unpack("<I", bytes(wa[x + i] for i in range(4)))[0]
            if u != v and same_literal(u, v):
                t = u
        if t != v:
            for i, byte in enumerate(struct.pack("<I", t)):
                wb[x + i] = byte
    def initial(x):
        """the byte the snapshot had there (a page either run fetched), None for the emulator's own heap"""
        page = a.fetched.get(x & ~(PAGE - 1)) or b.fetched.get(x & ~(PAGE - 1))
        return page[x & (PAGE - 1)] if page else None

    # the state each leaves: a byte only one run wrote is a difference when it is not what the snapshot had there
    # (a field set to its own value, FS:[0] put back after an SEH frame, are no change)
    bad = sorted(x for x in set(wa) | set(wb)
                 if differs_byte(wa.get(x, initial(x)), wb.get(x, initial(x)), g_mem.get(x, 0)))
    seen = set()
    for x in bad:
        if x in seen:
            continue
        w4 = x & ~3
        da = [wa.get(w4 + i) for i in range(4)]
        db = [wb.get(w4 + i) for i in range(4)]
        if None not in da and None not in db:
            va, vb = (struct.unpack("<I", bytes(d))[0] for d in (da, db))
            if stored_float(w4, 4) and finite32(va) and finite32(vb) and ulps32(va, vb) <= ulps \
                    and va >> 31 == vb >> 31:
                near.append(f"float at {w4:#x}")
                seen.update(range(w4, w4 + 4))
                continue
        w8 = x & ~7
        qa = [wa.get(w8 + i) for i in range(8)]
        qb = [wb.get(w8 + i) for i in range(8)]
        if None not in qa and None not in qb:
            va, vb = (struct.unpack("<Q", bytes(d))[0] for d in (qa, qb))
            if stored_float(w8, 8) and (va >> 52) & 0x7FF != 0x7FF and ulps64(va, vb) <= ulps \
                    and va >> 63 == vb >> 63 and va != vb:
                near.append(f"double at {w8:#x}")
                seen.update(range(w8, w8 + 8))
                continue
        seen.add(x)
        show = lambda v: "-" if v is None else f"{v:02x}"  # noqa: E731
        diffs.append(f"memory {x:#x}: {show(wa.get(x))}, the new code {show(wb.get(x))}"
                     + ("" if x in wa else " (the original does not write it)")
                     + ("" if x in wb else " (the new code does not write it)"))
    if diffs:
        return Verdict("differs", diffs[0], diffs, near)
    return Verdict("equivalent", "", (), near)


def run_pair(orig, new, snap, entry, end, boundary=None, spec=None, code=None, inside=(), blocks=None):
    """runs A (the original) and B (the function's code from `new`, or `code` {address: bytes} over the original,
    `inside` the ranges of it outside the image) on one snapshot: (A, B, Verdict). blocks: the function's basic
    blocks - A records the ones it ran (else every instruction of [entry, end))"""
    spec = spec or Spec("int __cdecl f(void)")
    if boundary is not None:
        boundary.learned = {}  # the targets B may name are what this A named, not another function's runs
    watch = list(blocks) if blocks else (entry, end)
    a = Emulator(orig, [ImageSource(orig)], boundary).run(snap, watch=watch)
    if code is not None:
        src = OverlaySource(orig, code)
        clash = sorted(p for p in snap.pages if p in src.own)
        if clash:
            return a, None, Verdict("inconclusive", f"the snapshot holds 0x{clash[0]:08x}, a page of the code's own")
        b = Emulator(orig, [src], boundary, inside=inside).run(snap)
        if not src.ran(b):
            return a, b, Verdict("inconclusive", "B did not run the code it was given")
        lits = getattr(code, "literals", None)
        v = compare(a, b, spec, snap.regs["esp"], image=orig, literals=lits)
        return a, b, garbage_aware(orig, snap, boundary, watch, v, a, b, spec, literals=lits)
    else:
        clash = sorted(p for p in snap.pages if p in new_only_pages(orig, new))
        if clash:
            return a, None, Verdict("inconclusive", f"the snapshot holds 0x{clash[0]:08x}, a page of the new code's "
                                                    f"section ({new.path})")
        img, src = new, ReplacedSource(orig, new, entry, end)
    b = Emulator(img, [src], boundary).run(snap)
    if not src.ran(b):
        return a, b, Verdict("inconclusive", "B did not run the new code")
    v = compare(a, b, spec, snap.regs["esp"])  # the new exe's literals are not known as such: compared as addresses
    return a, b, garbage_aware(orig, snap, boundary, watch, v, a, b, spec)


GARBAGE_FILLS = (0xA5, 0x5A)


def garbage_aware(orig, snap, boundary, watch, v, a=None, b=None, spec=None, literals=None):
    """a difference where the original takes garbage from the stack (B5: a matrix's or vector's fourth word copied
    from a slot nothing set - below the entry ESP, or a callee's slot an earlier frame of the same run left): A runs
    twice more with the stack below the entry and every stack given back filled with GARBAGE_FILLS; the bytes,
    registers and call words whose value changes with the fill are garbage the original leaves, and they are not
    compared (the replacement writes a value of its own there on purpose). What differs past them is a difference.
    When the fill changes the way A runs (other blocks, other calls, no return) the garbage steers it: inconclusive if
    the original reads stack it never wrote, else the difference as it was"""
    if v.verdict != "differs":
        return v
    if boundary is not None:
        boundary.learned = {}
    t = Emulator(orig, [ImageSource(orig)], boundary).run(snap, watch=watch, track_stack=True)
    steered = v if not t.undefined_reads else Verdict(
        "inconclusive", f"the original reads {len(t.undefined_reads)} bytes of stack it never wrote (the first at "
                        f"{t.undefined_reads[0]:#x}): what it leaves may be that garbage - {v.why}", v.diffs, v.near)
    if a is None:
        return steered
    runs = []
    for fill in GARBAGE_FILLS:
        if boundary is not None:
            boundary.learned = {}
        runs.append(Emulator(orig, [ImageSource(orig)], boundary).run(snap, watch=watch, stack_fill=fill))
    r1, r2 = runs
    if not (r1.ok and r2.ok) or r1.executed != r2.executed or r1.executed != a.executed or \
            [c[:2] for c in r1.calls] != [c[:2] for c in r2.calls]:
        return steered
    # the bits the fill changes, no more: a bit both fills leave the same is defined (garbage ORed with a constant
    # keeps the constant's bits compared - review 39c2fc3); a byte only one fill wrote is garbage whole
    g_mem = {}
    for x in set(r1.writes) | set(r2.writes):
        p, q = r1.writes.get(x), r2.writes.get(x)
        if p != q:
            g_mem[x] = 0xFF if p is None or q is None else p ^ q
    g_regs = {r: r1.regs[r] ^ r2.regs[r] for r in r1.regs if r1.regs[r] != r2.regs.get(r)}
    if spec is not None and spec.result == "st0" and st0_bits(r1.fxsave) != st0_bits(r2.fxsave):
        return steered
    g_calls = {}
    for i, (c1, c2) in enumerate(zip(r1.calls, r2.calls)):
        for k, (w1, w2) in enumerate(zip(c1[2], c2[2])):
            if w1 != w2:  # a word of data (copied bytes) the fill changes: not compared, whole
                g_calls[(i, k)] = w1 ^ w2 if isinstance(w1, int) and isinstance(w2, int) else None
    if not (g_mem or g_regs or g_calls):
        return steered
    w = compare(a, b, spec, snap.regs["esp"], garbage=(g_mem, g_regs, g_calls), image=orig, literals=literals)
    note = (f"B5: {len(g_mem)} bytes, {len(g_regs)} registers, {len(g_calls)} call words in part or whole the original "
            f"takes from stack it never wrote - those bits not compared")
    return Verdict(w.verdict, w.why or note, w.diffs, list(w.near) + [note])


# ---------------------------------------------------------------- calls laid out by hand (tests, trying a function)
class Frame:
    """a stack and a TEB laid out for calling a function on the bare image: args pushed right to left, a return
    address that is no code; data placed in its own pages. snapshot() gives the state at the entry. With an image,
    a poke into it changes its page as loaded (a global set before the call); a PEB with a process heap handle"""
    STACK_TOP, STACK_SIZE = 0x10000000, 0x10000
    TEB = 0x10100000
    PEB = 0x10110000
    PROCESS_HEAP = 0x00A40000
    DATA = 0x10200000
    RETURN = 0x0DEAD000

    def __init__(self, image=None):
        self.pages = {}
        self.image = image
        self.next_data = self.DATA

    def poke(self, addr, data):
        for i, b in enumerate(data):
            a = addr + i
            page = a & ~(PAGE - 1)
            if page not in self.pages:
                own = self.image.page(page) if self.image else None
                self.pages[page] = bytearray(own) if own else bytearray(PAGE)
            p = self.pages[page]
            p[a - page] = b

    def place(self, data, align=16):
        """data in fresh memory; its address"""
        at = self.next_data
        self.poke(at, bytes(data))
        self.next_data = (at + len(data) + align - 1) // align * align + align
        return at

    def snapshot(self, entry, args=(), regs=None, fxsave=DEFAULT_FXSAVE):
        esp = self.STACK_TOP - 0x100 - 4 * (len(args) + 1)
        self.poke(esp, struct.pack(f"<{len(args) + 1}I", self.RETURN, *[a & 0xFFFFFFFF for a in args]))
        for p in range(self.STACK_TOP - self.STACK_SIZE, self.STACK_TOP, PAGE):
            self.pages.setdefault(p, bytearray(PAGE))
        self.poke(self.TEB, struct.pack("<7I", 0xFFFFFFFF, self.STACK_TOP, self.STACK_TOP - self.STACK_SIZE,
                                        0, 0, 0, self.TEB))  # SEH list end, stack base and limit, ..., self
        self.poke(self.TEB + 0x20, struct.pack("<II", 0x1234, 0x5678))  # process and thread ids
        self.poke(self.TEB + 0x30, struct.pack("<I", self.PEB))
        self.poke(self.PEB + 0x18, struct.pack("<I", self.PROCESS_HEAP))
        self.poke(self.RETURN, b"\xC3")  # mapped, so the block that ends the run can be fetched
        r = dict(regs or {})
        r.update(eip=entry, esp=esp)
        return Snapshot(r, self.TEB, fxsave, {a: bytes(p) for a, p in self.pages.items()})


# ---------------------------------------------------------------- rt equiv
def default_exe(cfg):
    """the solution's exe next to the original: <name>_vs.exe (rt vsproj copies it there)"""
    p = Path(cfg["binary"])
    return p.with_name(p.stem + "_vs" + p.suffix)


def evaluate(orig, snaps, entry, blocks, spec, boundary=None, new=None, code=None, inside=()):
    """A and B on every snapshot (a list of (name, Snapshot)); the function's verdict: {verdict, why, snapshots,
    equivalent, blocks "K/M" (the original's blocks the snapshots ran), runs: [per snapshot]}"""
    end = extent(blocks)[1]
    rows, executed = [], set()
    for name, snap in snaps:
        ra, rb, v = run_pair(orig, new, snap, entry, end, boundary, spec, code=code, inside=inside, blocks=blocks)
        executed |= ra.executed
        rows.append(dict(snapshot=name, **v.as_dict()))
    return summarize(rows, executed, blocks, spec)


def summarize(rows, executed, blocks, spec=None):
    """the function's verdict from its snapshots' rows and the original's blocks they ran (several parts merged);
    equiv_rules and contract: the judgement's version and the callers' contract it compared (spec.contract: what a
    caller may read beyond the prototype - none, compared by the prototype only), which admission holds it to"""
    run = Run()
    run.executed = set(executed)
    covered, total = run.covered(blocks)
    rows = sorted(rows, key=lambda r: r["snapshot"])
    kinds = {r["verdict"] for r in rows}
    verdict = "differs" if "differs" in kinds else "equivalent" if kinds == {"equivalent"} else "inconclusive"
    first = next((r for r in rows if r["verdict"] == verdict and r["why"]), None)
    return {"verdict": verdict, "why": first["why"] if first else "", "snapshots": len(rows),
            "equivalent": sum(r["verdict"] == "equivalent" for r in rows), "blocks": f"{covered}/{total}",
            "runs": rows, "executed": sorted(executed), "equiv_rules": EQUIV_RULES,
            "contract": getattr(spec, "contract", None)}


def snapshots_sha256(paths):
    """one sha256 over a function's snapshot files (names and bytes, in order): what a verdict was made on"""
    return snapshots_sha256_of((Path(p).name, Path(p).read_bytes()) for p in sorted(paths))


def snapshots_sha256_of(named):
    """snapshots_sha256 of [(file name, bytes)] already read - those a run evaluated (in the paths' order)"""
    import hashlib
    h = hashlib.sha256()
    for name, data in named:
        h.update(name.encode() + b"\0" + data)
    return h.hexdigest()


# ---------------------------------------------------------------- a snapshot's verdict by what it is made of
# the version of the sandbox's judgement - the comparison (compare, garbage_aware, B5) and the boundary's models
# (equiv_boundary): a snapshot's row cached by another one is not taken (VerdictCache). Raised when one of them is
# made stricter or found wrong; an edit that changes no verdict leaves it (the sampled re-run of every pass checks).
# 2: the x87 TOP and DF always, and what the callers' contract (Spec.contract) reads beyond the prototype - a verdict
# of 1 is held to a contract with nothing there (Spec.uncovered)
EQUIV_RULES = 2


def linked_sha256(code, inside=()):
    """sha256 of B as linked by hand (equiv_source.code_of): its bytes by address, its string literals and its own
    ranges - the headers, the compiler and the CRT aliases count only through them"""
    import hashlib
    h = hashlib.sha256()
    for a in sorted(code):
        h.update(b"%08x\0" % a + bytes(code[a]) + b"\0")
    for a, data in sorted((getattr(code, "literals", None) or {}).items()):
        h.update(b"L%08x\0" % a + bytes(data) + b"\0")
    h.update(json.dumps([list(x) for x in inside]).encode())
    return h.hexdigest()


_SANDBOX = []


def sandbox_sha256():
    """sha256 of the sandbox's own code (this file, the boundary's models, the disassembler's version): a row made by
    other code is not taken, EQUIV_RULES raised or not (rt vsproj takes rows into its Release gate)"""
    import hashlib
    import capstone
    if not _SANDBOX:
        h = hashlib.sha256(capstone.__version__.encode())
        for n in ("rt_equiv.py", "equiv_boundary.py"):
            h.update(n.encode() + b"\0" + (Path(__file__).parent / n).read_bytes() + b"\0")
        _SANDBOX.append(h.hexdigest())
    return _SANDBOX[0]


def verdict_key(linked, binary_sha, snapshot, spec, blocks, boundary_sha):
    """what one snapshot's row of evaluate() is made of: B's linked code (linked_sha256), the original (binary_sha),
    the snapshot (path: its name and bytes), the prototype and kept registers the result is compared by (spec), the
    function's blocks (the coverage A records), the boundary table (boundary_sha: boundary_sha256), the judgement's
    version (EQUIV_RULES), the sandbox's code (sandbox_sha256) and the engine's, the callers' contract it compares
    (spec.contract)"""
    import hashlib
    import unicorn
    p = Path(snapshot)
    return hashlib.sha256(json.dumps([EQUIV_RULES, sandbox_sha256(), unicorn.__version__, linked, binary_sha, p.name,
                                      hashlib.sha256(p.read_bytes()).hexdigest(), spec.prototype, list(spec.keep),
                                      [list(b) for b in blocks], boundary_sha]
                                     + ([spec.contract] if spec.contract else []), sort_keys=True).encode()).hexdigest()


def boundary_sha256(table):
    """sha256 of the boundary table (boundary_table: imports, call sites) as verdict_key takes it"""
    import hashlib
    return hashlib.sha256(json.dumps(table, sort_keys=True, default=str).encode()).hexdigest()


class VerdictCache:
    """single snapshots' rows of evaluate() - {"row", "executed"} - by verdict_key, in a sqlite file of the project's
    (<project>/equiv/verdict_cache.sqlite: apart from the rounds' folders agents write in). A row is only taken for
    the very inputs it was made of; evaluate_many runs a share of the rows it takes again and compares their verdicts
    and the blocks they ran (mismatches: [(key, path, cached, fresh)]) - a mismatch means a pass of no cache (clear,
    run again)"""

    def __init__(self, path):
        import sqlite3
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path))
        self.db.execute("CREATE TABLE IF NOT EXISTS rows (key TEXT PRIMARY KEY, value TEXT)")
        self.mismatches = []

    def get(self, key):
        got = self.db.execute("SELECT value FROM rows WHERE key = ?", (key,)).fetchone()
        return json.loads(got[0]) if got else None

    def put(self, key, value):
        self.db.execute("INSERT OR REPLACE INTO rows VALUES (?, ?)", (key, json.dumps(value)))
        self.db.commit()

    def clear(self):
        self.db.execute("DELETE FROM rows")
        self.db.commit()


def cache_plan(paths, keys, cache, sample, rng):
    """for one function's snapshots: (hits {path: cached value}, to run [path] - the ones not cached and a share
    `sample` of the cached ones, at least one, run again to compare)"""
    hits = {}
    for p in paths:
        k = keys.get(str(p))
        got = cache.get(k) if k else None
        if got is not None:
            hits[str(p)] = got
    again = set(rng.sample(sorted(hits), max(1, round(sample * len(hits))))) if hits and sample else set()
    return {p: v for p, v in hits.items() if p not in again}, [str(p) for p in paths if str(p) not in hits or
                                                              str(p) in again]


def run_cli(cfg, b, a, rt, out):
    """rt equiv run <addr> [--exe NEW | --src FILE [--sol DIR]]: A and B on every snapshot of the function; a verdict
    per snapshot and one for all: equivalent on N snapshots (K of the blocks run), differs (the first difference),
    inconclusive. B: the function's code in the solution's exe, or a solution source compiled here (equiv_source)"""
    if len(a.args) != 1:
        raise rt.RtError("equiv run <addr> [--exe <the solution's exe> | --src <file.cpp> [--sol <solution dir>]]")
    from retools.core import resources, snapshot
    res_files = resources.of_config(cfg, rt.project_dir(cfg["name"]))
    # the run's context, taken before anything is read (the database's revision before the first fact asked of the
    # bridge) and again before the record: a change in between (a write of any kind, a journal, a header edited) is
    # no record
    parts = {"journal_sha256": lambda: snapshot.journal_sha256(res_files)}
    if a.src:
        import equiv_source
        sol = Path(a.sol or cfg.get("solution") or default_solution(cfg))
        inc = equiv_source.headers(sol)
        parts["header_sha256"] = lambda: equiv_source.header_sha256(inc)
    ctx = snapshot.AnalysisContext.of_run(res_files, b, **parts)
    f = b.call("resolve", at=a.args[0]).get("function")
    if not f:
        raise rt.RtError(f"equiv run: {a.args[0]} is in no function")
    entry = int(f["entry"], 16)
    blocks = function_blocks(b, entry)
    paths = sorted((out / f"{entry:08x}").glob("*.snap")) if (out / f"{entry:08x}").exists() else []
    if not getattr(a, "no_inputs", False):  # derived snapshots and inputs (equiv_derive, equiv_inputs) besides
        import equiv_inputs
        paths = equiv_inputs.all_paths(out, equiv_inputs.inputs_dir(rt, cfg), entry)
    if not paths:
        raise rt.RtError(f"equiv run: no snapshots of 0x{entry:08x} (rt equiv capture, rt equiv derive)")
    orig = PeImage(cfg["binary"])
    spec = read_specs(res_files).get(entry)
    if spec is None:
        raise rt.RtError(f"equiv run: 0x{entry:08x} has no prototype in the journal (rt sig)")
    boundary = load_boundary(rt, cfg, b)
    loaded = [(p.name, p.read_bytes()) for p in paths]  # the bytes evaluated are the bytes hashed
    snaps = [(n, Snapshot.from_bytes(d, n)) for n, d in loaded]
    res = {"addr": f"0x{entry:08x}", "name": f["name"], "prototype": spec.prototype}
    try:
        if a.src:
            import hashlib
            import equiv_mutate
            text = Path(a.src).read_text(encoding="utf-8")
            built = equiv_source.build(text, entry, inc, equiv_mutate.crt_aliases(b.call("funclist"), extra=cfg.get("crt_aliases")), rt)
            code, own = built.code, built.placed
            res.update(source=str(Path(a.src).resolve()), source_sha256=hashlib.sha256(text.encode()).hexdigest(),
                       header_sha256=ctx.values["header_sha256"])
            res.update(evaluate(orig, snaps, entry, blocks, spec, boundary, code=code, inside=[own]))
        else:
            exe = Path(a.exe) if a.exe else default_exe(cfg)
            res["exe"] = str(exe)
            res.update(evaluate(orig, snaps, entry, blocks, spec, boundary, new=PeImage(exe)))
    except EquivError as e:
        raise rt.RtError(f"equiv run: {e}")
    res["snapshots_sha256"] = snapshots_sha256_of(loaded)
    res["journal_sha256"] = ctx.values["journal_sha256"]
    try:
        ctx.check()
    except snapshot.ContextChanged as e:
        raise rt.RtError(f"equiv run: 0x{entry:08x}: {e}") from None
    log = rt.project_dir(cfg["name"]) / "equiv" / "runs.jsonl"
    with open(log, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({k: v for k, v in res.items() if k != "runs"}) + "\n")
    if a.json:
        print(json.dumps(res, indent=1))
    else:
        syn = sum(r["snapshot"].startswith("syn_") for r in res["runs"])
        print(f"{res['addr']} {res['name']}: {res['verdict'].upper()} on {res['equivalent']} of {res['snapshots']} "
              f"snapshots" + (f" ({syn} of them inputs made from the game's)" if syn else "") +
              f", blocks {res['blocks']}" + (f" - {res['why']}" if res["why"] else ""))
        for r in res["runs"]:
            if r["verdict"] != "equivalent":
                print(f"  {r['snapshot']}: {r['verdict']} {r['why']}")
    return 0 if res["verdict"] == "equivalent" else 3


def default_solution(cfg):
    """the solution folder by convention: <project>_vs beside the binary's folder (C:/work/demo_vs for
    C:/work/Demo/demo.exe and the project demo); rt.json "solution" or --sol says otherwise"""
    return Path(cfg["binary"]).parent.parent / f"{cfg['name']}_vs"


def snapshots_dir(rt, cfg):
    return rt.project_dir(cfg["name"]) / "equiv" / "snapshots"


CONVENTIONS = ("__stdcall", "__cdecl", "__thiscall", "__fastcall")


def boundary_table(b):
    """the boundary's names and purges from the database: every import (its convention - "unknown", as Ghidra has
    zlib's and libxml's, is __cdecl - and stack bytes) and every indirect call site with a prototype set (rt icalls:
    the interface and method when known, the convention and stack words of the override)"""
    imports = {}
    for e in b.call("externals"):
        conv = e["convention"] if e["convention"] in CONVENTIONS else "__cdecl"
        imports[f"{e['library']}!{e['name']}"] = [conv, e["stack_bytes"]]
    sites, start = {}, None
    while True:
        r = b.call("icalls", all=True, limit=2000, **({"start": start} if start else {}))
        for i in r["items"]:
            if i.get("status") != "overridden" or not i.get("override"):
                continue
            o = i.get("object") or {}
            conv = next((c for c in CONVENTIONS if c in i["override"]), "__cdecl")
            name = f"{o['interface']}::{o['method']}" if o.get("method") and o.get("interface") else "callsite"
            # the stack words the override's prototype passes - not icalls' count of pushes before the call, which
            # takes a saved register or an SEH frame's pushes for arguments (and misses one pushed earlier)
            try:
                words = Spec(i["override"].replace(" callsite(", " f(", 1)).stack_bytes // 4
            except EquivError:
                words = i.get("argument_words", 0)
            sites[i["address"]] = [name, conv, words]
        if not r.get("truncated") or "next" not in r:
            break
        start = r["next"]
    return {"binary_sha256": b.call("info")["sha256"], "imports": imports, "callsites": sites}


def load_boundary_table(rt, cfg, b, fresh=False):
    """the table kept at <project>/equiv/boundary.json - made again when missing, for another binary, or fresh"""
    path = rt.project_dir(cfg["name"]) / "equiv" / "boundary.json"
    t = json.loads(path.read_text(encoding="utf-8")) if path.exists() and not fresh else None
    if t is None or t.get("binary_sha256") != b.call("info")["sha256"]:
        print("rt: equiv: the boundary table from the database (rt icalls --all, about a minute)", file=sys.stderr)
        t = boundary_table(b)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(t, indent=0, sort_keys=True), encoding="utf-8")
    return t


def load_boundary(rt, cfg, b, fresh=False):
    return B.Boundary.from_table(load_boundary_table(rt, cfg, b, fresh))


# ---------------------------------------------------------------- many functions at once, on every core
_W = {}


def _worker_init(binary, new_path, table, inc, aliases):
    """a worker process: the images, the boundary, what a source compiles with - once, for all its jobs"""
    _W.update(orig=PeImage(binary), new=PeImage(new_path) if new_path else None,
              boundary=B.Boundary.from_table(table), inc=inc, aliases=aliases)


def _worker_job(job):
    """a part of one function (some of its snapshots): its source compiled (when it has one, once per worker), the
    snapshots loaded, A and B on each - the evaluate() result, or {"verdict": "refused", "why"}"""
    try:
        code, inside = job.get("code"), job.get("inside", ())
        if job.get("source") is not None:
            import hashlib
            import equiv_source
            import rt
            key = (job["addr"], hashlib.sha256(job["source"].encode()).hexdigest())
            built = _W.setdefault("built", {})
            if key not in built:
                built[key] = equiv_source.code_of(job["source"], job["addr"], _W["inc"], _W["aliases"], rt)
            code, own = built[key]
            inside = [own]
        snaps = [(Path(p).name, Snapshot.load(p)) for p in job["paths"]]
        new = None if code is not None else _W["new"]
        if not job.get("per_snapshot"):
            return job["key"], evaluate(_W["orig"], snaps, job["addr"], job["blocks"], job["spec"], _W["boundary"],
                                        new=new, code=code, inside=inside)
        rows, executed, per = [], set(), {}  # each snapshot's row and blocks of its own (a cache's)
        for p, one in zip(job["paths"], snaps):
            r = evaluate(_W["orig"], [one], job["addr"], job["blocks"], job["spec"], _W["boundary"], new=new,
                         code=code, inside=inside)
            rows += r["runs"]
            executed |= set(r["executed"])
            per[str(p)] = {"row": r["runs"][0], "executed": r["executed"]}
        return job["key"], dict(summarize(rows, executed, job["blocks"], job["spec"]), per=per)
    except EquivError as e:
        return job["key"], {"verdict": "refused", "why": str(e).splitlines()[0]}


def evaluate_many(binary, table, jobs, new_path=None, inc=(), aliases=None, workers=None, cache=None, sample=0.1,
                  rng=None):
    """evaluate() of many functions in worker processes (one per core): jobs are dicts - key, addr, blocks, spec,
    paths (snapshot files), and source (a solution source, compiled in the worker), code + inside, or neither (B
    from new_path). Yields (key, result) as each one ends.
    cache (VerdictCache): a job with keys ({snapshot path: verdict_key}) takes the rows of its snapshots found there,
    runs the others and a share `sample` of the found ones (at least one; rng: random.Random) - those compared with
    what was found, a difference in cache.mismatches - and puts the rows it ran"""
    import os
    import random
    from concurrent.futures import ProcessPoolExecutor, as_completed
    jobs = list(jobs)
    if not jobs:
        return
    rng = rng or random.Random()
    # a function's snapshots in parts of a few each: one function of heavy snapshots does not hold the pool up
    parts, need = [], {}
    for j in jobs:
        paths, hits = [str(p) for p in j["paths"]], {}
        if cache is not None and j.get("keys"):
            hits, paths = cache_plan(paths, j["keys"], cache, sample, rng)
            if not paths:  # every row cached (sample 0): the verdict from them
                yield j["key"], summarize([v["row"] for v in hits.values()],
                                          {x for v in hits.values() for x in v["executed"]}, j["blocks"], j["spec"])
                continue
        step = max(1, min(4, len(paths)))
        chunks = [paths[i:i + step] for i in range(0, len(paths), step)] or [[]]
        need[j["key"]] = [len(chunks), [v["row"] for v in hits.values()],
                          {x for v in hits.values() for x in v["executed"]}, j]
        parts += [dict(j, paths=c, per_snapshot=cache is not None and bool(j.get("keys"))) for c in chunks]
    if not parts:
        return
    n = min(workers or os.cpu_count() or 1, len(parts))
    with ProcessPoolExecutor(n, initializer=_worker_init,
                             initargs=(str(binary), str(new_path) if new_path else None, table, [str(d) for d in inc],
                                       aliases or {})) as ex:
        for f in as_completed([ex.submit(_worker_job, p) for p in parts]):
            key, res = f.result()
            left, rows, executed, job = need[key]
            if res.get("verdict") == "refused":
                need[key][0] = -1
                yield key, res
                continue
            if left < 0:
                continue
            for p, v in (res.get("per") or {}).items():  # a row run: compared with the cached one, put
                v = json.loads(json.dumps(v))  # as the cache gives it back
                k = job["keys"].get(p)
                old = cache.get(k) if k else None
                # by what decides: the row's verdict and the blocks it ran (a difference's bytes in why are not
                # the same run to run in some functions - readers of DxDiag, for one)
                if old is not None and (old["row"]["verdict"], old["executed"]) != (v["row"]["verdict"],
                                                                                    v["executed"]):
                    cache.mismatches.append((k, p, old, v))
                if k:
                    cache.put(k, v)
            rows += res["runs"]
            executed |= set(res["executed"])
            need[key][0] = left - 1
            if left == 1:
                yield key, summarize(rows, executed, job["blocks"], job["spec"])


def equiv_cli(cfg, b, a, rt):
    """rt equiv capture <addr...> --launch "cmd" | --pid N [--max M] [--patience P] [--seconds S] [--kill];
    rt equiv list [addr...]; rt equiv boundary (the table again); rt equiv run <addr> [--exe NEW]"""
    out = snapshots_dir(rt, cfg)
    if a.action == "run":
        return run_cli(cfg, b, a, rt, out)
    if a.action == "static":  # translation validation, nothing run (equiv_static.py)
        import equiv_static
        return equiv_static.static_cli(cfg, b, a, rt)
    if a.action == "derive":
        import equiv_derive
        return equiv_derive.derive_cli(cfg, b, a, rt, out)
    if a.action in ("fuzz", "input"):
        import equiv_inputs
        if a.action == "fuzz":
            if a.seconds is None:
                a.seconds = 60.0
            return equiv_inputs.fuzz_cli(cfg, b, a, rt, out)
        return equiv_inputs.input_cli(cfg, b, a, rt, out)
    if a.action == "mutate":
        import equiv_mutate
        return equiv_mutate.mutate_cli(cfg, b, a, rt, out)
    if a.action == "boundary":
        bd = load_boundary(rt, cfg, b, fresh=True)
        named = sum(1 for n, _, _ in bd.callsites.values() if "::" in n)
        print(json.dumps({"imports": len(bd.imports), "callsites": len(bd.callsites), "methods": named}))
        return 0
    if a.action == "capture":
        if a.targets:  # a file of addresses, one per line, '#' comments
            a.args = list(a.args) + [ln.split("#")[0].strip() for ln in
                                     Path(a.targets).read_text(encoding="utf-8").splitlines() if ln.split("#")[0].strip()]
        if not a.args or not (a.launch or a.pid):
            raise rt.RtError('equiv capture <addr...> | --targets FILE --launch "<command>" | --pid N [--max M] '
                             '[--seconds S]')
        import equiv_capture
        first = {int(e[0], 16): e[2] for e in b.call("funclist") if e[2] >= 0}
        targets = {}
        for x in a.args:
            f = b.call("resolve", at=x).get("function")
            if not f:
                raise rt.RtError(f"equiv capture: {x} is in no function")
            entry = int(f["entry"], 16)
            targets[entry] = (first[entry], extent(function_blocks(b, entry)))
        image = PeImage(cfg["binary"])
        c = equiv_capture.Capturer(targets, image, b.call("info")["program"], out, a.max, a.patience, a.seconds,
                                   a.kill, log=lambda s: print(s, file=sys.stderr),
                                   boundary=load_boundary(rt, cfg, b), budget=a.budget)
        print(f"rt: equiv capture: {len(targets)} functions", file=sys.stderr)
        try:
            r = c.report(c.launch(a.launch, a.cwd) if a.launch else c.attach(a.pid))
        except OSError as e:
            raise rt.RtError(f"equiv capture: {e}")
        print(json.dumps(r, indent=1))
        return 1 if r.get("error") else 0
    rows = []
    for d in sorted(out.glob("*")) if out.exists() else []:
        if not d.is_dir() or a.args and not any(int(x, 16) == int(d.name, 16) for x in a.args):
            continue
        ends = {}
        for f in d.glob("*.snap"):
            reason = Snapshot.load(f).meta.get("run", {}).get("reason")
            ends[reason] = ends.get(reason, 0) + 1
        name = (b.call("resolve", at="0x" + d.name).get("function") or {}).get("name", "")
        rows.append({"function": "0x" + d.name, "name": name, "snapshots": sum(ends.values()), "ends": ends})
    print(json.dumps(rows, indent=1))
    return 0
