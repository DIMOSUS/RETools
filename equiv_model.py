"""equiv_model.py: the program as the checkers read it - the PE image as loaded at its base (Image) and the
prototypes of the database's journal (Proto, one parsed; Protos, every function's and call site's). equiv_static and
symex_world read the program through these; equiv_static names them as its own (equiv_static.Image, .Proto, .Protos)."""
import hashlib
import re
import struct
from pathlib import Path

from retools.core import abi
import equiv_rules


class OutOfScope(Exception):
    """the function uses something the method does not model"""


# ================================================================ images
SOLUTION_SECTION = ".rt"  # the section the hand-linked C++ is placed in (with_code): its name is the checker's own


class Image:
    """a PE image as loaded at its base (pefile's mapped image). const_word(addr) folds a read of the image's
    read-only data: a non-writable section, outside the import address table (the loader fills it); in a writable
    section (the solution's own, code and data merged) only a word whose address appears nowhere in the image but as
    the memory operand of reading instructions (JMP/CALL/PUSH/MOV r,/FLD/x87 arithmetic [addr])"""

    def __init__(self, path):
        import hashlib
        import pefile
        self.path = self.origin = str(path)  # origin: the exe the image is (with_code: the one it patches)
        pe = pefile.PE(self.path, fast_load=True)
        self.base = pe.OPTIONAL_HEADER.ImageBase
        self.img = pe.get_memory_mapped_image()
        self.sections = []
        for s in pe.sections:
            lo = self.base + s.VirtualAddress
            self.sections.append((s.Name.rstrip(b"\0").decode("latin-1"), lo, lo + max(s.Misc_VirtualSize, 1),
                                  s.Characteristics))
        d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[12]
        self.iat = (self.base + d.VirtualAddress, self.base + d.VirtualAddress + d.Size)
        self.sha = hashlib.sha256(Path(self.path).read_bytes()).hexdigest()
        self._ro = {}
        self.extra = []  # [(address, bytes)] beyond the image: code linked by hand (with_code)
        self.placed, self.patched = None, []  # with_code: the linked code's own range, the image's bytes it wrote
        self.orig = None  # --exe: the original's image the solution was built from (own_range)
        self.literal_map = []  # literal_pair: [(B's literal lo, hi, the original's copy)] (check_linked)
        self.literals_used = False  # a constant of B was taken for the original's copy: the guard is on
        self.rule_log = None  # the check's FactLog: a proof rule used here notes itself (check_linked)

    @classmethod
    def with_code(cls, path, code, placed):
        """the image with a hand-linked replacement ({address: bytes}: equiv_mutate.link) - its bytes inside the
        image patched in (the entry's jump), the placed range (lo, hi) as a writable section SOLUTION_SECTION"""
        img = cls(path)
        buf = bytearray(img.img)
        lo, hi = placed
        ext_ = bytearray(hi - lo)
        for a, b in code.items():
            if img.base <= a < img.base + len(buf):
                buf[a - img.base:a - img.base + len(b)] = b
                img.patched.append((a, a + len(b)))
            elif lo <= a and a + len(b) <= hi:
                ext_[a - lo:a - lo + len(b)] = b
            else:
                raise OutOfScope(f"linked code at 0x{a:08x} outside the placed range")
        img.img = buf
        img.extra = [(lo, ext_)]
        img.placed = (lo, hi)
        img.sections.append((SOLUTION_SECTION, lo, hi, 0xE0000060))
        import hashlib
        img.sha = hashlib.sha256(bytes(buf) + bytes(ext_)).hexdigest()
        img.path = f"{path} + linked code at 0x{lo:08x}"
        return img

    def chunks(self):
        return [(self.base, self.img)] + self.extra

    def jump_table_bases(self):
        """the displacements of every JMP [reg*4+disp32] (FF 24 SIB) in the executable sections: where a jump table
        starts - a false one (bytes that only look so) ends another table's read early, and an index past the end
        read must then be unreachable (PASTTABLE): fewer edges, never a wrong one"""
        got = getattr(self, "_jump_tables", None)
        if got is None:
            got = set()
            for _, lo, hi, ch in self.sections:
                if ch & 0x20000000:
                    data = self.read(lo, hi - lo)
                    i = data.find(b"\xff\x24")
                    while i >= 0:
                        if i + 7 <= len(data) and data[i + 2] in (0x85, 0x8d, 0x95, 0x9d, 0xad, 0xb5, 0xbd):
                            got.add(int.from_bytes(data[i + 3:i + 7], "little"))
                        i = data.find(b"\xff\x24", i + 1)
            self._jump_tables = got
        return got

    def section(self, addr):
        for s in self.sections:
            if s[1] <= addr < s[2]:
                return s
        return None

    def read(self, addr, n):
        for lo, buf in self.chunks():
            o = addr - lo
            if 0 <= o and o + n <= len(buf):
                return bytes(buf[o:o + n])
        raise OutOfScope(f"read outside the image at 0x{addr:08x}")

    def read_upto(self, addr, n):
        """up to n bytes from addr, fewer where the image (or the linked code) ends - an instruction to decode"""
        for lo, buf in self.chunks():
            o = addr - lo
            if 0 <= o < len(buf):
                return bytes(buf[o:o + n])
        raise OutOfScope(f"read outside the image at 0x{addr:08x}")

    def occurrences(self, pat):
        for lo, buf in self.chunks():
            i = 0
            while True:
                i = buf.find(pat, i)
                if i < 0:
                    break
                yield buf, i, lo + i
                i += 1

    def solution(self):
        """the section of the solution's C++: the hand-linked code's (with_code); in a solution's exe built from a
        known original (--exe: orig), the last section that is executable and writable and that the original has
        not (its C++ merged after the program's sections); else None - an original's own sections never are"""
        own = next((s for s in self.sections if s[0] == SOLUTION_SECTION), None)
        if own is not None or self.orig is None:
            return own
        theirs = {s[0] for s in self.orig.sections}
        return next((s for s in reversed(self.sections)
                     if s[3] & 0x20000000 and s[3] & 0x80000000 and s[0] not in theirs), None)

    READS = {bytes([0xFF, r]) for r in (0x15, 0x25, 0x35)} | {bytes([0x8B, r]) for r in range(0x05, 0x40, 8)} | \
        {bytes([0xD9, 0x05]), bytes([0xDD, 0x05]), bytes([0xDB, 0x05]), bytes([0xDF, 0x2D])} | \
        {bytes([o, r]) for o in (0xD8, 0xDC) for r in range(0x05, 0x40, 8)}

    def const_word(self, addr, n):
        s = self.section(addr)
        if s is None or self.section(addr + n - 1) is not s:
            return None
        if self.iat[0] <= addr < self.iat[1] or self.iat[0] < addr + n <= self.iat[1]:
            return None
        if not s[3] & 0x80000000:  # not writable
            return int.from_bytes(self.read(addr, n), "little")
        if s != self.solution() or n not in (4, 8):
            return None
        for w in range(0, n, 4):
            ok = self._ro.get(addr + w)
            if ok is None:
                ok = self._ro[addr + w] = self._read_only(addr + w, addr)
            if not ok:
                return None
        return int.from_bytes(self.read(addr, n), "little")

    def _read_only(self, addr, first):
        """every occurrence of the address's bytes in the image is the operand of a reading instruction (for the
        second word of a qword: no occurrence at all - the qword is read through its first word's address)"""
        seen = 0
        for buf, i, va in self.occurrences(struct.pack("<I", addr)):
            if not self.reads_at(buf, i, va):
                if equiv_rules.on("linked_slot_ro") and equiv_rules.linked_slot_ro(self, addr, va):
                    equiv_rules.used(self.rule_log, "linked_slot_ro")
                    continue
                if equiv_rules.on("own_range") and equiv_rules.own_range(self, addr, va):
                    equiv_rules.used(self.rule_log, "own_range")
                    continue
                return False
            seen += 1
        return seen > 0 or addr != first

    def reads_at(self, img, i, va):
        """the 4 bytes at image offset i are the displacement of an instruction that only reads its operand, or
        bytes of data that cannot be a pointer (not 4-aligned, outside the code sections: .text, the solution's)"""
        sec = self.section(va)
        if sec is not None and sec[0] != ".text" and sec != self.solution() and va % 4:
            return True
        if i < 4:
            return False
        b1, b2, b3 = img[i - 1], img[i - 2], img[i - 3]
        if bytes(img[i - 2:i]) in self.READS or b1 == 0xA1:
            return True
        if b3 == 0xFF and b2 in (0x14, 0x24) and b1 & 7 == 5:  # CALL/JMP [idx*s + disp]
            return True
        if b3 == 0x8B and b2 & 0xC7 == 0x04 and b1 & 7 == 5:  # MOV r, [idx*s + disp]
            return True
        if b2 in (0x8A, 0x8B) and b1 & 0xC0 == 0x80 and b1 & 7 != 4:  # MOV r, [r + disp32]
            return True
        if b3 == 0x0F and b2 in (0xB6, 0xB7, 0xBE, 0xBF) and b1 & 0xC0 == 0x80 and b1 & 7 != 4:  # MOVZX/SX [r+d]
            return True
        if img[i - 4] == 0x0F and b3 in (0xB6, 0xB7, 0xBE, 0xBF) and b2 & 0xC7 == 0x04 and b1 & 7 == 5:
            return True
        return False

    def read_only_prefix(self, lo, n):
        """how many bytes from lo on are no address but of reads in the image"""
        for k in range(n):
            if not self.range_read_only(lo + k, 1):
                return k
        return n

    def range_read_only(self, lo, n):
        """no byte of [lo, lo+n) is the address of anything but a read in the image"""
        for a in range(lo, lo + n):
            for buf, i, va in self.occurrences(struct.pack("<I", a)):
                if not self.reads_at(buf, i, va):
                    if equiv_rules.on("own_range") and equiv_rules.own_range(self, a, va):
                        equiv_rules.used(self.rule_log, "own_range")
                        continue
                    return False
        return True


# ================================================================ prototypes (the database's journal)
REG_OF = {"al": ("AL", 1), "ah": ("AH", 1), "ax": ("AX", 2), "eax": ("EAX", 4), "cl": ("CL", 1), "ch": ("CH", 1),
          "cx": ("CX", 2), "ecx": ("ECX", 4), "dl": ("DL", 1), "dh": ("DH", 1), "dx": ("DX", 2), "edx": ("EDX", 4),
          "bl": ("BL", 1), "bh": ("BH", 1), "bx": ("BX", 2), "ebx": ("EBX", 4), "si": ("SI", 2), "esi": ("ESI", 4),
          "di": ("DI", 2), "edi": ("EDI", 4), "bp": ("BP", 2), "ebp": ("EBP", 4), "st0": ("ST0", 10)}
SIZE1 = {"char", "bool", "uchar", "byte", "undefined1", "unsigned char", "BYTE", "BOOLEAN", "int8_t", "uint8_t"}
SIZE2 = {"short", "ushort", "word", "undefined2", "wchar_t", "unsigned short", "WORD", "int16_t", "uint16_t"}
SIZE4 = {"int", "uint", "unsigned int", "unsigned", "long", "ulong", "unsigned long", "undefined4", "dword", "DWORD",
         "BOOL", "HRESULT", "size_t", "float", "LONG", "ULONG", "UINT", "int32_t", "uint32_t", "HWND", "HANDLE",
         "HMODULE", "HINSTANCE", "LPARAM", "WPARAM", "LRESULT", "intptr_t", "uintptr_t", "time_t", "__time32_t",
         "D3DCOLOR", "D3DFORMAT", "D3DPOOL", "errno_t", "rsize_t"}
SIZE8 = {"longlong", "ulonglong", "__int64", "unsigned __int64", "double", "undefined8", "LARGE_INTEGER",
         "ULARGE_INTEGER", "uint64_t", "int64_t", "long long", "unsigned long long", "qword", "__time64_t"}
FLOATS = {"float", "double", "float10", "longdouble", "long double"}


REG_NAMES = {name for name, _ in REG_OF.values()}


def type_size(t, what, size_of=None):
    """the bytes of a type (the ABI model's sizes; size_of: of a name it does not know); OutOfScope when not known"""
    n = abi.type_size(t, size_of)
    if n is None:
        t = re.sub(r"\s+", " ", re.sub(r"\b(const|volatile|struct|enum|union)\b", " ", t)).strip()
        raise OutOfScope(f"{what}: a type of unknown size ({t})")
    return n
def _split(params):
    out, depth, cur = [], 0, ""
    for ch in params:
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
            continue
        depth += 1 if ch in "(<[" else -1 if ch in ")>]" else 0
        cur += ch
    return out + [cur]


class Proto:
    """a function's contract from its prototype (IDA notation, as `rt sig` writes it), its places the ABI model's
    (retools.core.abi): args [(location, size)] - a register name or ("stk", offset from the callee's entry ESP); ret
    [(register, size)]; purge: the argument bytes it removes; keep: registers it keeps besides EBX ESI EDI EBP
    (keepregs); noreturn. Refused (OutOfScope): a convention, register or type of a stack argument the method does
    not model"""

    def __init__(self, text, keep=(), size_of=None):
        self.text = text
        self.noreturn = bool(re.match(r"\s*noreturn\b", text))
        self.facts = ()  # facts its making read (Protos: va_list_size), noted again wherever it is taken
        text = re.sub(r"^\s*noreturn\s+", "", text)
        try:
            a = abi.from_prototype(text, keep, size_of=size_of)
        except ValueError as e:
            m = re.search(r"unknown calling convention (\S+)", str(e))
            raise OutOfScope(f"calling convention {m.group(1)}" if m else f"a prototype not read: {text}") from e
        except KeyError as e:
            raise OutOfScope(f"a register not modelled: {text}") from e
        self.convention = a.convention
        if self.convention not in ("__cdecl", "__stdcall", "__thiscall", "__fastcall", "__usercall", "__userpurge"):
            raise OutOfScope(f"calling convention {self.convention}")
        if not a.result:
            self.ret = []
        elif len(a.result) == 2:  # EDX:EAX
            self.ret = [("EAX", 4), ("EDX", 4)]
        elif a.result_type.strip() == "undefined":  # a CRT function the database has no type for: the word in EAX, whole
            self.ret = [("EAX", 4)]
        else:
            r = a.result[0]
            if r.kind == "reg" and r.bits is None:  # a type the model does not know the size of
                size = type_size(a.result_type, "return", size_of)
                raise OutOfScope(f"a return of {size} bytes")
            if r.kind == "st" and r.reg != "ST0" or r.kind == "reg" and str(r) not in REG_NAMES:
                raise OutOfScope(f"return register {r}")
            self.ret = [("ST0", 10)] if r.kind == "st" else [(str(r), r.bits // 8)]
        self.args, self.arg_types, self.arg_names = [], [], []  # (location, size); the C type and name of each
        self.variadic = a.variadic
        if a.variadic and self.convention not in ("__cdecl", "__usercall"):
            raise OutOfScope(f"variadic {self.convention}")
        if a.implicit_this:  # Ghidra's own this of a __thiscall whose first parameter is not named so
            self.args.append(("ECX", 4))
            self.arg_types.append("void *")
            self.arg_names.append("this")
        for p in a.params:
            self.arg_types.append(p.type)
            self.arg_names.append(p.name or None)
            loc = p.locs[0]
            if loc.kind == "st":
                self.args.append((loc.reg, 10))
            elif loc.kind == "reg":
                if str(loc) not in REG_NAMES:
                    raise OutOfScope(f"argument register {loc}")
                self.args.append((str(loc), loc.bits // 8))
            else:
                size = type_size(p.type, "argument", size_of)
                if size == 10:
                    raise OutOfScope("a long double argument")
                self.args.append((("stk", loc.stack), size))
        st = sorted(x for x, _ in self.args if isinstance(x, str) and re.fullmatch(r"ST\d", x))
        if st != [f"ST{i}" for i in range(len(st))]:  # the callee pops them from the top: none skipped, none twice
            raise OutOfScope(f"x87 arguments {st}")
        self.x87_args = len(st)
        self.stack_bytes = a.stack_bytes()
        self.purge = self.stack_bytes if self.convention in abi.PURGING else 0
        self.purge_convention = self.purge  # (Protos.get puts the RET's in purge)
        self.keep = set(a.keep)
    def key(self):
        """what a call by this prototype takes and leaves: arguments, results, purge, keepregs, noreturn"""
        return (tuple(self.args), tuple(self.ret), self.purge, tuple(sorted(self.keep)), self.noreturn, self.variadic)


def with_convention(t, conv):
    """the prototype text t with the calling convention conv written in (the bridge gives it apart)"""
    if conv and conv != "unknown" and conv not in t:
        t = re.sub(r"^(.*?)\s*(\b[^\s(]+\s*\()", lambda mm: f"{mm.group(1)} {conv} {mm.group(2)}", t, 1)
    return t


def _noted(obj, *key):
    log = getattr(obj, "log", None)
    if log is not None:
        log.note(*key)


def import_param_names(text, parsed=None):
    """the names of an import's parameters for equiv_buffers.csv's rows (import_buffers): Proto's when the prototype
    parsed (parsed: its arg_names), else the last word of each parameter's text; "" for one that is no identifier
    (char buf[260]) or not one parameter's alone (unnamed LPDWORD, LPDWORD) - no row names it"""
    pm = re.search(r"\((.*)\)\s*$", text)
    words = [(re.findall(r"\w+", x) or [""])[-1] for x in _split(pm.group(1) if pm else "")
             if x.strip() and x.strip() != "void"]
    if parsed is not None and len(parsed) == len(words):
        words = [n or "" for n in parsed]
    return [n if re.fullmatch(r"[A-Za-z_]\w*", n) and words.count(n) == 1 else "" for n in words]


def stdcall_decorated(name):
    """the prototype an import's decorated __stdcall name states - _BinkOpen@8: two argument words, the callee taking
    them off - for a DLL the database has no externals of (its words only: int each, the result EAX); None when the
    name is not of that form"""
    m = re.fullmatch(r"_([A-Za-z_]\w*)@(\d+)", name)
    if m is None or int(m.group(2)) % 4:
        return None
    args = ", ".join(f"int a{i}" for i in range(int(m.group(2)) // 4))
    p = Proto(f"int __stdcall {m.group(1)}({args or 'void'})")
    p.import_name = m.group(1)
    p.import_params = [f"a{i}" for i in range(int(m.group(2)) // 4)]
    return p


class Protos:
    """prototypes by entry: the journal's last one (names_signatures.csv); the bridge's signature for the rest"""

    def __init__(self, project_dir, bridge=None):
        """project_dir: the project's folder (the default layout) or its ProjectResources"""
        import csv
        from retools.core import resources
        res = resources.of(project_dir)
        self.project_dir = res.project_dir  # (equiv_contract.Contracts: the project's CRT names)
        self.text, self.keep, self.bridge, self.cache = {}, {}, bridge, {}
        self.log = None  # a FactLog: the facts a check reads (Program's)
        self.buffers = {}  # callee -> {pointer parameter: its bytes, names of parameters multiplied and constants}
        self.import_buffers = {}  # import's name -> {pointer parameter: its bytes, [p] the word at p}
        b = res.path("buffers")
        if b.exists():
            with open(b, encoding="utf-8", newline="") as f:
                for row in csv.DictReader(ln for ln in f if not ln.startswith("#")):
                    terms = [x.strip() for x in row["bytes"].split("*")]
                    at = row["address"].strip()
                    if re.fullmatch(r"0x[0-9a-fA-F]+", at):
                        self.buffers.setdefault(int(at, 16), {})[row["pointer"].strip()] = terms
                    else:  # an import by its name: a row per pointer parameter (import_buffers)
                        self.import_buffers.setdefault(at, {})[row["pointer"].strip()] = terms
        # callee entry or call site -> {pointer parameter: how many bytes the callee does not read of what it is
        # given there - it may write them} (equiv_out.csv: out_params)
        self.outs = {}
        o = res.path("outs")
        if o.exists():
            with open(o, encoding="utf-8", newline="") as f:
                for row in csv.DictReader(ln for ln in f if not ln.startswith("#")):
                    self.outs.setdefault(int(row["address"], 16), {})[row["pointer"].strip()] = int(row["bytes"], 0)
        # callee -> {parameter it only reads a string through: the parameter giving how many bytes (None: up to its
        # NUL)} (equiv_cstr.csv: literal_pair)
        self.cstr = {}
        c = res.path("cstr")
        if c.exists():
            with open(c, encoding="utf-8", newline="") as f:
                for row in csv.DictReader(ln for ln in f if not ln.startswith("#")):
                    self.cstr.setdefault(int(row["address"], 16), {})[row["pointer"].strip()] = \
                        (row.get("bytes") or "").strip() or None
        self.callsites = {}  # call site -> its prototype (names_callsites.csv: Ghidra's Override Signature)
        cs = res.path("callsites")
        if cs.exists():
            with open(cs, encoding="utf-8", newline="") as f:
                for row in csv.reader(ln for ln in f if not ln.startswith("#")):
                    if len(row) >= 2 and row[0].startswith("0x"):
                        self.callsites[int(row[0], 16)] = row[1] or None  # an empty one: cleared
        self.imports = None
        with open(res.path("signatures"), encoding="utf-8", newline="") as f:
            for row in csv.reader(ln for ln in f if not ln.startswith("#")):
                if len(row) < 3 or not row[0].startswith("0x"):
                    continue
                a = int(row[0], 16)
                if row[1] == "keepregs":
                    self.keep[a] = row[2].split()
                else:
                    self.text[a] = row[2]

    def type_size(self, name):
        """the size of a type of the database (the bridge), None when not known (or a placeholder of one byte)"""
        if self.bridge is None:
            return None
        _noted(self, "type", name)
        key = ("type", name)
        if key not in self.cache:
            try:
                n = self.bridge.call("type", name=name).get("size")
            except Exception:
                n = None
            self.cache[key] = n if isinstance(n, int) and n > 1 else None
        return self.cache[key]

    def proto(self, text, keep=()):
        """Proto(text, keep) - a type the ABI model does not size taken by va_list_size (the database's, a fact) -
        the facts that read kept on it (Proto.facts)"""
        facts = []

        def size_of(name):
            if not equiv_rules.on("va_list_size"):
                return None
            n = equiv_rules.va_list_size(name, self.type_size)
            if n is not None:
                facts.extend([("type", name), ("rule", "va_list_size", equiv_rules.RULESET["va_list_size"].version)])
            return n
        p = Proto(text, keep, size_of)
        p.facts = tuple(facts)
        self.replay(p)
        return p

    def replay(self, p):
        """the facts a prototype's making read, noted for the check taking it (a cached one too)"""
        for k in getattr(p, "facts", ()):
            _noted(self, *k)
        return p

    def at_callsite(self, site):
        """the prototype the journal gives the call at site, None when it gives none"""
        _noted(self, "site", site)
        _noted(self, "out", site)
        t = self.callsites.get(site)
        if t is None:
            return None
        key = ("site", site)
        if key not in self.cache:
            try:
                self.cache[key] = self.proto(t)
                if site in self.outs:  # (its own copy: the call's out_params rows go with it to B's call of the target)
                    import copy
                    self.cache[key] = copy.copy(self.cache[key])
                    self.cache[key].outs = dict(self.outs[site])
            except (ValueError, OutOfScope, KeyError, IndexError) as e:
                self.cache[key] = OutOfScope(f"the call site 0x{site:08x}'s prototype: {e}")
        if isinstance(self.cache[key], OutOfScope):
            raise self.cache[key]
        return self.replay(self.cache[key])

    def of_import(self, slot):
        """the prototype of the import whose IAT word is at slot (the bridge's externals, by the slot's name
        PTR_<name>_<slot>; its stack bytes the DLL's own count), None when not known"""
        if self.bridge is None:
            return None
        _noted(self, "import", slot)
        if self.imports is None:
            self.imports = {}
            for e in self.bridge.call("externals"):
                if e.get("typed") and e.get("prototype"):
                    self.imports[e["name"]] = (with_convention(e["prototype"], e.get("convention")),
                                               e.get("stack_bytes"))
        key = ("import", slot)
        if key not in self.cache:
            name = self.bridge.call("resolve", at=hex(slot)).get("name") or ""
            m = re.fullmatch(r"PTR_(.+)_([0-9a-fA-F]{8})", name)
            got = self.imports.get(m.group(1)) if m and int(m.group(2), 16) == slot else None
            p, parsed = None, False
            if got is not None:
                try:
                    p, parsed = Proto(got[0]), True
                except (ValueError, OutOfScope, KeyError, IndexError):
                    p = self._import_words(got[0], got[1])
                # the DLL's own count of argument bytes is what a __stdcall import takes off the stack; a __cdecl one
                # (libxml2, zlib) takes off none
                cdecl = "__cdecl" in got[0].split("(")[0]
                if p is not None and (not isinstance(got[1], int) or got[1] != p.purge) and not (cdecl and p.purge == 0):
                    p = None
                if p is not None:  # its name and its parameters' names as the DLL's prototype has them (the words
                    p.import_name = m.group(1)  # of _import_words are a0, a1...): equiv_buffers.csv's rows of it
                    p.import_params = import_param_names(got[0], p.arg_names if parsed else None)
            elif m and int(m.group(2), 16) == slot:
                p = stdcall_decorated(m.group(1))
            self.cache[key] = p
        return self.cache[key]

    def _import_words(self, text, stack_bytes):
        """an import's prototype in the DLL's own types (HKEY, LSTATUS): its words - the database's size of the
        result's type (4: EAX; void: none), a word per parameter when the DLL's stack bytes are 4 per parameter"""
        m = re.match(r"\s*(.+?)\s*(__\w+)\s+(\w+)\s*\((.*)\)\s*$", text)
        if m is None or not isinstance(stack_bytes, int):
            return None
        rt, conv, name, params = m.groups()
        params = [x for x in _split(params) if x.strip() and x.strip() != "void"]
        if any("..." in x for x in params) or stack_bytes != 4 * len(params):
            return None
        rt = rt.strip()
        if rt != "void" and not rt.endswith("*") and self.type_size(rt) != 4:
            return None
        args = ", ".join(f"int a{i}" for i in range(len(params)))
        try:
            return Proto(f"{'void' if rt == 'void' else 'int'} {conv} {name}({args or 'void'})")
        except (ValueError, OutOfScope, KeyError, IndexError):
            return None

    def get(self, addr):
        _noted(self, "proto", addr)
        p = self.cache.get(addr)
        if p is None:
            try:
                t = self.text.get(addr)
                if t is None and self.bridge is not None:
                    r = self.bridge.call("resolve", at=hex(addr))
                    f = r.get("function") or {}
                    if f.get("entry") and int(f["entry"], 16) == addr and r.get("signature"):
                        t = r["signature"]
                        if r.get("storage") is not None:
                            raise OutOfScope("custom storage without a journal prototype")
                        t = with_convention(t, r.get("convention"))
                if t is None:
                    raise OutOfScope("no prototype")
                p = self.proto(t, self.keep.get(addr, ()))
                if self.bridge is not None:  # the purge as the database has it (from the function's RET)
                    r = self.bridge.call("resolve", at=hex(addr))
                    if isinstance(r.get("stack_purge"), int) and 0 <= r["stack_purge"] < 0x10000 and \
                            int((r.get("function") or {}).get("entry", "0"), 16) == addr:
                        p.purge = r["stack_purge"]  # (Ghidra's 0x7fffffff, UNKNOWN_STACK_DEPTH_CHANGE - no RET,
                        # a tail JMP: the prototype's convention)
            except OutOfScope as e:
                p = OutOfScope(f"callee 0x{addr:08x}: {e}")
            self.cache[addr] = p
        if isinstance(p, OutOfScope):
            raise p
        return self.replay(p)
