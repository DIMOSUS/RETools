"""The layout of a PE image (PeLayout): its headers' fields, data directories and section table, read once and the
same for every reader. Only the layout - what a reader makes of it is its own view and stays with it: the file's
bytes, the loader's (a section cut at its virtual size, zero-filled past its raw data), the IAT bound to an
emulator's stubs, which data a checker may fold as constant.

Standard library only; nothing here knows of rt, Ghidra, Unicorn, Z3 or Visual Studio."""
import struct
from dataclasses import dataclass

PE32, PE32_PLUS = 0x10B, 0x20B
DIR_IMPORT, DIR_BASERELOC, DIR_IAT = 1, 5, 12
HIGHLOW, ABSOLUTE = 3, 0


class PeError(ValueError):
    """the image ends before a header or the section table does"""


@dataclass(frozen=True)
class Section:
    raw_name: bytes  # the 8 bytes of the table, NULs stripped
    rva: int
    vsize: int  # VirtualSize
    raw_offset: int  # PointerToRawData
    raw_size: int  # SizeOfRawData
    chars: int

    def name(self, encoding="latin-1", errors="strict"):
        return self.raw_name.decode(encoding, errors)

    @property
    def extent(self):
        """max(virtual size, raw size): how far the readers that take the file's padding read"""
        return max(self.vsize, self.raw_size)

    def file_bytes(self, data):
        """the raw data as in the file"""
        return data[self.raw_offset:self.raw_offset + self.raw_size]

    def loaded(self, data):
        """as the loader maps it: the raw data up to the virtual size, zeros past it"""
        raw = data[self.raw_offset:self.raw_offset + min(self.raw_size, self.vsize)] if self.raw_offset else b""
        return raw + bytes(self.vsize - len(raw))


@dataclass(frozen=True)
class PeLayout:
    pe_offset: int  # e_lfanew: the "PE\0\0" signature's offset
    has_mz: bool
    has_pe_signature: bool
    machine: int
    magic: int  # the optional header's: PE32 or PE32_PLUS
    entry_rva: int
    image_base: int
    section_alignment: int
    file_alignment: int
    size_of_image: int
    size_of_headers: int
    directories: tuple  # 16 (rva, size), as the PE32 optional header holds them
    sections: tuple

    @property
    def is_pe32(self):
        return self.has_mz and self.has_pe_signature and self.magic == PE32

    def directory(self, k):
        return self.directories[k]

    def section_at_rva(self, rva, n=1):
        """the section whose loaded bytes hold [rva, rva + n), else None"""
        for s in self.sections:
            if s.rva <= rva and rva + n <= s.rva + s.vsize:
                return s
        return None

    def read_loaded(self, data, rva, n):
        """n bytes at rva as the loader maps the sections (headers aside)"""
        s = self.section_at_rva(rva, n)
        if s is None:
            raise ValueError(f"RVA {rva:#x} outside the sections")
        return s.loaded(data)[rva - s.rva:rva - s.rva + n]


def parse(data):
    """PeLayout of an image's bytes; PeError when it ends inside its headers or section table. It does not judge
    the image (a reader checks has_mz, has_pe_signature, magic as it needs)"""
    try:
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        machine, nsec = struct.unpack_from("<HH", data, pe + 4)
        opt_size = struct.unpack_from("<H", data, pe + 20)[0]
        opt = pe + 24
        magic, = struct.unpack_from("<H", data, opt)
        entry, = struct.unpack_from("<I", data, opt + 16)
        # PE32+ (x64): an 8-byte image base where PE32 has BaseOfData and its 4-byte base, 8-byte stack and heap
        # sizes - the data directories 16 bytes further on
        if magic == PE32_PLUS:
            base, = struct.unpack_from("<Q", data, opt + 24)
            ndirs_at, dirs_at = opt + 108, opt + 112
        else:
            base, = struct.unpack_from("<I", data, opt + 28)
            ndirs_at, dirs_at = opt + 92, opt + 96
        salign, falign = struct.unpack_from("<II", data, opt + 32)
        size_of_image, size_of_headers = struct.unpack_from("<II", data, opt + 56)
        ndirs = min(struct.unpack_from("<I", data, ndirs_at)[0], 16, max((opt + opt_size - dirs_at) // 8, 0))
        dirs = tuple(struct.unpack_from("<II", data, dirs_at + 8 * k) if k < ndirs else (0, 0) for k in range(16))
        so = opt + opt_size
        secs = []
        for i in range(nsec):
            h = so + 40 * i
            vs, va, rs, ro = struct.unpack_from("<IIII", data, h + 8)
            ch, = struct.unpack_from("<I", data, h + 36)
            secs.append(Section(bytes(data[h:h + 8]).rstrip(b"\0"), va, vs, ro, rs, ch))
    except struct.error as e:
        raise PeError(f"the image ends inside its headers: {e}") from e
    return PeLayout(pe, data[:2] == b"MZ", data[pe:pe + 4] == b"PE\0\0", machine, magic, entry, base, salign,
                    falign, size_of_image, size_of_headers, dirs, tuple(secs))


def imports(layout, data):
    """[(IAT slot VA, dll, name)] of the import directory as the file holds it (before binding): name is the imported
    name, or "#N" for an import by ordinal N. The ILT is read when there is one, else the IAT itself"""
    def cstr(rva):
        s = layout.section_at_rva(rva)
        if s is None:
            return ""
        b = s.loaded(data)[rva - s.rva:]
        return b[:b.find(b"\0") if b"\0" in b else len(b)].decode("latin-1")

    def word(rva, fmt):
        n = struct.calcsize(fmt)
        s = layout.section_at_rva(rva, n)
        return struct.unpack_from(fmt, s.loaded(data), rva - s.rva)[0] if s else 0

    wide = layout.magic == PE32_PLUS  # x64: 8-byte thunks, the ordinal flag in bit 63
    thunk, flag = ("<Q", 1 << 63) if wide else ("<I", 0x80000000)
    out = []
    rva, size = layout.directory(DIR_IMPORT)
    while rva and size:  # up to the descriptor of zeros (the directory's size is not always the table's)
        ilt, name_rva, iat = word(rva, "<I"), word(rva + 12, "<I"), word(rva + 16, "<I")
        if not name_rva:
            break
        dll, k, step = cstr(name_rva), 0, 8 if wide else 4
        while True:
            e = word((ilt or iat) + step * k, thunk)
            if not e:
                break
            out.append((layout.image_base + iat + step * k, dll,
                        f"#{e & 0xFFFF}" if e & flag else cstr((e & 0x7FFFFFFF) + 2)))
            k += 1
        rva += 20
    return out


DIR_EXPORT = 0


def exports(layout, data):
    """[(ordinal, name or None, RVA or None, forwarder or None)] of a file's export directory: an export forwarded
    to another DLL ("NTDLL.RtlAllocateHeap", "api-ms-win-...-l1-1-0.Func") has its forwarder string, not an RVA"""
    return exports_of(lambda at, n: layout.read_loaded(data, at, n), layout.directory(DIR_EXPORT))


def exports_of(read, directory):
    """exports(...) through read(rva, n) - of a file, or of an image as it lies in a process's memory (by RVA)"""
    rva, size = directory
    if not rva or not size:
        return []

    def dword(at):
        return struct.unpack("<I", read(at, 4))[0]

    def cstr(at):
        """the NUL-terminated name at at: read in pieces, smaller ones near the end of what read can give (a name
        at a section's end), never cut short"""
        b, pos = b"", at
        while b"\0" not in b and len(b) < 1024:
            for n in (256, 64, 16, 4, 1):
                try:
                    piece = read(pos, n)
                    break
                except ValueError:
                    continue
            else:
                break
            if not piece:
                break
            b += piece
            pos += len(piece)
        return b[:b.find(b"\0") if b"\0" in b else len(b)].decode("latin-1") if b else None
    base, nfunc, nname, funcs, names, ords = struct.unpack("<IIIIII", read(rva + 16, 24))
    by_index = {}
    for i in range(nname):
        by_index.setdefault(struct.unpack("<H", read(ords + 2 * i, 2))[0], cstr(dword(names + 4 * i)))
    out = []
    for i in range(nfunc):
        f = dword(funcs + 4 * i)
        if not f:
            continue
        fwd = cstr(f) if rva <= f < rva + size else None
        out.append((base + i, by_index.get(i), None if fwd else f, fwd))
    return out


def base_relocation_fields(layout, data):
    """the VAs of the fields the base relocations fix (HIGHLOW only; ABSOLUTE entries pad); another type: ValueError"""
    rva, size = layout.directory(DIR_BASERELOC)
    fields = set()
    if not rva:
        return fields
    blob, o = layout.read_loaded(data, rva, size), 0
    while o + 8 <= len(blob):
        page, n = struct.unpack_from("<II", blob, o)
        if n < 8:
            break
        for k in range(8, n, 2):
            e = struct.unpack_from("<H", blob, o + k)[0]
            if e >> 12 == HIGHLOW:
                fields.add(layout.image_base + page + (e & 0xFFF))
            elif e >> 12 != ABSOLUTE:
                raise ValueError(f"base relocation type {e >> 12} not supported")
        o += n
    return fields
