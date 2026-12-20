"""A PE32 (x86) image made by the tests themselves: sections laid out from bytes - for the tests that need a program
Ghidra or a reader takes as it would a real one, without a game or a system file.

    pe32({".text": (code, 0x60000020), ".data": (data, 0xC0000040)}, entry=".text") -> bytes
Sections are placed one per page from RVA 0x1000 in the order given (section_rva(k): the k-th one's RVA); raw data
aligned to 0x200. vsizes {name: n}: a virtual size other than the bytes' length (larger: a tail the loader fills
with zeros; smaller: the file's padding past it). directories {index: (rva, size)}: the data directories
(1 imports, 5 base relocations, 12 the IAT). imports() and relocs() make the bytes of those tables."""
import struct

IMAGE_BASE = 0x400000
SECTION_ALIGN, FILE_ALIGN = 0x1000, 0x200


def _align(n, a):
    return (n + a - 1) // a * a


def section_rva(k):
    """the RVA of the k-th section of a pe32 whose sections fit a page each"""
    return SECTION_ALIGN * (k + 1)


def pe32(sections, entry=None, entry_offset=0, image_base=IMAGE_BASE, vsizes=None, directories=None, plus=False):
    """bytes of the image; sections {name: (bytes, characteristics)}; entry: the section the entry point is in;
    plus: a PE32+ (x64) image - its optional header with the 8-byte base and sizes"""
    vsizes, directories = vsizes or {}, directories or {}
    names = list(sections)
    opt_size = 0xF0 if plus else 0xE0
    headers = _align(0x40 + 4 + 20 + opt_size + 40 * len(names), FILE_ALIGN)
    layout, rva, raw = [], SECTION_ALIGN, headers
    for n in names:
        data, chars = sections[n]
        vsize = vsizes.get(n, len(data))
        rsize = _align(len(data), FILE_ALIGN)
        layout.append((n, data, chars, rva, vsize, raw, rsize))
        rva += _align(max(vsize, 1), SECTION_ALIGN)
        raw += rsize
    size_of_image = rva
    code = [x for x in layout if x[2] & 0x20]
    entry_rva = next(x[3] for x in layout if x[0] == entry) + entry_offset if entry else 0
    dos = b"MZ" + b"\0" * 0x3A + struct.pack("<I", 0x40)
    if plus:
        coff = struct.pack("<HHIIIHH", 0x8664, len(names), 0, 0, 0, opt_size, 0x0022)
        opt = struct.pack("<HBBIIIII", 0x20B, 14, 0, sum(x[6] for x in code), 0, 0, entry_rva,
                          code[0][3] if code else 0)
        opt += struct.pack("<QIIHHHHHHIIIIHHQQQQII", image_base, SECTION_ALIGN, FILE_ALIGN, 6, 0, 0, 0, 6, 0, 0,
                           size_of_image, headers, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    else:
        coff = struct.pack("<HHIIIHH", 0x14C, len(names), 0, 0, 0, opt_size, 0x0102)
        opt = struct.pack("<HBBIIIIII", 0x10B, 8, 0, sum(x[6] for x in code), 0, 0, entry_rva,
                          code[0][3] if code else 0, 0)
        opt += struct.pack("<IIIHHHHHHIIIIHHIIIIII", image_base, SECTION_ALIGN, FILE_ALIGN, 4, 0, 0, 0, 4, 0, 0,
                           size_of_image, headers, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    opt += b"".join(struct.pack("<II", *directories.get(k, (0, 0))) for k in range(16))
    sec = b"".join(struct.pack("<8sIIIIIIHHI", n.encode()[:8], vsize, rva, rsize, rawp, 0, 0, 0, 0, chars)
                   for n, _, chars, rva, vsize, rawp, rsize in layout)
    out = bytearray((dos + b"PE\0\0" + coff + opt + sec).ljust(headers, b"\0"))
    for n, data, chars, rva, vsize, rawp, rsize in layout:
        out += data.ljust(rsize, b"\0")
    return bytes(out)


def imports(rva, dlls, plus=False):
    """the bytes of an import section placed at rva: {dll: [name or ordinal int]} -> (bytes, {(dll, name): IAT slot
    RVA}, (IAT rva, size)); one descriptor per dll, the ILT and IAT lists alike (as on disk before binding); plus:
    8-byte thunks, the ordinal flag in bit 63 (PE32+)"""
    w = 8 if plus else 4
    n = len(dlls)
    desc_size = 20 * (n + 1)
    strings, slots = bytearray(), {}
    list_words = sum(len(v) + 1 for v in dlls.values())
    ilt_at = rva + desc_size
    iat_at = ilt_at + w * list_words
    str_at = iat_at + w * list_words
    descs, k = bytearray(), 0
    entries = []
    for dll, names in dlls.items():
        words = []
        for nm in names:
            if isinstance(nm, int):
                words.append((1 << 63 if plus else 0x80000000) | nm)
            else:
                words.append(str_at + len(strings))
                strings += struct.pack("<H", 0) + nm.encode() + b"\0"
                strings += b"\0" * (len(strings) & 1)
        dll_at = str_at + len(strings)
        strings += dll.encode() + b"\0"
        descs += struct.pack("<IIIII", ilt_at + w * k, 0, 0, dll_at, iat_at + w * k)
        for i, nm in enumerate(names):
            slots[(dll, nm)] = iat_at + w * (k + i)
        entries += words + [0]
        k += len(names) + 1
    descs += b"\0" * 20
    table = b"".join(struct.pack("<Q" if plus else "<I", e) for e in entries)
    return bytes(descs) + table + table + bytes(strings), slots, (iat_at, w * list_words)


def relocs(fields, kinds=None):
    """a base relocation table of HIGHLOW fields at these RVAs (kinds {rva: type}: another type for one), blocks per
    page, each padded with an ABSOLUTE entry to a multiple of 4 bytes"""
    kinds = kinds or {}
    pages = {}
    for f in sorted(fields):
        pages.setdefault(f & ~0xFFF, []).append(f)
    out = bytearray()
    for page, fs in pages.items():
        es = [(kinds.get(f, 3) << 12) | (f & 0xFFF) for f in fs]
        if len(es) % 2:
            es.append(0)
        out += struct.pack("<II", page, 8 + 2 * len(es)) + b"".join(struct.pack("<H", e) for e in es)
    return bytes(out)
