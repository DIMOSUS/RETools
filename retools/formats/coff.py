"""COFF objects (x86, plain or /bigobj): their sections with relocations and their symbol table.

Standard library only."""
import struct

I386 = 0x14C


def read_object(data):
    """sections [{name, data, chars, relocs:[(offset, symindex, type)]}], symbols [{name, value, section, type,
    storage}] (index -> symbol, aux records as None) of an x86 object (plain or /bigobj)"""
    sig1, sig2 = struct.unpack_from("<HH", data, 0)
    if sig1 == 0 and sig2 == 0xFFFF:
        machine = struct.unpack_from("<H", data, 6)[0]
        nsec, symtab, nsym = struct.unpack_from("<III", data, 44)
        first, symsize = 56, 20
    else:
        machine, nsec = sig1, sig2
        symtab, nsym = struct.unpack_from("<II", data, 8)
        first, symsize = 20 + struct.unpack_from("<H", data, 16)[0], 18
    if machine != I386:
        raise ValueError("not an x86 object (or an LTCG/IL one)")
    strtab = symtab + symsize * nsym

    def name_at(raw):
        if raw[:4] == b"\0\0\0\0":
            off = struct.unpack_from("<I", raw, 4)[0]
            return data[strtab + off:data.index(b"\0", strtab + off)].decode("latin-1")
        return raw.rstrip(b"\0").decode("latin-1")

    secs = []
    for i in range(nsec):
        h = first + 40 * i
        raw = data[h:h + 8]
        if raw.startswith(b"/"):
            off = int(raw[1:].rstrip(b"\0"))
            nm = data[strtab + off:data.index(b"\0", strtab + off)].decode("latin-1")
        else:
            nm = raw.rstrip(b"\0").decode("latin-1")
        size, ptr, rel, _, nrel, _, chars = struct.unpack_from("<IIIIHHI", data, h + 16)
        relocs = [struct.unpack_from("<IIH", data, rel + 10 * k) for k in range(nrel)]
        secs.append({"name": nm, "data": data[ptr:ptr + size] if ptr else bytes(size), "chars": chars, "relocs": relocs})
    syms, i = [], 0
    while i < nsym:
        o = symtab + symsize * i
        raw = data[o:o + 8]
        if symsize == 20:
            value, sec = struct.unpack_from("<Ii", data, o + 8)
            typ, storage, naux = struct.unpack_from("<HBB", data, o + 16)
        else:
            value, sec = struct.unpack_from("<Ih", data, o + 8)
            typ, storage, naux = struct.unpack_from("<HBB", data, o + 14)
        syms.append({"name": name_at(raw), "value": value, "section": sec, "type": typ, "storage": storage})
        syms.extend([None] * naux)
        i += 1 + naux
    return secs, syms
