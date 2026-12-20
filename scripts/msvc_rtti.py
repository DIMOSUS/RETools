"""MSVC RTTI of a PE (MSVC 6 .. 2022; x86 and x64): TypeDescriptors -> CompleteObjectLocators -> vftables,
ClassHierarchyDescriptors -> base classes. Ghidra's own RTTI analyzer often finds nothing in old images.
x86 holds absolute addresses in the tables; x64 image-relative offsets (a COL of signature 1 names itself by its
offset, which tells a real one from a chance match) and 8-byte pointers in the vftables.

    msvc_rtti.py <exe|dll> [-o <dir>]               a PE file as on disk (sections mapped by its headers)
    msvc_rtti.py <dump.bin> --base 0x400000 [-o d]  a flat memory image (e.g. a packed exe dumped at its OEP); its
                                                    own PE header, when it has one, says x86 or x64 (else --x64)
    --code 0x401000-0x782000 (repeatable)           code ranges, when the headers lie: a packer's single
                                                    section spanning the whole image

Writes to <dir> (default: next to the input):
    <name>_rtti.json   every class: name, bases, vftables (offset, address, slots)
    <name>_rtti.csv    names for `rt apply`: Class::vftable labels, Class::vfNN for virtual functions (a function
                       is named after the most basic class whose vftable has it at that slot), deleting
                       destructors as Class::scalar_deleting_destructor
Then:  rt apply <name>_rtti.csv        (hand-made names applied later win)
"""
import argparse
import collections
import json
import re
import struct
from pathlib import Path


def load(path, base):
    data = Path(path).read_bytes()
    if base is not None:  # flat image: everything is "data", code = whole image (refined by section headers if present)
        img, b = data, base
    else:
        if data[:2] != b"MZ":
            raise SystemExit("not a PE file; for a memory dump pass --base")
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            raise SystemExit("no PE header")
        machine, nsec = struct.unpack_from("<HH", data, pe + 4)
        if machine not in (0x14C, 0x8664):
            raise SystemExit(f"machine 0x{machine:X}: only x86 (0x14C) and x64 (0x8664) are handled")
        opt = pe + 24
        b = struct.unpack_from("<Q", data, opt + 24)[0] if machine == 0x8664 else struct.unpack_from("<I", data, opt + 28)[0]
        size = struct.unpack_from("<I", data, opt + 56)[0]
        img = bytearray(size)
        hdr = struct.unpack_from("<I", data, opt + 60)[0]
        img[:hdr] = data[:hdr]
    # sections (from the image itself: a dump keeps its headers)
    pe = struct.unpack_from("<I", img, 0x3C)[0] if img[:2] == b"MZ" else None
    code, other = [], []
    if pe is not None and img[pe:pe + 4] == b"PE\0\0":
        nsec = struct.unpack_from("<H", img, pe + 6)[0]
        optsize = struct.unpack_from("<H", img, pe + 20)[0]
        sh = pe + 24 + optsize
        for i in range(nsec):
            name, vsize, va, rawsize, rawptr = struct.unpack_from("<8sIIII", img if base is not None else data, sh + 40 * i)
            chars = struct.unpack_from("<I", img if base is not None else data, sh + 40 * i + 36)[0]
            if base is None:
                n = min(rawsize, vsize or rawsize)
                img[va:va + n] = data[rawptr:rawptr + n]
            rng = (b + va, b + va + max(vsize, rawsize))
            (code if chars & 0x20000000 else other).append(rng)
    if not code:
        code = [(b, b + len(img))]
        other = [(b, b + len(img))]
    x64 = pe is not None and img[pe:pe + 4] == b"PE\0\0" and struct.unpack_from("<H", img, pe + 4)[0] == 0x8664
    return bytes(img), b, code, other, x64


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("image")
    ap.add_argument("--base", type=lambda s: int(s, 0))
    ap.add_argument("-o", "--out")
    ap.add_argument("--code", action="append", default=[], help="lo-hi code range (hex), repeatable")
    ap.add_argument("--x64", action="store_true", help="a flat image without a PE header of its own: x64 RTTI")
    a = ap.parse_args()

    d, B, code, _, x64 = load(a.image, a.base)
    x64 = x64 or a.x64
    W = 8 if x64 else 4  # a pointer's width: the vftable slots, the word before a vftable, a TypeDescriptor's fields
    end = B + len(d)
    if a.code:
        code = [tuple(int(x, 16) for x in r.split("-")) for r in a.code]
    elif sum(hi - lo for lo, hi in code) > 0.9 * len(d):
        print("warning: code sections cover the whole image (packed?) - pass --code lo-hi")
    # tables live in data sections; vftable slots must point into code
    data_rngs = [(B, end)]

    def in_code(v):
        return any(lo <= v < hi for lo, hi in code)

    def in_data(v):
        return any(lo <= v < hi for lo, hi in data_rngs)

    def u32(x):
        return struct.unpack_from("<I", d, x - B)[0] if B <= x <= end - 4 else 0

    def ptr(x):
        return struct.unpack_from("<Q" if x64 else "<I", d, x - B)[0] if B <= x <= end - W else 0

    def at(v):
        """an address a table field names: x64 fields are offsets from the image base"""
        return B + v if x64 else v

    def cstr(x):
        o = x - B
        return d[o:d.index(b"\0", o)].decode("latin1")

    def demangle(raw):
        s = raw[4:] if raw.startswith((".?AV", ".?AU")) else raw
        if "?$" in s:
            return s.rstrip("@").replace("@@", "").replace("@", "::")
        return "::".join(reversed([p for p in s.split("@") if p]))

    # TypeDescriptors {pVFTable(type_info), spare 0, ".?AV...\0"} - two pointers before the name
    tds = {}
    for m in re.finditer(rb"\.\?A[VU][^\0]{1,200}\0", d):
        td = B + m.start() - 2 * W
        if td < B or ptr(td + W) != 0:
            continue
        tds[td] = cstr(B + m.start())
    if not tds:
        raise SystemExit("no RTTI type descriptors (no RTTI, packed, or not MSVC)")
    tinfo_vft = collections.Counter(ptr(t) for t in tds).most_common(1)[0][0]
    tds = {t: n for t, n in tds.items() if ptr(t) == tinfo_vft}

    def holders(values, fmt, step):  # value -> aligned addresses holding it, outside code
        out = collections.defaultdict(list)
        for o, (v,) in enumerate(struct.iter_unpack(fmt, d[:len(d) - len(d) % step])):
            if v in values and not in_code(B + step * o):
                out[v].append(B + step * o)
        return out

    def field(v):  # a TypeDescriptor or COL as a table field holds it
        return v - B if x64 else v

    # who points at a TypeDescriptor: COLs (+12), base class descriptors - a 4-byte field (an offset on x64)
    by_td = holders({field(t) for t in tds}, "<I", 4)
    cols = set()
    for refs in by_td.values():
        for ref in refs:
            col = ref - 12
            if col < B:
                continue
            sig, _, _, ptd = struct.unpack_from("<4I", d, col - B)
            if x64 and (sig != 1 or u32(col + 20) != col - B):  # an x64 COL names itself
                continue
            if not x64 and sig != 0:
                continue
            if at(ptd) in tds:
                cols.add(col)
    # who points at a COL: the pointer before each vftable (absolute, of the pointer's width)
    by_col = holders(cols, "<Q" if x64 else "<I", W)

    classes = {}
    for td, raw in tds.items():
        classes.setdefault(td, {"name": demangle(raw), "raw": raw, "td": td, "vftables": [], "bases": []})
    for col in sorted(cols):
        _, off, cd, ptd, chd = struct.unpack_from("<5I", d, col - B)
        c = classes[at(ptd)]
        chd = at(chd)
        if not c["bases"] and in_data(chd):
            n, arr = u32(chd + 8), at(u32(chd + 12))
            for i in range(min(n, 64)):
                c["bases"].append(demangle(tds.get(at(u32(at(u32(arr + 4 * i)))), "?")))
        for vref in by_col.get(col, []):
            vt, slots = vref + W, []
            x = vt
            while in_code(ptr(x)) and len(slots) < 400:
                slots.append(ptr(x))
                x += W
            c["vftables"].append({"offset": off, "col": col, "vftable": vt, "slots": slots})

    starts = sorted(v["vftable"] for c in classes.values() for v in c["vftables"])
    for c in classes.values():
        for v in c["vftables"]:
            nxt = next((s for s in starts if s > v["vftable"]), None)
            if nxt is not None:
                v["slots"] = v["slots"][:max(0, (nxt - W - v["vftable"]) // W)]

    # operator delete = the call most often made after "test byte [..],1" early in virtual functions
    def calls_after_test(f):
        code_ = d[f - B:f - B + 48]
        i = code_.find(b"\xF6")
        if i < 0 or i >= 24:  # a short function: 48 bytes reach into the next one
            return []
        out = []
        for j in range(i, len(code_) - 5):
            if code_[j] == 0xE8:
                out.append((f + j + 5 + struct.unpack_from("<i", code_, j + 1)[0]) & (2 ** (8 * W) - 1))
        return out

    slot_funcs = {f for c in classes.values() for v in c["vftables"] for f in v["slots"]}
    votes = collections.Counter(t for f in slot_funcs for t in set(calls_after_test(f)))
    op_delete = votes.most_common(1)[0][0] if votes else None

    def is_deleting_dtor(f):
        return op_delete is not None and op_delete in calls_after_test(f)

    order = sorted(classes.values(), key=lambda c: (len(c["bases"]), c["name"]))
    fname = {}
    for c in order:
        for v in c["vftables"]:
            suffix = "" if v["offset"] == 0 else "_off%X" % v["offset"]
            for i, f in enumerate(v["slots"]):
                if f in fname:
                    continue
                fname[f] = (f"{c['name']}::scalar_deleting_destructor{suffix}" if is_deleting_dtor(f)
                            else f"{c['name']}::vf{i:02d}{suffix}")

    src = Path(a.image)
    out = Path(a.out) if a.out else src.parent
    out.mkdir(parents=True, exist_ok=True)
    stem = src.stem
    (out / f"{stem}_rtti.json").write_text(
        json.dumps(sorted(classes.values(), key=lambda c: c["name"]), indent=1), encoding="utf-8")
    with open(out / f"{stem}_rtti.csv", "w", encoding="utf-8", newline="\n") as f:
        f.write(f"address,kind,name,comment\n# generated by RETools scripts/msvc_rtti.py from {src.name}\n")
        if op_delete:
            f.write(f"0x{op_delete:X},func,operator_delete,found by msvc_rtti.py (deleting destructors call it)\n")
        for c in order:
            if "?$" in c["raw"] or "<" in c["name"]:
                continue
            for v in c["vftables"]:
                suffix = "" if v["offset"] == 0 else "_off%X" % v["offset"]
                f.write("0x%X,label,%s::vftable%s,%d slots; bases: %s\n" % (
                    v["vftable"], c["name"], suffix, len(v["slots"]), " > ".join(c["bases"][1:]) or "-"))
        for x, n in sorted(fname.items()):
            if "?$" not in n:
                f.write(f"0x{x:X},func,{n},\n")
    with_vft = [c for c in classes.values() if c["vftables"]]
    print(f"type descriptors: {len(classes)}, classes with vftables: {len(with_vft)}, "
          f"vftables: {sum(len(c['vftables']) for c in with_vft)}, virtual functions named: {len(fname)}, "
          f"operator delete: {hex(op_delete) if op_delete else 'not found'}")
    print(f"-> {out / (stem + '_rtti.csv')}")


if __name__ == "__main__":
    main()
