"""MSVC RTTI of a 32-bit PE (MSVC 6 .. 2019 x86): TypeDescriptors -> CompleteObjectLocators -> vftables,
ClassHierarchyDescriptors -> base classes. Ghidra's own RTTI analyzer often finds nothing in old images.

    msvc_rtti.py <exe|dll> [-o <dir>]               a PE file as on disk (sections mapped by its headers)
    msvc_rtti.py <dump.bin> --base 0x400000 [-o d]  a flat memory image (e.g. a packed exe dumped at its OEP)
    --code 0x401000-0x782000 (repeatable)           code ranges, when the headers lie: a packer's single
                                                    section spanning the whole image

Writes to <dir> (default: next to the input):
    <name>_rtti.json   every class: name, bases, vftables (offset, address, slots)
    <name>_rtti.csv    names for `rt apply`: Class::vftable labels, Class::vfNN for virtual functions (a function
                       is named after the most basic class whose vftable has it at that slot), deleting
                       destructors as Class::scalar_deleting_destructor
Then:  rt apply <name>_rtti.csv        (hand-made names applied later win)
x64 RTTI (image-relative offsets) is not handled.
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
        if machine != 0x14C:
            raise SystemExit(f"machine 0x{machine:X}: only x86 (0x14C) is handled")
        opt = pe + 24
        b = struct.unpack_from("<I", data, opt + 28)[0]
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
    return bytes(img), b, code, other


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("image")
    ap.add_argument("--base", type=lambda s: int(s, 0))
    ap.add_argument("-o", "--out")
    ap.add_argument("--code", action="append", default=[], help="lo-hi code range (hex), repeatable")
    a = ap.parse_args()

    d, B, code, _ = load(a.image, a.base)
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

    def cstr(x):
        o = x - B
        return d[o:d.index(b"\0", o)].decode("latin1")

    def demangle(raw):
        s = raw[4:] if raw.startswith((".?AV", ".?AU")) else raw
        if "?$" in s:
            return s.rstrip("@").replace("@@", "").replace("@", "::")
        return "::".join(reversed([p for p in s.split("@") if p]))

    # TypeDescriptors {pVFTable(type_info), spare 0, ".?AV...\0"}
    tds = {}
    for m in re.finditer(rb"\.\?A[VU][^\0]{1,200}\0", d):
        td = B + m.start() - 8
        if td < B or u32(td + 4) != 0:
            continue
        tds[td] = cstr(B + m.start())
    if not tds:
        raise SystemExit("no RTTI type descriptors (no RTTI, packed, or not MSVC)")
    tinfo_vft = collections.Counter(u32(t) for t in tds).most_common(1)[0][0]
    tds = {t: n for t, n in tds.items() if u32(t) == tinfo_vft}

    def holders(values):  # dword value -> aligned addresses holding it, outside code
        out = collections.defaultdict(list)
        for o, (v,) in enumerate(struct.iter_unpack("<I", d[:len(d) & ~3])):
            if v in values and not in_code(B + 4 * o):
                out[v].append(B + 4 * o)
        return out

    by_val = holders(set(tds))                    # who points at a TypeDescriptor: COLs (+12), CHD base entries
    cols = {ref - 12 for refs in by_val.values() for ref in refs}
    by_val.update(holders(cols))                  # who points at a COL: the dword before each vftable

    classes = {}
    for td, raw in tds.items():
        c = classes.setdefault(td, {"name": demangle(raw), "raw": raw, "td": td, "vftables": [], "bases": []})
        for ref in by_val.get(td, []):
            col = ref - 12
            if col < B:
                continue
            sig, off, cd, ptd, chd = struct.unpack_from("<5I", d, col - B)
            if sig != 0 or ptd != td:
                continue
            if not c["bases"] and in_data(chd):
                n, arr = u32(chd + 8), u32(chd + 12)
                for i in range(min(n, 64)):
                    c["bases"].append(demangle(tds.get(u32(u32(arr + 4 * i)), "?")))
            for vref in by_val.get(col, []):
                vt, slots = vref + 4, []
                x = vt
                while in_code(u32(x)) and len(slots) < 400:
                    slots.append(u32(x))
                    x += 4
                c["vftables"].append({"offset": off, "col": col, "vftable": vt, "slots": slots})

    starts = sorted(v["vftable"] for c in classes.values() for v in c["vftables"])
    for c in classes.values():
        for v in c["vftables"]:
            nxt = next((s for s in starts if s > v["vftable"]), None)
            if nxt is not None:
                v["slots"] = v["slots"][:max(0, (nxt - 4 - v["vftable"]) // 4)]

    # operator delete = the call most often made after "test byte [..],1" early in virtual functions
    def calls_after_test(f):
        code_ = d[f - B:f - B + 48]
        i = code_.find(b"\xF6")
        if i < 0 or i >= 24:  # a short function: 48 bytes reach into the next one
            return []
        out = []
        for j in range(i, len(code_) - 5):
            if code_[j] == 0xE8:
                out.append((f + j + 5 + struct.unpack_from("<i", code_, j + 1)[0]) & 0xFFFFFFFF)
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
