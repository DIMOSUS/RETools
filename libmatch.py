"""rt libmatch: which functions of a program are a static library's, byte for byte (libmatch.match).

A library's object code is linked into a program unchanged but for its relocation fields. So each function of each
object member of a COFF archive (.lib) or of one object (.obj) is looked for in the program's executable sections with
those fields masked, and a place it occurs is taken only when its relocations agree: each field points, in the
program, at one address per symbol - an external symbol at the same address wherever any matched function refers to
it, a section of the same member at one base for all its functions. A function too short or too common to be found by
its bytes alone is taken where a matched function's call or address puts it, when its bytes agree there.

What a match says: the bytes outside the relocation fields are the library's, and the relocations are consistent with
one placement of the library's symbols. It does not check data the code reads (a constant table may differ) or
compiler-generated code between functions.

Standard library only (the PE and COFF readers of retools.formats)."""
import hashlib
import json
import re
import struct
from pathlib import Path

from retools.formats import archive, coff, pe

# i386 relocation types: (field width, how the symbol's address follows from the program's field and the object's)
REL_DIR32, REL_DIR32NB, REL_SECTION, REL_SECREL, REL_REL32 = 0x06, 0x07, 0x0A, 0x0B, 0x14
WIDTH = {REL_DIR32: 4, REL_DIR32NB: 4, REL_SECTION: 2, REL_SECREL: 4, REL_REL32: 4, 0x09: 4, 0x0D: 4}
EXEC = 0x20000000 | 0x20  # IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE
STORAGE_EXTERNAL, STORAGE_STATIC = 2, 3
MAX_OCCURRENCES = 256  # an anchor found more often is too common to search by


def is_function(sym):
    return sym is not None and (sym["type"] >> 4) & 3 == 2 and sym["storage"] in (STORAGE_EXTERNAL, STORAGE_STATIC)


def display_name(sym):
    """a symbol as a person writes it: _name / _name@8 / @name@8 -> name; ?f@C@ns@@... -> ns::C::f (operators and
    templates keep their decorated name)"""
    if sym.startswith("?"):
        head = sym[1:].split("@@", 1)[0]
        if head and head[0] not in "?$" and "?" not in head and "$" not in head:
            return "::".join(reversed(head.split("@")))
        return sym
    m = re.fullmatch(r"[_@]?([A-Za-z_]\w*?)(?:@\d+)?", sym)
    return m.group(1) if m else sym


class Function:
    """one function of an object member: its bytes with the relocation fields masked"""

    def __init__(self, member, k, sec, name, extern, start, end):
        self.member, self.section, self.name, self.extern = member, k, name, extern
        self.offset, self.data = start, sec["data"][start:end]
        self.relocs = [(off - start, idx, typ) for off, idx, typ in sec["relocs"] if start <= off < end]
        mask = bytearray(len(self.data))
        for off, _, typ in self.relocs:
            for i in range(off, min(off + WIDTH.get(typ, 4), len(mask))):
                mask[i] = 1
        self.mask = bytes(mask)
        self.fixed = len(mask) - sum(mask)
        best, run, at = (0, 0), 0, 0
        for i, m in enumerate(mask + b"\1"):
            if m:
                if run > best[0]:
                    best = (run, at)
                run = 0
            else:
                if run == 0:
                    at = i
                run += 1
        self.anchor_len, self.anchor_at = best
        self.anchor = self.data[self.anchor_at:self.anchor_at + self.anchor_len]

    def same_at(self, code, off):
        """the program's bytes at code offset off equal this function's outside its relocation fields"""
        n = len(self.data)
        if off < 0 or off + n > len(code):
            return False
        window = code[off:off + n]
        if window == self.data:
            return True
        return all(m or a == b for a, b, m in zip(window, self.data, self.mask))


def functions_of(member, obj):
    """the functions of one object: every function symbol of a code section, to the next one or the section's end"""
    secs, syms = coff.read_object(obj)
    out = []
    for k, sec in enumerate(secs):
        if not sec["chars"] & 0x20 or not sec["data"]:  # code sections only
            continue
        fs = sorted((s["value"], s["name"], s["storage"] == STORAGE_EXTERNAL) for s in syms
                    if is_function(s) and s["section"] == k + 1)
        for i, (start, name, extern) in enumerate(fs):
            end = fs[i + 1][0] if i + 1 < len(fs) else len(sec["data"])
            if end > start:
                out.append(Function(member, k, sec, name, extern, start, end))
    return out, secs, syms


class Program:
    """a program's executable sections as one searchable buffer"""

    def __init__(self, data):
        self.layout = pe.parse(data)
        self.base = self.layout.image_base
        self.parts = []  # (va, bytes)
        for s in self.layout.sections:
            if s.chars & EXEC:
                self.parts.append((self.base + s.rva, s.loaded(data)))
        self.data = data

    def occurrences(self, needle, limit=MAX_OCCURRENCES):
        out = []
        for va, buf in self.parts:
            i = buf.find(needle)
            while i >= 0:
                out.append(va + i)
                if len(out) > limit:
                    return None
                i = buf.find(needle, i + 1)
        return out

    def at(self, va):
        """(buffer, offset) of a virtual address in an executable section, else (None, None)"""
        for start, buf in self.parts:
            if start <= va < start + len(buf):
                return buf, va - start
        return None, None

    def word(self, va, n=4):
        buf, off = self.at(va)
        if buf is None or off + n > len(buf):
            return None
        return int.from_bytes(buf[off:off + n], "little")


def implied(fn, secs, syms, prog, addr):
    """{binding key: address} a placement of fn at addr implies (its own section's base, every symbol its relocation
    fields point at), or None when a field cannot be read"""
    out = {("sec", fn.member, fn.section): addr - fn.offset}
    for off, idx, typ in fn.relocs:
        if typ not in (REL_DIR32, REL_DIR32NB, REL_REL32):
            continue
        field = addr + off
        have = prog.word(field)
        if have is None:
            return None
        lib = struct.unpack_from("<i", fn.data, off)[0]
        have = struct.unpack("<i", struct.pack("<I", have))[0]
        if typ == REL_REL32:
            target = (have + field + 4 - lib) & 0xFFFFFFFF
        elif typ == REL_DIR32:
            target = (have - lib) & 0xFFFFFFFF
        else:
            target = (have - lib + prog.base) & 0xFFFFFFFF
        sym = syms[idx]
        if sym is None:
            continue
        if sym["section"] > 0:  # this member's own section: its base
            key, value = ("sec", fn.member, sym["section"] - 1), (target - sym["value"]) & 0xFFFFFFFF
        elif sym["section"] == 0:
            key, value = ("ext", sym["name"]), target
        else:
            continue
        if out.get(key, value) != value:
            return None  # one function places one symbol at two addresses
        out[key] = value
    return out


def match(lib_bytes, exe_bytes, min_fixed=8, name_filter=None):
    """{"functions": [record per library function], "bindings": n} - see the module's docstring"""
    try:
        members = archive.members(lib_bytes)
    except ValueError:
        members = [("object", lib_bytes)]
    prog = Program(exe_bytes)
    fns, objects = [], {}
    for name, obj in members:
        if name_filter and not re.search(name_filter, name):
            continue
        try:
            got, secs, syms = functions_of(name, obj)
        except (ValueError, struct.error):
            continue  # an import descriptor, an LTCG object
        objects[name] = (secs, syms)
        fns.extend(got)

    cands = {}
    for f in fns:
        if f.fixed < min_fixed or f.anchor_len < 4:
            cands[f] = None  # found only where a reference puts it
            continue
        occ = prog.occurrences(f.anchor)
        if occ is None:
            cands[f] = None
            continue
        places = []
        for va in occ:
            start = va - f.anchor_at
            buf, off = prog.at(start)
            if buf is not None and f.same_at(buf, off):
                places.append(start)
        cands[f] = places

    bound, placed, status = {}, {}, {}

    def agree(b):
        return b is not None and all(bound.get(k, v) == v for k, v in b.items())

    def take(f, addr, how, b):
        placed[f], status[f] = addr, how
        bound.update(b)
        if f.extern:
            bound.setdefault(("ext", f.name), addr)

    # unique places first, the longest functions first: their relocations bind the symbols the rest are judged by
    for f in sorted((f for f, c in cands.items() if c and len(c) == 1), key=lambda f: -f.fixed):
        b = implied(f, *objects[f.member], prog, cands[f][0])
        if agree(b) and (not f.extern or bound.get(("ext", f.name), cands[f][0]) == cands[f][0]):
            take(f, cands[f][0], "matched", b)
        else:
            status[f] = "conflict"
    changed = True
    while changed:
        changed = False
        for f, c in cands.items():
            if f in placed or status.get(f) == "conflict":
                continue
            want = bound.get(("sec", f.member, f.section))
            want = want + f.offset if want is not None else None
            if want is None and f.extern:
                want = bound.get(("ext", f.name))
            if want is not None:  # a reference or a sibling places it: its bytes must agree there
                buf, off = prog.at(want)
                b = implied(f, *objects[f.member], prog, want) if buf is not None and f.same_at(buf, off) else None
                if agree(b):
                    take(f, want, "matched" if c and want in c else "by_reference", b)
                    changed = True
                elif c is None or want in (c or []):
                    status[f] = "differs_at_reference"
                continue
            if c and len(c) > 1:
                ok = [(a, b) for a in c for b in [implied(f, *objects[f.member], prog, a)] if agree(b)]
                if len(ok) == 1:
                    take(f, ok[0][0], "matched", ok[0][1])
                    changed = True

    records = []
    for f in fns:
        c = cands[f]
        st = status.get(f) or ("ambiguous" if c and len(c) > 1 else "not_found" if c == [] else "too_short"
                               if c is None else "not_found")
        records.append({"member": f.member, "symbol": f.name, "name": display_name(f.name), "section": f.section,
                        "offset": f.offset, "size": len(f.data), "fixed_bytes": f.fixed, "relocations": len(f.relocs),
                        "status": st, "address": f"0x{placed[f]:08x}" if f in placed else None,
                        "candidates": len(c) if c is not None else None})
    return {"functions": records, "bindings": len(bound)}


def summary(result):
    counts = {}
    for r in result["functions"]:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    return counts


def libmatch_cli(cfg, b, a, rt):
    """rt libmatch <lib|obj> [--exe PATH] [--member REGEX] [--min-bytes N] [--json FILE] [--apply]"""
    lib = Path(a.lib)
    exe = Path(a.exe) if a.exe else Path(cfg["binary"])
    lib_bytes, exe_bytes = lib.read_bytes(), exe.read_bytes()
    res = match(lib_bytes, exe_bytes, a.min_bytes, a.member)
    res |= {"library": str(lib), "library_sha256": hashlib.sha256(lib_bytes).hexdigest(), "program": str(exe),
            "program_sha256": hashlib.sha256(exe_bytes).hexdigest()}
    found = [r for r in res["functions"] if r["address"]]
    for r in sorted(found, key=lambda r: r["address"]):
        print(f"{r['address']}  {r['status']:12} {r['name']:40} {r['member']}")
    print(f"{lib.name}: {len(res['functions'])} functions; " +
          ", ".join(f"{k} {v}" for k, v in sorted(summary(res).items())), flush=True)
    if a.json:
        Path(a.json).write_text(json.dumps(res, indent=1), encoding="utf-8")
    if a.apply:
        print(apply_names(b, lib.name, found, create=a.create))
    return 0


def apply_names(b, lib_name, found, create=False):
    """name the database's functions at the matched addresses (journaled renames). One name per address: identical
    functions the linker folded into one body (/OPT:ICF) share it, the others are listed in its comment. A function
    the database already names otherwise keeps its name; an address inside another function is left alone; an address
    with no function gets one only with create"""
    by_addr = {}
    for r in found:
        by_addr.setdefault(r["address"], []).append(r)
    named, kept, inside, created = 0, 0, [], 0
    for at, rs in sorted(by_addr.items()):
        rs = sorted(rs, key=lambda r: ("?" in r["name"], len(r["name"]), r["name"]))
        f = b.call("resolve", at=at).get("function") or {}
        if f and int(f["entry"], 16) != int(at, 16):
            inside.append(f"{at} {rs[0]['name']} (inside {f['entry']} {f.get('name')})")
            continue
        if not f and not create:
            continue
        if f and not re.fullmatch(r"(FUN|thunk_FUN)_[0-9a-fA-F]{8}", f.get("name") or ""):
            kept += 1
            continue  # a person's or an earlier match's name stays
        folded = sorted({r["symbol"] for r in rs[1:]} - {rs[0]["symbol"]})
        comment = f"{lib_name} {rs[0]['member']} ({rs[0]['symbol']}): rt libmatch {rs[0]['status']}" + \
            (f"; folded with {', '.join(folded[:6])}" + (" ..." if len(folded) > 6 else "") if folded else "")
        b.call("rename", at=at, name=rs[0]["name"], kind="func", comment=comment)
        named += 1
        created += not f
    lines = [f"{named} function(s) named ({created} created), {kept} kept their names"]
    lines += [f"left (inside another function): {x}" for x in inside]
    return "\n".join(lines)
