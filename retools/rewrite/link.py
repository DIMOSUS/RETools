"""An x86 object linked by hand in place of a program's function: its sections placed from an address of their own,
relocations applied (a symbol's address by the tag its name carries: _<8 hex digits>; the CRT's by the program's
labels - aliases), the entry made a jump there. What a check runs as B (rt equiv, equiv_static, equiv_symex,
mutation tests) - the same bytes whichever checker takes them.

Standard library only; nothing here knows of the emulator, the mutation engine or the solution's renderer."""
import hashlib
import json
import re

from retools.formats import coff

PLACE = 0xEE000000  # the linked code and data: no page of a snapshot, below the emulator's own heap
REL_DIR32, REL_DIR32NB, REL_REL32 = 0x06, 0x07, 0x14
SKIP_SECTION = 0x00000800 | 0x00000200  # LNK_REMOVE, LNK_INFO (.drectve, .debug$S)
ADDR = re.compile(r"_([0-9A-Fa-f]{8})(?![0-9A-Fa-f])")  # the program's address a name carries
# what the compiler adds around a function with a C++ EH frame: they carry the parent's decorated name (its address
# tag too) - the handler stub, its FuncInfo, unwind map and funclets are compared through the relocations instead
EH_PREFIXES = ("__ehhandler$", "__unwindfunclet$", "__catch$", "__ehfuncinfo$", "__unwindtable$", "__tryblocktable$",
               "__catchsym$", "__catchtable$")
# the REPLACE header's MEMBER thunk (rt_member_thunk<..., &Class::Name_<addr>, ...>::call) carries the member's name and
# tag: glue its signature fixes, the member is the function
THUNK_PREFIXES = ("?call@?$rt_member_thunk@",)


class LinkError(ValueError):
    pass


LITERAL = "??_C@"  # MSVC's name of a string literal: a COMDAT section of its own, the literal's bytes and no more


class Placed(dict):
    """link()'s {address: bytes}; literals {address: bytes}: the string literals it placed (a ??_C@ symbol at the
    start of a section that is no code), each its section whole - what a pointer of B's is known to be a string by"""
    literals = {}


def find_function(secs, syms, addr):
    """(section index, start, end, symbol name) of the object's function whose name carries addr (EH helpers and the
    MEMBER thunk aside) - with none, the one the REPLACE macro's pointer rt_r_0x<addr> is relocated to (a source of an
    equivalence wave names its function freely; behind a register hook that is the hook)"""
    tag = f"{addr:08x}"
    hits = []
    for k, s in enumerate(syms):
        if not s or s["section"] <= 0 or not (s["type"] & 0x20) or s["name"].startswith(EH_PREFIXES + THUNK_PREFIXES):
            continue
        if any(m.lower() == tag for m in ADDR.findall(s["name"])):
            hits.append((k, s))
    if not hits:  # a source written for the solution names its function freely: the one its REPLACE line points to
        ptr = next((s for s in syms if s and s["name"] == f"_rt_r_0x{tag}" and s["section"] > 0), None)
        if ptr is not None:
            for off, idx, _ in secs[ptr["section"] - 1]["relocs"]:
                t = syms[idx] if 0 <= idx < len(syms) else None
                if off == ptr["value"] and t and t["section"] > 0 and t["type"] & 0x20:
                    hits.append((idx, t))
    if len(hits) != 1:
        return None, f"{len(hits)} functions named with _{tag} in the object (exactly one needed)"
    k, s = hits[0]
    si = s["section"] - 1
    ends = sorted(x["value"] for x in syms if x and x["section"] == s["section"] and (x["type"] & 0x20)
                  and x["value"] > s["value"])
    end = ends[0] if ends else len(secs[si]["data"])
    return (si, s["value"], end, s["name"]), None


def link(obj, entry, aliases, place=PLACE, image_base=0x400000, pointer=None):
    """({address: bytes}, (start, end) of the placed sections) that put the object's code in place of the original:
    its sections from `place` on, relocations applied, and the entry a jump - JMP to the function whose name carries
    the address, or with `pointer` (a symbol's name: the REPLACE macro's rt_r_0x<addr>) JMP dword ptr [that pointer], as
    the solution's build makes it. Raises LinkError on a symbol nothing gives an address"""
    secs, syms = coff.read_object(obj)
    if pointer:
        ptr = next((s for s in syms if s and s["name"] == pointer and s["section"] > 0), None)
        if ptr is None:
            raise LinkError(f"no {pointer} in the object (no REPLACE(0x{entry:08x}, impl); line)")
    else:
        fn, err = find_function(secs, syms, entry)
        if err:
            raise LinkError(err)
        si, start, _, _ = fn
    at, where = place, {}
    for k, s in enumerate(secs):
        if s["chars"] & SKIP_SECTION or s["name"].startswith(".debug") or not s["data"]:
            continue
        where[k] = at
        at = (at + len(s["data"]) + 15) // 16 * 16
    out = Placed()
    out.literals = {where[s["section"] - 1]: secs[s["section"] - 1]["data"] for s in syms
                    if s and s["name"].startswith(LITERAL) and s["section"] - 1 in where and s["value"] == 0
                    and secs[s["section"] - 1]["chars"] & COMDAT and not secs[s["section"] - 1]["chars"] & CODE
                    and not secs[s["section"] - 1]["relocs"]}
    for k, base in where.items():
        data = bytearray(secs[k]["data"])
        for off, idx, typ in secs[k]["relocs"]:
            sym = syms[idx]
            if sym["section"] < 0:  # an absolute symbol
                target = sym["value"]
            elif sym["section"] > 0:
                if sym["section"] - 1 not in where:
                    raise LinkError(f"a reference to section {secs[sym['section'] - 1]['name']}, not placed")
                target = where[sym["section"] - 1] + sym["value"]
            else:
                tags = ADDR.findall(sym["name"])
                target = int(tags[-1], 16) if tags else aliases.get(sym["name"])
                if target is None:
                    raise LinkError(f"no address for {sym['name']}")
            addend = int.from_bytes(data[off:off + 4], "little")
            if typ == REL_DIR32:
                v = target + addend
            elif typ == REL_REL32:
                v = target + addend - (base + off + 4)
            elif typ == REL_DIR32NB:
                v = target - image_base + addend
            else:
                raise LinkError(f"relocation type {typ:#x} at {secs[k]['name']}+{off:#x}")
            data[off:off + 4] = (v & 0xFFFFFFFF).to_bytes(4, "little")
        out[base] = bytes(data)
    if pointer:
        if ptr["section"] - 1 not in where:
            raise LinkError(f"{pointer} is in a section not placed")
        out[entry] = b"\xFF\x25" + (where[ptr["section"] - 1] + ptr["value"]).to_bytes(4, "little")
        return out, (place, at)
    jump_to = where[si] + start
    out[entry] = b"\xE9" + ((jump_to - (entry + 5)) & 0xFFFFFFFF).to_bytes(4, "little")
    return out, (place, at)


CODE = 0x00000020  # IMAGE_SCN_CNT_CODE
COMDAT = 0x00001000  # IMAGE_SCN_LNK_COMDAT: a section of one symbol (a string literal with /GF)
# what object_code walks: any change to it is another hash of the same object (a cache's key). 2: a data section
# reached, whole; 3: the slot a generated adapter calls through (slot_extent: the program header's Name_target - a section of
# ~1.2k pointer constants - by the one its adapter calls through, not the table: a header adding an adapter changed the
# object of every function calling one), any other data reached its section whole - a function may compute the
# address of the next object from a symbol (&g_a + 4*i). A record holds by the version it was made with
# (object_code_version)
OBJECT_CODE_VERSION = 3
OBJECT_CODE_VERSIONS = (2, 3)


def adapter_call_at(code, field):
    """True when code (a function's bytes from its entry) is, up to field, a run of the instructions RtBridge's
    adapter generator writes (Name_call: push/mov/lea of [ebp+d], the variadic copy, register moves) ending in
    CALL dword ptr [disp32] whose disp32 is at field - decoded from the entry, each instruction's length known, so
    the field is that CALL's operand and nothing else. Any other byte on the way: False"""
    i = 0
    while i < field:
        b = code[i]
        if b in (0x50, 0x51, 0x52, 0x53, 0x55, 0x56, 0x57, 0xFC):  # push r32, cld
            i += 1
            continue
        if b == 0xFF and code[i + 1] == 0x15:  # CALL dword ptr [disp32]
            return i + 2 == field
        if b in (0x8B, 0x89, 0x8A, 0x8D, 0x2B, 0x29, 0x3B, 0x39, 0xFF):  # mov, lea, sub, cmp, push dword ptr
            m = code[i + 1]
            mod, reg, rm = m >> 6, (m >> 3) & 7, m & 7
            if b == 0xFF and reg != 6 or b == 0x8D and mod == 3:
                return False
            if mod == 3 and b != 0xFF:
                i += 2
            elif mod == 1 and rm == 5:  # [ebp + d8]
                i += 3
            elif mod == 2 and rm == 5:  # [ebp + d32]
                i += 6
            else:
                return False
            continue
        if b == 0x81 and code[i + 1] == 0xEC:  # sub esp, imm32
            i += 6
        elif b == 0x83 and code[i + 1] == 0xEC:  # sub esp, imm8
            i += 3
        elif b == 0x64 and bytes(code[i:i + 7]) == b"\x64\x8b\x0d\x04\x00\x00\x00":  # mov ecx, fs:[4]
            i += 7
        elif b == 0xC1 and code[i + 1] == 0xE9:  # shr ecx, imm8
            i += 3
        elif 0xB8 <= b <= 0xBF:  # mov r32, imm32
            i += 5
        elif b == 0x0F and code[i + 1] == 0x47 and code[i + 2] >> 6 == 3:  # cmova r32, r32
            i += 3
        elif b == 0xF3 and code[i + 1] == 0xA5:  # rep movsd
            i += 2
        else:
            return False
    return False


def slot_extent(secs, syms, idx, addend, typ, code, off):
    """(lo, hi) of the one word a generated adapter's CALL dword ptr [sym] reads (adapter_call_at: code the bytes of
    the function the relocation field at off is in, from its entry), sym a named symbol of 4 bytes to the next symbol
    of its section with no relocation in it - else None (the section whole). That instruction reads those 4 bytes
    and leaves the code no address to go on from"""
    sym = syms[idx]
    d = sym["section"] - 1
    if typ != REL_DIR32 or addend != 0 or sym["name"] == secs[d]["name"] or secs[d]["chars"] & CODE or \
            not adapter_call_at(code, off):
        return None
    lo = sym["value"]
    hi = min((s["value"] for s in syms if s and s["section"] == sym["section"] and s["value"] > lo),
             default=len(secs[d]["data"]))
    if hi - lo != 4 or any(lo - 3 <= o < hi for o, _, _ in secs[d]["relocs"]):
        return None
    return lo, hi


def object_code(obj, entry, version=OBJECT_CODE_VERSION):
    """the object code of the function whose name carries entry, as nothing but itself: its bytes (from its symbol to
    the next function's in its section) and the data of the object only it reaches - literals, jump tables, constants
    (each section a relocation of it or of such data leads to, whole - but the slot a generated adapter calls
    through, its 4 bytes: slot_extent, not in version 2) - each relocation field zeroed and kept as (offset, type,
    addend, target): an external or another function by its symbol's name, the object's own data by its order in
    this walk, an absolute value as itself. A function of the object it reaches (an inline helper or an adapter of a
    header, directly or through data) is walked too, once each: a change in it changes the behaviour with this
    function's own bytes the same. Left out: the object's time stamp, its symbol order, debug sections, directives,
    the functions and data it does not reach. [(kind, bytes hex, relocations)], the function first. A data section
    of one symbol gives what version 2 gave"""
    if version not in OBJECT_CODE_VERSIONS:
        raise ValueError(f"object code version {version}: not one of {OBJECT_CODE_VERSIONS}")
    secs, syms = coff.read_object(obj)
    fn, err = find_function(secs, syms, entry)
    if err:
        raise LinkError(err)
    si, start, end, _ = fn
    order, todo, parts = {}, [(si, start, end)], []
    walked = {(si, start)}
    while todo:
        k, lo, hi = todo.pop(0)
        data = bytearray(secs[k]["data"][lo:hi])
        relocs = []
        for off, idx, typ in secs[k]["relocs"]:
            if not lo <= off < hi:
                continue
            sym = syms[idx]
            addend = int.from_bytes(data[off - lo:off - lo + 4], "little")
            data[off - lo:off - lo + 4] = bytes(4)
            if sym["section"] < 0:
                target = ["abs", sym["value"]]
            elif sym["section"] == 0 or (secs[sym["section"] - 1]["chars"] & CODE and sym["type"] & 0x20):
                target = ["name", sym["name"]]  # an external, or another function of the object: its code walked too
                if sym["section"] > 0 and (sym["section"] - 1, sym["value"]) not in walked:
                    d = sym["section"] - 1
                    walked.add((d, sym["value"]))
                    ends = sorted(x["value"] for x in syms if x and x["section"] == sym["section"] and (x["type"] & 0x20)
                                  and x["value"] > sym["value"])
                    todo.append((d, sym["value"], ends[0] if ends else len(secs[d]["data"])))
            else:
                d = sym["section"] - 1
                if d == si and secs[d]["chars"] & CODE:  # its own section: a jump table or a label in it
                    target = ["self", sym["value"] - start]
                else:
                    span = (slot_extent(secs, syms, idx, addend, typ, secs[k]["data"][lo:hi], off - lo)
                            if version >= 3 and secs[k]["chars"] & CODE else None) or (0, len(secs[d]["data"]))
                    if (d, span) not in order:
                        order[d, span] = len(order) + 1
                        todo.append((d, *span))
                    target = ["data", order[d, span], sym["value"] - span[0]]
            relocs.append([off - lo, typ, addend, target])
        parts.append(["code" if secs[k]["chars"] & CODE else "data", bytes(data).hex(), sorted(relocs)])
    return parts


def object_sha256(obj, entry, version=OBJECT_CODE_VERSION):
    """sha256 of object_code: the same for two compiles of one text and headers that give the function the same
    code, whatever else the object holds"""
    return hashlib.sha256(json.dumps(object_code(obj, entry, version)).encode()).hexdigest()
