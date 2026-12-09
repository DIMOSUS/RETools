"""rt match <addr> <file.cpp>: does this C++ compile to the program's function byte for byte? (matching decompilation)

    rt -p <project> match <addr> <file.cpp> [--cl DIR] [--flags "..."] [--json] [--keep DIR]
                          [--ltcg [--link DIR] [--defs F.cpp]... [--stubs F.cpp]...]

The verdict is the tool's, never the author's: the source is linted, compiled in a fresh temporary folder, the
function taken from the object and compared with the program's own bytes (read from the binary, not from any cache):
- every byte outside a relocation field the same, and the same length;
- each relocation field must stand for what the original has there: an external symbol whose name carries the
  address (`Reader_ReadI32_00401560`, `g_Scale_00505670` - 8 hex digits after an underscore; the game's function or
  global at that address), the function itself (+ offset: jump tables), or a read-only object of the candidate whose
  bytes equal the original's at that address (string literals, float constants) - its own relocation fields judged
  the same way. A writable variable of the object never matches: the function must use the game's. The helpers the
  compiler calls on its own (RUNTIME: __CxxFrameHandler3, the EH vector iterators) are the database's functions of
  those names.
- a C++ EH frame (PUSH -1; PUSH handler; MOV EAX,FS:[0]): the handler stub, its FuncInfo (magic, maxState, the
  unwind map, try blocks, flags), the unwind map's states and funclets are such objects - each compared whole with the
  original's where the original's fields point (a handler the original shares between functions: by content). The
  compiler's __ehhandler$/__unwindfunclet$ symbols carry the parent's tag and are not taken for the function.
The lint refuses what could fake a match: inline assembly, __emit, naked functions, #pragma, #define, #include, byte
arrays executed as code (any cast of data to a function pointer is beyond it - the bytes would differ anyway). One
exception: `#include "<p>asm.h"`, the project's header of the inline-assembly helpers the program's own sources had
(fixed-point multiply/divide), when rt.json pins it (match_asm_header: its file and sha256) - its assembly reviewed
once, the source's own still refused; a header that is not the pinned bytes refuses the source.

--ltcg (an LTCG object of the program: cl /GL code, generated at link time): the source is compiled /GL, the --defs
sources /GL with it (callees' bodies, globals' definitions: what the code generator sees), the --stubs sources
without; linked /LTCG /DLL exporting the function, every symbol left unresolved given a stand-in (STUB_SPAN bytes of
.bss). A context that exports a function of its own (`__declspec(dllexport)`, a caller calling the function) makes the
link export only that: the function is then reached from its callers alone, and the code generator may give it a
convention of its own (arguments in registers - the program's __usercall functions); when nothing exported reaches it
(the linker drops it), the link is made again exporting it. The function and the objects it references taken from the DLL by the linker's map (linked_candidate) and
judged as above. A tagged symbol the context defines, and every stand-in, is the program's at its tag; what the
source itself defines is compared. The linker: --link, else rt.json "match_link" (link.exe loads c2.dll from its own
folder: it must be the program's compiler too).

Every run is appended to <project>/match/runs.jsonl with the source's sha256, the compiler, the flags, the mode and
context, and this file's own sha256; `--json` prints the whole verdict. Exit 0: a match, 3: no match, 2: refused /
does not compile.

The compiler: --cl, else rt.json "match_cl" - the folder of cl.exe (its DLLs next to it). Flags: --flags, else
rt.json "match_flags", else DEFAULT_FLAGS. "modern" uses the current Visual Studio's x86 cl (vcvars) - for testing
the tool; the program's compiler is what a match needs.
"""
import difflib
import hashlib
import json
import os
import re
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path

DEFAULT_FLAGS = "/nologo /c /O2 /Gy /GS- /GR- /EHs-c- /Zl"
BANNED = [
    (re.compile(r"\b_{0,2}asm\b"), "inline assembly"),
    (re.compile(r"\b__emit\b|\b_emit\b"), "__emit"),
    (re.compile(r"\bnaked\b"), "a naked function"),
    (re.compile(r"^\s*#\s*(pragma|define|include|import|using|line)\b", re.M), "a preprocessor directive"),
    (re.compile(r"\b_Pragma\b|\b__pragma\b"), "a pragma"),
    (re.compile(r"\b(code_seg|data_seg|const_seg|bss_seg|allocate)\b"), "a section directive"),
    (re.compile(r"\b__declspec\s*\(\s*(naked|allocate|selectany)"), "__declspec(naked/allocate/selectany)"),
]
from retools.rewrite.link import ADDR, EH_PREFIXES, find_function  # noqa: E402 (the address a name carries)


# the one include allowed: the database's types and the program's declarations (rt header --cxx03), and the
# project's pinned inline-asm helpers (rt.json match_asm_header: {"file", "sha256"}) - named by the project's
# solution naming (retools/core/naming.py: types_header, asm_header)
from retools.core.naming import Naming  # noqa: E402


def include_re(name):
    """`#include "name"` on a line of its own"""
    return re.compile(r'^\s*#\s*include\s+"' + re.escape(name) + r'"\s*$', re.M)





def asm_header(cfg, rt):
    """(path, data) of the project's pinned asm-helper header - the inline assembly the program's own sources had
    (rt.json "match_asm_header": {"file": relative to the project, "sha256": its content's}), or (None, why): a
    header whose bytes are not the pinned ones is no header at all"""
    pin = cfg.get("match_asm_header")
    if not pin:
        return None, f'{cfg["name"]}\'s rt.json pins no {Naming.of_config(cfg).asm_header} (match_asm_header)'
    p = rt.project_dir(cfg["name"]) / pin["file"]
    if not p.exists():
        return None, f"no {p}"
    data = p.read_bytes()
    if hashlib.sha256(data).hexdigest() != pin["sha256"]:
        return None, f"{p} is not the pinned one (rt.json match_asm_header sha256)"
    return p, data


def lint(src, asm_ok=False, naming=None):
    """the reasons this source is refused (empty: accepted). `#include "<types header>"` is the one directive allowed -
    and `#include "<asm header>"` when asm_ok (the project pins that header: its inline assembly is reviewed, the
    source's own stays refused). naming: the project's (default: RT's)"""
    nm = naming or Naming()
    text = include_re(nm.types_header).sub("", src)
    if asm_ok:
        text = include_re(nm.asm_header).sub("", text)
    text = re.sub(r"//[^\n]*", "", text)
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    text = re.sub(r'"(\\.|[^"\\])*"', '""', text)  # what string literals hold is no code
    return sorted({why for rx, why in BANNED if rx.search(text)})


# ---- COFF objects ----
def coff(data):
    """sections [{name, data, chars, relocs:[(offset, symindex, type)]}], symbols [{name, value, section, type,
    storage}] (index -> symbol, aux records as None) of an x86 object (plain or /bigobj): retools.formats.coff"""
    from retools.formats import coff as coff_format
    return coff_format.read_object(data)


def tiny_obj(code, name="F"):
    """an x86 object holding these bytes as one code section with one function symbol: dumpbin disassembles it like the
    compiled one"""
    nm = name.encode()[:8].ljust(8, b"\0")
    hdr = struct.pack("<HHIIIHH", 0x14C, 1, 0, 20 + 40 + len(code), 1, 0, 0)
    sec = b".text\0\0\0" + struct.pack("<IIIIIIHHI", 0, 0, len(code), 60, 0, 0, 0, 0, 0x60500020)
    sym = nm + struct.pack("<IhHBB", 0, 1, 0x20, 2, 0)
    return hdr + sec + code + sym + struct.pack("<I", 4)


# ---- the program's side ----
def image(binary):
    """(base, [(va, vsize, file offset, raw size)]) of a PE file, read(va, n) through it - a section read up to the
    larger of its virtual and raw size: the file's padding past the virtual size is read as it is"""
    from retools.formats import pe
    d = Path(binary).read_bytes()
    lay = pe.parse(d)
    base = lay.image_base
    secs = [(base + s.rva, s.vsize, s.raw_offset, s.raw_size) for s in lay.sections]

    def read(va, k):
        for s, vs, ro, rs in secs:
            if s <= va and va + k <= s + max(vs, rs):
                off = va - s
                chunk = d[ro + off:ro + min(off + k, rs)] if off < rs else b""
                return chunk + bytes(k - len(chunk))
        return None
    return base, read


def compile_src(src_path, work, cl, flags, rt, out="cand.obj"):
    """the object of the source (compiled in work), or (None, compiler output) - retools.platform.msvc"""
    from retools.platform import msvc
    r = msvc.compile_file(src_path, work, cl, flags, rt.vcvars_bat() if cl == msvc.MODERN else None, out)
    return r.obj, r.output


def cl_version(cl):
    from retools.platform import msvc
    return "modern (vcvars)" if cl == msvc.MODERN else msvc.legacy_version(cl)


# symbols the compiler references on its own, which no source can name with an address -> the program's function, by
# the database's names (exactly one function with one of them, else none)
RUNTIME = {"___CxxFrameHandler3": ("___CxxFrameHandler3", "FID_conflict:___CxxFrameHandler3"),
           "??_M@YGXPAXIHP6EX0@Z@Z": ("`eh_vector_destructor_iterator'",),
           "??_L@YGXPAXIHP6EX0@Z1@Z": ("`eh_vector_constructor_iterator'",)}


def runtime_addrs(funclist):
    """{runtime symbol: address} of RUNTIME by the database's function list (funclist rows)"""
    out = {}
    for sym, names in RUNTIME.items():
        hits = {int(e[0], 16) for e in funclist if e[3] in names}
        if len(hits) == 1:
            out[sym] = hits.pop()
    return out


def _section_sym(secs, s):
    return s.get("storage") == 3 and s["value"] == 0 and s["name"] == secs[s["section"] - 1]["name"]


def _extent(secs, syms, ti, sym, addend):
    """(lo, hi) of the candidate's object a reference to sym + addend points into, or None: from the symbol to the
    next one of its section (for a section symbol: the object that holds the offset)"""
    vals = sorted({x["value"] for x in syms if x and x["section"] == ti + 1 and not _section_sym(secs, x)})
    size = len(secs[ti]["data"])
    lo = max([v for v in vals if v <= addend], default=0) if _section_sym(secs, sym) else sym["value"]
    hi = min(min([v for v in vals if v > lo], default=size), size)
    if hi <= lo or not 0 <= sym["value"] + addend - lo <= hi - lo:
        return None
    return lo, hi


def check_relocs(secs, syms, fn, ref, entry, read, runtime=None, code_fields=None):
    """problems of the relocation fields of the candidate against the original's bytes; and the offsets of the function
    they cover. A field must stand for what the original's field stands for:
    - an external symbol: the address its name carries (runtime: {symbol: address} for the compiler's own helpers);
    - the function's own section: the same offset from the entry (jump tables, labels);
    - another object of the candidate - a read-only constant, the EH handler stub, its FuncInfo, unwind map, funclets:
      that object whole at the address the original's field gives (less the addend) - its bytes and, the same way, its
      own relocations (a handler several functions share in the original is compared by content, not by address);
    - a writable variable of the candidate: never (the function must use the game's).
    code_fields(section, lo, hi, orig, original's bytes): more relocations of an object, [(offset, symbol index, type,
    addend)] - the rel32 fields of linked code, which keeps no relocations (--ltcg)"""
    si, start, end, _ = fn
    runtime = runtime or {}
    problems, seen = [], set()

    def fields(ti, lo, hi, orig, have, where):
        cov = set()
        data = secs[ti]["data"]
        rel = [r for r in secs[ti]["relocs"] if lo <= r[0] < hi]
        if code_fields:
            taken = {r[0] for r in rel}
            rel += [r for r in code_fields(ti, lo, hi, orig, have) if r[0] not in taken]
        for r in sorted(rel):
            off, idx, typ = r[:3]
            o = off - lo
            cov.update(range(o, o + 4))
            sym = syms[idx]
            at = f"{where}+{o:#x}"
            if o + 4 > len(have):
                problems.append(f"{at}: relocation past the original's end")
                continue
            addend = r[3] if len(r) > 3 else struct.unpack_from("<i", data, off)[0]
            field_r = struct.unpack_from("<i", have, o)[0]
            if typ == 0x14:    # REL32: S + A - (P + 4)
                orig_target = (orig + o + 4 + field_r) & 0xFFFFFFFF
            elif typ == 0x06:  # DIR32: S + A
                orig_target = field_r & 0xFFFFFFFF
            else:
                problems.append(f"{at}: relocation type {typ:#x} ({sym['name']}) not supported")
                continue
            if sym["section"] <= 0:  # external (undefined) or absolute
                tags = ADDR.findall(sym["name"])
                if tags:
                    base = int(tags[-1], 16)
                elif sym["name"] in runtime:
                    base = runtime[sym["name"]]
                else:
                    problems.append(f"{at}: {sym['name']} carries no address (name the game's symbol ..._XXXXXXXX)")
                    continue
                want = (base + addend) & 0xFFFFFFFF
                if want != orig_target:
                    problems.append(f"{at}: {sym['name']}{addend:+#x} = {want:#010x}, the original has "
                                    f"{orig_target:#010x}")
                continue
            ti2 = sym["section"] - 1
            if ti2 == si:  # the function's own section: a jump table, a label
                want = (entry + sym["value"] - start + addend) & 0xFFFFFFFF
                if want != orig_target:
                    problems.append(f"{at}: own +{sym['value'] - start + addend:#x} = {want:#010x}, the original "
                                    f"has {orig_target:#010x}")
                continue
            if secs[ti2]["chars"] & 0x80000000:  # writable data of the object: not the game's variable
                problems.append(f"{at}: {sym['name']} is a variable of the source - use the game's (name_XXXXXXXX)")
                continue
            # an object of its own: all of it (from its symbol to the next) the original's where the original's
            # reference, less the addend, puts its start ("x" + 2 points 2 past a 2-byte constant: the whole "x\0" is
            # compared at the target - 2); nothing to compare proves nothing
            ext = _extent(secs, syms, ti2, sym, addend)
            name = f"{sym['name']}{addend:+#x}" if addend else sym["name"]
            if ext is None:
                problems.append(f"{at}: {name}: no bytes to compare (the reference points outside its object) - "
                                f"not proved")
                continue
            lo2, hi2 = ext
            obj(ti2, lo2, hi2, (orig_target - (sym["value"] + addend - lo2)) & 0xFFFFFFFF, f"{at} -> {name}")
        return cov

    def obj(ti, lo, hi, orig, where):
        if (ti, lo, orig) in seen:
            return
        seen.add((ti, lo, orig))
        want = secs[ti]["data"][lo:hi]
        have = read(orig, len(want))
        if have is None:
            problems.append(f"{where}: {orig:#010x} is not in the original's image")
            return
        n = len(problems)
        cov = fields(ti, lo, hi, orig, have, where + " ")
        bad = [o for o in range(len(want)) if o not in cov and want[o] != have[o]]
        if bad:
            problems.insert(n, f"{where} ({want[:16].hex()}) is not what the original has at {orig:#010x} "
                               f"({have[:16].hex()}): {len(bad)} of {len(want)} bytes differ, the first at "
                               f"+{bad[0]:#x}")

    covered = fields(si, start, end, entry, ref, "")
    return problems, covered


# ---- --ltcg: link-time code generation ----
# A function of an LTCG object (the program's Rich header lists them) comes out byte for byte only from cl /GL + link
# /LTCG: the code generator sees the callees' bodies (registers they keep, custom conventions, stack alignment) and
# keeps globals in registers across calls. So the source is compiled with /GL, linked /LTCG into a DLL that exports
# the function, and the function taken from the DLL by the linker's map. A DLL keeps no relocations of its own code,
# so the candidate is turned into one pseudo-section per object of the image (a function, a constant, a handler, a
# FuncInfo...) with relocations rebuilt: DIR32 fields from the base relocations, REL32 fields where the original has
# them (the database's instructions at the address being compared: the candidate has the same opcode byte there, or
# it differs anyway). check_relocs then judges them as in an object.
STUB_SPAN = 0x10000  # the room of each generated stand-in: an array the function indexes stays inside its own
# empty sections at the edges of the groups the compiler's EH tables and funclets go to: the objects in them are
# told apart by the references to them, the markers keep the last one from running on into what follows
MARKERS = ((".text$w", 0x60100020), (".text$y", 0x60100020), (".xdata$w", 0x40100040), (".xdata$y", 0x40100040),
           (".rdata$z", 0x40100040))
MARK = "__rt_mark"
LTCG_LINK = ["/NOLOGO", "/LTCG", "/DLL", "/NOENTRY", "/NODEFAULTLIB", "/OPT:REF", "/OPT:NOICF", "/MAP:cand.map"]
DLLEXPORT = re.compile(r"__declspec\s*\(\s*dllexport\s*\)")
UNRESOLVED = re.compile(r"unresolved external symbol (?:\"[^\"]*\" \((\S+)\)|(\S+))")


def stub_obj(names):
    """an x86 object defining each name as STUB_SPAN bytes of .bss of its own (stand-ins: what the program has, at the
    address the name carries) and a one-byte marker at the start of each MARKERS section"""
    secs = [(".bss", 0xC0300080, len(names) * STUB_SPAN, None)]
    secs += [(nm, ch, 1, b"\xcc" if ch & 0x20 else b"\0") for nm, ch in MARKERS]
    syms = [(n, k * STUB_SPAN, 1) for k, n in enumerate(names)]
    syms += [(f"{MARK}{nm}", 0, 2 + k) for k, (nm, _) in enumerate(MARKERS)]
    raw_at = 20 + 40 * len(secs)
    body, heads = b"", b""
    for nm, ch, size, data in secs:
        ptr = raw_at + len(body) if data else 0
        heads += nm.encode().ljust(8, b"\0") + struct.pack("<IIIIIIHHI", 0, 0, size, ptr, 0, 0, 0, 0, ch)
        body += data or b""
    strtab, symtab = b"", b""
    for name, value, sec in syms:
        raw = name.encode("latin-1")
        if len(raw) <= 8:
            nm = raw.ljust(8, b"\0")
        else:
            nm = struct.pack("<II", 0, 4 + len(strtab))
            strtab += raw + b"\0"
        symtab += nm + struct.pack("<IhHBB", value, sec, 0, 2, 0)
    hdr = struct.pack("<HHIIIHH", 0x14C, len(secs), 0, raw_at + len(body), len(syms), 0, 0)
    return hdr + heads + body + symtab + struct.pack("<I", 4 + len(strtab)) + strtab


def pe_image(data):
    """(image base, [(name, va, vsize, bytes, characteristics)], VAs of the DIR32 fields - the base relocations);
    the bytes as the loader maps them (cut at the virtual size, zero-filled past the raw data)"""
    from retools.formats import pe
    lay = pe.parse(data)
    base = lay.image_base
    secs = [(s.name(), base + s.rva, s.vsize, s.loaded(data), s.chars) for s in lay.sections]
    return base, secs, pe.base_relocation_fields(lay, data)


MAPLINE = re.compile(r"^\s*([0-9a-fA-F]{4}):([0-9a-fA-F]{8})\s+(\S+)\s+([0-9a-fA-F]{8})\s+(?:f\s+)?(?:i\s+)?(.*?)\s*$")


def read_map(text):
    """[(va, name, object)] of a linker map's public and static symbols (absolute ones aside)"""
    out = []
    for ln in text.splitlines():
        m = MAPLINE.match(ln)
        if m and int(m.group(1), 16):
            out.append((int(m.group(4), 16), m.group(3), m.group(5)))
    return out


def linked_candidate(dll, mapfile, fsym, context_objs, ref_len):
    """the function fsym of a linked DLL as a candidate for check_relocs: (secs, syms, fn, [(start, end) of each
    section]) or None - one pseudo-section per object of the image, from a map symbol (in a marker's group also from a
    reference) to the next, relocations from the base relocations. The program's (an undefined symbol): every generated
    stand-in, and the tagged symbols the context objects define; the source's own objects are compared"""
    base, psecs, fields = pe_image(dll)
    names = {}
    for va, nm, ob in read_map(mapfile):
        names.setdefault(va, []).append((nm, ob))
    # an object in a marker's group is known by the references to it: FuncInfo and unwind maps of .xdata$x have no
    # map symbol
    marked = {va for va, lst in names.items() if any(nm.startswith(MARK) for nm, _ in lst)}
    mapped = sorted(names)

    def value_at(va):
        for nm, sva, vs, raw, ch in psecs:
            if sva <= va and va + 4 <= sva + vs:
                return struct.unpack_from("<I", raw, va - sva)[0]
        return None
    targets = {f: value_at(f) for f in fields}
    starts = set(mapped)
    for t in targets.values():
        prev = max((s for s in mapped if s <= t), default=None) if t is not None else None
        if prev in marked:
            starts.add(t)
    # the function's own data after its code (a switch's jump and index tables): an object of its own, as the
    # original's extent ends with the code - what the code's fields point to past ref_len starts one
    fva = next((va for va, lst in names.items() if any(nm == fsym for nm, _ in lst)), None)
    if fva is not None and ref_len:
        nxt = min((s for s in mapped if s > fva), default=None)
        past = sorted(t for f, t in targets.items() if fva <= f < fva + ref_len and t is not None
                      and fva + ref_len <= t and (nxt is None or t < nxt))
        if past:
            starts.add(fva + ref_len)
            starts.update(past)
    regions = []
    for nm, sva, vs, raw, ch in psecs:
        if nm == ".reloc":
            continue
        inside = sorted(s for s in starts if sva <= s < sva + vs)
        if not inside or inside[0] != sva:
            inside = [sva] + inside
        for k, s in enumerate(inside):
            e = inside[k + 1] if k + 1 < len(inside) else sva + vs
            regions.append((s, e, ch, raw[s - sva:e - sva]))
    bounds = [(s, e) for s, e, _, _ in regions]

    def region(t):
        return next((j for j, (s, e) in enumerate(bounds) if s <= t < e), None)
    secs, syms, fi = [], [], None
    for k, (s, e, ch, data) in enumerate(regions):
        lst = names.get(s, [])
        nm = next((n for n, _ in lst if n == fsym), None) or (lst[0][0] if lst else f"$obj_{s:08x}")
        program = nm != fsym and any((ob == "rt_stubs.obj" or ob in context_objs and ADDR.search(n)) for n, ob in lst)
        if nm == fsym:
            fi = k
            while len(data) > ref_len and data.endswith(b"\xcc"):  # the alignment after it
                data = data[:-1]
        elif ch & 0x20:
            data = data.rstrip(b"\xcc") or data[:1]
        relocs = []
        for f in sorted(x for x in fields if s <= x < e):
            j = region(targets[f]) if targets[f] is not None else None
            if j is not None:
                relocs.append((f - s, j, 0x06, targets[f] - bounds[j][0]))
        secs.append({"name": nm, "data": data, "chars": ch, "relocs": relocs})
        syms.append({"name": nm, "value": 0, "section": 0 if program else k + 1, "type": 0x20 if ch & 0x20 else 0,
                     "storage": 2})
    if fi is None:
        return None
    return secs, syms, (fi, 0, len(secs[fi]["data"]), fsym), bounds


def is_rel32(code):
    """CALL/JMP rel32, Jcc rel32: the instruction's last 4 bytes are a rel32 field"""
    return (len(code) == 5 and code[0] in (0xE8, 0xE9)) or (len(code) == 6 and code[0] == 0x0F and
                                                             0x80 <= code[1] <= 0x8F)


DISLINE = re.compile(r"^\s+0x([0-9a-fA-F]{8})\s+([0-9a-fA-F]+)\s")


def db_listing(b, at, n):
    """[(address, bytes)] of the database's instructions from at, n bytes on"""
    text = b.call("dis", at=hex(at), count=n).get("text", "")
    out = []
    for ln in text.splitlines():
        m = DISLINE.match(ln)
        if m:
            ea = int(m.group(1), 16)
            if at <= ea < at + n:
                out.append((ea, bytes.fromhex(m.group(2))))
    return out


def code_fields_from(secs, bounds, listing):
    """check_relocs' code_fields for a linked candidate: a rel32 field wherever the original's instruction at the same
    offset has one (listing(orig, n): [(address, bytes)]), its target resolved to the section it falls in"""
    def fields(ti, lo, hi, orig, have):
        if not secs[ti]["chars"] & 0x20000000:
            return []
        out, data = [], secs[ti]["data"]
        for ea, code in listing(orig, hi - lo):
            o = ea - orig + len(code) - 4
            if not is_rel32(code) or o < 0 or lo + o + 4 > hi:
                continue
            t = (bounds[ti][0] + lo + o + 4 + struct.unpack_from("<i", data, lo + o)[0]) & 0xFFFFFFFF
            j = next((j for j, (s, e) in enumerate(bounds) if s <= t < e), None)
            if j is not None:
                out.append((lo + o, j, 0x14, t - bounds[j][0]))
        return out
    return fields


_LTCG = threading.local()  # ltcg_candidate's other answers, its thread's: rt vsproj matches LTCG sources on many threads


def tool_exe(folder, exe):
    p = Path(folder) / exe
    if not p.exists():
        raise FileNotFoundError(f"no {exe} in {folder}")
    return p


def ltcg_link(work, cl, link, objs, fsym, rounds=4, export_fn=True):
    """link the objects /LTCG into cand.dll exporting fsym (export_fn False: only what the objects export); the symbols left unresolved get stand-ins (rt_stubs.obj)
    and the link runs again. (dll bytes, map text, [stand-ins], linker output) or (None, None, [stand-ins], output)"""
    env = {**os.environ, "PATH": str(Path(cl)) + os.pathsep + str(Path(link)) + os.pathsep + os.environ.get("PATH", ""),
           "VSLANG": "1033"}
    exe = tool_exe(link, "link.exe")
    export = fsym if fsym.startswith("?") else fsym[1:] if fsym.startswith("_") else fsym
    if not fsym.startswith("?") and "@" in fsym:  # __stdcall _F@8 / __fastcall @F@8: exported by its symbol
        export = f"{fsym.lstrip('_@').split('@')[0]}={fsym}"
    stubs, out = [], ""
    for _ in range(rounds):
        (work / "rt_stubs.obj").write_bytes(stub_obj(stubs))
        for f in ("cand.dll", "cand.map"):
            (work / f).unlink(missing_ok=True)
        r = subprocess.run([str(exe)] + LTCG_LINK + [f"/EXPORT:{export}"] * export_fn + ["/OUT:cand.dll"] + objs + ["rt_stubs.obj"],
                           cwd=work, capture_output=True, text=True, errors="replace", env=env)
        out = (r.stdout + r.stderr).strip()
        # never a stand-in for the function itself (an export the linker did not find by that name)
        new = sorted({m.group(1) or m.group(2) for m in UNRESOLVED.finditer(out)} - set(stubs)
                     - {fsym, export, "_" + export})
        if r.returncode == 0 and (work / "cand.dll").exists():
            return (work / "cand.dll").read_bytes(), (work / "cand.map").read_text(errors="replace"), stubs, out
        if not new:
            break
        stubs += new
    return None, None, stubs, out


def disasm(code, work, tag, rt):
    """dumpbin's listing of these bytes, one instruction per line, offsets from 0 and bytes left out"""
    p = work / f"{tag}.obj"
    p.write_bytes(tiny_obj(code))
    cmd = f'call "{rt.vcvars_bat()}" x86 >nul && dumpbin /nologo /disasm "{p}"'
    r = subprocess.run(f'cmd /s /c "{cmd}"', capture_output=True, text=True, errors="replace",
                       env={**os.environ, "VSLANG": "1033"})
    lines = []
    for ln in r.stdout.splitlines():
        m = re.match(r"\s+([0-9A-F]{8}): ((?:[0-9A-F]{2} )+)\s*(.*)$", ln)
        if m:
            lines.append((int(m.group(1), 16), m.group(3).strip()))
        elif lines and re.match(r"\s+[0-9A-F]{2}( [0-9A-F]{2})*\s*$", ln):  # an instruction's bytes go on
            pass
    return lines


def header_path(cfg, rt):
    """the project's types header (rt header --cxx03), the one header a source may include"""
    return rt.project_dir(cfg["name"]) / "match" / Naming.of_config(cfg).types_header


def match(cfg, b, addr, src_path, cl, flags, rt, keep=None, header=None, ltcg=None):
    """header: the types header to compile with (default: the project's) - the verifier passes one it made itself.
    ltcg: {"link": folder of link.exe, "defs": [sources compiled /GL with it], "stubs": [sources compiled without]} -
    the source compiled /GL and linked /LTCG with them (the context: callees' bodies, globals); None: the object"""
    src = Path(src_path).read_text(encoding="utf-8", errors="replace")
    v = {"addr": f"{addr:#010x}", "source": str(Path(src_path).resolve()),
         "source_sha256": hashlib.sha256(src.encode("utf-8")).hexdigest(), "compiler": cl,
         "compiler_version": cl_version(cl), "flags": flags, "mode": "ltcg" if ltcg else "object",
         "tool_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), "time": time.strftime("%Y-%m-%d %H:%M:%S")}
    context = []
    if ltcg:
        for kind in ("defs", "stubs"):
            for p in ltcg.get(kind) or []:
                text = Path(p).read_text(encoding="utf-8", errors="replace")
                context.append((kind, Path(p), text))
        v["context"] = [{"kind": k, "file": str(p.resolve()), "sha256": hashlib.sha256(t.encode("utf-8")).hexdigest()}
                        for k, p, t in context]
        v["linker"] = ltcg.get("link")
    r = b.call("resolve", at=hex(addr))
    f = r.get("function") or {}
    if not f or int(f["entry"], 16) != addr:
        v.update(verdict="refused", why="not a function's entry")
        return v
    v["name"] = f["name"]
    nm = Naming.of_config(cfg)
    asm_include, include = include_re(nm.asm_header), include_re(nm.types_header)
    uses_asm = bool(asm_include.search(src)) or any(asm_include.search(t) for _, _, t in context)
    asm_path, asm_data = asm_header(cfg, rt) if uses_asm else (None, None)
    if uses_asm and asm_path is None:
        v.update(verdict="refused", why=f"the source includes {nm.asm_header}: {asm_data}")
        return v
    refused = lint(src, asm_ok=uses_asm, naming=nm)
    for k, p, t in context:
        refused += [f"{why} ({p.name})" for why in lint(t, asm_ok=uses_asm, naming=nm)]
    if refused:
        v.update(verdict="refused", why="the source has " + ", ".join(refused))
        return v
    if ltcg and (cl == "modern" or not ltcg.get("link")):
        v.update(verdict="error", why='--ltcg needs the program\'s compiler and a linker ("match_link" in rt.json, '
                                      'or --link) - not "modern"')
        return v
    # the extent from the entry to the body's last byte: Ghidra's size counts the body's addresses only, without the
    # padding MSVC puts before a loop head (JMP over LEA ESP,[ESP]) - the compiler emits that padding too
    funclist = b.call("funclist")
    size = next((e[1] for e in funclist if int(e[0], 16) == addr), f["size"])
    runtime = runtime_addrs(funclist)
    # the project's own runtime symbols at their addresses (rt.json "match_runtime": {"__ftol2_sse": "0x00402340"}):
    # CRT helpers the compiler calls by a name the database does not carry
    runtime.update({sym: int(at, 16) for sym, at in (cfg.get("match_runtime") or {}).items()})
    # the bytes compared with are the program's own: its file must be the one the database was made from (the
    # database's own sha256; a journal's identity line only where the database has none - a new project may have no
    # journal yet)
    if not cfg.get("binary") or not Path(cfg["binary"]).exists():
        v.update(verdict="error", why=f"the project's binary {cfg.get('binary')!r} is not there")
        return v
    want = (b.call("info").get("sha256") or "").lower() or None
    if not want and cfg.get("journal") and Path(cfg["journal"]).exists():
        ident = rt.journal_identity(Path(cfg["journal"]))
        want = ident[1] if ident and ident[1] != "?" else None
    have = hashlib.sha256(Path(cfg["binary"]).read_bytes()).hexdigest()
    if want and want != have:
        v.update(verdict="refused", why=f"{cfg['binary']} is not the program of the database (sha256 {have[:16]}.., "
                                        f"the database's {want[:16]}..)")
        return v
    v["binary_sha256"] = have
    base, read = image(cfg["binary"])
    ref = read(addr, size)
    with tempfile.TemporaryDirectory() as d:
        work = Path(keep) if keep else Path(d)
        work.mkdir(parents=True, exist_ok=True)
        cpp = work / "cand.cpp"
        cpp.write_text(src, encoding="utf-8")
        if include.search(src) or any(include.search(t) for _, _, t in context):
            h = Path(header) if header else header_path(cfg, rt)
            if not h.exists():
                v.update(verdict="error", why=f"no {h} (rt -p {cfg['name']} header {h} --cxx03)")
                return v
            data = h.read_bytes()
            v["header_sha256"] = hashlib.sha256(data).hexdigest()
            (work / nm.types_header).write_bytes(data)
        if uses_asm:
            v["asm_header_sha256"] = hashlib.sha256(asm_data).hexdigest()
            (work / nm.asm_header).write_bytes(asm_data)
        # the function the source defines: the types header leaves its declaration out (the source declares it itself)
        obj, out = compile_src(cpp, work, cl, f"{flags} /D{nm.self_define(addr)}", rt)
        if obj is None:
            v.update(verdict="error", why="does not compile", compiler_output=out[-3000:])
            return v
        try:
            secs, syms = coff(obj)
        except ValueError as e:
            v.update(verdict="error", why=str(e))
            return v
        fn, why = find_function(secs, syms, addr)
        if fn is None:
            v.update(verdict="error", why=why)
            return v
        code_fields = None
        if ltcg:
            # the same source /GL, the context, linked /LTCG; the function by the name the object gave it
            got = ltcg_candidate(work, cl, ltcg["link"], flags, addr, fn[3], context, len(ref), rt, naming=nm)
            if isinstance(got, str):
                v.update(verdict="error", why=got, compiler_output=getattr(_LTCG, "output", "")[-3000:])
                return v
            secs, syms, fn, bounds, v["stand_ins"] = got
            code_fields = code_fields_from(secs, bounds, lambda at, n: db_listing(b, at, n))
            v["linker_version"] = tool_version(ltcg["link"], "link.exe")
            v["exported"] = _LTCG.exported
        si, start, end, sname = fn
        cand = secs[si]["data"][start:end]
        v.update(symbol=sname, original_size=size, compiled_size=len(cand))
        problems, covered = check_relocs(secs, syms, fn, ref, addr, read, runtime, code_fields)
        diff = [o for o in range(min(len(ref), len(cand))) if o not in covered and ref[o] != cand[o]]
        same = len(ref) == len(cand) and not diff and not problems
        v.update(verdict="match" if same else "differ", differing_bytes=len(diff) + abs(len(ref) - len(cand)),
                 relocation_problems=problems)
        if not same:
            a, c = disasm(ref, work, "orig", rt), disasm(cand, work, "cand", rt)
            v["diff"] = list(difflib.unified_diff([f"{x[1]}" for x in a], [f"{x[1]}" for x in c], "original",
                                                  "compiled", lineterm="", n=2))[:200]
            v["original_asm"] = [f"{x[0]:04x}  {x[1]}" for x in a][:300]
            v["compiled_asm"] = [f"{x[0]:04x}  {x[1]}" for x in c][:300]
    return v


def tool_version(folder, exe):
    try:
        r = subprocess.run([str(Path(folder) / exe)], capture_output=True, text=True, errors="replace")
        m = re.search(r"Version ([\d.]+)", r.stderr + r.stdout)
        return m.group(1) if m else "?"
    except OSError as e:
        return f"? ({e})"


def ltcg_candidate(work, cl, link, flags, addr, fsym, context, ref_len, rt, naming=None):
    """the source (work/cand.cpp) compiled /GL, the context's defs /GL and stubs without, linked /LTCG:
    (secs, syms, fn, bounds, stand-ins) of linked_candidate, or why not (the tools' output in _LTCG.output)"""
    _LTCG.output = ""
    objs, ctx_objs = [], set()
    jobs = [(work / "cand.cpp", f"{flags} /GL /D{(naming or Naming()).self_define(addr)}", "cand_gl.obj")]
    for k, (kind, p, text) in enumerate(context):
        c = work / f"{kind}{k}.cpp"
        c.write_text(text, encoding="utf-8")
        jobs.append((c, f"{flags} /GL" if kind == "defs" else flags, f"{kind}{k}.obj"))
        ctx_objs.add(f"{kind}{k}.obj")
    for c, fl, o in jobs:
        obj, out = compile_src(c, work, cl, fl, rt, out=o)
        if obj is None:
            _LTCG.output = out
            return f"{c.name} does not compile" + ("" if c.name == "cand.cpp" else f" ({context[len(objs) - 1][1]})")
        objs.append(o)
    # a context exporting a caller of its own: the function is reached through it, free to take a register convention;
    # one the exports do not reach is dropped by the linker, and exported itself
    got = None
    for export_fn in ([False] if any(DLLEXPORT.search(text) for _, _, text in context) else []) + [True]:
        dll, mp, stubs, out = ltcg_link(work, cl, link, objs, fsym, export_fn=export_fn)
        _LTCG.output = out
        if dll is None:
            return "the /LTCG link failed"
        got = linked_candidate(dll, mp, fsym, ctx_objs, ref_len)
        if got is not None:
            break
    # exported: the function keeps the convention its source declares (rt_ltcg reads its parameters from it)
    _LTCG.exported = export_fn
    if got is None:
        return f"{fsym} is not in the linked image's map"
    return got + (stubs,)


def match_cli(cfg, b, a, rt):
    cl = a.cl or cfg.get("match_cl")
    if not cl:
        raise rt.RtError('match: no compiler - --cl <folder of cl.exe> (or "modern"), or "match_cl" in rt.json')
    flags = a.flags or cfg.get("match_flags") or DEFAULT_FLAGS
    addr = int(a.at, 16)
    ltcg = None
    if getattr(a, "ltcg", False):
        ltcg = {"link": getattr(a, "link", None) or cfg.get("match_link"), "defs": a.defs or [], "stubs": a.stubs or []}
    elif getattr(a, "defs", None) or getattr(a, "stubs", None):
        raise rt.RtError("match: --defs/--stubs go with --ltcg")
    v = match(cfg, b, addr, a.file, cl, flags, rt, a.keep, ltcg=ltcg)
    log = rt.project_dir(cfg["name"]) / "match" / "runs.jsonl"
    log.parent.mkdir(parents=True, exist_ok=True)
    rec = {k: v.get(k) for k in ("time", "addr", "name", "verdict", "why", "differing_bytes", "source",
                                 "source_sha256", "compiler", "compiler_version", "flags", "tool_sha256",
                                 "header_sha256", "mode", "context", "linker_version")}
    # one write of the whole line to an O_APPEND descriptor: runs of several agents at once do not interleave
    fd = os.open(log, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0))
    try:
        os.write(fd, (json.dumps(rec) + "\n").encode("utf-8"))
    finally:
        os.close(fd)
    if a.json:
        print(json.dumps(v, indent=1))
    else:
        print(f"{v['addr']} {v.get('name', '')}: {v['verdict'].upper()}"
              + (" [ltcg]" if ltcg else "")
              + (f" - {v['why']}" if v.get("why") else "")
              + (f" ({v.get('original_size')} bytes original, {v.get('compiled_size')} compiled, "
                 f"{v.get('differing_bytes')} differ)" if "compiled_size" in v else ""))
        for p in v.get("relocation_problems", []):
            print("  " + p)
        for ln in v.get("diff", []):
            print("  " + ln)
        if v.get("compiler_output") and v["verdict"] == "error":
            print(v["compiler_output"])
    return {"match": 0, "differ": 3}.get(v["verdict"], 2)
