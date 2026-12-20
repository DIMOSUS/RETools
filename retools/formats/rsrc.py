"""The resources of a PE image (.rsrc): the directory tree and what the common types hold - string tables, icons,
the version block. Reading only; writing goes through Windows' own resource updater (retools/platform/winres.py),
which rebuilds the section and the headers that depend on it.

    resources(layout, data) -> [Resource(type, name, lang, rva, data)]
Types and names are ints (an ID) or strings (a name); lang is the language ID (0x0409 English US, 0x0419 Russian).
Standard library only."""
import struct
from dataclasses import dataclass

from retools.formats import pe

DIR_RESOURCE = 2
RT_CURSOR, RT_BITMAP, RT_ICON, RT_MENU, RT_DIALOG, RT_STRING = 1, 2, 3, 4, 5, 6
RT_ACCELERATOR, RT_RCDATA, RT_GROUP_ICON, RT_VERSION, RT_MANIFEST = 9, 10, 14, 16, 24
TYPE_NAMES = {1: "CURSOR", 2: "BITMAP", 3: "ICON", 4: "MENU", 5: "DIALOG", 6: "STRING", 7: "FONTDIR", 8: "FONT",
              9: "ACCELERATOR", 10: "RCDATA", 11: "MESSAGETABLE", 12: "GROUP_CURSOR", 14: "GROUP_ICON",
              16: "VERSION", 17: "DLGINCLUDE", 19: "PLUGPLAY", 20: "VXD", 21: "ANICURSOR", 22: "ANIICON",
              23: "HTML", 24: "MANIFEST"}


class ResourceError(ValueError):
    pass


@dataclass(frozen=True)
class Resource:
    type: object  # int or str
    name: object
    lang: int
    rva: int
    data: bytes

    @property
    def type_name(self):
        return TYPE_NAMES.get(self.type, str(self.type)) if isinstance(self.type, int) else self.type


def resources(layout, data):
    """every leaf of the resource directory, in directory order (type, name, language)"""
    rva, size = layout.directory(DIR_RESOURCE)
    if not rva or not size:
        return []
    sec = layout.section_at_rva(rva)
    if sec is None:
        raise ResourceError(f"the resource directory's RVA {rva:#x} is outside the sections")
    blob = sec.loaded(data)
    root = rva - sec.rva

    def u16(o):
        return struct.unpack_from("<H", blob, o)[0]

    def entries(o, depth):
        if depth > 2 or o + 16 > len(blob):
            raise ResourceError("a resource directory deeper than three levels, or cut short")
        named, ids = struct.unpack_from("<HH", blob, o + 12)
        for i in range(named + ids):
            name, target = struct.unpack_from("<II", blob, o + 16 + 8 * i)
            if name & 0x80000000:
                s = root + (name & 0x7FFFFFFF)
                name = blob[s + 2:s + 2 + 2 * u16(s)].decode("utf-16-le")
            yield name, target

    out = []
    for typ, t in entries(root, 0):
        for name, n in entries(root + (t & 0x7FFFFFFF), 1):
            for lang, leaf in entries(root + (n & 0x7FFFFFFF), 2):
                if leaf & 0x80000000:
                    raise ResourceError(f"resource {typ}/{name}/{lang}: a directory where a leaf is due")
                drva, dsize = struct.unpack_from("<II", blob, root + leaf)
                try:
                    body = layout.read_loaded(data, drva, dsize) if dsize else b""
                except ValueError as e:
                    raise ResourceError(f"resource {typ}/{name}/{lang}: {e}") from e
                out.append(Resource(typ, name, lang, drva, bytes(body)))
    return out


def of_file(path):
    """resources(...) of an image file; PeError/ResourceError when it is not one or its directory is broken"""
    with open(path, "rb") as f:
        data = f.read()
    return resources(pe.parse(data), data)


# ---------------------------------------------------------------- string tables
def decode_string_block(block_id, body):
    """[(string ID, text)] of an RT_STRING block: 16 counted UTF-16 strings, IDs (block_id - 1) * 16 + i; empty
    ones are absent"""
    out, o = [], 0
    for i in range(16):
        if o + 2 > len(body):
            break
        n = struct.unpack_from("<H", body, o)[0]
        o += 2
        if n:
            out.append(((block_id - 1) * 16 + i, body[o:o + 2 * n].decode("utf-16-le", "replace")))
            o += 2 * n
    return out


def encode_string_block(texts):
    """an RT_STRING block of 16 texts (None or "" - empty)"""
    if len(texts) != 16:
        raise ValueError("a string block holds 16 strings")
    out = bytearray()
    for t in texts:
        t = t or ""
        raw = t.encode("utf-16-le")
        if len(raw) // 2 > 0xFFFF:
            raise ValueError("a string longer than 65535 UTF-16 units")
        out += struct.pack("<H", len(raw) // 2) + raw
    return bytes(out)


def strings(res):
    """[(string ID, language, text)] of every string table, by ID then language"""
    out = []
    for r in res:
        if r.type == RT_STRING and isinstance(r.name, int):
            out += [(i, r.lang, t) for i, t in decode_string_block(r.name, r.data)]
    return sorted(out)


def string_blocks(res):
    """{(block ID, language): [16 texts]} of the string tables"""
    out = {}
    for r in res:
        if r.type == RT_STRING and isinstance(r.name, int):
            texts = [""] * 16
            for i, t in decode_string_block(r.name, r.data):
                texts[i % 16] = t
            out[(r.name, r.lang)] = texts
    return out


def escape(text):
    """a text on one TSV line: backslash, tab, CR, LF escaped"""
    return text.replace("\\", "\\\\").replace("\t", "\\t").replace("\r", "\\r").replace("\n", "\\n")


def unescape(text):
    out, i = [], 0
    while i < len(text):
        c = text[i]
        if c == "\\" and i + 1 < len(text):
            out.append({"t": "\t", "r": "\r", "n": "\n", "\\": "\\"}.get(text[i + 1], "\\" + text[i + 1]))
            i += 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


# ---------------------------------------------------------------- icons
def build_ico(group, icons):
    """an .ico file of an RT_GROUP_ICON body (GRPICONDIR) and the RT_ICON images {ID: bytes} it lists"""
    _, kind, count = struct.unpack_from("<HHH", group, 0)
    heads, images, offset = b"", b"", 6 + 16 * count
    for i in range(count):
        w, h, colors, res, planes, bits, _, ident = struct.unpack_from("<BBBBHHIH", group, 6 + 14 * i)
        if ident not in icons:
            raise ResourceError(f"icon group names image {ident}, which is not among the icons")
        image = icons[ident]
        heads += struct.pack("<BBBBHHII", w, h, colors, res, planes, bits, len(image), offset + len(images))
        images += image
    return struct.pack("<HHH", 0, kind, count) + heads + images


# ---------------------------------------------------------------- the version block
def version_tree(body):
    """VS_VERSIONINFO as (key, type, value bytes, children): each block a length / value length / type header,
    a UTF-16 key, 4-byte alignment. A block that claims more than its parent holds, a key without its NUL, a block
    of length 0 inside its parent (zero padding): ResourceError or the end of the children - never a loop without end"""
    def node(o, limit, depth):
        if depth > 8 or o + 6 > limit:
            raise ResourceError(f"a version block at {o} past its parent's end")
        length, vlen, typ = struct.unpack_from("<HHH", body, o)
        if length < 6:
            raise ResourceError(f"a version block of length {length} at {o}")
        end = min(o + length, limit)
        k = o + 6
        while k + 2 <= end and body[k:k + 2] != b"\0\0":
            k += 2
        if k + 2 > end:
            raise ResourceError(f"a version block's key at {o} without its NUL")
        key = body[o + 6:k].decode("utf-16-le", "replace")
        k = (k + 2 + 3) & ~3
        size = vlen * 2 if typ else vlen
        value = body[k:min(k + size, end)]
        k = (k + size + 3) & ~3
        kids = []
        while k + 6 <= end:
            if struct.unpack_from("<H", body, k)[0] == 0:
                break  # zero padding up to the parent's end: no more children
            child, k2 = node(k, end, depth + 1)
            kids.append(child)
            k = (k2 + 3) & ~3
        return (key, typ, value, kids), end
    return node(0, len(body), 0)[0]


def version_info(body):
    """{"file_version", "product_version" ("a.b.c.d"), "fixed": the other VS_FIXEDFILEINFO fields, "strings": {table:
    {key: text}}, "translations": [(language, code page)]}"""
    root = version_tree(body)
    if len(root[2]) < 52:
        raise ResourceError("a version block without VS_FIXEDFILEINFO")
    sig, _, fv_ms, fv_ls, pv_ms, pv_ls, mask, flags, os_, ftype, subtype, _, _ = struct.unpack("<13I", root[2][:52])
    if sig != 0xFEEF04BD:
        raise ResourceError("VS_FIXEDFILEINFO's signature")

    def version(ms, ls):
        return f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"
    out = {"file_version": version(fv_ms, fv_ls), "product_version": version(pv_ms, pv_ls),
           "fixed": {"mask": mask, "flags": flags, "os": os_, "type": ftype, "subtype": subtype},
           "strings": {}, "translations": []}
    for key, _, _, kids in root[3]:
        if key == "StringFileInfo":
            for table, _, _, items in kids:
                out["strings"][table] = {k: v.decode("utf-16-le", "replace").rstrip("\0") for k, _, v, _ in items}
        elif key == "VarFileInfo":
            for k, _, value, _ in kids:
                if k == "Translation":
                    w = struct.unpack(f"<{len(value) // 2}H", value)
                    out["translations"] += list(zip(w[0::2], w[1::2]))
    return out


# the ANSI code page of a language (its primary language ID; Chinese by sublanguage), as Windows has them
_ANSI = {0x19: 1251, 0x22: 1251, 0x23: 1251, 0x02: 1251, 0x2F: 1251, 0x3F: 1251, 0x40: 1251, 0x44: 1251,
         0x05: 1250, 0x0E: 1250, 0x15: 1250, 0x18: 1250, 0x1B: 1250, 0x24: 1250, 0x1C: 1250, 0x1A: 1250,
         0x08: 1253, 0x1F: 1254, 0x2C: 1254, 0x0D: 1255, 0x01: 1256, 0x29: 1256, 0x20: 1256,
         0x25: 1257, 0x26: 1257, 0x27: 1257, 0x2A: 1258, 0x11: 932, 0x12: 949, 0x1E: 874}


def ansi_codepage(lang):
    """the ANSI code page text of this language is written in on Windows (1252 for the Latin ones)"""
    if lang & 0x3FF == 0x04:
        return 950 if lang >> 10 in (1, 3, 5) else 936  # Chinese: traditional (TW, HK, MO) or simplified
    return _ANSI.get(lang & 0x3FF, 1252)


def rc_string(s, codepage):
    """a text as an .rc string literal in ASCII: quotes doubled, a character outside ASCII as \\x escapes of the
    code page (the file's #pragma code_page says which)"""
    out = []
    for ch in s:
        if ch == '"':
            out.append('""')
        elif ch == "\\":
            out.append("\\\\")
        elif 0x20 <= ord(ch) < 0x7F:
            out.append(ch)
        else:
            out.append("".join(f"\\x{b:02x}" for b in ch.encode(f"cp{codepage}", "replace")))
    return "".join(out)


def version_rc(info, codepage):
    """the VERSIONINFO statement of an .rc for version_info(...)"""
    def commas(v):
        return v.replace(".", ",")
    f = info["fixed"]
    oses = {0x40004: "VOS_NT_WINDOWS32", 0x4: "VOS__WINDOWS32", 0x40000: "VOS_NT", 0: "VOS_UNKNOWN"}
    types = {1: "VFT_APP", 2: "VFT_DLL", 0: "VFT_UNKNOWN"}
    lines = ["VS_VERSION_INFO VERSIONINFO",
             f" FILEVERSION {commas(info['file_version'])}",
             f" PRODUCTVERSION {commas(info['product_version'])}",
             f" FILEFLAGSMASK {f['mask']:#x}L",
             f" FILEFLAGS {f['flags']:#x}L",
             f" FILEOS {oses.get(f['os'], format(f['os'], '#x') + 'L')}",
             f" FILETYPE {types.get(f['type'], format(f['type'], '#x') + 'L')}",
             f" FILESUBTYPE {f['subtype']:#x}L",
             "BEGIN"]
    if info["strings"]:
        lines += ['    BLOCK "StringFileInfo"', "    BEGIN"]
        for table, items in info["strings"].items():
            lines += [f'        BLOCK "{table}"', "        BEGIN"]
            lines += [f'            VALUE "{k}", "{rc_string(v, codepage)}\\0"' for k, v in items.items()]
            lines.append("        END")
        lines.append("    END")
    if info["translations"]:
        lines += ['    BLOCK "VarFileInfo"', "    BEGIN",
                  '        VALUE "Translation", ' + ", ".join(f"{lang:#06x}, {cp:#06x}"
                                                              for lang, cp in info["translations"]),
                  "    END"]
    lines += ["END", ""]
    return "\n".join(lines)
