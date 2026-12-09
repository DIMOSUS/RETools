"""Struct layouts from a C/C++ header, for reading GPU buffers by field name (rd_mcp.py's rd_buffer / rd_diff).

Made for generated record headers such as a renderer's gen/shaders/shader_layouts.hpp: `namespace a { struct S {
type name[N][M]; ... }; }` with scalar fields (float, double, [u]int8..64_t, int, unsigned, bool), fields of structs
declared before, and arrays of either. Offsets and sizes: `static_assert(offsetof(S, f) == n)` / `sizeof(S) == n`
when the header states them (and they are checked against C's natural alignment, a mismatch refused), else the
natural alignment. Pointers, methods, unions, bitfields are not parsed: a struct with one is left out, with why.
"""
import re
import struct as _struct
from pathlib import Path

SCALARS = {  # name -> (struct format, size)
    "float": ("f", 4), "double": ("d", 8), "bool": ("?", 1), "char": ("b", 1),
    "int8_t": ("b", 1), "uint8_t": ("B", 1), "int16_t": ("h", 2), "uint16_t": ("H", 2),
    "int32_t": ("i", 4), "uint32_t": ("I", 4), "int64_t": ("q", 8), "uint64_t": ("Q", 8),
    "int": ("i", 4), "unsigned": ("I", 4), "uint": ("I", 4),
}
_TOKEN = re.compile(r"/\*.*?\*/|//[^\n]*|\"(?:\\.|[^\"\\])*\"|[A-Za-z_]\w*(?:::\w+)*|\d+|\S", re.S)


class Field:
    def __init__(self, name, type_, dims, offset):
        self.name, self.type, self.dims, self.offset = name, type_, dims, offset


class Struct:
    def __init__(self, name):
        self.name, self.fields, self.size, self.align = name, [], 0, 1


class Layouts:
    def __init__(self, path):
        self.path = str(path)
        self.structs = {}  # full name (a::b::S) -> Struct
        self.skipped = {}  # full name -> why
        self._parse(Path(path).read_text(encoding="utf-8", errors="replace"))

    # --- parsing ---
    def _parse(self, text):
        toks = [t for t in _TOKEN.findall(text) if not t.startswith(("//", "/*"))]
        asserts = {}  # (struct full name or short, field or None) -> value
        ns, braces = [], []  # namespace names; what each open brace is ("ns" / "other")
        i = 0
        while i < len(toks):
            t = toks[i]
            if t == "namespace" and i + 1 < len(toks):
                j = i + 1
                name = toks[j] if toks[j] != "{" else ""
                if name:
                    j += 1
                if j < len(toks) and toks[j] == "{":
                    ns.append(name)
                    braces.append("ns")
                    i = j + 1
                    continue
            if t == "struct" and i + 2 < len(toks) and toks[i + 2] == "{":
                i = self._struct(toks, i + 1, ns)
                continue
            if t == "static_assert":
                i = self._assert(toks, i, ns, asserts)
                continue
            if t == "{":
                braces.append("other")
            elif t == "}" and braces:
                if braces.pop() == "ns":
                    ns.pop()
            i += 1
        self._apply_asserts(asserts)

    def _struct(self, toks, i, ns):
        name = "::".join([n for n in ns if n] + [toks[i]])
        j = i + 2  # past "{"
        body = []
        depth = 1
        while j < len(toks) and depth:
            if toks[j] == "{":
                depth += 1
            elif toks[j] == "}":
                depth -= 1
            if depth:
                body.append(toks[j])
            j += 1
        if j < len(toks) and toks[j] == ";":
            j += 1
        s, why = Struct(name), None
        off = 0
        for decl in _split(body, ";"):
            if not decl:
                continue
            if "(" in decl or "*" in decl or "&" in decl or ":" in decl or "{" in decl or decl[0] in ("union", "struct"):
                why = "unparsed member: " + " ".join(decl)
                break
            decl = [d for d in decl if d not in ("const", "volatile", "alignas")]
            if len(decl) < 2:
                why = "unparsed member: " + " ".join(decl)
                break
            tname, fname, rest = decl[0], decl[1], decl[2:]
            if tname.startswith("std::"):
                tname = tname[5:]
            if fname in SCALARS or fname in ("short", "long"):  # "unsigned int x", "long long x": not parsed
                why = "unparsed member: " + " ".join(decl)
                break
            dims = []
            while rest[:1] == ["["] and len(rest) >= 3 and rest[2] == "]" and rest[1].isdigit():
                dims.append(int(rest[1]))
                rest = rest[3:]
            if rest:
                why = "unparsed member: " + " ".join(decl)
                break
            base = self._type(tname, ns)
            if base is None:
                why = "unknown type %s" % tname
                break
            size, align = base
            off = (off + align - 1) // align * align
            s.fields.append(Field(fname, self._type_name(tname, ns), dims, off))
            n = 1
            for d in dims:
                n *= d
            off += size * n
            s.align = max(s.align, align)
        if why:
            self.skipped[name] = why
        else:
            s.size = (off + s.align - 1) // s.align * s.align
            self.structs[name] = s
        return j

    def _type_name(self, t, ns):
        if t in SCALARS:
            return t
        return self.find(t, ns).name

    def _type(self, t, ns):
        if t in SCALARS:
            sz = SCALARS[t][1]
            return sz, sz
        s = self.find(t, ns, quiet=True)
        return (s.size, s.align) if s else None

    def _assert(self, toks, i, ns, asserts):
        # static_assert ( offsetof ( S , f ) == n , "..." ) ;   |   static_assert ( sizeof ( S ) == n , "..." ) ;
        j = i + 2
        try:
            if toks[j] == "offsetof" and toks[j + 1] == "(" and toks[j + 3] == "," and toks[j + 5] == ")" \
                    and toks[j + 6] == "=" and toks[j + 7] == "=" and toks[j + 9] in (",", ")"):
                asserts[(self._qual(toks[j + 2], ns), toks[j + 4])] = int(toks[j + 8])
            elif toks[j] == "sizeof" and toks[j + 1] == "(" and toks[j + 3] == ")" and toks[j + 4] == "=" \
                    and toks[j + 5] == "=" and toks[j + 7] in (",", ")"):
                asserts[(self._qual(toks[j + 2], ns), None)] = int(toks[j + 6])
        except (IndexError, ValueError):
            pass
        while j < len(toks) and toks[j] != ";":
            j += 1
        return j + 1

    def _qual(self, t, ns):
        s = self.find(t, ns, quiet=True)
        return s.name if s else t

    def _apply_asserts(self, asserts):
        for (sname, fname), v in asserts.items():
            s = self.structs.get(sname)
            if not s:
                continue
            if fname is None:
                got = s.size
            else:
                f = next((f for f in s.fields if f.name == fname), None)
                if f is None:
                    continue
                got = f.offset
            if got != v:  # the header's own packing (pragma pack, alignas): not what natural alignment gives
                self.skipped[sname] = "%s is %d by the header, %d by natural alignment" % (
                    "sizeof" if fname is None else "offsetof " + fname, v, got)
                del self.structs[sname]
        # a struct with a field of a refused one was laid out with it: refused too, and what uses it
        changed = True
        while changed:
            changed = False
            for k, s in list(self.structs.items()):
                bad = next((f.type for f in s.fields if f.type not in SCALARS and f.type not in self.structs), None)
                if bad:
                    self.skipped[k] = "uses %s, which is refused (%s)" % (bad, self.skipped.get(bad, "?"))
                    del self.structs[k]
                    changed = True

    # --- lookup ---
    def find(self, name, ns=(), quiet=False):
        """A struct by its full name, a name relative to the namespaces `ns` (innermost first), or a unique suffix
        ('FrameHeader', 'bloom::Material')."""
        ns = [n for n in ns if n]
        for k in range(len(ns), -1, -1):
            full = "::".join(ns[:k] + [name])
            if full in self.structs:
                return self.structs[full]
        hits = [s for k, s in self.structs.items() if k == name or k.endswith("::" + name)]
        if len(hits) == 1:
            return hits[0]
        if quiet:
            return None
        if hits:
            raise ValueError("layout %s is ambiguous: %s" % (name, ", ".join(sorted(s.name for s in hits))))
        why = next((w for k, w in self.skipped.items() if k == name or k.endswith("::" + name)), None)
        raise ValueError("no layout %s in %s%s" % (name, self.path, " (skipped: %s)" % why if why else ""))

    # --- decoding ---
    def decode(self, name, data, base=0):
        """-> {field: value} of the struct at data[base:]; arrays as (nested) lists; bytes past the end: None."""
        s = self.find(name) if isinstance(name, str) else name
        out = {}
        for f in s.fields:
            out[f.name] = self._value(f.type, f.dims, data, base + f.offset)
        return out

    def _value(self, t, dims, data, off):
        if dims:
            step = self._size(t)
            for d in dims[1:]:
                step *= d
            return [self._value(t, dims[1:], data, off + k * step) for k in range(dims[0])]
        if t in SCALARS:
            fmt, sz = SCALARS[t]
            if off + sz > len(data):
                return None
            v = _struct.unpack_from("<" + fmt, data, off)[0]
            return f32(v) if fmt == "f" else v
        return self.decode(self.structs[t], data, off)

    def _size(self, t):
        return SCALARS[t][1] if t in SCALARS else self.structs[t].size

    def size(self, name):
        return self.find(name).size


def f32(v):
    """The shortest decimal that is the same float32 (0.1, not 0.100000001; 3e-08 kept, not rounded to 0)."""
    if v != v or v in (float("inf"), float("-inf")):
        return v
    bits = _struct.pack("<f", v)
    for p in range(6, 10):
        x = float("%.*g" % (p, v))
        if _struct.pack("<f", x) == bits:
            return x
    return v


def _split(toks, sep):
    out, cur = [], []
    for t in toks:
        if t == sep:
            out.append(cur)
            cur = []
        else:
            cur.append(t)
    if cur:
        out.append(cur)
    return out


def flatten(v, prefix=""):
    """{a: {b: [1, 2]}} -> {"a.b[0]": 1, "a.b[1]": 2} - the paths rd_diff compares and names."""
    if isinstance(v, dict):
        out = {}
        for k, x in v.items():
            out.update(flatten(x, "%s.%s" % (prefix, k) if prefix else str(k)))
        return out
    if isinstance(v, list):
        out = {}
        for k, x in enumerate(v):
            out.update(flatten(x, "%s[%d]" % (prefix, k)))
        return out
    return {prefix: v}


_CACHE = {}


def load(path):
    """Layouts of a header, parsed again only when the file changed."""
    p = Path(path).resolve()
    key = (str(p), p.stat().st_mtime_ns)
    if key not in _CACHE:
        _CACHE.clear()
        _CACHE[key] = Layouts(p)
    return _CACHE[key]
