"""What the solution's C++ already says: the functions its sources replace (<P>_REPLACE lines), the declarations of its
headers by the program's addresses and its classes by name (Headers), the headers a source includes, and the names two
headers give one thing (conflicts, duplicate_types). Text only: nothing is compiled."""
import re
from pathlib import Path

HEADER_SUFFIXES = {".h", ".hh", ".hpp", ".hxx"}
INCLUDE = re.compile(r'^\s*#\s*include\s*"([^"]+)"', re.M)
BOUND = re.compile(r"\b([A-Za-z_]\w*?)_([0-9a-f]{8})\b")  # a binding's name: what it is and its address
HEX8 = re.compile(r"(?<![0-9a-fA-F])(?:0x)?([0-9a-fA-F]{8})(?![0-9a-fA-F])")
STRUCT = re.compile(r"^(?:template\s*<[^>]*>\s*)?(?:struct|class)\s+(\w+)\b(?!.*;\s*(?://.*)?$)")
DEFINITION = re.compile(r"^\s*(?:struct|class)\s+([A-Za-z_]\w*)(?:\s*:\s*[^{;]+)?\s*$\s*\{", re.M)


def read(p):
    return Path(p).read_text(encoding="utf-8", errors="replace")


def sources_under(*folders):
    """the .cpp files of the folders, in their order (src/user_kept is not built: retools.rewrite.ownership)"""
    for d in folders:
        for p in sorted(Path(d).rglob("*.cpp")) if Path(d).is_dir() else []:
            if "user_kept" not in p.parts:
                yield p


def headers_under(folder, naming):
    """a folder's headers but the one with the REPLACE macros (its comments show addresses as examples)"""
    d = Path(folder)
    return [h for h in sorted(d.rglob("*")) if h.suffix in HEADER_SUFFIXES and h.name != naming.replace_header] \
        if d.is_dir() else []


def replacements(text, naming):
    """[(entry, qualified name as written)] of a source's REPLACE lines; "" for an implementation that is no plain name"""
    name = re.compile(r"\s*(?:" + naming.member + r"\s*\(\s*)?:*([\w:<>, *]+?)\s*\)")
    out = []
    for m in naming.replace_re().finditer(text):
        n = name.match(text, m.end())
        out.append((int(m.group(1), 16), n.group(1) if n else ""))
    return out


def replaced(naming, *folders):
    """{entry: source file} of the functions the sources under the folders replace: their REPLACE lines, and
    matched/<address>.cpp (a byte-for-byte source: its file name is its entry)"""
    out = {}
    for p in sources_under(*folders):
        for ea, _ in replacements(read(p), naming):
            out.setdefault(ea, p)
        if "matched" in p.parts and re.fullmatch(r"[0-9a-f]{8}", p.stem):
            out.setdefault(int(p.stem, 16), p)
    return out


def replaced_names(naming, *folders):
    """{entry: its replacement's name} (the first folder's wins)"""
    out = {}
    for p in sources_under(*folders):
        for ea, name in replacements(read(p), naming):
            if name:
                out.setdefault(ea, name)
    return out


FIXED_WIDTH = (("int8_t", "signed char"), ("uint8_t", "unsigned char"), ("int16_t", "short"),
               ("uint16_t", "unsigned short"), ("int32_t", "int"), ("uint32_t", "unsigned int"),
               ("int64_t", "__int64"), ("uint64_t", "unsigned __int64"), ("size_t", "unsigned int"),
               ("ptrdiff_t", "int"), ("bool", "bool"))


def parameter_types(text):
    """the parameter types of a C++ parameter list "(...)" or of an undecorated signature's last one, in one form
    both spellings share: no names of the solution's namespaces, no struct/class/const, no spaces ("char*,int")"""
    depth, end = 0, None
    for i in range(len(text) - 1, -1, -1):
        c = text[i]
        if c == ")":
            depth += 1
            end = i if depth == 1 and end is None else end
        elif c == "(":
            depth -= 1
            if depth == 0 and end is not None:
                inner = text[i + 1:end]
                break
    else:
        return None
    inner = re.sub(r"\b(struct|class|enum|const|volatile)\b|\w+::", "", inner)
    for fixed, plain in FIXED_WIDTH:
        inner = re.sub(r"\b" + fixed + r"\b", plain, inner)
    inner = re.sub(r"\s+", "", inner)
    return "" if inner == "void" else inner


OVERLOAD = re.compile(r"\s*\(\s*rt_member_entry<\s*(\w+)\s*,\s*&\s*:*([\w:<>, ]+?)\s*>::call\s*\)")


def overloads(naming, *folders):
    """{(qualified C++ name, parameter_types): entry} of the REPLACE lines that name one overload of a member
    function: (rt_member_entry<Entry, &ns::Class::name>::call) with `using Entry = <member function type>;`"""
    out = {}
    for p in sources_under(*folders):
        text = read(p)
        for m in naming.replace_re().finditer(text):
            o = OVERLOAD.match(text, m.end())
            if o is None:
                continue
            u = re.search(r"\busing\s+" + o.group(1) + r"\s*=\s*([^;]+);", text)
            params = parameter_types(u.group(1)) if u else None
            if params is not None:
                out.setdefault((canonical(o.group(2)), params), int(m.group(1), 16))
    return out


def entries_by_name(naming, *folders):
    """{qualified C++ name: entry} of the REPLACE lines under the folders; a name two entries share is left out"""
    seen = {}
    for p in sources_under(*folders):
        for ea, name in replacements(read(p), naming):
            if name:
                seen.setdefault(name, set()).add(ea)
    return {name: next(iter(eas)) for name, eas in seen.items() if len(eas) == 1}


def canonical(name):
    """a qualified name as the linker's declaration and a REPLACE line both spell it: no struct/class keyword in
    template arguments, no spaces"""
    return re.sub(r"\s+", "", re.sub(r"\b(struct|class|enum)\s+", "", name))


def headers_of(text, dirs, seen=None):
    """{include name: path} of the solution's own headers a text includes, directly or through them (dirs in order: a
    wave's include/, the solution's); gen/'s headers and the system's are not followed"""
    seen = {} if seen is None else seen
    for name in INCLUDE.findall(text):
        if name in seen:
            continue
        p = next((Path(d) / name for d in dirs if (Path(d) / name).is_file()), None)
        if p is not None:
            seen[name] = p
            headers_of(read(p), dirs, seen)
    return seen


class Headers:
    """the declarations of the headers under dirs by the program's addresses and their classes by name; a header at
    the same path in an earlier folder (a wave's copy) hides the later one. within(address): the program's range"""

    def __init__(self, dirs, naming, within):
        self.at, self.classes, self.ns, self.within = {}, {}, naming.namespace, within
        seen = set()
        for d in dirs:
            for h in headers_under(d, naming):
                rel = h.relative_to(d).as_posix()
                if rel not in seen:
                    seen.add(rel)
                    self._read(read(h).splitlines(), rel)

    def _read(self, lines, rel):
        cls, end = None, -1
        for k, ln in enumerate(lines):
            m = STRUCT.match(ln)
            if m and k > end:
                depth, j = 0, k
                while j < len(lines):
                    depth += lines[j].count("{") - lines[j].count("}")
                    if depth <= 0 and "}" in lines[j]:
                        break
                    j += 1
                first = k
                while first > 0 and lines[first - 1].startswith("//"):
                    first -= 1
                cls, end = m.group(1), j
                self.classes.setdefault(cls, (rel, lines[first:j + 1]))
            decl = " ".join(ln.split("//", 1)[0].split())
            if not decl:  # an address in a comment line of its own names nothing
                continue
            for a in HEX8.findall(ln):
                ea = int(a, 16)
                old = self.at.get(ea)
                # the clean declaration wins over the binding
                if self.within(ea) and (old is None or a in old[1] and a not in decl):
                    self.at[ea] = (cls if k <= end else None, decl[:150], rel)

    def text(self, name):
        """a class's definition, its inline bodies of several lines left out"""
        rel, lines = self.classes[name]
        out, skip = [], 0
        for ln in lines:
            if skip:
                skip += ln.count("{") - ln.count("}")
                continue
            if re.match(r"^(?:\t|    )(?!\s).*\)\s*(?:const)?\s*$", ln):
                out.append(ln.rstrip() + ";")
                continue
            if ln.strip() == "{" and ln[:1].isspace() and out and out[-1].endswith((");", "const;")):
                skip = 1
                continue
            out.append(ln)
        return f"// {self.ns}: {rel}\n" + "\n".join(out)


def duplicate_types(cfg, wave):
    """{class: [headers]} of the classes two headers define (a wave's copy of an include/ header is no second one)"""
    seen = {}
    for d in (wave / "include", cfg.include):
        for h in headers_under(d, cfg.naming):
            for m in DEFINITION.finditer(read(h)):
                seen.setdefault(m.group(1), set()).add(h.relative_to(d).as_posix())
    return {n: sorted(p) for n, p in sorted(seen.items()) if len(p) > 1}


def conflicts(cfg, wave):
    """addresses the wave names twice: two different binding names in its headers and the solution's, or a binding
    whose name differs from the C++ name a replacement gives the same address. A disagreement among the solution's
    own files is not the wave's to settle"""
    names = {}
    for d in (wave / "include", cfg.include):
        for h in headers_under(d, cfg.naming):
            for m in BOUND.finditer(read(h)):
                if not m.group(1).startswith(("vtable", "imp_", "g_")):
                    names.setdefault(int(m.group(2), 16), set()).add((m.group(1), cfg.rel(h)))
    done = {}
    for s in sources_under(wave / "src", cfg.src):  # (the solution's own source wins)
        for ea, q in replacements(read(s), cfg.naming):
            if q:
                done[ea] = (q, cfg.rel(s))
    mine = cfg.rel(wave) + "/"
    out = []
    for ea, bound in sorted(names.items()):
        replaced_here = ea in done and done[ea][1].startswith(mine)
        if not replaced_here and not any(h.startswith(mine) for _, h in bound):
            continue
        bound = {x for x in bound if not (x[1].startswith("include/") and (x[0], mine + x[1]) in bound)}  # a copy
        leaves = {n for n, _ in bound}
        if len(leaves) > 1:
            out.append(f"0x{ea:08x}: bound under {len(leaves)} names: " +
                       "; ".join(f"{n} ({h})" for n, h in sorted(bound)))
        if ea in done and done[ea][0].split("::")[-1] not in leaves:
            q, s = done[ea]
            out.append(f"0x{ea:08x}: {s} reconstructs it as {q}, but " +
                       "; ".join(f"{h} binds it as {n}_{ea:08x}" for n, h in sorted(bound)))
    return out


def show_conflicts(cfg, wave):
    """print both lists; True when there are any"""
    dups, found = duplicate_types(cfg, wave), conflicts(cfg, wave)
    print(f"{len(dups)} class(es) defined in two headers" + (":" if dups else ""))
    for n, paths in dups.items():
        print(f"  {n}: {', '.join(paths)}")
    print(f"{len(found)} binding conflict(s)" + (":" if found else ""))
    for c in found:
        print("  " + c)
    return bool(dups or found)
