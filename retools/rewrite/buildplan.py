"""BuildPlan: what a solution of rt vsproj builds, as one value - each source of src/ with the folder it is in (its
kind), the entries it replaces, its defines and the configurations that compile it - and the checks of it: an entry
replaced twice in one configuration. The project file, the filters, gen/admission.jsonl and the defines are
rendered from it; the build driver (retools/build/driver.py, standalone) reads src/ by the same rules at build time.

Rules (the driver's): a source replaces the entries of its <P>_REPLACE(0x<addr>, ...) lines (the solution's naming) (comments do not count;
.cpp .cc .cxx .h .hpp), a file of src/matched/**/<addr>[_name].cpp its address (a direct jump); src/unproven is built
in the configuration Unproven alone, Asm builds no C++; src/user_kept is not built at all. Defines: an LTCG source's line of its folder's defines.txt,
a src/matched file <P>_SELF_<addr>. A function file of the tool's folders whose address gen/framed.txt lists (the
game's function registers a C++ EH frame) is compiled with its frame: /EHs /Zc:implicitNoexcept- (EH_FLAGS), the
others without /EH.

scan(out) reads the tree (the one effect here); the Plan and its methods are pure."""
import re
from dataclasses import dataclass, field, replace
from pathlib import Path

CONFIGURATIONS = ("Asm", "Release", "Unproven")
TOOL_FOLDERS = ("matched", "ltcg", "equiv", "proven", "unproven")  # src/<these>: the tool writes there
UNPROVEN_SUBDIRS = ("static", "ltcg", "matched", "equiv")  # src/unproven/<these>: kinds of their own
KEPT = "user_kept"  # src/user_kept: the solution's files out of the tool's folders (retools.rewrite.ownership)
DEFINES = "defines.txt"
# gen/framed.txt: the entries whose code registers a C++ EH frame (rt vsproj, one 0x<addr> a line). Their files are
# compiled as the program's own were - with the frame: /EHs (extern "C" callees may throw too: the types header declares the
# game's functions so, and /EHsc would drop the frame around them), C++03's destructors (not noexcept: no
# __std_terminate the game's CRT does not have)
FRAMED = "framed.txt"
EH_FLAGS = "/EHs /Zc:implicitNoexcept-"
SOURCE_SUFFIXES = (".cpp", ".cc", ".cxx", ".h", ".hpp")
from retools.core.naming import Naming  # noqa: E402
MATCHED = re.compile(r"src\\matched\\(?:[^\\]+\\)*([0-9a-fA-F]{8})(_[^\\]*)?\.cpp$")
ADDR = re.compile(r"([0-9a-fA-F]{8})(_|$)")


@dataclass(frozen=True)
class Source:
    rel: str  # its path in the solution as the project lists it: src\...\x.cpp
    kind: str  # matched, ltcg, equiv, proven, unproven, unproven/<sub> - or "own" (the solution's code)
    replaces: tuple = ()  # the entries its REPLACE lines name
    jumps_to: int | None = None  # src/matched: the entry the export jumps to straight
    defines: str | None = None
    first_line: str = ""
    eh: bool = False  # compiled with its C++ EH frame (EH_FLAGS)

    @property
    def compiled(self):
        return self.rel.lower().endswith(".cpp")

    @property
    def unproven_only(self):
        return self.rel.startswith("src\\unproven\\")

    @property
    def addr(self):
        """the address its file name starts with (a function file of the tool's folders), else None"""
        m = ADDR.match(self.rel.rsplit("\\", 1)[-1].rsplit(".", 1)[0])
        return int(m.group(1), 16) if m else None

    @property
    def glue(self):
        return self.rel.endswith(".glue.cpp")

    def built_in(self, config):
        return self.compiled and config != "Asm" and (config == "Unproven" or not self.unproven_only)


@dataclass(frozen=True)
class Plan:
    sources: tuple = field(default_factory=tuple)
    kept: tuple = ()  # src/user_kept's files (their paths as listed): not built, replacing nothing

    def compiled(self):
        """the .cpp sources, in the project's order"""
        return [s for s in self.sources if s.compiled]

    def built(self, config):
        return [s.rel for s in self.sources if s.built_in(config)]

    def defines(self):
        return {s.rel: s.defines for s in self.compiled() if s.defines}

    def framed(self):
        """the sources compiled with their C++ EH frame (EH_FLAGS)"""
        return [s.rel for s in self.compiled() if s.eh]

    def replacements(self, config):
        """{entry: [the sources replacing it]} of a configuration (the driver's prebuild: REPLACE lines of every
        source file - headers too - and src/matched's files)"""
        out = {}
        if config == "Asm":
            return out
        for s in self.sources:
            if s.unproven_only and config != "Unproven":
                continue
            for ea in s.replaces + ((s.jumps_to,) if s.jumps_to is not None else ()):
                out.setdefault(ea, []).append(s.rel)
        return out

    def conflicts(self):
        """[(configuration, entry, [sources])] of an entry replaced more than once in a configuration"""
        return [(c, ea, rels) for c in CONFIGURATIONS for ea, rels in sorted(self.replacements(c).items())
                if len(rels) > 1]

    def kept_functions(self):
        """[(path, address)] of src/user_kept's function files (glue and others apart)"""
        out = []
        for rel in self.kept:
            m = ADDR.match(rel.rsplit("\\", 1)[-1].rsplit(".", 1)[0])
            if m and rel.lower().endswith(".cpp") and not rel.endswith(".glue.cpp"):
                out.append((rel, int(m.group(1), 16)))
        return out

    def functions(self):
        """the function files of the tool's folders (glue apart): [(Source, address)]"""
        return [(s, s.addr) for s in self.compiled() if s.kind != "own" and not s.glue and s.addr is not None]


def kind_of(parts):
    """the kind of a source by its path under src/ (parts)"""
    if len(parts) < 2 or parts[0] not in TOOL_FOLDERS:
        return "own"
    if parts[0] == "unproven" and parts[1] in UNPROVEN_SUBDIRS:
        return f"unproven/{parts[1]}"
    return parts[0]


def _strip(text):
    text = re.sub(r"//[^\n]*", "", text)  # a commented-out line replaces nothing
    return re.sub(r"/\*.*?\*/", "", text, flags=re.S)


def framed(out):
    """the entries of gen/framed.txt (a C++ EH frame each), empty without it"""
    p = Path(out) / "gen" / FRAMED
    return frozenset(int(x, 16) for x in p.read_text(encoding="utf-8").split()) if p.exists() else frozenset()


def scan(out):
    """the Plan of the solution folder out as its src/ is now"""
    src = Path(out) / "src"
    eh = framed(out)
    defs = {}
    for d in (src / "ltcg", src / "unproven" / "ltcg"):
        p = d / DEFINES
        if p.exists():
            defs.update(ln.split("\t", 1) for ln in p.read_text(encoding="utf-8").splitlines() if "\t" in ln)
    nm = Naming.of_solution(out, default=True)
    replace_re = nm.replace_re()
    sources, kept = [], []
    for f in sorted(src.rglob("*")) if src.is_dir() else []:
        if f.suffix.lower() not in SOURCE_SUFFIXES or not f.is_file():
            continue
        rel = str(f.relative_to(Path(out))).replace("/", "\\")
        if f.relative_to(src).parts[:1] == (KEPT,):
            kept.append(rel)
            continue
        text = f.read_text(encoding="utf-8", errors="replace")
        m = MATCHED.match(rel)
        jumps = int(m.group(1), 16) if m else None
        s = Source(rel, kind_of(f.relative_to(src).parts), tuple(int(x, 16) for x in replace_re.findall(_strip(text))),
                   jumps, defs.get(rel) or (nm.self_define(int(m.group(1), 16)) if m else None), text.split("\n", 1)[0])
        if s.kind != "own" and s.compiled and not s.glue and s.addr in eh:
            s = replace(s, eh=True)
        sources.append(s)
    # the project's order: sorted by the path as listed (backslashes), as rt vsproj has always listed them
    return Plan(tuple(sorted(sources, key=lambda s: s.rel)), tuple(sorted(kept)))
