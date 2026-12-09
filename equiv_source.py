"""A source of the Visual Studio solution (rt vsproj) as run B of rt_equiv: the file exactly as it goes into src/ -
`#include "<p>_replace.h"`, `#include "<program>.h"`, the function, `RT_HOOK_Name(impl);` for a register convention
and `<P>_REPLACE(0x<addr>, impl);` (the solution's names: retools/core/naming.py) - compiled by the current Visual
Studio's cl for x86 with the solution's options (x87, no CRT, no exceptions or RTTI, no security cookie or stack
probes), its object linked by hand (equiv_mutate.link) and the entry made the solution's jump: JMP dword ptr
[rt_r_0x<addr>], the pointer the REPLACE macro defines. What is compiled and run is what the solution builds, but for
the compiler's own choice of section order.
"""
import hashlib
from dataclasses import dataclass
from pathlib import Path

import rt_equiv as E
from retools.core.naming import Naming
from retools.platform import msvc
from retools.rewrite import buildplan, link

# the solution's ClCompile (rt_vs.PROJECT): /O2, x87 (/arch:IA32), precise floating point, no CRT, exceptions,
# RTTI, cookie or thread-safe statics; the stack probes call the program's __alloca_probe, as the game's own frames
FLAGS = ("/nologo /c /std:c++17 /O2 /GS- /GR- /arch:IA32 /fp:precise /Zc:threadSafeInit- /bigobj /Zl /W3 /TP "
         "/D_HAS_EXCEPTIONS=0")


def headers(sol):
    """the folders a solution's source includes from: gen (the program header, the types header), include (the
    REPLACE macros) and src/lib - the solution's own shared code (helpers several functions use, as the program's own
    inline ones were)"""
    return [Path(sol) / "gen", Path(sol) / "include", Path(sol) / "src" / "lib"]


def naming_of(dirs):
    """the solution's Naming of its include folders (headers(): gen first), None when they are not a solution's"""
    for d in dirs:
        if Path(d).name == "gen":
            try:
                return Naming.of_solution(Path(d).parent)
            except (FileNotFoundError, ValueError):
                return None
    return None


def header_sha256(dirs):
    """the sha256 a verdict is made with: over every file under the include folders (its path in the folder and its
    bytes; any extension, subfolders too - a .hpp, a header a header includes), None without the solution's program
    header: an edit of anything a source can include checks again every function verified with it. (A source's own
    manifest of what it did include: include_manifest)"""
    nm = naming_of(dirs)
    if nm is None or not any((Path(d) / nm.header).exists() for d in dirs):
        return None
    h = hashlib.sha256()
    for d in dirs:
        d = Path(d)
        for p in sorted((p for p in d.rglob("*") if p.is_file()), key=lambda p: p.relative_to(d).as_posix()):
            h.update(f"{d.name}/{p.relative_to(d).as_posix()}".encode() + b"\0" + p.read_bytes() + b"\0")
    return h.hexdigest()


_MANIFEST = {}  # (text, include folders) -> the files its last compile read


def cl_env(rt):
    """{"env", "cl"}: the environment vcvarsall x86 sets up, taken once per process (retools.platform.msvc)"""
    try:
        return msvc.vcvars_env(rt.vcvars_bat())
    except msvc.ToolchainError as e:
        raise E.EquivError(str(e)) from None


def include_manifest(text, include_dirs, rt):
    """the files a compile of the text reads (cl /showIncludes with the solution's flags): every header, nested ones
    and the compiler's own too, as absolute paths - what a proof of it depends on (the last compile_source of the
    same text and folders already has them)"""
    key = (text, tuple(str(p) for p in include_dirs))
    if key not in _MANIFEST:
        obj, out = compile_source(text, include_dirs, rt)
        if obj is None:
            raise E.EquivError("the source does not compile:\n" + out[-2000:])
    return list(_MANIFEST[key])


@dataclass(frozen=True)
class Built:
    """a solution source compiled and linked for run B - the receipt of what is run: the compile itself
    (msvc.CompileResult: the object, the messages, every file it read, the cl and its arguments - the recipe), the
    entry, the linked code {address: bytes}, its own placed range and the pointer the entry jumps through"""
    compile: msvc.CompileResult
    entry: int
    code: dict
    placed: tuple
    pointer: str


def compile_result(text, include_dirs, rt, eh=False):
    """msvc.CompileResult of a source compiled as the solution compiles it (FLAGS, /showIncludes): what a caller
    keeps of the compile - the object, the files it read, the recipe - without a channel of its own (include_manifest
    still finds the files of the last compile of the same text and folders). eh: with its C++ EH frame, as the
    solution compiles a function of gen/framed.txt (retools.rewrite.buildplan.EH_FLAGS)"""
    cl_env(rt)  # its errors as EquivError
    r = msvc.compile_text(text, FLAGS + (" " + buildplan.EH_FLAGS if eh else ""), include_dirs, rt.vcvars_bat(),
                          includes=True)
    _MANIFEST[(text, tuple(str(p) for p in include_dirs))] = list(r.includes)
    return r


def build(text, entry, include_dirs, aliases, rt, eh=False):
    """Built of a solution source for B, or E.EquivError why not (eh: compile_result's)"""
    nm = naming_of(include_dirs) or Naming()
    if f"{nm.replace}(0x{entry:08x}" not in text.replace(" ", "").replace("\t", ""):
        raise E.EquivError(f"the source has no {nm.replace}(0x{entry:08x}, ...) line")
    r = compile_result(text, include_dirs, rt, eh)
    if not r.ok:
        raise E.EquivError("the source does not compile:\n" + "\n".join(r.output.splitlines()[-15:]))
    pointer = f"_rt_r_0x{entry:08x}"
    try:
        code, placed = link.link(r.obj, entry, aliases, pointer=pointer)
    except link.LinkError as e:
        raise E.EquivError(str(e)) from None
    return Built(r, entry, code, placed, pointer)


def compile_source(text, include_dirs, rt):
    """(object bytes, compiler output) of a source compiled as the solution compiles it; (None, output) on errors -
    the older form of compile_result, for the callers that take a pair. The files it read go to include_manifest"""
    r = compile_result(text, include_dirs, rt)
    return r.obj, r.output


def code_of(text, entry, include_dirs, aliases, rt):
    """({address: bytes}, (start, end) of the code's own range) of a solution source for B, or E.EquivError why not -
    build()'s code and range, for the callers that take a pair"""
    b = build(text, entry, include_dirs, aliases, rt)
    return b.code, b.placed


def compiler_version(rt):
    """the current Visual Studio's cl version (retools.platform.msvc)"""
    return msvc.modern_version(rt.vcvars_bat())
