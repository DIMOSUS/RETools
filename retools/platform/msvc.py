"""The MSVC toolchains RETools compiles with, found and run in one place: the current Visual Studio (vcvarsall x86,
found through vswhere) and a compiler folder of its own (cl_dir: the program's VS 2005 for rt match). A compile
returns CompileResult - the object, the compiler's output, and with includes=True the files it read (cl
/showIncludes of the same run: what the object depends on) - so what a check was made with goes with the object
checked, not through a module's global.

The environment vcvarsall sets up is taken once per vcvarsall.bat and kept apart by it: two toolchains in one
process do not stand in for each other. Standard library only; nothing here knows of rt, a checker or the
emulator."""
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

VSWHERE = Path("C:/Program Files (x86)/Microsoft Visual Studio/Installer/vswhere.exe")
MODERN = "modern"  # rt match's word for the current Visual Studio (cfg match_cl)


class ToolchainError(RuntimeError):
    pass


@dataclass(frozen=True)
class CompileResult:
    obj: bytes | None  # None: it did not compile
    output: str  # the compiler's messages (the /showIncludes lines taken out)
    includes: tuple = ()  # absolute paths of the files the compile read (includes=True)
    compiler: str = ""  # the cl.exe run
    args: tuple = field(default=())  # its arguments

    @property
    def ok(self):
        return self.obj is not None


_VCVARS = []  # vswhere's answer, asked once per process


def vcvars_bat():
    """the current Visual Studio's vcvarsall.bat (the latest with the C++ tools)"""
    if _VCVARS:
        return _VCVARS[0]
    if not VSWHERE.exists():
        raise ToolchainError("no vswhere: Visual Studio (with the C++ tools) is not installed")
    vs = subprocess.run([str(VSWHERE), "-latest", "-products", "*", "-requires",
                         "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"],
                        capture_output=True, text=True).stdout.strip()
    if not vs:
        raise ToolchainError("no Visual Studio with the C++ tools")
    _VCVARS.append(Path(vs) / "VC" / "Auxiliary" / "Build" / "vcvarsall.bat")
    return _VCVARS[0]


# the compiler proofs are made with and the solution builds with, pinned (retools/build/templates/project.vcxproj says the
# same): a Visual Studio update would otherwise change the objects of every proof at once. To move on: both here,
# then every proof is stale (object-changed). An update that takes this version away stops the build and the checks
# with vcvarsall's error, not silently
TOOLSET, TOOLS_VERSION = "v145", "14.51.36231"
_ENVS = {}  # (vcvarsall.bat, arch) -> {"env", "cl"}


def vcvars_env(vcvars, arch="x86"):
    """{"env": the environment vcvarsall <arch> sets up (x86, the default; amd64 for x64 code), "cl": its cl.exe} -
    taken once per vcvarsall.bat and arch per process (a call of it costs a second or two)"""
    key = (str(vcvars), arch)
    if key not in _ENVS:
        r = subprocess.run(f'cmd /s /c "call "{vcvars}" {arch} -vcvars_ver={TOOLS_VERSION} >nul && set"',
                           capture_output=True, text=True, errors="replace")
        if r.returncode:
            raise ToolchainError(f"vcvarsall {arch} failed ({r.returncode}): {(r.stderr or r.stdout)[-300:]}")
        # Windows names are case-blind: os.environ says PATH, vcvarsall's set says Path - one key each, its value
        # the one vcvarsall set (a plain dict would keep both and the old PATH, without MSVC, would win)
        env = {k.upper(): v for k, v in os.environ.items()}
        for ln in r.stdout.splitlines():
            k, eq, v = ln.partition("=")
            if eq and k:
                env[k.upper()] = v
        env["VSLANG"] = "1033"
        cl = shutil.which("cl", path=env.get("PATH"))
        if cl is None:
            raise ToolchainError("no cl.exe in the environment vcvarsall sets up")
        _ENVS[key] = {"env": env, "cl": cl}
    return _ENVS[key]


_VERSIONS = {}  # vcvars -> its cl's version: vcvarsall takes seconds, the toolchain does not change in a process


def modern_version(vcvars):
    """the cl version of a Visual Studio's vcvarsall x86 ("?" when it does not say)"""
    if vcvars not in _VERSIONS:
        _VERSIONS[vcvars] = _modern_version(vcvars)
    return _VERSIONS[vcvars]


def _modern_version(vcvars):
    r = subprocess.run(f'cmd /s /c "call "{vcvars}" x86 -vcvars_ver={TOOLS_VERSION} >nul && cl"', capture_output=True, text=True,
                       errors="replace", env={**os.environ, "VSLANG": "1033"})
    m = re.search(r"Version ([\d.]+)", r.stdout + r.stderr)
    return m.group(1) if m else "?"


def legacy_env(cl_dir):
    """the environment a compiler folder of its own runs in: its folder first on PATH"""
    return {**os.environ, "PATH": str(Path(cl_dir)) + os.pathsep + os.environ.get("PATH", ""), "VSLANG": "1033"}


def legacy_version(cl_dir):
    try:
        r = subprocess.run([str(Path(cl_dir) / "cl.exe")], capture_output=True, text=True, errors="replace",
                           env={**os.environ, "PATH": str(Path(cl_dir)) + os.pathsep + os.environ.get("PATH", "")})
        m = re.search(r"Version ([\d.]+)", r.stderr + r.stdout)
        return m.group(1) if m else "?"
    except OSError as e:
        return f"? ({e})"


def _includes(out):
    """(the files cl /showIncludes named, its output without those lines)"""
    paths, rest = set(), []
    for ln in out.splitlines():
        m = re.match(r"Note: including file:\s*(.+)", ln)
        if m:
            paths.add(str(Path(m.group(1).strip()).resolve()))
        else:
            rest.append(ln)
    return sorted(paths), "\n".join(rest)


def compile_text(text, flags, include_dirs, vcvars, includes=False):
    """CompileResult of a C++ text compiled by the Visual Studio of vcvars (cl itself with vcvarsall's environment:
    no cmd, no vcvarsall per compile) with these flags and include folders, in a temporary folder of its own"""
    e = vcvars_env(vcvars)
    with tempfile.TemporaryDirectory() as d:
        w = Path(d)
        (w / "cand.cpp").write_text(text, encoding="utf-8")
        args = flags.split() + (["/showIncludes"] if includes else []) + [f"/I{p}" for p in include_dirs] + [
            f"/Fo{w / 'cand.obj'}", str(w / "cand.cpp")]
        r = subprocess.run([e["cl"]] + args, cwd=w, capture_output=True, text=True, errors="replace", env=e["env"])
        paths, out = _includes(r.stdout + r.stderr) if includes else ([], r.stdout + r.stderr)
        obj = w / "cand.obj"
        data = obj.read_bytes() if not r.returncode and obj.exists() else None
        return CompileResult(data, out.strip(), tuple(paths), e["cl"], tuple(args))


def compile_path(src_path, flags, include_dirs, vcvars, defines=()):
    """CompileResult of a source file where it is (its own folder first for "..." includes, as in a project build)
    by the Visual Studio of vcvars, the object in a temporary folder"""
    e = vcvars_env(vcvars)
    with tempfile.TemporaryDirectory() as d:
        obj = Path(d) / "cand.obj"
        args = flags.split() + [f"/D{x}" for x in defines] + [f"/I{p}" for p in include_dirs] + [
            f"/Fo{obj}", str(src_path)]
        r = subprocess.run([e["cl"]] + args, cwd=d, capture_output=True, text=True, errors="replace", env=e["env"])
        data = obj.read_bytes() if not r.returncode and obj.exists() else None
        return CompileResult(data, (r.stdout + r.stderr).strip(), (), e["cl"], tuple(args))


def compile_file(src_path, work, cl, flags, vcvars=None, out="cand.obj"):
    """CompileResult of a source file compiled in work into work/out - rt match's two ways: cl == MODERN, the
    current Visual Studio through cmd and vcvarsall (vcvars: its vcvarsall.bat, flags as one command line); else
    cl the folder of a cl.exe of its own (flags split on blanks)"""
    obj = Path(work) / out
    if cl == MODERN:
        cmd = f'call "{vcvars}" x86 -vcvars_ver={TOOLS_VERSION} >nul && cl {flags} /Fo"{obj}" "{src_path}"'
        r = subprocess.run(f'cmd /s /c "{cmd}"', cwd=work, capture_output=True, text=True, errors="replace",
                           env={**os.environ, "VSLANG": "1033"})
        exe, args = "cl", (flags, f'/Fo"{obj}"', str(src_path))
    else:
        exe = Path(cl) / "cl.exe"
        if not exe.exists():
            raise FileNotFoundError(f"no cl.exe in {cl}")
        args = tuple(flags.split() + [f"/Fo{obj}", str(src_path)])
        r = subprocess.run([str(exe), *args], cwd=work, capture_output=True, text=True, errors="replace",
                           env=legacy_env(cl))
    output = (r.stdout + r.stderr).strip()
    data = obj.read_bytes() if not r.returncode and obj.exists() else None
    return CompileResult(data, output, (), str(exe), args)
