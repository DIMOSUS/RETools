"""Compile a header made by `rt header` with MSVC (found through vswhere), as C++ for x86 by default.

    .venv\\Scripts\\python.exe tests\\compile_header.py <header.h> [--arch x86|x64] [--std c++17]
Exit 0 - it compiles; the compiler's messages otherwise.
"""
import argparse
import subprocess
import sys
import tempfile
from pathlib import Path

VSWHERE = Path(r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe")


def vcvars():
    if not VSWHERE.exists():
        sys.exit("no vswhere: Visual Studio (with C++) is not installed")
    vs = subprocess.run([str(VSWHERE), "-latest", "-products", "*", "-requires",
                         "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"],
                        capture_output=True, text=True).stdout.strip()
    if not vs:
        sys.exit("no Visual Studio with the C++ tools")
    return Path(vs) / "VC" / "Auxiliary" / "Build" / "vcvarsall.bat"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("header")
    ap.add_argument("--arch", default="x86")
    ap.add_argument("--std", default="c++17")
    a = ap.parse_args()
    header = Path(a.header).resolve()
    with tempfile.TemporaryDirectory() as d:
        src = Path(d) / "use_header.cpp"
        src.write_text(f'#include "{header}"\nint main() {{ return 0; }}\n', encoding="utf-8")
        cmd = (f'call "{vcvars()}" {a.arch} >nul && cl /nologo /c /TP /std:{a.std} /W3 /EHsc '
               f'/Fo"{Path(d) / "use_header.obj"}" "{src}"')
        # one command line, not a list: Python would escape the inner quotes as \" - cmd does not read that
        r = subprocess.run(f'cmd /s /c "{cmd}"', capture_output=True, text=True, cwd=d, errors="replace",
                           env={**__import__("os").environ, "VSLANG": "1033"})
    out = (r.stdout + r.stderr).strip()
    errors = [ln for ln in out.splitlines() if ": error" in ln or "fatal error" in ln]
    warnings = [ln for ln in out.splitlines() if ": warning" in ln]
    print(f"{header.name}: {'compiles' if r.returncode == 0 else 'does not compile'}; "
          f"{len(errors)} errors, {len(warnings)} warnings")
    for ln in (errors + warnings)[:40]:
        print("  " + ln)
    return r.returncode


if __name__ == "__main__":
    sys.exit(main())
