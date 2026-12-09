"""The coverage collector must not change what the program does: a tiny program (built here with MSVC, x64 and x86)
breaks into its own __try/__except with DebugBreak() and calls a watched function - under the collector its handler
must still run, and the function must be seen entered.

    .venv\\Scripts\\python.exe tests\\collector_exceptions.py
Exit 0 - both architectures behave as without the collector.
"""
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
import cov_collect  # noqa: E402
from compile_header import vcvars  # noqa: E402

SRC = r"""
#include <windows.h>
#include <stdio.h>
__declspec(noinline) int watched(int x) { return x * 3 + 1; }
int main(int argc, char **argv) {
  int handled = 0;
  __try { DebugBreak(); } __except (EXCEPTION_EXECUTE_HANDLER) { handled = 1; }
  int v = watched(argc);
  FILE *f = fopen(argv[1], "w");
  fprintf(f, "%d %d\n", handled, v);
  fclose(f);
  return 0;
}
"""


def build(d, arch):
    exe = d / f"brk_{arch}.exe"
    cmd = (f'call "{vcvars()}" {arch} >nul && cl /nologo /O1 "{d / "brk.c"}" /Fo"{d / ("brk_" + arch + ".obj")}" '
           f'/Fe"{exe}" /link /FIXED /MAP:"{d / ("brk_" + arch + ".map")}"')
    r = subprocess.run(f'cmd /s /c "{cmd}"', capture_output=True, text=True, cwd=d, errors="replace")
    if r.returncode:
        raise SystemExit(r.stdout + r.stderr)
    return exe


def entry_of(mapfile, exe):
    """(image base, address of watched, its first byte in the file)"""
    text = mapfile.read_text(errors="replace")
    base = int(re.search(r"Preferred load address is ([0-9a-fA-F]+)", text).group(1), 16)
    at = int(re.search(r"^\s*\S+\s+_?watched\s+([0-9a-fA-F]+)", text, re.M).group(1), 16)
    pe = exe.read_bytes()
    off = struct.unpack_from("<I", pe, 0x3C)[0]
    nsec, optsize = struct.unpack_from("<H", pe, off + 6)[0], struct.unpack_from("<H", pe, off + 20)[0]
    rva = at - base
    for i in range(nsec):
        sh = off + 24 + optsize + 40 * i
        vsize, vaddr, rsize, raw = struct.unpack_from("<IIII", pe, sh + 8)
        if vaddr <= rva < vaddr + max(vsize, rsize):
            return base, at, pe[raw + rva - vaddr]
    raise SystemExit("watched: not in a section")


def run(arch):
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        (d / "brk.c").write_text(SRC, encoding="ascii")
        exe = build(d, arch)
        base, at, first = entry_of(d / f"brk_{arch}.map", exe)
        out = d / "out.txt"
        c = cov_collect.Collector([(at, first)], exe.name.lower(), base, str(d / "cov.txt"), 30, False, log=lambda s: None)
        r = c.launch(f'"{exe}" "{out}"', str(d))
        got = out.read_text().split() if out.exists() else []
        ok = r["exited"] and r["entered"] == 1 and got == ["1", "7"]
        print(f"{'ok  ' if ok else 'FAIL'} {arch}: the program's own handler ran ({got[:1]}), watched entered "
              f"{r['entered']} of {r['watched']}, exited {r['exited']}")
        return ok


if __name__ == "__main__":
    sys.exit(0 if all([run("x64"), run("x86")]) else 1)
