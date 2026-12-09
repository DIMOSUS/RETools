"""Set RETools up on a fresh Windows machine: .venv, Ghidra and Temurin JDK in tools/, .mcp.json; optionally the .NET kit
and a selftest project. Standard library only; run it with the Python that .venv should use (3.10+):

    py -3.12 setup.py                      # .venv + Ghidra + JDK + .mcp.json
    py -3.12 setup.py --net                # + ilspycmd and netkit for .NET games (needs the dotnet SDK 8+)
    py -3.12 setup.py --selftest           # + projects/selftest from an x86 exe for tests/integration.py
    py -3.12 setup.py --equiv              # + unicorn (PyPI, pinned) in .venv for rt_equiv's emulator
    py -3.12 setup.py --check              # only say what is there and what is missing

Downloads come from the projects' own GitHub releases and are checked against the SHA-256 pinned below before
they are unpacked. What is already in place is left alone, so a second run only does what is missing.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TOOLS = ROOT / "tools"
VENV_PY = ROOT / ".venv" / "Scripts" / "python.exe"

# the versions rt.py is checked with (GHIDRA / JDK at the top of rt.py name the same folders)
DOWNLOADS = [
    {"what": "Ghidra 12.1.4 (Apache 2.0)",
     "dir": "ghidra_12.1.4_PUBLIC",
     "url": "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.4_build/"
            "ghidra_12.1.4_PUBLIC_20260921.zip",
     "sha256": "ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db",
     "size": 569649598},
    {"what": "Eclipse Temurin JDK 21.0.12.1+1 x64 (GPLv2 + Classpath Exception)",
     "dir": "jdk-21.0.12.1+1",
     "url": "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.12.1%2B1/"
            "OpenJDK21U-jdk_x64_windows_hotspot_21.0.12.1_1.zip",
     "sha256": "f9d6e191ab098c0d416e7d588a24420a8621cd2f4720dab2459b8b7b2d2d8b4e",
     "size": 205073461},
]
SELFTEST_EXE = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "SysWOW64" / "cmd.exe"  # x86, a few hundred functions


class SetupError(Exception):
    pass


def say(msg):
    print(f"setup: {msg}", flush=True)


# ---------------------------------------------------------------- downloads
def download(url, dest, size=None):
    part = dest.with_name(dest.name + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": "RETools-setup"})
    with urllib.request.urlopen(req, timeout=60) as r, open(part, "wb") as f:
        total = size or int(r.headers.get("Content-Length") or 0)
        done, shown = 0, -1
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            f.write(chunk)
            done += len(chunk)
            pct = done * 100 // total if total else -1
            if pct >= 0 and pct // 10 != shown:
                shown = pct // 10
                print(f"  {done >> 20} / {total >> 20} MB", flush=True)
    part.replace(dest)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch_tool(d, keep_zip=False):
    """Download, check and unpack one archive into tools/<dir>; the folder appears only when all of it is there."""
    target = TOOLS / d["dir"]
    if target.exists():
        say(f"{d['dir']}: already there")
        return
    TOOLS.mkdir(exist_ok=True)
    cache = TOOLS / "_downloads"
    cache.mkdir(exist_ok=True)
    archive = cache / d["url"].rsplit("/", 1)[1]
    if archive.exists() and sha256(archive) != d["sha256"]:
        archive.unlink()  # a stale or broken file from an earlier run
    if not archive.exists():
        say(f"downloading {d['what']}\n  {d['url']}")
        download(d["url"], archive, d["size"])
    got = sha256(archive)
    if got != d["sha256"]:
        archive.unlink()
        raise SetupError(f"{archive.name}: SHA-256 {got}, expected {d['sha256']} - file removed, nothing unpacked")
    say(f"{archive.name}: SHA-256 ok, unpacking")
    tmp = TOOLS / f".unpack-{d['dir']}"
    if tmp.exists():
        shutil.rmtree(tmp)
    with zipfile.ZipFile(archive) as z:
        z.extractall(tmp)
    inner = tmp / d["dir"]
    if not inner.is_dir():
        found = ", ".join(p.name for p in tmp.iterdir())
        shutil.rmtree(tmp)
        raise SetupError(f"{archive.name}: no folder {d['dir']} inside (found: {found})")
    inner.replace(target)
    shutil.rmtree(tmp)
    if not keep_zip:
        archive.unlink()
        if not any(cache.iterdir()):
            cache.rmdir()
    say(f"{d['dir']}: ready")


# ---------------------------------------------------------------- steps
def make_venv():
    if VENV_PY.exists():
        say(".venv: already there")
        return
    if sys.version_info < (3, 10):
        raise SetupError(f"Python 3.10+ needed for .venv, this is {sys.version.split()[0]}: run it with py -3.12")
    say(f".venv from Python {sys.version.split()[0]} (standard library only, no packages)")
    subprocess.run([sys.executable, "-m", "venv", str(ROOT / ".venv")], check=True)


def write_mcp_json():
    """.mcp.json for Claude Code sessions in this folder; other projects copy the block (README, "MCP")."""
    f = ROOT / ".mcp.json"
    if f.exists():
        say(".mcp.json: already there")
        return
    cfg = {"mcpServers": {"retools": {"command": VENV_PY.as_posix(),
                                      "args": ["-X", "utf8", (ROOT / "mcp_server.py").as_posix()]}}}
    f.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    say(".mcp.json written")


def net_setup(ilspy_version=None):
    if not shutil.which("dotnet"):
        raise SetupError("--net needs the dotnet SDK 8+ (winget install Microsoft.DotNet.SDK.8), then run again")
    sdks = subprocess.run(["dotnet", "--list-sdks"], capture_output=True, text=True).stdout.split()
    if not any(s[0].isdigit() and int(s.split(".")[0]) >= 8 for s in sdks if "." in s):
        raise SetupError("--net needs the dotnet SDK 8+, dotnet --list-sdks shows none (winget install Microsoft.DotNet.SDK.8)")
    cmd = [str(VENV_PY), str(ROOT / "rt.py"), "net", "setup"] + (["--ilspy-version", ilspy_version] if ilspy_version else [])
    if subprocess.run(cmd).returncode:
        raise SetupError("rt net setup failed (output above)")


def selftest(exe):
    if (ROOT / "projects" / "selftest" / "rt.json").exists():
        say("projects/selftest: already there")
        return
    exe = Path(exe)
    if not exe.exists():
        raise SetupError(f"--selftest: no {exe}; give an x86 exe: --selftest <path>")
    say(f"projects/selftest from {exe} (Ghidra auto-analysis, a minute or more)")
    if subprocess.run([str(VENV_PY), str(ROOT / "rt.py"), "new", "selftest", str(exe)]).returncode:
        raise SetupError("rt new selftest failed (output above)")


UNICORN = "unicorn==2.1.4"  # rt_equiv's emulator, tested with this one


def equiv_setup():
    say(f".venv: {UNICORN} from PyPI (rt_equiv)")
    subprocess.run([str(VENV_PY), "-m", "pip", "install", "--disable-pip-version-check", UNICORN], check=True)


def has_unicorn():
    return VENV_PY.exists() and subprocess.run([str(VENV_PY), "-c", "import unicorn"],
                                               capture_output=True).returncode == 0


def check():
    rows = [(".venv", VENV_PY.exists())] + [(f"tools/{d['dir']}", (TOOLS / d["dir"]).exists()) for d in DOWNLOADS]
    rows += [("tools/ilspycmd (--net)", (TOOLS / "ilspycmd" / "ilspycmd.exe").exists()),
             ("tools/netkit (--net)", (TOOLS / "netkit" / "netkit.dll").exists()),
             ("dotnet on PATH (--net)", bool(shutil.which("dotnet"))),
             (".mcp.json", (ROOT / ".mcp.json").exists()),
             ("projects/selftest (--selftest)", (ROOT / "projects" / "selftest" / "rt.json").exists()),
             ("unicorn in .venv (--equiv)", has_unicorn())]
    for name, ok in rows:
        print(f"  {'ok     ' if ok else 'missing'}  {name}")
    return 0 if all(ok for name, ok in rows[:1 + len(DOWNLOADS)]) else 3


def main():
    ap = argparse.ArgumentParser(description="RETools setup: .venv, Ghidra, JDK (and optionally the .NET kit)")
    ap.add_argument("--net", action="store_true", help="also ilspycmd + netkit for .NET games (dotnet SDK 8+)")
    ap.add_argument("--ilspy-version", help="ilspycmd version for --net (default: the one rt_net.py is checked with)")
    ap.add_argument("--selftest", nargs="?", const=str(SELFTEST_EXE), metavar="EXE",
                    help=f"also projects/selftest for tests/integration.py (default exe: {SELFTEST_EXE})")
    ap.add_argument("--keep-downloads", action="store_true", help="keep the archives in tools/_downloads")
    ap.add_argument("--equiv", action="store_true", help=f"also {UNICORN} in .venv (rt_equiv's emulator)")
    ap.add_argument("--check", action="store_true", help="only report what is there")
    a = ap.parse_args()
    if os.name != "nt":
        say("note: rt runs Ghidra through analyzeHeadless.bat and .venv\\Scripts - Windows only for now")
    if a.check:
        return check()
    try:
        make_venv()
        for d in DOWNLOADS:
            fetch_tool(d, a.keep_downloads)
        write_mcp_json()
        if a.net:
            net_setup(a.ilspy_version)
        if a.selftest:
            selftest(a.selftest)
        if a.equiv:
            equiv_setup()
    except SetupError as e:
        say(f"error: {e}")
        return 1
    except (OSError, subprocess.CalledProcessError) as e:
        say(f"error: {e}")
        return 1
    say("done. Next: rt new <name> <program.exe> (see README.md)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
