"""RETools for .NET / XNA / MonoGame games (rt net ..., rt xnb ...; see README.md, ".NET games").

    rt net setup                         install ilspycmd into tools/ilspycmd, build netkit into tools/netkit
    rt net info <asm>                    runtime, references, strong name, PDB, counts
    rt net decompile <asm> <outdir>      a compilable C# project (names of locals from the PDB, if any)
    rt net decompile <asm> -t <Type> | -m <member>    one type or member to stdout (--il: IL)
    rt net strings <asm> <out.jsonl> [--text-only]    {"_meta": {assembly, module, mvid}}, then every ldstr:
                                         {key, token, n, text, ui}; key = method full name + IL offset; token, n = the
                                         method's metadata token and which ldstr of it (for Harmony mods); ui = guess
    rt net strings-merge <old.jsonl> <new.jsonl> <out.jsonl>   carry "tr" to a new build: by key (same text), else by
                                         text when the old file has one translation for it; conflicts -> <out>.conflicts.jsonl
    rt net patch-strings <asm> <in.jsonl> <out-asm> [--partial] [--force]   replace ldstr by {"key","text","tr"}:
                                         any stale/missing/ambiguous key - nothing written (exit 3) unless --partial;
                                         a file from another build (mvid) - refused unless --force
    rt xnb info <file|dir> [--type REGEX]             XNB header, reader, compression; fonts: glyph range, texture
Nothing here needs a Ghidra project. Exit codes: 0 ok, 1 error, 3 done or refused with problems listed.
"""
import argparse
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TOOLS = ROOT / "tools"
ILSPY = TOOLS / "ilspycmd" / "ilspycmd.exe"
NETKIT = TOOLS / "netkit" / "netkit.dll"
NETKIT_SRC = ROOT / "netkit" / "netkit.csproj"
ILSPY_VERSION = "11.1.0.9782"  # the version checked with rt; a newer one: rt net setup --ilspy-version X


class NetError(Exception):
    pass


def _need(path, what):
    if not path.exists():
        raise NetError(f"{what} missing ({path}): rt net setup")


def _run(cmd, **kw):
    env = dict(os.environ, DOTNET_ROLL_FORWARD="Major", DOTNET_CLI_TELEMETRY_OPTOUT="1")
    return subprocess.run([str(c) for c in cmd], env=env, **kw).returncode


def setup(ilspy_version=ILSPY_VERSION):
    if not ILSPY.exists():
        if _run(["dotnet", "tool", "install", "ilspycmd", "--version", ilspy_version, "--tool-path", TOOLS / "ilspycmd"]):
            raise NetError("ilspycmd install failed (needs the dotnet SDK and nuget.org)")
    if _run(["dotnet", "publish", NETKIT_SRC, "-c", "Release", "-o", TOOLS / "netkit", "--nologo"]):
        raise NetError("netkit build failed")
    _run([ILSPY, "--version"])
    return 0


def netkit(*args):
    _need(NETKIT, "netkit")
    return _run(["dotnet", NETKIT, *args])


def decompile(asm, outdir=None, type_=None, member=None, il=False):
    _need(ILSPY, "ilspycmd")
    asm = Path(asm)
    cmd = [ILSPY, asm]
    if asm.with_suffix(".pdb").exists():
        cmd.append("--use-varnames-from-pdb")
    if type_:
        cmd += ["-t", type_]
    if member:
        cmd += ["-m", member]
    if il:
        cmd.append("-il")
    if outdir:
        Path(outdir).mkdir(parents=True, exist_ok=True)
        cmd += ["-o", outdir]
        if not (type_ or member):
            cmd.append("-p")
        return _run(cmd)
    # to stdout: ilspycmd writes a redirected stdout in the console code page (non-ASCII lost), so via a file
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        rc = _run(cmd + ["-o", tmp])
        for f in sorted(Path(tmp).rglob("*")):
            if f.is_file():
                sys.stdout.write(f.read_text(encoding="utf-8-sig"))
        return rc


# ---------------------------------------------------------------- strings
# SQL by its shape, not its first word: "Select item", "Delete", "Update available" are UI text
_SQL = (r"^\s*(select\s.+\sfrom\b|insert\s+(or\s+\w+\s+)?into\b|update\s+\w+\s+set\b|delete\s+from\b|"
        r"create\s+(table|index|unique)\b|drop\s+(table|index)\b|pragma\b)")
_NOT_TEXT = re.compile(_SQL + r"|^[\w./\\-]*$|^\W*$|\{\w+\}$", re.I)


_LETTERS = r"[^\W\d_]"  # a letter of any script


def looks_like_text(s):
    """Player-facing text, by guess: words with a space or sentence punctuation, not SQL / identifiers / paths."""
    s = s.strip()
    if _NOT_TEXT.search(s):
        # one capitalised word ("Cancel", "Accept.", "Отмена") is UI text
        return bool(re.fullmatch(rf"{_LETTERS}+[.!?]?", s)) and s[0].isupper() and s[1:].rstrip(".!?").islower()
    return bool(re.search(rf"{_LETTERS}{{2,}}", s)) and not s.startswith(("\\", "/", "*."))


def strings(asm, out, text_only=False):
    tmp = Path(str(out) + ".tmp")
    if netkit("strings", asm, tmp):
        raise NetError("netkit strings failed")
    n = k = 0
    with open(tmp, encoding="utf-8") as src, open(out, "w", encoding="utf-8", newline="\n") as dst:
        for line in src:
            e = json.loads(line)
            if "_meta" in e:
                dst.write(line)
                continue
            e["ui"] = looks_like_text(e["text"])
            n += 1
            if text_only and not e["ui"]:
                continue
            k += 1
            dst.write(json.dumps(e, ensure_ascii=False) + "\n")
    tmp.unlink()
    print(f"{k} of {n} strings -> {out}" + (" (ui only)" if text_only else f"; ui: guessed in 'ui'"))
    return 0


def _read_jsonl(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]


def strings_merge(old, new, out):
    """A translation made for one build onto another. By key when the text is the same; else by text, but only
    when every old translation of that text agrees - several different ones are a conflict for a person to settle
    (left untranslated in <out>, listed with their methods in <out>.conflicts.jsonl, exit 3)."""
    old = [e for e in _read_jsonl(old) if "_meta" not in e and e.get("tr")]
    by_key = {e["key"]: e for e in old}
    by_text = {}
    for e in old:
        by_text.setdefault(e["text"], {}).setdefault(e["tr"], []).append(e["key"])
    k = t = 0
    conflicts = []
    rows = _read_jsonl(new)
    for e in rows:
        if "_meta" in e:
            continue
        o = by_key.get(e["key"])
        if o and o["text"] == e["text"]:
            e["tr"] = o["tr"]; k += 1
            continue
        variants = by_text.get(e["text"])
        if not variants:
            continue
        if len(variants) == 1:
            e["tr"] = next(iter(variants)); t += 1
        else:
            conflicts.append({"key": e["key"], "text": e["text"],
                              "variants": [{"tr": tr, "keys": keys} for tr, keys in variants.items()]})
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        for e in rows:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")
    cf = Path(str(out) + ".conflicts.jsonl")
    if conflicts:
        with open(cf, "w", encoding="utf-8", newline="\n") as f:
            for c in conflicts:
                f.write(json.dumps(c, ensure_ascii=False) + "\n")
    elif cf.exists():
        cf.unlink()
    untranslated = sum(1 for e in rows if "_meta" not in e and not e.get("tr") and e.get("ui", True))
    print(f"{len(rows)} strings; translation carried by key {k}, by text {t}; conflicts {len(conflicts)}"
          + (f" -> {cf}" if conflicts else "") + f"; untranslated {untranslated} ui -> {out}")
    return 3 if conflicts else 0


# ---------------------------------------------------------------- XNB
class XnbFormatError(ValueError):
    pass


def _r7(b, i):
    n = s = 0
    while True:
        if i >= len(b) or s > 28:
            raise XnbFormatError(f"bad 7-bit integer at {i}")
        x = b[i]; i += 1
        n |= (x & 0x7F) << s; s += 7
        if x < 0x80:
            return n, i


def _count(b, i, item, limit=1 << 20):
    """An int32 count at i of items `item` bytes each that must fit in the rest of the file."""
    if i + 4 > len(b):
        raise XnbFormatError(f"truncated at {i}")
    n = struct.unpack_from("<i", b, i)[0]
    if not 0 <= n <= limit or i + 4 + n * item > len(b):
        raise XnbFormatError(f"bad count {n} at {i}")
    return n, i + 4


SURFACE = {0: "Color", 1: "Bgr565", 2: "Bgra5551", 3: "Bgra4444", 4: "Dxt1", 5: "Dxt3", 6: "Dxt5", 12: "Alpha8"}


def xnb_info(path):
    """One file's header and reader (and a font's glyphs); a malformed file gives {"file", "error"}, never raises."""
    try:
        b = Path(path).read_bytes()
    except OSError as e:
        return {"file": Path(path).name, "error": f"read: {e}"}
    if b[:3] != b"XNB":
        return {"file": Path(path).name, "error": "not XNB"}
    if len(b) < 10:
        return {"file": Path(path).name, "error": f"truncated header ({len(b)} bytes)"}
    r = {"file": Path(path).name, "platform": chr(b[3]), "version": b[4], "size": len(b),
         "compressed": "lz4" if b[5] & 0x40 else "lzx" if b[5] & 0x80 else None, "hidef": bool(b[5] & 1)}
    if r["compressed"]:
        return r
    try:
        i = 10
        n, i = _r7(b, i)
        if n > 256:
            raise XnbFormatError(f"{n} type readers")
        readers = []
        for _ in range(n):
            l, i = _r7(b, i)
            if i + l + 4 > len(b):
                raise XnbFormatError(f"reader name runs past the end at {i}")
            readers.append(b[i:i + l].decode("utf-8")); i += l + 4
        r["reader"] = readers[0].split(",")[0].split(".")[-1] if readers else None
        if r["reader"] == "SpriteFontReader":
            r.update(_font(b, i))
    except (XnbFormatError, IndexError, struct.error, UnicodeDecodeError) as e:
        r["error"] = f"{type(e).__name__}: {e}"
    return r


def _char(b, i):
    """A .NET BinaryWriter char (UTF-8, 1-3 bytes)."""
    if i >= len(b):
        raise XnbFormatError(f"truncated char at {i}")
    x = b[i]
    L = 1 if x < 0x80 else 2 if x < 0xE0 else 3
    return b[i:i + L].decode("utf-8"), i + L


def _font(b, i):
    _, i = _r7(b, i); _, i = _r7(b, i); _, i = _r7(b, i)  # shared resources, object reader, texture reader
    fmt, w, h, mips = struct.unpack_from("<4i", b, i); i += 16
    if not 0 <= mips <= 32:
        raise XnbFormatError(f"{mips} mip levels")
    for _ in range(mips):
        size, i = _count(b, i, 1, limit=len(b))
        i += size
    for _ in range(2):  # glyph and cropping rectangles
        _, i = _r7(b, i)
        cnt, i = _count(b, i, 16)
        i += 16 * cnt
    _, i = _r7(b, i)
    cnt, i = _count(b, i, 1)
    chars = []
    for _ in range(cnt):
        c, i = _char(b, i)
        chars.append(c)
    spacing_line, spacing = struct.unpack_from("<if", b, i); i += 8
    _, i = _r7(b, i)
    kern, i = _count(b, i, 12)
    i += 12 * kern
    default = None
    if i < len(b) and b[i]:
        default, i = _char(b, i + 1)
    cps = sorted(ord(c) for c in chars)
    ranges, s = [], cps[0] if cps else 0
    for a, z in zip(cps, cps[1:] + [None]):
        if z != a + 1:
            ranges.append(f"U+{s:04X}..U+{a:04X}" if a != s else f"U+{s:04X}"); s = z
    return {"texture": f"{w}x{h} {SURFACE.get(fmt, fmt)}", "glyphs": cnt, "ranges": ranges,
            "cyrillic": sum(0x400 <= c < 0x530 for c in cps), "line_spacing": spacing_line, "spacing": spacing,
            "default_char": default}


def xnb(target, type_re=None):
    p = Path(target)
    files = sorted(p.rglob("*.xnb")) if p.is_dir() else [p]
    if not files:
        raise NetError(f"no .xnb in {p}")
    stats, errors = {}, 0
    for f in files:
        r = xnb_info(f)
        key = r.get("reader") or ("compressed:" + r["compressed"] if r.get("compressed") else "error")
        stats[key] = stats.get(key, 0) + 1
        if "error" in r:
            errors += 1
            if len(files) > 1:  # listed whatever the filter: a broken file is never silent
                print(json.dumps(r, ensure_ascii=False))
                continue
        if type_re and not re.search(type_re, str(key), re.I):
            continue
        if len(files) == 1 or type_re:
            print(json.dumps(r, ensure_ascii=False))
    if len(files) > 1:
        print(json.dumps({"files": len(files), "by_reader": stats, "errors": errors}, ensure_ascii=False))
    return 3 if errors else 0


# ---------------------------------------------------------------- CLI
def main(argv):
    ap = argparse.ArgumentParser(prog="rt", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    top = ap.add_subparsers(dest="group", required=True)
    net = top.add_parser("net").add_subparsers(dest="cmd", required=True)
    s = net.add_parser("setup"); s.add_argument("--ilspy-version", default=ILSPY_VERSION)
    s = net.add_parser("info"); s.add_argument("asm")
    s = net.add_parser("decompile"); s.add_argument("asm"); s.add_argument("outdir", nargs="?")
    s.add_argument("-t", "--type"); s.add_argument("-m", "--member"); s.add_argument("--il", action="store_true")
    s = net.add_parser("strings"); s.add_argument("asm"); s.add_argument("out"); s.add_argument("--text-only", action="store_true")
    s = net.add_parser("strings-merge"); s.add_argument("old"); s.add_argument("new"); s.add_argument("out")
    s = net.add_parser("patch-strings"); s.add_argument("asm"); s.add_argument("input"); s.add_argument("out")
    s.add_argument("--partial", action="store_true", help="write the good replacements despite stale/missing/ambiguous")
    s.add_argument("--force", action="store_true", help="accept a strings file exported from another build")
    x = top.add_parser("xnb").add_subparsers(dest="cmd", required=True)
    s = x.add_parser("info"); s.add_argument("target"); s.add_argument("--type")
    a = ap.parse_args(argv)
    try:
        if a.group == "xnb":
            return xnb(a.target, a.type)
        c = a.cmd
        if c == "setup":
            return setup(a.ilspy_version)
        if c == "info":
            return netkit("info", a.asm)
        if c == "decompile":
            if not (a.outdir or a.type or a.member):
                raise NetError("decompile: an output folder, or -t/-m for one type/member")
            return decompile(a.asm, a.outdir, a.type, a.member, a.il)
        if c == "strings":
            return strings(a.asm, a.out, a.text_only)
        if c == "strings-merge":
            return strings_merge(a.old, a.new, a.out)
        if c == "patch-strings":
            return netkit("patch-strings", a.asm, a.input, a.out,
                          *(["--partial"] if a.partial else []), *(["--force"] if a.force else []))
    except NetError as e:
        print(f"rt: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
