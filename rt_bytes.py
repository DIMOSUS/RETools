r"""Two small tools on a PE file's bytes:

rt ptrtables [--min 2] [--funcs F] [-o tables.tsv]
    the tables of code pointers in the project's binary found by their shape - runs of at least --min dwords in its
    data sections, each the entry of a function of the database: vtables of classes without RTTI, callback and
    dispatch tables. Per table: its address, its length, its slots (address and name); a slot whose function has
    Ghidra's own name (FUN_) is a method nobody has read yet. The function list comes from the bridge, or from F
    (rt functions -l N output, or RtExportDecomp's functions.tsv).

rt bytepatch IN OUT TABLE [ID ...]
    byte patches onto a copy of a built exe: TABLE is a TSV with the columns id, address, old, new (hex bytes; more
    columns are notes). Each patch checks that the bytes at its address are the old ones first; one that finds other
    bytes (the function was replaced, another build) refuses the whole run and OUT is not written. Without IDs every
    row of the table. Standard library and retools.formats.pe."""
import struct
import sys
from pathlib import Path

from retools.formats import pe

EXEC, DISCARD = 0x20000000, 0x02000000


# ---------------------------------------------------------------- pointer tables
def pointer_tables(data, entries, min_run=2):
    """[(table address, [(slot address, target)])] - runs of pointers (4 bytes, 8 in a PE32+ image) in the data
    sections (not code, not discardable, not the resources) each of which is in entries"""
    lay = pe.parse(data)
    rsrc = lay.directory(2)[0]
    fmt, step = ("<Q", 8) if lay.magic == pe.PE32_PLUS else ("<I", 4)
    out = []
    for s in lay.sections:
        if s.chars & (EXEC | DISCARD) or (rsrc and s.rva <= rsrc < s.rva + max(s.vsize, 1)):
            continue
        body = s.loaded(data)
        va = lay.image_base + s.rva
        run = []
        for off in range(0, len(body) - step + 1, step):
            v = struct.unpack_from(fmt, body, off)[0]
            if v in entries:
                run.append((va + off, v))
                continue
            if len(run) >= min_run:
                out.append((run[0][0], run))
            run = []
        if len(run) >= min_run:
            out.append((run[0][0], run))
    return out


def ptrtables_cli(cfg, a, rt):
    import rt_pair
    funcs = rt_pair.function_list(rt, cfg, a.funcs)
    names = {f[0]: f[1] for f in funcs}
    data = Path(cfg["binary"]).read_bytes()
    tables = pointer_tables(data, names, a.min)
    unnamed = {t for _, run in tables for _, t in run if names[t].startswith("FUN_")}
    lines = ["table\tslots\tunnamed\ttargets"]
    for at, run in tables:
        n = sum(1 for _, t in run if names[t].startswith("FUN_"))
        lines.append(f"0x{at:08x}\t{len(run)}\t{n}\t" + " ".join(f"0x{t:08x}:{names[t]}" for _, t in run))
    text = "\n".join(lines) + "\n"
    if a.out:
        Path(a.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stdout.write(text)
    print(f"{len(tables)} tables, {sum(len(r) for _, r in tables)} slots, {len(unnamed)} unnamed functions (FUN_) "
          f"among them" + (f"; {a.out}" if a.out else ""), file=sys.stderr)
    return 0


# ---------------------------------------------------------------- byte patches
def file_offset(lay, va, size):
    """the file offset of [va, va + size): inside one section's raw data"""
    rva = va - lay.image_base
    for s in lay.sections:
        if s.rva <= rva and rva + size <= s.rva + min(s.vsize or s.raw_size, s.raw_size):
            return s.raw_offset + rva - s.rva
    raise ValueError(f"0x{va:08x}: not in the file's sections")


def read_table(path):
    """[(id, address, old, new)] of a patch table (a header line, then id, address, old, new, notes...)"""
    rows = []
    for n, ln in enumerate(Path(path).read_text(encoding="utf-8-sig").splitlines(), 1):
        p = ln.split("\t")
        if not ln.strip() or p[0].lower() == "id":
            continue
        if len(p) < 4:
            raise ValueError(f"{path}:{n}: id, address, old, new separated by tabs")
        old, new = bytes.fromhex(p[2]), bytes.fromhex(p[3])
        if len(old) != len(new) or not old:
            raise ValueError(f"{path}:{n}: {p[0]}: old and new of one length")
        rows.append((p[0], int(p[1], 16), old, new))
    return rows


def apply_patches(data, rows, want=()):
    """(the patched bytes, [done lines], [refusals])"""
    d = bytearray(data)
    lay = pe.parse(data)
    done, bad = [], []
    ids = {r[0] for r in rows}
    for pid, va, old, new in rows:
        if want and pid not in want:
            continue
        try:
            k = file_offset(lay, va, len(old))
        except ValueError as e:
            bad.append(f"{pid}: {e}")
            continue
        have = bytes(d[k:k + len(old)])
        if have != old:
            bad.append(f"{pid} 0x{va:08x}: expected {old.hex(' ')}, found {have.hex(' ')}")
            continue
        d[k:k + len(new)] = new
        done.append(f"{pid} 0x{va:08x}: {old.hex(' ')} -> {new.hex(' ')}")
    if set(want) - ids:
        bad.append(f"unknown ids: {', '.join(sorted(set(want) - ids))}")
    return bytes(d), done, bad


def bytepatch_cli(a, rt):
    try:
        src, dst = Path(a.input), Path(a.output)
        if src.resolve() == dst.resolve():
            raise ValueError("OUT must be another file (IN stays as it is)")
        data, done, bad = apply_patches(src.read_bytes(), read_table(a.table), a.ids or ())
    except (ValueError, OSError, pe.PeError) as e:
        raise rt.RtError(f"bytepatch: {e}") from e
    if bad:
        raise rt.RtError("bytepatch: refused, nothing written:\n  " + "\n  ".join(bad))
    dst.write_bytes(data)
    print(f"{dst}: {len(done)} patches\n  " + "\n  ".join(done))
    return 0
