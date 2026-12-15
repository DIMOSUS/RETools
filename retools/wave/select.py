"""What a wave writes next: the functions the solution does not have yet as batches (batches), and the program's classes
found by the vtables its code stores (classes)."""
import csv
import json
import re

from retools.wave import sources
from retools.wave.config import WaveError, rows
from retools.wave.image import Image, disassembler, hints, scan

SKIP_ORIGINS = {"runtime", "third_party", "import_thunk"}
GAP = 0x1000  # own functions further apart than this are another translation unit's
KINDS = ("class", "cohort", "leaf", "clean", "any")


def inventory(cfg):
    """{entry: row} of gen/functions.tsv"""
    with open(cfg.gen / "functions.tsv", encoding="utf-8-sig") as f:
        return {int(r["entry"], 16): r for r in csv.DictReader(f, delimiter="\t")}


def origins(cfg):
    """{entry: origin} of evidence/origins.jsonl (library code, import thunks), {} without it"""
    return {int(r["entry"], 16): r["origin"] for r in rows(cfg.evidence / "origins.jsonl")}


def taken(cfg, wave=None):
    """the entries that have a source: in src/ (src/unproven too), or in another wave - written once, it waits there
    for its admission or review"""
    return set(sources.replaced(cfg.naming, cfg.src, *(s for s in cfg.wave_sources() if s.parent.name != wave)))


def rank(blockers):
    b = set(blockers)
    return 0 if not b else 1 if b == {"stackaddr"} else 2 if "icall" not in b else 3


# ---------------------------------------------------------------- classes
def slots(img, vt, entries, limit=200):
    out = []
    for k in range(limit):
        w = img.dword(vt + 4 * k)
        if w not in entries:
            break
        out.append(w)
    return out


def find_vtables(sizes, entries, img):
    """{vtable: {"slots": [entry...], "stores": {function: count}}} of every `MOV dword ptr [reg(+disp)], imm32` whose
    immediate lies in a read-only section and points at function entries - no RTTI needed"""
    from capstone import x86
    code, ro = img.code(), img.read_only()
    md = disassembler(True)
    found = {}
    for ea in sorted(entries):
        size = sizes.get(ea, 0)
        if not size or not any(lo <= ea < hi for lo, hi in code):
            continue
        for ins in md.disasm(img.read(ea, size), ea):
            if ins.mnemonic != "mov" or len(ins.operands) != 2:
                continue
            d, s = ins.operands
            if d.type != x86.X86_OP_MEM or s.type != x86.X86_OP_IMM or d.size != 4 or d.mem.base == 0:
                continue
            vt = s.imm & 0xFFFFFFFF
            if not any(lo <= vt < hi for lo, hi in ro):
                continue
            if vt not in found:
                sl = slots(img, vt, entries)
                found[vt] = {"slots": sl, "stores": {}} if sl else None
            if found[vt] is not None:
                found[vt]["stores"][ea] = found[vt]["stores"].get(ea, 0) + 1
    return {vt: c for vt, c in found.items() if c is not None}


def own_span(found, vt):
    """(lo, hi, own members) of the class at vt: its functions no other vtable has (an inherited slot points at a base
    class's code, often far away), the run of them that lies together (gaps under GAP) around its constructor - the
    class's own translation unit, by address"""
    shared = {}
    for c in found.values():
        for m in set(c["slots"]):
            shared[m] = shared.get(m, 0) + 1
    c = found[vt]
    own = sorted({m for m in c["slots"] if shared.get(m, 0) == 1} | set(c["stores"]))
    if not own:
        return None
    runs, run = [], [own[0]]
    for m in own[1:]:
        if m - run[-1] > GAP:
            runs.append(run)
            run = []
        run.append(m)
    runs.append(run)
    best = max([r for r in runs if set(r) & set(c["stores"])] or runs, key=len)
    return best[0], best[-1], set(best)


def classes(cfg, sizes, img):
    inv, orig, done = inventory(cfg), origins(cfg), taken(cfg)
    entries = set(inv)
    mark = cfg.score_global.to_bytes(4, "little") if cfg.score_global is not None else None
    found = find_vtables(sizes, entries, img)
    out = []
    for vt, c in found.items():
        span = own_span(found, vt)
        if span is None:
            continue
        live = [m for m in sorted(entries) if span[0] <= m <= span[1] and orig.get(m) not in SKIP_ORIGINS]
        left = [m for m in live if m not in done and not (inv[m].get("not_replaceable") or "").strip()]
        out.append({"vtable": f"0x{vt:08x}", "slots": len(c["slots"]),
                    "constructors": [f"0x{m:08x}" for m in c["stores"]],
                    "members": [f"0x{m:08x}" for m in live], "left": [f"0x{m:08x}" for m in left],
                    "bytes_left": sum(sizes.get(m, 0) for m in left),
                    "score": sum(1 for m in left if mark in img.read(m, sizes.get(m, 0))) if mark else 0,
                    "names": sorted({inv[m]["name"] for m in live if "::" in (inv[m].get("name") or "")})[:6]})
    return out


def show_classes(cfg, top=40, scored=False, as_json=False):
    if scored and cfg.score_global is None:
        raise WaveError("--scored: the project names no global to count (rt.json wave.score_global)")
    sizes = {int(e[0], 16): int(e[1]) for e in cfg.bridge().call("funclist")}
    found = [c for c in classes(cfg, sizes, Image(cfg.binary)) if c["left"] and (c["score"] or not scored)]
    found.sort(key=lambda c: -c["bytes_left"])
    if as_json:
        print(json.dumps(found[:top], indent=1))
        return
    print(f"{len(found)} classes with functions left")
    for c in found[:top]:
        print(f"{c['vtable']}  slots {c['slots']:3}  left {len(c['left']):3}/{len(c['members']):3}  "
              f"{c['bytes_left']:6} B  " + (f"score {c['score']:2}  " if cfg.score_global is not None else "")
              + " ".join(c["names"][:3]))


# ---------------------------------------------------------------- batches
def parse_starts(text):
    """[[(lo, hi or None)...]...]: what --start names, a batch each. 0x401000 is everything from there on,
    0x401000..0x402000 the functions that start within (both ends included), A..B+C..D two such spans in one batch"""
    out = []
    for item in text.split(","):
        spans = []
        for part in item.split("+"):
            lo, dots, hi = part.partition("..")
            try:
                spans.append((int(lo, 16), int(hi, 16) if dots else None))
            except ValueError:
                raise WaveError(f"--start {part!r}: an address or a span like 0x401000..0x402000") from None
            if dots and spans[-1][1] < spans[-1][0]:
                raise WaveError(f"--start {part!r}: the span ends before it starts")
        if len(spans) > 1 and any(hi is None for _, hi in spans):
            raise WaveError(f"--start {item!r}: only spans (A..B) can be joined")
        out.append(spans)
    return out


def split(todo, kind, starts, spans, per_batch, count):
    """the candidates (in address order) as batches: one per class span (its members first, then the other functions
    of the span), one per start (parse_starts; a span is taken whole, whatever per_batch), else count of them cut
    into batches"""
    ea = lambda r: int(r["addr"], 16)
    groups, have = [], set()
    if kind == "class":
        for lo, hi, members in spans:
            g = [r for r in todo if lo <= ea(r) <= hi and r["addr"] not in have]
            g.sort(key=lambda r: (ea(r) not in members, ea(r)))
            groups.append(sorted(g[:per_batch], key=ea))
            have |= {r["addr"] for r in groups[-1]}
    elif len(starts) > 1 or any(hi is not None for s in starts for _, hi in s):
        for s in starts:
            g = [r for r in todo if any(ea(r) >= lo and (hi is None or ea(r) <= hi) for lo, hi in s)
                 and r["addr"] not in have]
            groups.append(g if s[0][1] is not None else g[:per_batch])
            have |= {r["addr"] for r in groups[-1]}
    else:
        if kind == "any":
            todo = sorted(todo, key=lambda r: (rank(r["blockers"]), ea(r)))
        groups = [todo[:count][k:k + per_batch] for k in range(0, min(count, len(todo)), per_batch)]
    return [g for g in groups if g]


def batches(cfg, wave, kind="cohort", start="0", count=20, per_batch=10, min_bytes=12, max_bytes=None):
    """build/waves/<wave>/batch_<kk>.jsonl: the next functions without a source that take the entry jump and are no
    library code, neighbours together (MSVC lays out a source file's functions together). kind: class - start names
    vtables, a batch each; cohort - everything from each start address on; leaf, clean, any - scattered functions by
    what the checker takes (no callees and no blockers; no blockers; everything, the easiest first)"""
    b, img = cfg.bridge(), Image(cfg.binary)
    sizes = {int(e[0], 16): (int(e[1]), e[3]) for e in b.call("funclist")}
    inv, done, orig = inventory(cfg), taken(cfg, wave), origins(cfg)
    starts = parse_starts(start)
    if kind == "class" and any(hi is not None for s in starts for _, hi in s):
        raise WaveError("--kind class: --start names vtables, not spans")
    max_bytes = max_bytes or (2000 if kind in ("cohort", "class") else 400)
    spans = []
    if kind == "class":
        found = find_vtables({k: v[0] for k, v in sizes.items()}, set(inv), img)
        for vt in (s[0][0] for s in starts):
            if vt not in found:
                raise WaveError(f"0x{vt:08x}: no vtable the program's code stores")
            span = own_span(found, vt)
            if span is None:
                raise WaveError(f"0x{vt:08x}: every slot is another class's too")
            spans.append(span)
    first = min(s[0] for s in spans) if spans else min(lo for s in starts for lo, _ in s)
    todo = []
    for ea in sorted(inv):
        if ea < first or ea in done or (inv[ea].get("not_replaceable") or "").strip() or orig.get(ea) in SKIP_ORIGINS:
            continue
        size, name = sizes.get(ea, (0, inv[ea]["name"]))
        if re.match(r"(Catch|Unwind)[_@]", name or "") or not min_bytes <= size <= max_bytes:
            continue  # (a catch block, an unwind funclet: part of its function)
        callees, blockers = scan(img, ea, size)
        if kind == "leaf" and (callees or blockers) or kind == "clean" and blockers:
            continue
        todo.append({"addr": f"0x{ea:08x}", "name": name, "size": size, "callees": [f"0x{c:08x}" for c in callees],
                     "blockers": blockers})
    groups = split(todo, kind, starts, spans, per_batch, count)
    large = [f"0x{m:08x}" for _, _, members in spans for m in sorted(members)
             if m not in done and sizes.get(m, (0,))[0] > max_bytes]
    if not groups:
        raise WaveError("no function left to write there" + (
            f" but {', '.join(large)}, past --max-bytes {max_bytes}" if large else ""))
    out = cfg.wave(wave)
    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob("batch_*.jsonl"):
        old.unlink()
    for n, g in enumerate(groups, 1):
        print(f"batch_{n:02d}: {len(g)} functions, {sum(r['size'] for r in g)} bytes")
        for r in g:
            floats, st0 = hints(img, int(r["addr"], 16), r["size"])
            abi = b.call("abi", at=r["addr"])
            r["hints"] = {"float_args": floats, "st0_result": st0,
                          "eax_used": (abi.get("eax_after_call") or {}).get("used")}
            r |= {k: abi.get(k) for k in ("signature", "signature_source", "suggested", "confidence", "eax_after_call")}
            print(f"  {r['addr']} {r['size']:4} {r['confidence'] or '-':6} {r['suggested']}"
                  + (f"  [{','.join(r['blockers'])}]" if r["blockers"] else "")
                  + (f"  calls {len(r['callees'])}" if r["callees"] else ""))
        (out / f"batch_{n:02d}.jsonl").write_text("".join(json.dumps(r) + "\n" for r in g), encoding="utf-8")
    if large:  # a large function takes a batch's time
        (out / "large.txt").write_text("".join(x + "\n" for x in large), encoding="utf-8")
        print(f"large members left for writers of their own: {' '.join(large)}")
    print(f"{sum(map(len, groups))} functions in {out}")
    return groups
