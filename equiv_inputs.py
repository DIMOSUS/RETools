"""rt equiv fuzz | input: inputs made from the game's snapshots, for the branches the game never ran.

An input is a snapshot of the game with some values replaced - bytes the original reads (an argument word, a field
of an object, a global) or an argument register - never one made up from nothing: what it points at, what it holds
besides, is the game's. It is admissible when the original runs on it to its return and reads no memory the snapshot
does not hold (a replaced pointer that leads nowhere is not an input). On an admissible input the original and the
new code are compared as on any snapshot.

- fuzz: replaces values (0, 1, -1, the neighbours, a sign, a bit, another value read, a float's 0 / 1 / -1 ...) of
  the bytes the original read, mostly those read in a block whose branch leads to a block not yet run, and keeps an
  input that runs a block no snapshot and no input kept so far ran. They are written to
  <project>/equiv/inputs/<addr>/syn_*.snap, beside the game's own, and run with them by rt equiv run and
  verify_equiv.py.
- input: one input by hand (--set ADDR:SIZE=VALUE | argN=VALUE, --reg ecx=VALUE over --base SNAPSHOT): whether it
  is admissible, the blocks it runs, and with --src the verdict on it; --keep writes it (syn_adv_*.snap) - how an
  adversary's refutation is given: a machine-checked input, not words. --reads lists what the original reads on the
  base: the values an input may replace.
"""
import gc
import hashlib
import json
import random
import re
import struct
import time
from pathlib import Path

from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UcError
from unicorn import x86_const as X

import rt_equiv as E

PAGE = E.PAGE
SYN = "syn_"
WRITE = 0x80000000  # IMAGE_SCN_MEM_WRITE


def inputs_dir(rt, cfg):
    return rt.project_dir(cfg["name"]) / "equiv" / "inputs"


def all_paths(snaps_dir, inputs, entry):
    """the game's snapshots of a function, those taken in the emulator at its entry while a caller ran
    (<project>/equiv/derived: equiv_derive), then its inputs"""
    out = []
    for d in (snaps_dir, Path(inputs).parent / "derived" if inputs is not None else None, inputs):
        if d is not None and (Path(d) / f"{entry:08x}").exists():
            out += sorted((Path(d) / f"{entry:08x}").glob("*.snap"))
    return out


def ranges_of(pages):
    """pages merged into [start, end) runs"""
    out = []
    for p in sorted(pages):
        if out and out[-1][1] == p:
            out[-1][1] = p + PAGE
        else:
            out.append([p, p + PAGE])
    return [tuple(r) for r in out]


def arg_registers(spec):
    """the registers the prototype passes arguments in (the ABI model's: @<reg> of __usercall, ECX of __thiscall,
    ECX EDX of __fastcall). A __fastcall one gets both whatever its parameters: a replacement reading an EDX the
    original does not take shows when it varies"""
    regs = spec.arg_registers() + (["ecx", "edx"] if spec.convention == "__fastcall" else [])
    return [r for r in dict.fromkeys(regs) if r in E.REGS]


class Reads:
    """what a run of the original reads before it writes it: address -> (size, bytes, eip of the reader), in the
    snapshot's own pages (but its TEB's and the return address), the image's writable sections and the stack above
    the entry ESP - the values an input may replace"""

    def __init__(self, image, snap):
        self.first, self.written = {}, set()
        esp0 = snap.regs["esp"]
        self.skip = (esp0, esp0 + 4)
        teb = snap.fs_base & ~(PAGE - 1)
        pages = {p for p in snap.pages if p != teb and not (esp0 - 0x100000 <= p < (esp0 & ~(PAGE - 1)))}
        self.ranges = ranges_of(pages) + [(s, s + n) for _, s, n, ch in image.sections if ch & WRITE]

    def setup(self, uc, run, live):
        def on_read(uc_, access, addr, size, value, _):
            if not live[0] or addr in self.first or self.skip[0] <= addr < self.skip[1] or \
                    any(a in self.written for a in range(addr, addr + size)):
                return
            try:
                data = bytes(uc_.mem_read(addr, size))
            except UcError:  # the page is fetched by the access itself: read it after
                return
            self.first[addr] = (size, data, uc_.reg_read(X.UC_X86_REG_EIP))

        def on_write(uc_, access, addr, size, value, _):
            self.written.update(range(addr, addr + size))
        for lo, hi in self.ranges:
            uc.hook_add(UC_HOOK_MEM_READ, on_read, begin=lo, end=hi - 1)
            uc.hook_add(UC_HOOK_MEM_WRITE, on_write, begin=lo, end=hi - 1)


def make_input(image, base, mem=None, regs=None, meta=None, pages=None):
    """the base snapshot with bytes {address: bytes} and registers {name: value} replaced, whole pages {page: bytes}
    added; a page the snapshot does not hold comes from the image as loaded"""
    whole = pages
    pages = dict(base.pages)
    pages.update(whole or {})
    touched = {}
    for addr, data in (mem or {}).items():
        for i, byte in enumerate(data):
            a = addr + i
            p = a & ~(PAGE - 1)
            if p not in touched:
                src = pages.get(p) or image.page(p)
                if src is None:
                    raise E.EquivError(f"{a:#x} is in no page of the snapshot or the image")
                touched[p] = bytearray(src)
            touched[p][a - p] = byte
    pages.update({p: bytes(d) for p, d in touched.items()})
    r = dict(base.regs)
    r.update(regs or {})
    m = dict(base.meta)
    m["synthetic"] = meta or {}
    return E.Snapshot(r, base.fs_base, base.fxsave, pages, m)


def admissible(run):
    """why the input is no input of the original's (None when it is one): it must run to its return, reading only
    what the snapshot holds"""
    if run.reason != "return":
        return f"the original does not return ({run.reason}: {run.detail})"
    if run.missing:
        return f"the original reads {run.missing[0]:#x}, a page the snapshot does not hold"
    return None


def jump_targets(image, blocks):
    """block start -> the targets of a conditional jump that ends it (Jcc rel8 / rel32, read from its last bytes)"""
    out = {}
    for s, e in blocks:
        page = image.page((e - 6) & ~(PAGE - 1))
        if page is None:
            continue
        code = bytes(page) + (image.page(((e - 6) & ~(PAGE - 1)) + PAGE) or b"")
        off = (e - 6) - ((e - 6) & ~(PAGE - 1))
        tail = code[off:off + 6]
        t = set()
        if len(tail) == 6 and tail[4] & 0xF0 == 0x70:
            t = {e + struct.unpack("<b", tail[5:6])[0], e}
        elif len(tail) == 6 and tail[0] == 0x0F and tail[1] & 0xF0 == 0x80:
            t = {e + struct.unpack("<i", tail[2:6])[0], e}
        if t:
            out[s] = t
    return out


INTERESTING = (0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 63, 64, 100, 127, 128, 255, 256, 1000, 0x7FFF, 0x8000, 0xFFFF,
               0x10000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0xFFFFFFFE)
FLOATS = (0.0, 1.0, -1.0, 0.5, 2.0, -0.5, 1e-6, 1e6, 3.14159265)


def mutate_value(rng, size, data, pool):
    """another value of the same width: an interesting one, a neighbour, a bit flipped, a sign, another value the
    run read, a float's"""
    mask = (1 << (8 * size)) - 1
    v = int.from_bytes(data, "little")
    k = rng.randrange(10)
    if k == 0:
        n = rng.choice(INTERESTING)
    elif k == 1:
        n = v + rng.choice((1, -1, 2, -2))
    elif k == 2:
        n = v ^ (1 << rng.randrange(8 * size))
    elif k == 3:
        n = -v
    elif k == 4 and pool:
        same = [d for d in pool if len(d) == size]
        n = int.from_bytes(rng.choice(same), "little") if same else 0
    elif k == 5 and size == 4:
        n = struct.unpack("<I", struct.pack("<f", rng.choice(FLOATS) * rng.choice((1, -1))))[0]
    elif k == 6 and size == 4:
        f = struct.unpack("<f", data)[0]
        n = struct.unpack("<I", struct.pack("<f", -f if f == f else 0.0))[0]
    elif k == 7:
        n = 0
    elif k == 8:
        n = rng.randrange(0, 16)
    else:
        n = rng.getrandbits(8 * size)
    return (n & mask).to_bytes(size, "little")


class Fuzzer:
    """inputs for one function: from its snapshots, the bytes their runs read, replaced; an input kept when it runs a
    block nothing kept ran (coverage), admissible ones only"""

    def __init__(self, image, boundary, entry, blocks, spec, seed=0, donor=None):
        self.image, self.boundary, self.entry, self.blocks, self.spec = image, boundary, entry, blocks, spec
        self.donor = donor or {}  # the session's globals: session_globals()
        self.rng = random.Random(seed ^ entry)
        self.starts = {s for s, _ in blocks}
        self.jumps = jump_targets(image, blocks)
        self.regs = arg_registers(spec)
        self.corpus = []  # (name, snapshot, reads)
        self.covered = set()
        self.tried = self.rejected = 0

    TRY_INSNS = 200_000  # an input's run: one that loops longer (a count made huge) is no input worth the time
    TRY_SECONDS = 10  # any run of the fuzzer's, a seed's too: longer is no input worth the time

    def run(self, snap, max_insns=2_000_000, reads=True):
        """the original on snap: (Run, its reads - {} without reads: a run with no hook of Python's on every read,
        many times faster, to see first whether the input is one at all)"""
        rec = Reads(self.image, snap)
        self.boundary.learned = {}
        r = E.Emulator(self.image, [E.ImageSource(self.image)], self.boundary, max_insns=max_insns,
                       seconds=self.TRY_SECONDS).run(
            snap, watch=self.blocks, setup=rec.setup if reads else None)
        gc.collect()  # the run's machine and its hooks hold each other: freed only by the collector
        return r, rec.first

    def complete(self, snap, max_insns=2_000_000):
        """snap with the session's globals its run reads added - pages of the image's writable sections the snapshot
        does not hold, which would else be the exe file's initial bytes (a CRT heap never set up, a manager never made)
        - as other snapshots of the same game session hold them: (that input, or snap when it needs none; its run)"""
        r = self.run(snap, max_insns, reads=False)[0]
        for _ in range(3):
            need = {p: self.donor[p] for p, src in r.pages.items()
                    if src == "image" and p in self.donor and p not in snap.pages}
            if not need:
                break
            meta = dict(snap.meta.get("synthetic") or {"base": snap.meta.get("name", "")})
            meta["globals"] = sorted(set(meta.get("globals", [])) | {f"{p:#x}" for p in need})
            snap = make_input(self.image, snap, pages=need, meta=meta)
            r = self.run(snap, max_insns, reads=False)[0]
        return snap, r

    def seed_with(self, named):
        """the snapshots as seeds; each with the session's globals too, an input of its own when it runs a new block"""
        self.kept_seeds = []
        for name, snap in named:
            if admissible(self.run(snap, reads=False)[0]) is None:
                r, reads = self.run(snap)
                self.covered |= r.executed & self.starts
                self.corpus.append((name, snap, reads))
            if not self.donor or snap.meta.get("synthetic"):
                continue
            snap.meta.setdefault("name", name)
            full, r = self.complete(snap)
            if full is snap or admissible(r) is not None:
                continue
            _, reads = self.run(full)
            new = (r.executed & self.starts) - self.covered
            label = f"{SYN}g{len(self.corpus):03d}_{hashlib.sha1(json.dumps(full.meta['synthetic']).encode()).hexdigest()[:8]}"
            self.covered |= new
            self.corpus.append((label, full, reads))
            if new:
                self.kept_seeds.append((label, full, len(new)))

    def frontier(self):
        """blocks run with a conditional jump to a block not run: their reads are the likeliest to turn it"""
        return {s for s, t in self.jumps.items() if s in self.covered and (t & self.starts) - self.covered}

    def one(self):
        name, snap, reads = self.rng.choice(self.corpus[-8:] if self.rng.random() < 0.3 else self.corpus)
        front = self.frontier()
        spans = [(s, e) for s, e in self.blocks if s in front]
        items = list(reads.items())
        if not items and not self.regs:
            return None
        hot = [x for x in items if any(s <= x[1][2] < e for s, e in spans)]
        pool = [d for _, (_, d, _) in items]
        mem, regs = {}, {}
        for _ in range(self.rng.choice((1, 1, 1, 2, 2, 3))):
            if self.regs and (not items or self.rng.random() < 0.1):
                reg = self.rng.choice(self.regs)
                regs[reg] = int.from_bytes(mutate_value(self.rng, 4, snap.regs[reg].to_bytes(4, "little"), pool),
                                           "little")
                continue
            addr, (size, data, _) = self.rng.choice(hot if hot and self.rng.random() < 0.7 else items)
            mem[addr] = mutate_value(self.rng, size, data, pool)
        meta = {"base": name, "mem": {f"{a:#x}": d.hex() for a, d in mem.items()},
                "regs": {k: f"{v:#x}" for k, v in regs.items()}}
        inp = make_input(self.image, snap, mem, regs, meta)
        self.tried += 1
        inp, r = self.complete(inp, self.TRY_INSNS)
        if admissible(r) is not None:
            self.rejected += 1
            return None
        new = (r.executed & self.starts) - self.covered
        if not new:
            return None
        _, new_reads = self.run(inp, self.TRY_INSNS)  # a seed now: what it reads
        self.covered |= new
        label = f"{SYN}{len(self.corpus):03d}_{hashlib.sha1(json.dumps(meta).encode()).hexdigest()[:8]}"
        self.corpus.append((label, inp, new_reads))
        return label, inp, len(new)

    def fuzz(self, tries, seconds):
        kept = []
        t0 = time.time()
        for _ in range(tries):
            if len(self.covered) == len(self.starts) or time.time() - t0 > seconds or not self.corpus:
                break
            got = self.one()
            if got:
                kept.append(got)
        return kept


# ---------------------------------------------------------------- many functions, every core
def writable_pages(image):
    return {p for _, s, n, ch in image.sections if ch & WRITE for p in range(s & ~(PAGE - 1), s + n, PAGE)}


def _globals_of(job):
    """the writable pages of the image one function's first snapshot holds"""
    path, want = job
    snap = E.Snapshot.load(path)
    return {p: d for p, d in snap.pages.items() if p in want}


def session_globals(image, snaps_dir, cache):
    """{page: bytes}: every page of the image's writable sections some snapshot of the game holds (the first by
    name), kept at cache - made again when a snapshot folder is newer"""
    cache = Path(cache)
    dirs = sorted(d for d in Path(snaps_dir).iterdir() if d.is_dir())
    if cache.exists() and all(d.stat().st_mtime <= cache.stat().st_mtime for d in dirs):
        return E.Snapshot.load(cache).pages
    from concurrent.futures import ProcessPoolExecutor
    want = writable_pages(image)
    jobs = [(str(min(d.glob("*.snap"))), want) for d in dirs if any(d.glob("*.snap"))]
    out = {}
    with ProcessPoolExecutor() as ex:
        for got in ex.map(_globals_of, jobs, chunksize=8):
            for p, d in got.items():
                out.setdefault(p, d)
    E.Snapshot({}, 0, E.DEFAULT_FXSAVE, out, {"what": "the session's globals (equiv_inputs.session_globals)"}).save(cache)
    return out


_W = {}


def _init(binary, table, donor_path=None):
    _W.update(image=E.PeImage(binary), table=table,
              donor=E.Snapshot.load(donor_path).pages if donor_path else {})


def _fuzz_job(job):
    image = _W["image"]
    f = Fuzzer(image, E.B.Boundary.from_table(_W["table"]), job["addr"], job["blocks"],
               E.Spec(job["prototype"], job["keep"]), donor=_W["donor"])
    f.seed_with([(Path(p).name, E.Snapshot.load(p)) for p in job["paths"]])
    before = len(f.covered) - sum(n for _, _, n in f.kept_seeds)
    kept = f.kept_seeds + f.fuzz(job["tries"], job["seconds"])
    out = Path(job["out"])
    if kept:
        out.mkdir(parents=True, exist_ok=True)
        for label, snap, _ in kept:
            snap.save(out / f"{label}.snap")
    return {"addr": f"0x{job['addr']:08x}", "blocks": len(f.starts), "before": before, "after": len(f.covered),
            "kept": len(kept), "tried": f.tried, "rejected": f.rejected, "seeds": len(f.corpus) - len(kept)}


def fuzz_many(binary, table, jobs, workers=None, donor_path=None):
    import os
    from concurrent.futures import ProcessPoolExecutor, as_completed
    jobs = list(jobs)
    if not jobs:
        return
    with ProcessPoolExecutor(min(workers or os.cpu_count() or 1, len(jobs)), initializer=_init,
                             initargs=(str(binary), table, str(donor_path) if donor_path else None)) as ex:
        for f in as_completed([ex.submit(_fuzz_job, j) for j in jobs]):
            yield f.result()


def fuzz_cli(cfg, b, a, rt, snaps_dir):
    """rt equiv fuzz <addr...> | --all [--tries N] [--seconds S] [--fresh]: inputs for the functions' blocks their
    snapshots do not run"""
    from retools.core import resources
    specs = E.read_specs(resources.of_config(cfg, rt.project_dir(cfg["name"])))
    inputs = inputs_dir(rt, cfg)
    if a.all:
        entries = sorted({int(d.name, 16) for base in (snaps_dir, inputs.parent / "derived") if base.exists()
                          for d in base.iterdir() if d.is_dir()})
    else:
        entries = []
        for x in a.args:
            f = b.call("resolve", at=x).get("function")
            if not f:
                raise rt.RtError(f"equiv fuzz: {x} is in no function")
            entries.append(int(f["entry"], 16))
    jobs = []
    for ea in entries:
        if ea not in specs:
            continue
        out = inputs / f"{ea:08x}"
        if a.fresh and out.exists():
            for p in out.glob(f"{SYN}[0-9]*.snap"):  # the fuzzer's own; an adversary's (syn_adv_) stay
                p.unlink()
        elif a.all and out.exists() and any(out.glob(f"{SYN}[0-9]*.snap")):
            continue  # fuzzed already: --fresh to do it again
        jobs.append({"addr": ea, "blocks": E.function_blocks(b, ea), "prototype": specs[ea].prototype,
                     "keep": specs[ea].keep[4:], "paths": [str(p) for p in all_paths(snaps_dir, inputs, ea)],
                     "out": str(out), "tries": a.tries, "seconds": a.seconds})
    t0 = time.time()
    rows = []
    donor = inputs.parent / "globals.snap"
    session_globals(E.PeImage(cfg["binary"]), snaps_dir, donor)
    for r in fuzz_many(cfg["binary"], E.load_boundary_table(rt, cfg, b), jobs, donor_path=donor):
        rows.append(r)
        if r["kept"] or not a.all:
            print(f"{r['addr']}: blocks {r['before']}/{r['blocks']} -> {r['after']}/{r['blocks']}, {r['kept']} inputs "
                  f"kept ({r['tried']} tried, {r['rejected']} not admissible)")
    gain = sum(r["after"] - r["before"] for r in rows)
    print(f"{len(rows)} functions: {sum(r['kept'] for r in rows)} inputs, {gain} blocks more; "
          f"{time.time() - t0:.0f} s")
    return 0


# ---------------------------------------------------------------- one input by hand
def parse_value(text, size):
    """an integer (0x.., -5), f32:1.5, f64:..., or bytes:hex"""
    if text.startswith("f32:"):
        return struct.pack("<f", float(text[4:]))
    if text.startswith("f64:"):
        return struct.pack("<d", float(text[4:]))
    if text.startswith("bytes:"):
        return bytes.fromhex(text[6:])
    return (int(text, 0) & ((1 << (8 * size)) - 1)).to_bytes(size, "little")


def parse_sets(snap, sets):
    """--set ADDR[:SIZE]=VALUE | argN[:SIZE]=VALUE (the N-th stack word of the arguments, from 0)"""
    mem = {}
    for s in sets:
        where, _, value = s.partition("=")
        where, _, size = where.partition(":")
        m = re.fullmatch(r"arg(\d+)", where)
        addr = snap.regs["esp"] + 4 + 4 * int(m.group(1)) if m else int(where, 0)
        mem[addr] = parse_value(value, int(size, 0) if size else 4)
    return mem


def input_cli(cfg, b, a, rt, snaps_dir):
    """rt equiv input <addr> --base SNAPSHOT [--set ..] [--reg ecx=V] [--src FILE] [--keep] | --reads"""
    if len(a.args) != 1 or not a.base:
        raise rt.RtError("equiv input <addr> --base <snapshot name> [--reads] [--set ADDR:SIZE=V | argN=V] "
                         "[--reg ecx=V] [--src FILE] [--keep]")
    f = b.call("resolve", at=a.args[0]).get("function")
    if not f:
        raise rt.RtError(f"equiv input: {a.args[0]} is in no function")
    entry = int(f["entry"], 16)
    from retools.core import resources
    spec = E.read_specs(resources.of_config(cfg, rt.project_dir(cfg["name"]))).get(entry)
    if spec is None:
        raise rt.RtError(f"equiv input: 0x{entry:08x} has no prototype in the journal")
    paths = {p.name: p for p in all_paths(snaps_dir, inputs_dir(rt, cfg), entry)}
    base = paths.get(a.base) or paths.get(a.base + ".snap")
    if base is None:
        raise rt.RtError(f"equiv input: no snapshot {a.base} of 0x{entry:08x} (one of: {', '.join(sorted(paths)[:8])}"
                         f"{' ...' if len(paths) > 8 else ''})")
    image = E.PeImage(cfg["binary"])
    boundary = E.load_boundary(rt, cfg, b)
    blocks = E.function_blocks(b, entry)
    snap = E.Snapshot.load(base)
    fz = Fuzzer(image, boundary, entry, blocks, spec,
                donor=session_globals(image, snaps_dir, inputs_dir(rt, cfg).parent / "globals.snap"))
    if a.reads:
        _, reads = fz.run(snap)
        esp = snap.regs["esp"]
        print(f"argument registers: " + ", ".join(f"{r}={snap.regs[r]:#x}" for r in fz.regs))
        for addr, (size, data, eip) in sorted(reads.items()):
            where = f"arg{(addr - esp - 4) // 4}" if esp + 4 <= addr < esp + 4 + 4 * 16 else ""
            print(f"{addr:#010x}:{size} = {int.from_bytes(data, 'little'):#x}  read at {eip:#x} {where}".rstrip())
        return 0
    regs = {}
    for s in a.reg or ():
        k, _, v = s.partition("=")
        regs[k.lower()] = int(v, 0) & 0xFFFFFFFF
    mem = parse_sets(snap, a.set or ())
    meta = {"base": base.name, "mem": {f"{x:#x}": d.hex() for x, d in mem.items()},
            "regs": {k: f"{v:#x}" for k, v in regs.items()}, "by": "hand"}
    inp, _ = fz.complete(make_input(image, snap, mem, regs, meta))
    r, _ = fz.run(inp)
    why = admissible(r)
    k, m = r.covered(blocks)
    seen = set()
    for p in paths.values():
        seen |= fz.run(E.Snapshot.load(p))[0].executed
    new = len((r.executed - seen) & fz.starts)
    print(f"the original on it: {'NOT ADMISSIBLE - ' + why if why else 'admissible'}; blocks {k}/{m}"
          f"{f', {new} no snapshot runs' if new else ''}")
    code = 0 if why is None else 4
    if why is None and a.src:
        import equiv_mutate
        import equiv_source
        sol = Path(a.sol or cfg.get("solution") or E.default_solution(cfg))
        code_, own = equiv_source.code_of(Path(a.src).read_text(encoding="utf-8"), entry, equiv_source.headers(sol),
                                          equiv_mutate.crt_aliases(b.call("funclist"), extra=cfg.get("crt_aliases")), rt)
        _, _, v = E.run_pair(image, None, inp, entry, E.extent(blocks)[1], boundary, spec, code=code_,
                             inside=[own], blocks=blocks)
        print(f"the new code: {v.verdict.upper()}" + (f" - {v.why}" if v.why else ""))
        code = 0 if v.verdict == "equivalent" else 3
    if why is None and a.keep:
        out = inputs_dir(rt, cfg) / f"{entry:08x}"
        out.mkdir(parents=True, exist_ok=True)
        name = f"{SYN}adv_{hashlib.sha1(json.dumps(meta).encode()).hexdigest()[:10]}.snap"
        inp.save(out / name)
        print(f"kept: {out / name}")
    return code
