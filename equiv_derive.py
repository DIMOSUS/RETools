"""rt equiv derive <addr...> | --all [--max N]: snapshots of functions taken in the emulator, at their entries, while
a function with snapshots of the game runs - the state the game's own code brings a callee to.

A function F has snapshots of the game; its run of the original calls C. At C's entry the machine holds the game's
memory as F's snapshot gave it, with what F did to it so far: a state the game reaches (F's code, from the game's
state), not one made up. That state is kept as a snapshot of C - registers, the pages the run has mapped that differ
from the image file - in <project>/equiv/derived/<C>/der_*.snap, and run by rt equiv run, verify_equiv.py and rt
vsproj with the game's own snapshots and the inputs (equiv_inputs.all_paths).

Kept only when the original runs on it to its return reading nothing the snapshot does not hold (as an input,
equiv_inputs.admissible); never one whose arguments point into the emulator's heap (its pages are the emulator's,
not the game's). The x87/SSE state is the machine's at the callee's entry (the control word, MXCSR, the x87
stack as F's code left them: rt_equiv.fxsave_now); the clock is F's snapshot's.
"""
import hashlib
import json
import os
import struct
import time
from pathlib import Path

from unicorn import UC_HOOK_CODE
from unicorn import x86_const as X

import equiv_boundary as B
import equiv_inputs as I
import rt_equiv as E

PAGE = E.PAGE
DER = "der_"


def derived_dir(rt, cfg):
    return rt.project_dir(cfg["name"]) / "equiv" / "derived"


def state_at(uc, image, snap, regs):
    """a snapshot of the machine now: its x87/SSE state, every mapped page but the emulator's own and its heap's,
    those the image file gives as they are, and pages of RETs (an import's stand-in) left out"""
    pages = {}
    for start, end, _ in uc.mem_regions():
        for p in range(start, end + 1, PAGE):
            if p >= B.HEAP_BASE:
                continue
            data = bytes(uc.mem_read(p, PAGE))
            if data == b"\xC3" * PAGE or data == image.page(p):
                continue
            pages[p] = data
    return E.Snapshot(regs, snap.fs_base, E.fxsave_now(uc), pages, dict(snap.meta))


class Deriver:
    """runs a function's snapshots, a hook at each callee's entry: the states there, per callee"""

    def __init__(self, image, boundary, callees, per_callee=20, arg_words=8):
        self.image, self.boundary = image, boundary
        self.callees = set(callees)
        self.per = per_callee
        self.arg_words = arg_words
        self.got = {}  # callee -> {key: Snapshot}

    def run(self, name, snap):
        def at_entry(uc, addr, size, _):
            have = self.got.setdefault(addr, {})
            if len(have) >= self.per:
                return
            regs = {r: uc.reg_read(E.UC_REG[r]) for r in E.REGS}
            esp = regs["esp"]
            try:
                words = struct.unpack(f"<{self.arg_words}I", bytes(uc.mem_read(esp + 4, 4 * self.arg_words)))
            except Exception:
                return
            vals = [regs[r] for r in ("eax", "ecx", "edx", "ebx", "esi", "edi")] + list(words)
            if any(B.HEAP_BASE <= v < B.HEAP_END for v in vals):
                return  # an argument in the emulator's heap: not the game's memory
            key = hashlib.sha1(json.dumps(vals).encode()).hexdigest()[:12]
            if key in have:
                return
            regs["eip"] = addr
            s = state_at(uc, self.image, snap, regs)
            s.meta.pop("entry", None)
            s.meta["derived"] = {"from": f"{snap.meta.get('entry', 0):#010x}", "snapshot": name}
            have[key] = s

        def setup(uc, r, live):
            for c in self.callees:
                uc.hook_add(UC_HOOK_CODE, at_entry, begin=c, end=c)
        self.boundary.learned = {}
        E.Emulator(self.image, [E.ImageSource(self.image)], self.boundary, seconds=20).run(snap, setup=setup)


_W = {}


def _init(binary, table):
    _W.update(image=E.PeImage(binary), table=table)


def _derive_job(job):
    """one function's snapshots run with hooks at its callees: the admissible states, saved"""
    image = _W["image"]
    d = Deriver(image, B.Boundary.from_table(_W["table"]), job["callees"], job["per"])
    for p in job["paths"]:
        try:
            snap = E.Snapshot.load(p)
        except (E.EquivError, OSError):  # a derived one another worker replaces just now
            continue
        snap.meta["entry"] = job["addr"]
        d.run(Path(p).name, snap)
    out = {}
    for c, snaps in d.got.items():
        blocks = job["blocks"].get(str(c))
        for key, s in snaps.items():
            r = E.Emulator(image, [E.ImageSource(image)], B.Boundary.from_table(_W["table"]), seconds=10).run(
                s, watch=blocks)
            if I.admissible(r) is not None:
                continue
            folder = Path(job["out"]) / f"{c:08x}"
            folder.mkdir(parents=True, exist_ok=True)
            # written aside and moved in: workers read other callees' derived snapshots while they run
            # (the same name is the same state: one there already is left as it is - a reader may hold it open)
            dst = folder / f"{DER}{job['addr']:08x}_{key}.snap"
            if dst.exists():
                continue
            tmp = folder / f"{DER}{job['addr']:08x}_{key}.{os.getpid()}.tmp"
            s.save(tmp)
            try:
                os.replace(tmp, dst)
            except PermissionError:
                tmp.unlink()
            out[c] = out.get(c, 0) + 1
    return job["addr"], out


def derive_cli(cfg, b, a, rt, snaps_dir):
    """rt equiv derive <addr...> | --all [--max N] [--levels L]: snapshots of the callees of functions with snapshots
    - with --all, of the game's or derived ones, L times over (a callee's callees from its derived snapshots)"""
    out_dir = derived_dir(rt, cfg)
    per = a.max or 20
    image = E.PeImage(cfg["binary"])
    table = E.load_boundary_table(rt, cfg, b)
    blocks_of = {}
    t0 = time.time()
    for level in range(max(1, a.levels or 1)):
        if a.all:
            callers = sorted({int(d.name, 16) for base in (snaps_dir, out_dir) if base.exists()
                              for d in base.iterdir() if d.is_dir()})
        else:
            callers = []
            for x in a.args:
                f = b.call("resolve", at=x).get("function")
                if not f:
                    raise rt.RtError(f"equiv derive: {x} is in no function")
                callers.append(int(f["entry"], 16))
        jobs = []
        for ea in callers:
            paths = sorted((snaps_dir / f"{ea:08x}").glob("*.snap")) + sorted((out_dir / f"{ea:08x}").glob("*.snap"))
            if not paths:
                continue
            callees = [int(c["entry"], 16) for c in b.call("callees", at=hex(ea))]
            callees = [c for c in callees if c != ea and image.contains(c)]
            if not callees:
                continue
            for c in callees:
                if c not in blocks_of:
                    blocks_of[c] = E.function_blocks(b, c)
            jobs.append({"addr": ea, "paths": [str(p) for p in paths], "callees": callees, "per": per,
                         "blocks": {str(c): blocks_of[c] for c in callees}, "out": str(out_dir)})
        before = {d.name for d in out_dir.iterdir()} if out_dir.exists() else set()
        _derive_all(cfg, table, jobs)
        total = {}
        for d in out_dir.iterdir():  # a callee of many: the first `per` by name kept
            snaps = sorted(d.glob(f"{DER}*.snap"))
            for x in snaps[per:]:
                x.unlink()
            total[int(d.name, 16)] = min(len(snaps), per)
        new = sum(1 for c in total if not (snaps_dir / f"{c:08x}").exists())
        print(f"level {level + 1}: {len(jobs)} functions run; {sum(total.values())} snapshots of {len(total)} "
              f"functions ({new} of them with no snapshot of the game); {time.time() - t0:.0f} s")
        if {d.name for d in out_dir.iterdir()} == before and level:
            break
    return 0


def _derive_all(cfg, table, jobs):
    from concurrent.futures import ProcessPoolExecutor, as_completed
    if not jobs:
        return
    with ProcessPoolExecutor(initializer=_init, initargs=(cfg["binary"], table)) as ex:
        for f in as_completed([ex.submit(_derive_job, j) for j in jobs]):
            f.result()
