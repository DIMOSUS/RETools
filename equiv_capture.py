"""Snapshots at function entries of a running 32-bit program, for rt_equiv: the coverage collector's debugger
(cov_collect.py) with breakpoints that stay. At a hit the whole process stands still (a debug event stops every
thread); the thread's registers, its FS base (TEB) and its x87/SSE state (the FXSAVE image of the WOW64 context) are
taken, and the function runs at once in rt_equiv's emulator on the live memory - the pages it touches, with the
breakpoints' bytes put back, are the snapshot. A snapshot is kept when its run executed an instruction of the
function no kept one had, or left a result or bytes none had (a comparison's equal case runs no new instruction, and
it is what tells < from <=), the first always, up to --max per function; then the thread is stepped over the entry
(its byte back, the trace flag set) and the breakpoint goes in again. A function stops being watched after --max
snapshots or --patience hits that brought nothing new.

Used by `rt equiv capture`. A snapshot holds the state at the entry, and the run's end (meta "run"): a run that
stopped at a boundary (an import, code outside the image: stage 3 models them) holds the pages up to there only.
"""
import ctypes
import hashlib
import json
import os
import struct
import time
from pathlib import Path

import cov_collect
import rt_equiv
from cov_collect import DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, k32

WOW64_CONTEXT_ALL = 0x0001003F  # control, integer, segments, floating point, debug registers, extended (FXSAVE)
WOW64_CONTEXT_SIZE = 716
CTX_REGS = {"edi": 156, "esi": 160, "ebx": 164, "edx": 168, "ecx": 172, "eax": 176, "ebp": 180, "eip": 184,
            "eflags": 192, "esp": 196}
CTX_SEG_FS, CTX_EXTENDED = 144, 204
TRAP_FLAG = 0x100

k32.Wow64GetThreadSelectorEntry.restype = ctypes.c_int
k32.Wow64GetThreadSelectorEntry.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p]


def clocks():
    """the system's clocks now (the same for every process): what the clock models answer in runs of the snapshot"""
    q, f = ctypes.c_int64(), ctypes.c_int64()
    k32.QueryPerformanceCounter(ctypes.byref(q))
    k32.QueryPerformanceFrequency(ctypes.byref(f))
    return {"tick": k32.GetTickCount() & 0xFFFFFFFF, "time": ctypes.windll.winmm.timeGetTime() & 0xFFFFFFFF,
            "qpc": q.value, "qpf": f.value}


def outcome_of(run, esp0):
    """how a run ended and what it left: the result registers and where it wrote outside the frame and the argument
    area - the places, not the values (a counter it bumps would make every call new); a snapshot with a new one is
    kept even when it ran no new instruction"""
    places = frozenset(a for a in run.writes if not esp0 <= a < esp0 + 0x40)
    return run.reason, run.regs.get("eax"), run.regs.get("edx"), run.fxsave[32:42], places


class Capturer(cov_collect.Collector):
    """targets: {entry: (first byte, (start, end) watched or None)} in the image's own addresses"""

    def __init__(self, targets, image, module, out_dir, max_snapshots=20, patience=500, seconds=None, kill=False,
                 log=print, boundary=None, budget=None):
        funcs = [(a, fb) for a, (fb, _) in targets.items()]
        super().__init__(funcs, module, image.base, str(Path(out_dir) / "capture.json"), seconds, kill, log)
        self.targets, self.image, self.out_dir = targets, image, Path(out_dir)
        self.max, self.patience = max_snapshots, patience
        self.orig = {}  # address in the target -> its byte, for every breakpoint ever put in (the emulator's patch)
        self.stepping = {}  # thread -> the breakpoint it is being stepped over
        self.state = {}  # entry -> {"hits", "kept", "seen" (instructions), "dry" (hits since the last new one)}
        self.done = set()  # entries no longer watched
        self.emulator = None
        self.boundary = boundary
        self.budget = budget  # seconds of emulation a function may take in all: a heavy one is left alone after them

    # ---- the breakpoints stay: arm also notes each original byte
    def arm(self, base):
        super().arm(base)
        self.orig = dict(self.armed)
        if not self.wow64:
            self.error = "not a 32-bit (WOW64) process: rt_equiv emulates x86-32 only"
        self.emulator = rt_equiv.Emulator(self.image, [rt_equiv.ProcessSource(handle=self.proc, patches=self.orig)],
                                          self.boundary)
        for a in self.targets:
            self.state[a] = {"hits": 0, "kept": 0, "seen": set(), "outcomes": set(), "dry": 0, "ends": {},
                             "emulated": 0.0}

    def thread_context(self, tid):
        th = k32.OpenThread(cov_collect.THREAD_ACCESS, False, tid)
        if not th:
            return None, None
        ctx = ctypes.create_string_buffer(WOW64_CONTEXT_SIZE)
        struct.pack_into("<I", ctx, 0, WOW64_CONTEXT_ALL)
        if not k32.Wow64GetThreadContext(th, ctx):
            k32.CloseHandle(th)
            return None, None
        return th, ctx

    def fs_base(self, th, ctx):
        sel = struct.unpack_from("<I", ctx, CTX_SEG_FS)[0]
        e = ctypes.create_string_buffer(8)
        if not k32.Wow64GetThreadSelectorEntry(th, sel, e):
            return None
        lo, mid, hi = struct.unpack_from("<H", e, 2)[0], e.raw[4], e.raw[7]
        return lo | mid << 16 | hi << 24

    def on_breakpoint(self, exc, tid, addr):
        if addr not in self.orig:
            return super().on_breakpoint(exc, tid, addr)  # the system's first ones; the program's own int3
        entry = addr - self.load_base + self.image_base
        th, ctx = self.thread_context(tid)
        if th is None:
            self.error = f"0x{addr:X}: the thread's context could not be read (Windows error {ctypes.get_last_error()})"
            return DBG_EXCEPTION_NOT_HANDLED
        try:
            # a second thread may be on a breakpoint already taken out for the first one's step: it only goes back
            if self.read_byte(addr) == 0xCC and entry not in self.done:
                self.take(entry, tid, th, ctx, addr)
            if not self.write_byte(addr, self.orig[addr]):
                self.error = f"0x{addr:X}: the breakpoint could not be taken out"
                return DBG_EXCEPTION_NOT_HANDLED
            k32.FlushInstructionCache(self.proc, addr, 1)
            struct.pack_into("<I", ctx, CTX_REGS["eip"], addr)
            if entry not in self.done:  # step over the entry, then the breakpoint goes back in
                flags = struct.unpack_from("<I", ctx, CTX_REGS["eflags"])[0]
                struct.pack_into("<I", ctx, CTX_REGS["eflags"], flags | TRAP_FLAG)
                self.stepping[tid] = addr
            if not k32.Wow64SetThreadContext(th, ctx):
                self.error = f"0x{addr:X}: the thread could not be put back on the entry"
                return DBG_EXCEPTION_NOT_HANDLED
        finally:
            k32.CloseHandle(th)
        return DBG_CONTINUE

    def on_single_step(self, tid, addr):
        at = self.stepping.pop(tid, None)
        if at is None:
            return DBG_EXCEPTION_NOT_HANDLED  # the program's own trace
        entry = at - self.load_base + self.image_base
        if entry not in self.done:
            if self.write_byte(at, 0xCC):
                k32.FlushInstructionCache(self.proc, at, 1)
            else:
                self.done.add(entry)
        return DBG_CONTINUE

    def take(self, entry, tid, th, ctx, addr):
        """the state at the entry, a run of it on the live memory; kept when it ran something new"""
        st = self.state[entry]
        st["hits"] += 1
        regs = {r: struct.unpack_from("<I", ctx, o)[0] for r, o in CTX_REGS.items()}
        regs["eip"] = entry
        fs = self.fs_base(th, ctx)
        fx = ctx.raw[CTX_EXTENDED:CTX_EXTENDED + 512]
        meta = {"function": f"0x{entry:08x}", "tid": tid, "seconds": round(time.time() - self.t0, 3),
                "module": self.module, "clock": clocks()}
        snap = rt_equiv.Snapshot(regs, fs or 0, fx, meta=meta)
        _, watch = self.targets[entry]
        t = time.time()
        run = self.emulator.run(snap, watch=watch)
        st["emulated"] += time.time() - t
        new = run.executed - st["seen"]
        st["ends"][run.reason] = st["ends"].get(run.reason, 0) + 1
        # what it left: a comparison's -1/0/1 run by the same instructions - the equal case is what tells < from <=
        outcome = outcome_of(run, snap.regs["esp"])
        if st["kept"] == 0 or new or outcome not in st["outcomes"]:
            st["seen"] |= run.executed
            st["outcomes"].add(outcome)
            keep = rt_equiv.snapshot_of(snap, run, self.image)
            keep.meta["run"] = run.summary()
            keep.meta["run"]["executed"] = len(run.executed)
            keep.meta["emulated_seconds"] = round(time.time() - t, 3)
            d = self.out_dir / f"{entry:08x}"
            d.mkdir(parents=True, exist_ok=True)
            tmp = d / "new.snap.tmp"
            keep.save(tmp)
            name = hashlib.sha256(tmp.read_bytes()).hexdigest()[:16]
            os.replace(tmp, d / f"{name}.snap")
            st["kept"] += 1
            st["dry"] = 0
            self.log(f"equiv: 0x{entry:08x} snapshot {st['kept']} ({run.reason}, {len(run.executed)} instructions, "
                     f"{len(new)} new, {len(keep.pages)} pages)")
        else:
            st["dry"] += 1
        if st["kept"] >= self.max or st["dry"] >= self.patience or self.budget and st["emulated"] > self.budget:
            self.done.add(entry)

    def finished(self):
        return bool(self.error) or bool(self.state) and len(self.done) == len(self.state)

    def save(self, force=False):
        if not force and time.time() - self.last_write < 2.0:
            return
        self.last_write = time.time()
        rep = {f"0x{a:08x}": {"hits": s["hits"], "kept": s["kept"], "instructions": len(s["seen"]),
                              "emulated_seconds": round(s["emulated"], 2),
                              "ends": s["ends"], "done": a in self.done} for a, s in self.state.items()}
        self.out_dir.mkdir(parents=True, exist_ok=True)
        tmp = self.out + ".tmp"
        Path(tmp).write_text(json.dumps(rep, indent=1), encoding="utf-8")
        os.replace(tmp, self.out)

    def disarm_all(self):
        # the breakpoints in place now: those of every function still watched (a stepped one is back already)
        self.armed = {a: b for a, b in self.orig.items() if self.read_byte(a) == 0xCC}
        super().disarm_all()

    def report(self, r):
        r["functions"] = {f"0x{a:08x}": {"hits": s["hits"], "kept": s["kept"], "ends": s["ends"]}
                          for a, s in self.state.items()}
        r.pop("entered", None)
        return r
