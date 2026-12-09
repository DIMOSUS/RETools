"""equiv_contract.py: what a function owes its callers, from the program's code - not from the prototype the database
has for it. A prototype is a reading of the code, and a wrong one lets a replacement through: a function void in
the database whose original returned its out in EAX, which a caller read (the built exe crashed there).

Contracts(image, protos, entries, bridge).of(addr) -> Contract:
- read: {EAX|ECX|EDX: the bytes of it (0 the lowest) code of the original may read after the function returns};
- flags: the flags (CF PF AF ZF SF OF) code of the original may test after it returns;
- st0: whether code of the original may read the x87 ST0 it leaves (a value it returns on the x87 stack);
- purge: the bytes of arguments its RET removes (the bridge's stack_purge), the prototype's for comparison;
- wider(proto): what the code shows beyond the prototype - a reason to fix it with `rt sig` / `rt keepregs`.

How "may read" is found: every direct CALL, JMP and Jcc to the function in the original's code sections (their
bytes scanned: a byte that only looks like one adds a site, never removes a reader); after a call, every path from
the return address is walked (capstone) until each byte, flag and the x87 value is written, or read - an operand, an
implicit read (CDQ, a Jcc's flags, PUSHFD), a register argument of the next call - its prototype's and the registers
its code reads at its entry (the bridge's abi: a prototype that misses one hides no reader); a callee the bridge's
`kills` shows keeping a register passes it through (a register it does not list: the prototype - EAX killed only by a
callee that returns in it, ECX EDX killed - so an unknown is passed on: more readers, never fewer); a call leaves no
x87 value (the convention: the stack empty at a call); the caller's own RET and a tail JMP hand on to that function's
readers in turn (by the bridge's function of the site; an unwind funclet's return the CRT drops; the function itself
adds none). A switch's cases are followed (jump_table), a register holding an import is that import's call
(import_in_register). Everything still there is read where that is not known: an indirect call (a callee not known
may take any register - a callback reading EAX made a false proof once), a jump through a register, a callee without
the bridge's abi, no bridge, 30000 instructions on one site, a cycle of returns. A function whose address is taken
is called through a pointer too: by the compiler's convention its EAX and ST0 are read there; its EDX only if the
whole program shows it (pointer_reads, the closed world: every call through a pointer walked). A call through a
pointer with no prototype for its site takes every register: its target may be a function of a DLL got at run time,
so what the image's own functions read says nothing of it. What FATAL functions do with registers (a dump, then the
process ends) is no read.

Three rules narrow that (equiv_rules). contract_field: an address written only to slots the code can be read for, each
load of them ending in a call (slot_sites) - those calls are walked instead of the convention; a slot that leaks, a load
with no call: the convention. rsrc_no_address: a word in the resources is no address. readers_lfp: the depth-first walk
past its bound goes on by a worklist instead of giving everything; past the worklist's own bound everything.

warm(): the closed world is the one costly answer here (pointer_scan: 25-45 s, a contract then milliseconds), the same
for every process of a pass. What working it out left in a Contracts - the memo with its facts (a memo keeps the facts
of what it answers and notes them at every answer: rfacts, entry_rules, _ptr_rules, _kept) - is kept on disk under
everything it was made from (warm_key), so a process that loads it is a process that has already worked it out.
RT_CONTRACT_CACHE=0 turns it off."""
import hashlib
import json
import os
import pickle
import re
import struct
from pathlib import Path

import equiv_rules

REGS = ["EAX", "ECX", "EDX"]
ALIGNED = 1 << 24  # footprint: an aligned frame's slots this far below the entry ESP
FLAGS = ["CF", "PF", "AF", "ZF", "SF", "OF"]
ALL = frozenset(range(4))

X87_PUSH = {"fld", "fild", "fldz", "fld1", "fldpi", "fldl2e", "fldl2t", "fldlg2", "fldln2", "fbld"}
X87_POP1 = {"fstp", "fistp", "fisttp", "fbstp", "fcomp", "fucomp", "ficomp", "faddp", "fsubp", "fsubrp", "fmulp",
            "fdivp", "fdivrp", "fcomip", "fucomip"}
X87_POP2 = {"fcompp", "fucompp"}
X87_NONE = {"fnstcw", "fstcw", "fldcw", "fnstsw", "fstsw", "fwait", "wait", "fnclex", "fclex", "fnop"}
X87_EMPTY = {"fninit", "finit", "emms", "femms"}


class Contract:
    def __init__(self, addr, read, flags, st0, purge):
        self.addr, self.read, self.flags, self.st0, self.purge = addr, read, flags, st0, purge

    def to_json(self):
        return {"read": {r: sorted(b) for r, b in self.read.items() if b}, "flags": sorted(self.flags),
                "st0": self.st0, "purge": self.purge}

    def wider(self, proto):
        """what the code shows that the prototype (equiv_static.Proto) does not say"""
        from equiv_static import regs
        ret = {regs()[r][0] + i for r, _ in proto.ret if r != "ST0" for i in range(regs()[r][1])}
        out = []
        for r in REGS:
            o = regs()[r][0]
            b = sorted(i for i in self.read.get(r, ()) if o + i not in ret)
            if b and r not in proto.keep:
                out.append(f"{r} bytes {b[0]}-{b[-1]} read by a caller" if b != [0, 1, 2, 3] else
                           f"{r} read by a caller")
        if self.flags:
            out.append("flags " + " ".join(sorted(self.flags)) + " tested by a caller")
        if self.purge is not None and self.purge != proto.purge_convention:
            out.append(f"RET removes {self.purge} bytes, the convention {proto.purge_convention}")
        return out


def _own_log():
    """a FactLog of a scan's own (pointer_reads, reads_at_entry): what it read is the scan's; the proof rules it used
    are kept with its answer and noted wherever the answer is taken"""
    import equiv_static
    return equiv_static.FactLog()


def _rules_of(log):
    return frozenset(k for k in log.keys() if k[0] == "rule")


class _OwnLog:
    """a scan with a log of its own (_own_log) for the Contracts and for the Protos they read through - the facts of
    a contract worked out within it (prototypes, call sites, imports, types: noted by Protos) go with that contract's
    memo, not into the check that asked (review of 7830d15, P2: Protos noted into the check's log, the memo kept
    none of them, and a later check that took the answer from the memo recorded none)"""

    def __init__(self, contracts):
        self.c = contracts

    def __enter__(self):
        c = self.c
        self.saved = c.log, getattr(c.protos, "log", None)
        c.log = _own_log()
        if c.protos is not None and hasattr(c.protos, "log"):
            c.protos.log = c.log
        return c.log

    def __exit__(self, *exc):
        c = self.c
        c.log = self.saved[0]
        if c.protos is not None and hasattr(c.protos, "log"):
            c.protos.log = self.saved[1]
        return False


class Contracts:
    def __init__(self, image, protos, entries, bridge=None):
        self.image, self.protos, self.entries, self.bridge = image, protos, set(entries), bridge
        self._memo, self._refs, self._kills, self._cs, self._fn = {}, None, None, None, {}
        self.trace = None  # a list: where each read was found (debugging)
        self.log = None  # equiv_static.FactLog: the facts a check reads
        self._open, self._deps, self.steps = {}, set(), 0
        self._taken, self._indirect, self._ptr, self._fatal = None, None, {}, {}
        self._ptr_rules = {}  # reg -> the facts ("rule", ...) of the proof rules its pointer_scan used
        self.pointer_found = None
        self._fix, self._insn = None, {}  # the worklist running (_lfp); the bridge's insn answers by regex
        pd = getattr(protos, "project_dir", None)
        if pd is not None:  # the project's own names too (rt.json crt_names: journal_sha256 holds them)
            from retools.core.crt import crt_names
            self.invalid_parameter = crt_names(pd, ("__invalid_parameter",))
            self.set_invalid_parameter = crt_names(pd, ("__set_invalid_parameter_handler",))

    # ------------------------------------------------------------ the closed world, worked out once: on disk
    WARM = ("_memo", "_refs", "_kills", "_fn", "_taken", "_indirect", "_ptr", "_fatal", "_ptr_rules", "pointer_found",
            "_insn")
    WARM_KEEP = 8  # files kept (other keys: another worktree's checker, a database before)

    def warm_key(self):
        """the sha256 of all a warm state is made from, None when that cannot be told (no bridge with revisions over
        bridge_cache, a fake image): the program's bytes, the functions taken as entries, the project's files
        (journal_sha256: prototypes, keepregs, call sites, buffers, names, types, data; equiv_cstr.csv), the database
        as the bridge serves it (its start and abi_rev: any write but a comment, journalled or not), the checker
        (tool_sha256, this file among it) and the proof rules on"""
        rev = getattr(self.bridge, "answers_key", None)
        res = getattr(self.bridge, "resources", None)
        img = getattr(self.image, "img", None)
        if os.environ.get("RT_CONTRACT_CACHE") == "0" or rev is None or res is None or img is None:
            return None
        rev = rev()
        if rev is None:
            return None
        import rt_proven
        cstr = res.path("cstr")
        h = hashlib.sha256()
        for part in (bytes(img), json.dumps(sorted(self.entries)).encode(), rt_proven.journal_sha256(res).encode(),
                     cstr.read_bytes() if cstr.exists() else b"", json.dumps(rev).encode(),
                     rt_proven.tool_sha256().encode(), json.dumps(equiv_rules.enabled()).encode()):
            h.update(hashlib.sha256(part).digest())
        return h.hexdigest()

    def _warm_path(self, key):
        return self.bridge.resources.project_dir / "bridge_cache" / f"contract-{key[:32]}.pickle"

    def warm_load(self):
        """the warm state of warm_key from disk, when there is one: True. Only into a Contracts that has worked out
        nothing yet (its memo would be another's). A file that cannot be read is no state: worked out as ever"""
        if self._memo or self._ptr:
            return False
        key = self.warm_key()
        if key is None:
            return False
        try:
            with open(self._warm_path(key), "rb") as f:
                got = pickle.load(f)
        except (OSError, EOFError, ValueError, AttributeError, ImportError, IndexError, pickle.UnpicklingError):
            return False
        if got.get("key") != key:
            return False
        for n in self.WARM:
            setattr(self, n, got[n])
        return True

    def warm(self, unchanged=None):
        """warm_load, or the closed world worked out here and kept: the file written whole, under another name first,
        and only if nothing it was made from moved meanwhile (the key, unchanged()) and no answer of the bridge failed
        in it (abi_inputs: None, for this process only). For one process before the workers of a pass; False with
        nothing kept (no key: a process works it out when asked)"""
        if self.warm_load() or self._ptr:  # (loaded, or worked out here)
            return True
        key = self.warm_key()
        if key is None or self._memo:
            return False
        log, self.log = self.log, None  # (no check's: the scans keep logs of their own)
        try:
            self.pointer_reads("EDX")
            if equiv_rules.on("indirect_edx"):
                self.edx_in()
            for a in self._seeds():  # (what a worker would work out first, 11-14 s of its first check, past --fast's limit)
                if a in self.entries:
                    with _OwnLog(self):
                        self.of(a)
        finally:
            self.log = log
        if self.warm_key() != key or (unchanged is not None and not unchanged()) or \
                any(isinstance(k, tuple) and k[0] == "inputs" and v is None for k, v in self._memo.items()):
            return False
        path = self._warm_path(key)
        tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
        try:
            path.parent.mkdir(exist_ok=True)
            with open(tmp, "wb") as f:
                pickle.dump({"key": key} | {n: getattr(self, n) for n in self.WARM}, f, protocol=pickle.HIGHEST_PROTOCOL)
            os.replace(tmp, path)
            for old in sorted(path.parent.glob("contract-*.pickle"), key=lambda p: p.stat().st_mtime)[:-self.WARM_KEEP]:
                old.unlink(missing_ok=True)
        except OSError:  # (another process has it open, or wrote it first: the same bytes)
            tmp.unlink(missing_ok=True)
        return True

    def _seeds_path(self):
        res = getattr(self.bridge, "resources", None)
        return None if res is None else res.project_dir / "bridge_cache" / "contract_seeds.json"

    def _seeds(self):
        """the functions whose contract a past run worked out by _lfp: a hint of what warm should work out too, no part of
        any key. reads_at_entry's guess inside a cycle can make an answer depend on the order asked: every contract asked
        in address order and reversed gave the same on a whole program's database; not a proof for other orders"""
        p = self._seeds_path()
        try:
            got = json.loads(p.read_text(encoding="utf-8")) if p else []
        except (OSError, ValueError):
            return []
        return [a for a in got if isinstance(a, int)] if isinstance(got, list) else []

    def _seed(self, addr):
        p = self._seeds_path()
        have = self._seeds()
        if p is None or addr in have:
            return
        tmp = p.with_name(f"{p.name}.{os.getpid()}.tmp")
        try:
            p.parent.mkdir(exist_ok=True)
            tmp.write_text(json.dumps(sorted(have + [addr])), encoding="utf-8")
            os.replace(tmp, p)
        except OSError:  # (another process writes it: a hint)
            tmp.unlink(missing_ok=True)

    def _kept(self, key, work):
        """work()'s answer under the memo's key, with the facts its working out read (a log of its own): noted at every
        answer, the first too - a walk that takes it from the memo rests on what it read"""
        if key not in self._memo:
            with _OwnLog(self) as own:
                got = work()
                facts = frozenset(own.keys())
            self._memo[key], self._memo[("kept", key)] = got, facts
        self._renote(self._memo[("kept", key)])
        return self._memo[key]

    def _renote(self, facts):
        """the facts of an answer taken from the memo, into the check's log. A closed_world fact with the proof rules
        its scan used: an answer worked out inside that scan was kept before they were known (pointer_reads)"""
        if self.log is None:
            return
        for k in facts:
            self.log.note(*k)
            if k[0] == "closed_world":
                for r in self._ptr_rules.get(k[1], ()):
                    self.log.note(*r)

    # ------------------------------------------------------------ the program
    def refs(self):
        """{target: [(site, "call" | "jmp")]}: every direct CALL, JMP and Jcc of the original's code sections"""
        if self._refs is None:
            refs, img, base = {}, self.image.img, self.image.base
            for name, lo, hi, ch in self.image.sections:
                if not ch & 0x20000000:
                    continue
                a, b = lo - base, min(hi - base, len(img))
                for m in re.finditer(rb"[\xe8\xe9]|\x0f[\x80-\x8f]|[\xeb\x70-\x7f]", bytes(img[a:b])):
                    i = a + m.start()
                    op = img[i]
                    if op in (0xE8, 0xE9):
                        n, d = 5, struct.unpack_from("<i", img, i + 1)[0]
                    elif op == 0x0F:
                        n, d = 6, struct.unpack_from("<i", img, i + 2)[0]
                    else:
                        n, d = 2, struct.unpack_from("<b", img, i + 1)[0]
                    refs.setdefault((base + i + n + d) & 0xFFFFFFFF, []).append(
                        (base + i, "call" if op == 0xE8 else "jmp"))
            self._refs = refs
        return self._refs

    def kills(self, g, proto):
        """the registers of REGS the callee g may change (the bridge's analysis: written on a path, not restored,
        callees included); one it does not list (it lists the functions that keep ECX or EDX) kills ECX and EDX, and
        EAX when its prototype returns in it"""
        if self.log is not None:
            self.log.note("kills", g)
        if self._kills is None:
            self._kills = {}
            if self.bridge is not None:
                for e in self.bridge.call("kills"):
                    self._kills[int(e["entry"], 16)] = set(e["kills"])
        k = self._kills.get(g)
        if k is not None:
            return k & set(REGS)
        k = {"ECX", "EDX"}
        if any(r in ("EAX", "AX", "AL") for r, _ in proto.ret):
            k.add("EAX")
        if any(r == "EDX" for r, _ in proto.ret):
            k.add("EDX")
        return k

    def is_site(self, site, target):
        """the bytes at site an instruction to target as the database has it - not data the database defined there,
        not the middle of another instruction (bytes the database left undefined count as one)"""
        if self.bridge is None:
            return True
        if self.log is not None:
            self.log.note("unit", site)
        cu = (self.bridge.call("resolve", at=hex(site)).get("code_unit") or "").strip()
        return not cu or cu.startswith("??") or target in {int(x, 16) for x in re.findall(r"0x([0-9a-f]+)", cu.lower())}

    def inputs(self, g):
        """the registers of REGS the callee g reads at its entry by its code (the bridge's abi: liveness over its
        blocks, its callees' inputs included) - a prototype that misses one does not hide a reader; None without
        the bridge. EAX and EDX the abi names only for a path into FATAL (a failed /GS check, abort: they dump every
        register, then end the process; all they do with them), told by walking g's code the way readers are: out"""
        if self.bridge is None:
            return None
        if self.log is not None:
            self.log.note("abi", g)
        got = self.abi_inputs(g)
        if not got:
            return got
        return {r for r in got if r == "ECX" or self.reads_at_entry(g, r)}

    def reads_at_entry(self, g, r):
        key = ("entry", g, r)
        got = self._memo.get(key)
        if got is None:
            self._memo[key] = False  # (recursion: as far as the rest of the code shows)
            steps, trace, self.trace = self.steps, self.trace, None
            own = _OwnLog(self)  # (its own: every fact its walk read is kept with its answer - callees' prototypes,
            try:                 # abi, kills - and noted wherever the answer is taken)
                with own as log:
                    try:
                        got = self._memo[key] = bool(self._after(g, 0, None, only={r}, entry=True)[0][r])
                    finally:
                        self._memo[("entry_rules", g, r)] = frozenset(log.keys())
            finally:
                self.steps, self.trace = steps, trace
        self._renote(self._memo.get(("entry_rules", g, r), ()))
        return got

    FATAL = ("___report_gsfailure", "_abort", "__invoke_watson", "__amsg_exit")
    # the CRT's invalid parameter handler and its setter by name (__init__ adds the project's: retools.core.crt)
    invalid_parameter = frozenset({"__invalid_parameter", "_invalid_parameter"})
    set_invalid_parameter = frozenset({"__set_invalid_parameter_handler", "_set_invalid_parameter_handler"})

    def fatal(self, t):
        """the function t ends the process, whatever it does with the registers first (by the journal's name)"""
        if t not in self._fatal:
            self._fatal[t] = (self.bridge.call("resolve", at=hex(t)).get("function") or {}).get("name") in \
                self.FATAL if self.bridge is not None else False
        if self._fatal[t] and self.log is not None:
            self.log.note("function", t)
        return self._fatal[t]

    def abi_inputs(self, g):
        key = ("inputs", g)
        if key not in self._memo:
            try:
                r = self.bridge.call("abi", at=hex(g))
                regs_in = set()
                for x in r.get("input_registers") or []:
                    x = x.upper()
                    regs_in.add({"AL": "EAX", "AH": "EAX", "AX": "EAX", "CL": "ECX", "CH": "ECX", "CX": "ECX",
                                 "DL": "EDX", "DH": "EDX", "DX": "EDX"}.get(x, x))
                self._memo[key] = regs_in & set(REGS)
            except Exception:
                self._memo[key] = None
        return self._memo[key]

    GPR_IN = ("EAX", "ECX", "EDX", "EBX", "ESI", "EDI", "EBP")

    def hidden_inputs(self, g):
        """the 32-bit registers the callee g reads at its entry by its code (the bridge's abi: liveness, a register
        a PUSH only saves not one; "ECX:2" its CX) - EAX and EDX only where a walk of g's code reads them (inputs:
        the abi names them for a path into FATAL too; their walk's facts noted at every answer); None without the
        bridge. equiv_static keys a call by those its prototype does not pass (review 349baac P2-1: G void(void)
        reading ESI, A setting it and B not, was proven). A bridge that fails to answer raises (not memoised): no
        abi is no "nothing hidden" (review of ddaeaba #6)"""
        if self.bridge is None:
            return None
        if self.log is not None:
            self.log.note("abi", g)
        key = ("hidden", g)
        if key not in self._memo:
            got = {x.upper().split(":")[0] for x in self.bridge.call("abi", at=hex(g)).get("input_registers") or []}
            self._memo[key] = {{"AL": "EAX", "AH": "EAX", "AX": "EAX", "CL": "ECX", "CH": "ECX", "CX": "ECX",
                                "DL": "EDX", "DH": "EDX", "DX": "EDX", "BX": "EBX", "BL": "EBX", "BH": "EBX",
                                "SI": "ESI", "DI": "EDI", "BP": "EBP"}.get(x, x) for x in got} & set(self.GPR_IN)
        return {r for r in self._memo[key] if r not in ("EAX", "EDX") or self.reads_at_entry(g, r)}

    def function_of(self, site):
        if self.log is not None and self.bridge is not None:
            self.log.note("function", site)
        if site not in self._fn:
            f = self.bridge.call("resolve", at=hex(site)).get("function") or {} if self.bridge is not None else {}
            self._fn[site] = f
        return self._fn[site]

    # ------------------------------------------------------------ the contract
    def of(self, addr):
        c = self._memo.get(("c", addr))
        if c is None:
            if self.log is not None:
                self.log.push()  # the facts this contract rests on: noted again whenever it is taken from the memo
            try:
                while True:
                    self.steps = 0
                    try:
                        read, flags, st0 = self.readers(addr)
                        break
                    except _Again:  # (pointer_reads changed its answer while this one was open)
                        self._open, self._deps, self._fix = {}, set(), None
                purge = None
                if self.bridge is not None:
                    if self.log is not None:
                        self.log.note("purge", addr)
                    r = self.bridge.call("resolve", at=hex(addr))
                    if isinstance(r.get("stack_purge"), int) and r["stack_purge"] >= 0:
                        purge = r["stack_purge"]
                c = self._memo[("c", addr)] = Contract(addr, read, flags, st0, purge)
            finally:
                if self.log is not None:
                    self._memo[("facts", addr)] = self.log.pop()
        else:
            self._renote(self._memo.get(("facts", addr), ()))
        return c

    WALK_STEPS = 30000  # the steps of a walk of the code after a call

    def readers(self, addr, depth=0):
        """(read, flags, st0) of the function at addr: see the module's docstring. Memoised with the facts its working
        out read, noted again at every answer from the memo (a check after another in the same process notes what
        its contract rests on, not only what was new to it - F1, design_additive_rules.md); one worked out with no
        log (a scan of its own: pointer_reads, reads_at_entry) is kept apart and given only while there is none"""
        got = self._memo.get(addr)
        if got is not None:
            self._renote(self._memo.get(("rfacts", addr), ()))
            return got
        if self.log is None and ("nolog", addr) in self._memo:
            return self._memo[("nolog", addr)]
        if self._fix is not None:  # (the worklist running: its value so far)
            return self._fix_value(addr)
        if addr in self._open:  # a cycle of returns: its value so far - iterated to the least fixpoint below
            self._deps.add(addr)
            return self._open[addr]
        every = ({r: ALL for r in REGS}, frozenset(FLAGS), True)
        lfp = equiv_rules.on("readers_lfp")
        if depth > 40 or self.steps > 300000:
            if lfp:
                raise _Bound
            return every
        top = not self._open
        self._open[addr] = ({r: frozenset() for r in REGS}, frozenset(), False)
        outer, self._deps = self._deps, set()
        log = self.log
        if log is not None:
            log.push()
        try:
            try:
                for _ in range(30):
                    res = self._readers(addr, depth)
                    if res == self._open[addr]:
                        break
                    self._open[addr] = res
                else:
                    if lfp:
                        raise _Bound
                    res = every
            finally:
                facts = log.pop() if log is not None else None
        except _Bound:
            del self._open[addr]
            self._deps = outer
            if not top:
                raise
            return self._lfp(addr)
        del self._open[addr]
        deps = self._deps - {addr}
        self._deps = outer | deps
        if not deps:  # (one that used a function still open is worked out again with it)
            self._keep_readers(addr, res, facts)
        return res

    def _keep_readers(self, addr, res, facts):
        if facts is None:
            self._memo[("nolog", addr)] = res
        else:
            self._memo[addr], self._memo[("rfacts", addr)] = res, facts

    LFP_STEPS = 50000000  # the steps of all the walks of one worklist

    def _fix_value(self, addr):
        """readers of addr while the worklist runs: its value so far, addr added to the work, the function being worked
        out noted as resting on it"""
        fix = self._fix
        if addr not in fix["V"]:
            fix["V"][addr] = ({r: frozenset() for r in REGS}, frozenset(), False)
            fix["work"].append(addr)
        fix["users"].setdefault(addr, set()).add(fix["at"])
        return fix["V"][addr]

    def _lfp(self, addr):
        """readers_lfp: the least fixpoint of _readers over the functions reached from addr - no depth, no walk of a
        function nothing it rests on changed in; each kept in the memo with the facts of all it rests on. Past LFP_STEPS
        all of them are everything, what the bound always gave"""
        equiv_rules.used(self.log, "readers_lfp")
        self._seed(addr)
        log, every = self.log, ({r: ALL for r in REGS}, frozenset(FLAGS), True)
        V, users, own, work = {addr: ({r: frozenset() for r in REGS}, frozenset(), False)}, {}, {}, [addr]
        self._fix = {"V": V, "users": users, "work": work, "at": addr}
        total, fits = 0, True
        try:
            while work and fits:
                f = self._fix["at"] = work.pop()
                self.steps = 0
                if log is not None:
                    log.push()
                try:
                    res = self._readers(f, 0)
                finally:
                    total += self.steps
                    if log is not None:
                        own[f] = own.get(f, frozenset()) | log.pop()
                fits = equiv_rules.readers_lfp(total, self.LFP_STEPS)
                if res != V[f]:
                    V[f] = res
                    work.extend(x for x in users.get(f, ()) if x not in work)
        finally:
            self._fix = None
        rule = ("rule", "readers_lfp", equiv_rules.RULESET["readers_lfp"].version)
        rests = {f: {f} for f in V}
        for g, who in users.items():
            for u in who:
                rests[u].add(g)
        for f in V:
            seen, stack = set(), [f]
            while stack:
                x = stack.pop()
                if x not in seen:
                    seen.add(x)
                    stack.extend(rests[x] - seen)
            self._keep_readers(f, V[f] if fits else every, None if log is None else
                               frozenset({rule}).union(*(own.get(x, frozenset()) for x in seen)))
        return V[addr] if fits else every

    def _readers(self, addr, depth):
        read, flags, st0 = {r: set() for r in REGS}, set(), False
        if equiv_rules.on("noreturn_readers") and equiv_rules.noreturn_readers(self.noreturn, self.returns, addr):
            equiv_rules.used(self.log, "noreturn_readers")  # (it never returns: no code reads what it leaves)
            return {r: frozenset() for r in REGS}, frozenset(), False
        taken = [va for _, _, va in self.image.occurrences(struct.pack("<I", addr))]
        if taken and equiv_rules.on("rsrc_no_address"):
            code = [va for va in taken if not equiv_rules.rsrc_no_address(self._section_name(va))]
            if len(code) != len(taken):
                equiv_rules.used(self.log, "rsrc_no_address")
            taken = code
        if taken and all(self._to_user32(va, addr) for va in taken):  # a dialog or window procedure only: user32
            read["EAX"] |= ALL                                       # reads its EAX (INT_PTR, LRESULT)
        elif taken:  # its address taken: called through a pointer too, by the compiler's convention - EAX EDX:EAX ST0
            sites = self.slot_sites(addr, taken) if equiv_rules.on("contract_field") else None
            if equiv_rules.on("contract_field") and equiv_rules.contract_field(sites):
                equiv_rules.used(self.log, "contract_field")
                for at, size, kind in sites:  # (only the slots' calls: what is read after them is what is read)
                    if kind == "call":
                        r2, f2, s2 = self._after(at + size, depth, addr)
                    else:
                        r2, f2, s2 = self._at_return(at, {r: ALL for r in REGS}, frozenset(FLAGS), True, depth, addr)
                    for r in REGS:
                        read[r] |= r2[r]
                    flags |= f2
                    st0 = st0 or s2
            else:
                read["EAX"] |= ALL  # (EDX: only where a call through a pointer in the program reads it)
                read["EDX"] |= self.pointer_reads("EDX")
                st0 = True
        for site, kind in self.refs().get(addr, ()):
            if not self.is_site(site, addr):
                continue
            if (self.function_of(site).get("name") or "") in self.FATAL:
                continue
            if kind == "call":
                r2, f2, s2 = self._after(site + 5, depth, addr)
            else:
                r2, f2, s2 = self._at_return(site, {r: ALL for r in REGS}, frozenset(FLAGS), True, depth, addr)
            for r in REGS:
                read[r] |= r2[r]
            flags |= f2
            st0 = st0 or s2
        return {r: frozenset(v) for r, v in read.items()}, frozenset(flags), st0

    # the user32 functions that take a dialog or window procedure: {import: (its parameter, (parameter, value))} - the
    # procedure's parameter, and one more that must be pushed as a constant (SetWindowLong's nIndex GWL_WNDPROC)
    USER32_PROCS = {"DialogBoxParamA": (3, None), "DialogBoxParamW": (3, None),
                    "CreateDialogParamA": (3, None), "CreateDialogParamW": (3, None),
                    "DialogBoxIndirectParamA": (3, None), "DialogBoxIndirectParamW": (3, None),
                    "CreateDialogIndirectParamA": (3, None), "CreateDialogIndirectParamW": (3, None),
                    "SetWindowLongA": (2, (1, 0xFFFFFFFC)), "SetWindowLongW": (2, (1, 0xFFFFFFFC))}

    def _to_user32(self, va, addr):
        """whether the address word at va is a PUSH addr that goes, as the procedure, to one of USER32_PROCS: the
        PUSH an instruction of the database's, then only PUSHes and writes of registers other than ESP up to a
        CALL [import] whose parameter the PUSH is (no branch, no other call between) - user32 calls it back and
        reads EAX alone"""
        import capstone
        from capstone import x86 as X
        if self.bridge is None or self.image.read_upto(va - 1, 1) != b"\x68":
            return False
        if self.log is not None:
            self.log.note("unit", va - 1)
        cu =(self.bridge.call("resolve", at=hex(va - 1)).get("code_unit") or "").strip().lower()
        if not cu.startswith("push") or addr not in {int(x, 16) for x in re.findall(r"0x([0-9a-f]+)", cu)}:
            return False  # (bytes the database left undefined: not known to be this PUSH)
        if self._cs is None:
            self._cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
            self._cs.detail = True
        pushed = [addr]  # the words pushed from the PUSH on, in their order
        a = va + 4
        for _ in range(16):
            try:
                ins = next(self._cs.disasm(self.image.read_upto(a, 16), a, 1))
            except Exception:
                return False
            ops, m = ins.operands, ins.mnemonic
            if m == "push":
                pushed.append(ops[0].imm & 0xFFFFFFFF if ops[0].type == X.X86_OP_IMM else None)
            elif m == "call":
                if len(ops) != 1 or ops[0].type != X.X86_OP_MEM or ops[0].mem.base or ops[0].mem.index:
                    return False
                slot = ops[0].mem.disp & 0xFFFFFFFF
                if self.log is not None:
                    self.log.note("import", slot)
                name =self.bridge.call("resolve", at=hex(slot)).get("name") or ""
                mm = re.fullmatch(r"PTR_(.+)_([0-9a-fA-F]{8})", name)
                want = self.USER32_PROCS.get(mm.group(1)) if mm and int(mm.group(2), 16) == slot else None
                if want is None:
                    return False
                args = pushed[::-1]  # the parameters in order: the last pushed the first
                k, const = want
                if k >= len(args) or args[k] != addr or args.count(addr) != 1:
                    return False
                return const is None or (const[0] < len(args) and args[const[0]] == const[1])
            elif m in ("mov", "movzx", "movsx", "lea", "xor") and len(ops) == 2 and ops[0].type == X.X86_OP_REG \
                    and ops[0].reg not in (X.X86_REG_ESP, X.X86_REG_SP):
                pass  # a register other than ESP written: the stack as it was
            else:
                return False
            a += ins.size
        return False

    def _section_name(self, va):
        return (self.image.section(va) or ("",))[0]

    # ------------------------------------------------------------ the slots a function's address is written to
    # the CRT's vector iterators (ehvecctr.cpp, ehvecdtr.cpp): void, an element function of theirs is void to them too -
    # their code drops its EAX after CALL [EBP+0x14] (0x0050e54b, 0x0050f27d, 0x0050f2e8)
    ITERATORS = ("`eh_vector_constructor_iterator'", "`eh_vector_destructor_iterator'")
    SLOT_WALK = 400  # instructions of a walk of a register holding a slot's value
    REG_PARTS = {"EAX": ("AL", "AH", "AX", "EAX"), "ECX": ("CL", "CH", "CX", "ECX"), "EDX": ("DL", "DH", "DX", "EDX"),
                 "EBX": ("BL", "BH", "BX", "EBX"), "ESI": ("SI", "ESI"), "EDI": ("DI", "EDI"), "EBP": ("BP", "EBP"),
                 "ESP": ("SP", "ESP")}

    def slot_sites(self, addr, taken):
        """[(site, size, "call" | "jmp")]: all the calls that can call addr through a pointer, when every word of its
        address in the image (taken) goes to a slot closed in the program's code (contract_field) - None else"""
        return self._kept(("slots", addr), lambda: self._slot_sites(addr, taken))

    def _slot_sites(self, addr, taken):
        if self.log is not None:
            self.log.note("slot_sites", addr)
        if self.bridge is None:
            return None
        from capstone import x86 as X
        if self._cs is None:
            import capstone
            self._cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
            self._cs.detail = True
        out = set()
        for va in taken:
            got = self._holder_sites(va, addr, X)
            if got is None:
                return None
            out |= got
        return sorted(out)

    def _ins(self, a):
        return next(self._cs.disasm(self.image.read_upto(a, 16), a, 1))

    def _unit_is(self, ins):
        """the bytes of ins are an instruction of the database's"""
        if self.log is not None:
            self.log.note("unit", ins.address)
        cu = (self.bridge.call("resolve", at=hex(ins.address)).get("code_unit") or "").strip().lower()
        return cu.startswith(ins.mnemonic[:3])

    def _holder_sites(self, va, addr, X):
        """the calls of the slot the word of addr at va goes to, None when it is not closed: MOV [slot],addr or a PUSH
        addr handed on. Any other holder - data, MOV r,addr - is none"""
        for back in (1, 2, 3, 4, 6, 7):  # (the immediate last: PUSH, C7 00, C7 40 d8, C7 44 sib d8, C7 80 d32, C7 84 sib d32)
            try:
                ins = self._ins(va - back)
            except Exception:
                continue
            ops = ins.operands
            if ins.size != back + 4 or not ops or ops[-1].type != X.X86_OP_IMM or ops[-1].imm & 0xFFFFFFFF != addr or \
                    not self._unit_is(ins):
                continue
            if ins.mnemonic == "push":
                return self._pushed_sites(ins, X)
            if ins.mnemonic == "mov" and ops[0].type == X.X86_OP_MEM and ops[0].size == 4:
                return self._memory_slot(ins.address, ops[0].mem, X)
            return None
        return None

    def _memory_slot(self, at, mem, X):
        """the calls of the slot [mem] at the instruction at: a global word, a table's field, a field of the object a
        global holds, None for any other"""
        if mem.segment:
            return None
        if not mem.base and not mem.index:
            return self.global_slot(mem.disp & 0xFFFFFFFF, X)
        if mem.base and mem.index and mem.scale > 1 and mem.base != X.X86_REG_ESP:
            return self.table_slot(mem.scale, mem.disp, at, mem.index, X)
        if mem.base and not mem.index and mem.base not in (X.X86_REG_ESP, X.X86_REG_EBP):
            g = self._loaded_from_global(at, mem.base, X)
            if g is not None:
                return self.object_slot(g, mem.disp, X)
        return None

    def _loaded_from_global(self, at, reg, X):
        """G when the register reg holds [G] at the instruction at: a MOV reg,[G] in the straight run right before it"""
        for ins in self._before(at):
            ops = ins.operands
            if ins.mnemonic == "mov" and len(ops) == 2 and ops[0].type == X.X86_OP_REG and ops[0].reg == reg:
                ok = ops[1].type == X.X86_OP_MEM and not ops[1].mem.base and not ops[1].mem.index and \
                    not ops[1].mem.segment
                return ops[1].mem.disp & 0xFFFFFFFF if ok else None
            if ins.mnemonic.startswith("j") or ins.mnemonic in ("call", "ret", "retn") or reg in ins.regs_access()[1]:
                return None
        return None

    def _pushed_sites(self, ins, X):
        """PUSH addr, then PUSHes and writes of registers other than ESP up to a direct CALL: the calls of the slot that
        callee stores this parameter to, or a CRT vector iterator's own"""
        k, a = 0, ins.address + ins.size
        for _ in range(16):
            i = self._ins(a)
            m, ops = i.mnemonic, i.operands
            if m == "push":
                k += 1
            elif m == "call":
                if ops[0].type != X.X86_OP_IMM:
                    return None
                t = ops[0].imm & 0xFFFFFFFF
                if self.function_of(t).get("name") in self.ITERATORS:
                    return set()
                return self._param_slot(t, k, X)
            elif m == "mov" and ops[0].type == X.X86_OP_MEM and ops[0].mem.base == X.X86_REG_ESP and \
                    not ops[0].mem.index and ops[0].mem.disp > 4 * k:
                pass  # (a local of the frame, above the word: the stack as it was)
            elif not (m in ("mov", "movzx", "movsx", "lea", "xor") and ops[0].type == X.X86_OP_REG and
                      ops[0].reg not in (X.X86_REG_ESP, X.X86_REG_SP)):
                return None
            a += i.size
        return None

    def _param_slot(self, g, k, X):
        """the calls of the slots the function g stores its stack parameter k to, when that is all it does with it: a
        straight run of g to its RET (no branch, call or change of ESP), the word read only by MOV r,[ESP+4+4k], r
        only stored"""
        out, a, held, want = set(), g, None, 4 + 4 * k
        for _ in range(64):
            i = self._ins(a)
            m, ops = i.mnemonic, i.operands
            if m in ("ret", "retn"):
                return out if held is None else None  # (the address left in a register, handed back)
            rd, wr = i.regs_access()
            if m == "xor" and ops[0].type == X.X86_OP_REG and ops[1].type == X.X86_OP_REG and ops[0].reg == ops[1].reg and \
                    ops[0].reg == held:
                held = None
                a += i.size
                continue
            if m == "call" or m[0] == "j" or m.startswith(("push", "pop", "rep")) or X.X86_REG_ESP in wr or \
                    (m == "lea" and X.X86_REG_ESP in rd):
                return None
            for o in ops:
                if o.type == X.X86_OP_MEM and X.X86_REG_ESP in (o.mem.base, o.mem.index) and \
                        o.mem.disp <= want < o.mem.disp + o.size:
                    if m != "mov" or ops[0].type != X.X86_OP_REG or o.size != 4:
                        return None
                    held = ops[0].reg
                    break
            else:
                if held in rd:
                    if m != "mov" or ops[0].type != X.X86_OP_MEM or ops[0].size != 4 or ops[1].reg != held:
                        return None
                    got = self._memory_slot(i.address, ops[0].mem, X)
                    if got is None:
                        return None
                    out |= got
                elif held in wr:
                    held = None
            a += i.size
        return None

    def _slot_operand(self, i, X):
        """the calls an instruction with the slot, a dword, as its memory operand leads to: written, compared, called
        through, loaded - None for anything else (a part of it, its address, its value on the stack)"""
        m, ops = i.mnemonic, i.operands
        if ops[0].type == X.X86_OP_MEM and ops[0].size == 4 and m in ("mov", "cmp"):
            return set()
        if m in ("call", "jmp") and ops[0].type == X.X86_OP_MEM:
            return {(i.address, i.size, m)}
        if m == "mov" and ops[0].type == X.X86_OP_REG and ops[0].size == 4:
            return self.slot_load(i.address + i.size, ops[0].reg, X)
        return None

    def _global_uses(self, g, X):
        """the instructions of the database's holding the address of the global word g - each with g as a plain memory
        operand, [g] - every word of it in the image; None when one is anything else (its address taken, data, [g+i*k])"""
        if self._table_over(g, X):
            return None
        out = []
        for _, _, va in self.image.occurrences(struct.pack("<I", g)):
            ins = self._plain_use(va, g, X)
            if ins is None or not self._unit_is(ins):
                return None
            out.append(ins)
        return out

    def _plain_use(self, va, g, X):
        """the instruction whose word at va is g as a plain memory operand, [g]"""
        for back in (1, 2):
            try:
                ins = self._ins(va - back)
            except Exception:
                continue
            if ins.size >= back + 4 and any(o.type == X.X86_OP_MEM and not o.mem.base and not o.mem.index and
                                            not o.mem.segment and o.mem.disp & 0xFFFFFFFF == g for o in ins.operands):
                return ins
        return None

    TABLE_BELOW = 0x200  # how far below a global word a table's base may lie and still be taken as reaching it

    def _table_over(self, g, X):
        """an operand [r + base] or [r*k + base] with base at or below the word g, within TABLE_BELOW, no word between
        them used as a global of its own (0x0051a1a3: LEA ESI,[EDI+0x573f08] reads the four words above it). A base taken
        as a constant into a register is not seen"""
        regex = r"\[[^\]]*E[A-Z]{2}[^\]]* \+ 0x[0-9a-f]{6,8}\]"
        if regex not in self._insn:
            rows = self.bridge.call("insn", regex=regex, at=None, limit=100000)
            self._insn[regex] = sorted(int(r["address"], 16) if isinstance(r, dict) else int(r[0], 16) for r in rows)
        for a in self._insn[regex]:
            for o in self._ins(a).operands:
                base = o.mem.disp & 0xFFFFFFFF if o.type == X.X86_OP_MEM else None
                if base is None or not g - self.TABLE_BELOW <= base <= g:
                    continue
                if not any(self._plain_use(va, w, X) is not None for w in range(base + 4, g, 4)
                           for _, _, va in self.image.occurrences(struct.pack("<I", w))):
                    return True
        return False

    def global_slot(self, g, X):
        """the calls of the global word g"""
        uses = self._global_uses(g, X)
        if uses is None:
            return None
        out = set()
        for i in uses:
            got = self._slot_operand(i, X)
            if got is None:
                return None
            out |= got
        return out

    def table_slot(self, scale, off, at, index, X):
        """the calls of the field of a table written at the instruction at, [base+index*scale+off]: every operand of the
        program that may be that field (_same_field) a write, a test, a call or a load to a call, and no LEA of it. A
        table reached by another shape is not seen: what the rule rests on"""
        lines, form, out = self._scaled(scale, X), self._index_form(at, index, X), set()
        for a in lines:
            i = self._ins(a)
            for o in i.operands:
                if o.type == X.X86_OP_MEM and o.mem.index and o.mem.scale == scale and \
                        self._same_field(i, o.mem, scale, off, form, X):
                    if self.log is not None:
                        self.log.note("unit", a)
                    got = self._slot_operand(i, X)
                    if got is None:
                        return None
                    out |= got
        return out

    def _scaled(self, scale, X):
        """[address] of the instructions of the database with an operand index*scale, whatever else it has: Ghidra
        prints [EDX + ECX*0x8] with no displacement, [EDX + ECX*0x8 + -0x4], [ECX*0x8 + 0x34]"""
        regex = r"\*0x%x( |\])" % scale
        if regex not in self._insn:
            rows = self.bridge.call("insn", regex=regex, at=None, limit=100000)
            self._insn[regex] = sorted(int(r["address"], 16) if isinstance(r, dict) else int(r[0], 16) for r in rows)
        return self._insn[regex]

    def _same_field(self, i, mem, scale, off, form, X):
        """the operand mem of i may be the field written with displacement off and an index of the form form
        (_index_form). Both of (n+k)*3: the same place of an entry, off+3*scale*k (one function writes [EAX+ECX*8] for
        ECX=(n+2)*3, another loads it). A LEA with no base or of x+x*scale is no address but a product. An index not
        known: the same displacement, but a LEA at displacement 0 (the entry of any array of 3*scale bytes: a common
        line; a pointer to an entry is the shape the rule does not see, a premise). A number no
        product: the same displacement too, unless that is 0, every array's"""
        d = mem.disp
        if i.mnemonic == "lea" and (not mem.base or mem.base == mem.index):
            return False
        if form is None or form == "other":
            return d == off
        stride, place = 3 * scale, off + 3 * scale * form[1]
        got = self._index_form(i.address, mem.index, X)
        if got is None:
            return d == off and not (d == 0 and i.mnemonic == "lea")
        if got == "other":
            return d == off and off != 0
        at = d + stride * got[1]
        return at == place or (i.mnemonic == "lea" and place - stride < at < place)

    def _index_form(self, at, reg, X):
        """what the index register reg holds at the instruction at: ("x3", k) for (n+k)*3, "other" for a number that is
        no such product, None when the ways disagree or cannot be followed (index_flow)"""
        f = self.function_of(at)
        if not f.get("entry"):
            return None
        e = int(f["entry"], 16)
        st = self._kept(("index", e), lambda: self.index_flow(e, X)).get(at)
        if st is None:
            return None
        got = st.get(self._reg_names(X).get(reg), ("n", 0))
        return None if got == "mixed" or got == ("x3", None) else got if got[0] == "x3" else "other"

    def index_flow(self, e, X):
        """{address: {register: its form before it}} over the function at e, each way followed: ("n", k) a number plus k
        (a register not in the state is ("n", 0): a parameter, a load, the rest of the code - none of them a product by
        3 kept elsewhere, a premise), ("x3", k) (n+k)*3 by LEA r,[x+x*2], "mixed" where it may be a product and may not
        be; another multiplication and ADD of a multiple of 3 (a step along a table) mixed too. Empty when a way cannot
        be followed"""
        names = self._reg_names(X)

        def join(p, q):
            out = {}
            for r in set(p) | set(q):
                u, v = p.get(r, ("n", 0)), q.get(r, ("n", 0))
                if u == v:
                    out[r] = u
                elif u != "mixed" and v != "mixed" and u[0] == v[0] == "n":
                    out[r] = ("n", None)
                else:
                    out[r] = "mixed"
            return out
        at, work, steps = {}, [(e, {})], 0
        while work:
            a, st = work.pop()
            while True:
                old = at.get(a)
                if old is not None:
                    st = join(old, st)
                    if st == old:
                        break
                at[a] = st
                steps += 1
                if steps > 100000:
                    return {}
                try:
                    i = self._ins(a)
                except Exception:
                    return {}
                m, ops = i.mnemonic, i.operands
                if m in ("ret", "retn", "int3", "hlt", "ud2"):
                    break
                if m == "call":
                    st = {r: v for r, v in st.items() if r not in REGS}
                    a += i.size
                    continue
                if m == "jmp":
                    if ops[0].type == X.X86_OP_IMM:
                        t = ops[0].imm & 0xFFFFFFFF
                        g = self.function_of(t)
                        if t in self.entries or not g.get("entry") or int(g["entry"], 16) != e:
                            break
                        a = t
                        continue
                    cases = self.jump_table(i, ops[0], X)
                    if cases is None:
                        break
                    work.extend((c, st) for c in cases)
                    break
                if m[0] == "j" or m.startswith("loop"):
                    if not ops or ops[0].type != X.X86_OP_IMM:
                        return {}
                    work.append((ops[0].imm & 0xFFFFFFFF, st))
                written = {names.get(r) for r in i.regs_access()[1]} - {None}
                if written:
                    st = dict(st)
                    for r in written:
                        st[r] = self._index_step(i, r, st, names, X)
                a += i.size
        return at

    @staticmethod
    def _index_step(i, r, st, names, X):
        """the form of the register r the instruction i writes"""
        m, ops = i.mnemonic, i.operands
        cur = st.get(r, ("n", 0))
        if m in ("mul", "xchg", "imul"):
            imm = ops[-1].imm if m == "imul" and ops[-1].type == X.X86_OP_IMM else None
            return ("n", None) if imm is not None and imm % 3 else "mixed"
        if m in ("shl", "sal", "shr", "sar"):  # (a shift of a product: 0x18 by SHL after *3, the review saw none)
            return "mixed" if cur == "mixed" or cur[0] == "x3" else ("n", None)
        if m == "lea" and ops[1].mem.index:
            o = ops[1].mem
            if o.base == o.index and o.scale == 2 and not o.disp:
                src = st.get(names.get(o.base), ("n", 0))
                return "mixed" if src == "mixed" or src[0] != "n" else ("x3", src[1])
            parts = [st.get(names.get(x), ("n", 0)) for x in (o.base, o.index) if x]
            return "mixed" if any(q == "mixed" or q[0] == "x3" for q in parts) else ("n", None)
        if m == "lea" and ops[1].mem.base:
            src = st.get(names.get(ops[1].mem.base), ("n", 0))
            return src if src == "mixed" or src[1] is None else (src[0], src[1] + ops[1].mem.disp) if src[0] == "n" else "mixed"
        if m == "mov" and ops[1].type == X.X86_OP_REG:
            return st.get(names.get(ops[1].reg), ("n", 0))
        if m in ("add", "sub", "inc", "dec"):
            if m in ("add", "sub") and ops[1].type == X.X86_OP_MEM:  # (a number from memory)
                return "mixed" if cur == "mixed" or cur[0] == "x3" else ("n", None)
            if m in ("add", "sub") and ops[1].type == X.X86_OP_REG:
                src = st.get(names.get(ops[1].reg), ("n", 0))
                return "mixed" if "mixed" in (cur, src) or cur[0] == "x3" or src[0] == "x3" else ("n", None)
            imm = 1 if m in ("inc", "dec") else ops[1].imm
            if cur == "mixed" or cur[0] == "x3" or imm % 3 == 0:
                return "mixed"
            return ("n", None if cur[1] is None else cur[1] + (imm if m in ("add", "inc") else -imm))
        return ("n", 0)

    def _reg_names(self, X):
        return {getattr(X, f"X86_REG_{p}"): full for full, parts in self.REG_PARTS.items() for p in parts}

    def object_slot(self, g, off, X):
        """the calls of the field off of the object the global word g holds: g written or compared, or loaded to a
        register that only reaches other fields, tests, and writes or loads this one (_object_load)"""
        uses = self._global_uses(g, X)
        if uses is None:
            return None
        out = set()
        for i in uses:
            m, ops = i.mnemonic, i.operands
            if m == "mov" and ops[0].type == X.X86_OP_REG and ops[0].size == 4:
                got = self._object_load(i.address + i.size, ops[0].reg, off, X)
            elif m in ("mov", "cmp") and ops[0].type == X.X86_OP_MEM:
                got = set()
            else:
                got = None
            if got is None:
                return None
            out |= got
        return out

    def _walk_value(self, start, reg, X, step, left_in_eax=None):
        """the code from start on, the value in reg: a way ends where a test showed it 0 and where it is written; a way
        not followed is False, a RET with it in EAX too unless left_in_eax(ins) says it is only left there (ECX and EDX
        carry no value out of a function: the compiler reads no register its callee changes). step(ins, its register's
        name, names) for the others: "end", "next", "leak"."""
        names = self._reg_names(X)
        name = names[reg]
        work, seen = [(start, False)], set()
        while work:
            a, tested = work.pop()
            while (a, tested) not in seen:
                seen.add((a, tested))
                if len(seen) > self.SLOT_WALK:
                    return False
                try:
                    i = self._ins(a)
                except Exception:
                    return False
                m, ops = i.mnemonic, i.operands
                if m in ("ret", "retn"):
                    if name == "EAX" and (left_in_eax is None or not left_in_eax(i)):
                        return False
                    break
                if m in ("int3", "hlt", "ud2"):
                    break
                if m == "nop" or (m == "lea" and ops[1].mem.base == ops[0].reg and not ops[1].mem.index and
                                  not ops[1].mem.disp):
                    a += i.size
                    continue
                if m == "cmp" and any(o.type == X.X86_OP_REG and names.get(o.reg) == name for o in ops):
                    a += i.size  # (compared: no copy of it. Equal to a 0 that way ends, equal to anything else it goes on)
                    tested = self._is_zero(i, name, names, X)
                    continue
                if m == "test" and ops[0].type == X.X86_OP_REG and ops[1].type == X.X86_OP_REG and \
                        names.get(ops[0].reg) == name and names.get(ops[1].reg) == name:
                    a += i.size
                    tested = True
                    continue
                if m[0] == "j" and m != "jmp":
                    if ops[0].type != X.X86_OP_IMM:
                        return False
                    if not (tested and m == "je"):
                        work.append((ops[0].imm & 0xFFFFFFFF, False))
                    if tested and m == "jne":
                        break
                    a += i.size
                    tested = False
                    continue
                tested = tested and m in ("mov", "lea", "movzx", "movsx", "push", "pop")  # (no flag written by these)
                if len(ops) == 2 and m == "xor" and ops[0].type == X.X86_OP_REG and ops[1].type == X.X86_OP_REG and \
                        ops[0].reg == ops[1].reg and names.get(ops[0].reg) == name:
                    break
                got = step(i, name, names)
                if got == "leak":
                    return False
                if got == "end":
                    break
                if m == "jmp":
                    if ops[0].type != X.X86_OP_IMM:
                        return False
                    a = ops[0].imm & 0xFFFFFFFF
                    continue
                a += i.size
        return True

    def _is_zero(self, cmp, name, names, X):
        """the other operand of a CMP of the register name is 0: the immediate, or a register the function's flow shows
        holding it on every way (zero_flow)"""
        for o in cmp.operands:
            if o.type == X.X86_OP_IMM:
                return o.imm == 0
            if o.type == X.X86_OP_MEM:
                return False
        other = [names.get(o.reg) for o in cmp.operands if names.get(o.reg) != name]
        f = self.function_of(cmp.address)
        if len(other) != 1 or not f.get("entry"):
            return False
        e = int(f["entry"], 16)
        return other[0] in self._kept(("zero", e), lambda: self.zero_flow(e, X)).get(cmp.address, ())

    def zero_flow(self, e, X):
        """{address: the registers holding 0 before it on every way from the function's entry at e}: XOR r,r gives one,
        a write or a call of EAX ECX EDX ends it; empty when a way cannot be followed"""
        names = self._reg_names(X)
        at, work, steps = {}, [(e, frozenset())], 0
        while work:
            a, st = work.pop()
            while True:
                old = at.get(a)
                if old is not None:
                    if old <= st:
                        break
                    st = old & st
                at[a] = st
                steps += 1
                if steps > 20000:
                    return {}
                try:
                    i = self._ins(a)
                except Exception:
                    return {}
                m, ops = i.mnemonic, i.operands
                if m in ("ret", "retn", "int3", "hlt", "ud2"):
                    break
                if m == "call":
                    st = frozenset(r for r in st if r not in REGS)
                    a += i.size
                    continue
                if m == "jmp":
                    if ops[0].type == X.X86_OP_IMM:
                        t = ops[0].imm & 0xFFFFFFFF
                        g = self.function_of(t)
                        if t in self.entries or not g.get("entry") or int(g["entry"], 16) != e:
                            break
                        a = t
                        continue
                    cases = self.jump_table(i, ops[0], X)
                    if cases is None:
                        break
                    work.extend((c, st) for c in cases)
                    break
                if m[0] == "j" or m.startswith("loop"):
                    if not ops or ops[0].type != X.X86_OP_IMM:
                        return {}
                    work.append((ops[0].imm & 0xFFFFFFFF, st))
                wr = {names.get(r) for r in i.regs_access()[1]}
                st = frozenset(r for r in st if r not in wr)
                if m == "xor" and ops[0].type == X.X86_OP_REG and ops[1].type == X.X86_OP_REG and ops[0].reg == ops[1].reg \
                        and names.get(ops[0].reg) and ops[0].size == 4:
                    st |= {names[ops[0].reg]}
                a += i.size
        return at

    def _past_call(self, i, name, X):
        """a call with the value in the register name, the call not through it: "leak" when the callee may take it there
        (its prototype's arguments, what its code reads at its entry; one not known, unless a COM method's: the object
        on the stack), "end" when it changes the register (kills), "next" when it keeps it"""
        if i.operands[0].type != X.X86_OP_IMM:
            return "next" if self._com_call(i, X) and name != "EAX" else "leak"
        t = i.operands[0].imm & 0xFFFFFFFF
        got = self.hidden_inputs(t)
        if got is None or name in got:
            return "leak"
        if name not in REGS:
            return "next"
        try:
            p = self.protos.get(t)
        except Exception:  # (the CRT's: what its code reads at its entry)
            p = _NO_PROTO
        if any(not isinstance(loc, tuple) and loc in self.REG_PARTS[name] for loc, _ in p.args):
            return "leak"
        return "end" if name in self.kills(t, p) else "next"

    def _before(self, at, n=8):
        """the instructions of the database's right before at in its function, the nearest first, n at most"""
        f = self.function_of(at)
        if not f.get("entry"):
            return []
        if f["entry"] not in self._insn:
            rows = self.bridge.call("insn", regex="^", at=f["entry"], limit=100000)
            self._insn[f["entry"]] = sorted(int(r["address"], 16) if isinstance(r, dict) else int(r[0], 16) for r in rows)
        return [self._ins(a) for a in reversed([a for a in self._insn[f["entry"]] if a < at][-n:])]

    def _com_call(self, i, X):
        """the call through a register at i is a COM method's: MOV v,[o]; PUSH o; MOV t,[v+k]; CALL t in the straight run
        before it (the object on the stack: its callee takes nothing in the registers)"""
        t = i.operands[0]
        if t.type != X.X86_OP_REG:
            return False
        v, o = None, None
        for b in self._before(i.address):
            m, ops = b.mnemonic, b.operands
            if m[0] == "j" or m in ("call", "ret", "retn"):
                return False
            if m == "mov" and ops[0].type == X.X86_OP_REG and ops[1].type == X.X86_OP_MEM:
                if ops[0].reg == t.reg and v is None:
                    v = ops[1].mem.base
                elif ops[0].reg == v and o is not None and ops[1].mem.base == o and not ops[1].mem.disp and \
                        not ops[1].mem.index:
                    return True
            elif m == "push" and ops[0].type == X.X86_OP_REG and o is None:
                o = ops[0].reg
        return False

    def _not_a_pointer(self, ret):
        """the function holding the RET returns no pointer by its prototype: an address left in EAX is nothing to it"""
        f = self.function_of(ret.address)
        try:
            text = self.protos.get(int(f["entry"], 16)).text
        except Exception:
            return False
        return "*" not in text.split("(")[0]

    def slot_load(self, start, reg, X):
        """the calls the value of a slot loaded into reg reaches: a test of it, the call or jump through it, a write of
        the register the end - None when it goes anywhere else: stored, pushed, moved, compared with a value, its
        callee's argument, returned"""
        out = set()

        def step(i, name, names):
            m, ops = i.mnemonic, i.operands
            if m in ("call", "jmp") and ops[0].type == X.X86_OP_REG and names.get(ops[0].reg) == name:
                out.add((i.address, i.size, m))
                return "end" if name in REGS or m == "jmp" else "next"
            rd, wr = i.regs_access()
            if any(names.get(r) == name for r in rd):
                return "leak"
            if m == "call":
                return self._past_call(i, name, X)
            hit = [r for r in wr if names.get(r) == name]
            return "next" if not hit else "end" if getattr(X, f"X86_REG_{name}") in hit else "leak"
        return out if self._walk_value(start, reg, X, step) else None

    def _object_load(self, start, reg, off, X):
        """the calls of the field off of the object in reg: reg only a base at a constant, another field or one above off
        with an index, or this one (_slot_operand), and tested - anything else a leak"""
        out = set()

        def step(i, name, names):
            m, ops = i.mnemonic, i.operands
            rd, wr = i.regs_access()
            read = any(names.get(r) == name for r in rd)
            for o in ops:
                if o.type == X.X86_OP_REG and names.get(o.reg) == name and read and o is not ops[0]:
                    return "leak"  # (the object's address: its value stored, moved)
                if o.type == X.X86_OP_MEM and names.get(o.mem.index) == name:
                    return "leak"
            bases = [o for o in ops if o.type == X.X86_OP_MEM and names.get(o.mem.base) == name]
            if m == "push" and read and not bases and self._frees(i, X):
                return "next"
            if read and not bases:
                return "leak"  # (pushed, added to, a callee's argument, read by an instruction's implicit use)
            for o in bases:
                d = o.mem.disp
                if m == "lea" or o.mem.index:
                    if d <= off:  # (a pointer or an index from below the field may reach it)
                        return "leak"
                    continue
                if d + o.size <= off or d > off:
                    continue
                if d != off or o.size != 4:
                    return "leak"
                got = self._slot_operand(i, X)
                if got is None:
                    return "leak"
                out.update(got)
            if m == "call":
                return self._past_call(i, name, X) if not bases else "end" if name in REGS else "next"
            hit = [r for r in wr if names.get(r) == name]
            return "next" if not hit else "end" if getattr(X, f"X86_REG_{name}") in hit else "leak"
        return out if self._walk_value(start, reg, X, step, self._not_a_pointer) else None

    def _frees(self, push, X):
        """the PUSH's word is the argument of a CALL _free right after it: the CRT reads no field of the object"""
        i = self._ins(push.address + push.size)
        return i.mnemonic == "call" and i.operands[0].type == X.X86_OP_IMM and \
            self.function_of(i.operands[0].imm & 0xFFFFFFFF).get("name") == "_free"

    @staticmethod
    def SAVED(X):
        return {X.X86_REG_EBX: "EBX", X.X86_REG_ESI: "ESI", X.X86_REG_EDI: "EDI", X.X86_REG_EBP: "EBP"}

    def through_pointer(self, site, op, X):
        """the prototype of the call through a pointer at site: the journal's for the site (names_callsites.csv: a
        reading of the code, as the check takes it for the call itself), an import's (CALL [IAT word]: the DLL's own),
        None when neither is known"""
        at = getattr(self.protos, "at_callsite", None)
        try:
            p = at(site) if at is not None else None
            if p is None and op.type == X.X86_OP_MEM and not op.mem.base and not op.mem.index and \
                    getattr(self.image, "iat", None) and self.image.iat[0] <= op.mem.disp & 0xFFFFFFFF < \
                    self.image.iat[1] and hasattr(self.protos, "of_import"):
                p = self.protos.of_import(op.mem.disp & 0xFFFFFFFF)
            elif p is None and op.type == X.X86_OP_REG and hasattr(self.protos, "of_import") and op.reg in self.SAVED(X):
                slot = self.import_in_register(site, self.SAVED(X)[op.reg], X)
                if slot is not None:
                    p = self.protos.of_import(slot)
        except Exception:
            return None
        return p

    # ------------------------------------------------------------ the calls through a pointer of the whole program
    def taken_functions(self):
        """the entries whose address is a word somewhere in the image (the bytes scanned at every offset: a word that
        only looks like one adds a function, never removes one)"""
        if self._taken is None:
            found = set()
            for _, buf in self.image.chunks():
                buf = bytes(buf)
                for off in range(4):
                    n = (len(buf) - off) // 4
                    found.update(struct.unpack_from(f"<{n}I", buf, off))
            self._taken = found & self.entries
        return self._taken

    def indirect_sites(self):
        """[(site, size, "call" | "jmp")]: every CALL and JMP through a register or memory of the code sections but an
        import's CALL [IAT word] and a switch's jump - the bytes scanned, those inside an instruction of the database
        left out (bytes it left undefined count as one: more readers, never fewer)"""
        if self._indirect is None:
            import capstone
            from capstone import x86 as X
            if self._cs is None:
                self._cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
                self._cs.detail = True
            out, img, base = [], self.image.img, self.image.base
            known = None
            if self.bridge is not None:
                known = {int(i["address"], 16) if isinstance(i, dict) else int(i[0], 16)
                         for i in self.bridge.call("insn", regex=r"^(CALL|JMP) (E[A-Z][A-Z]|dword ptr)",
                                                   at=None, limit=100000)}
            for name, lo, hi, ch in self.image.sections:
                if not ch & 0x20000000:
                    continue
                a, b = lo - base, min(hi - base, len(img))
                for m in re.finditer(rb"\xff[\x10-\x17\x20-\x27\x50-\x57\x60-\x67\x90-\x97\xa0-\xa7\xd0-\xd7\xe0-\xe7]",
                                     bytes(img[a:b])):
                    at = lo + m.start()
                    if known is not None and at not in known:
                        continue
                    try:
                        ins = next(self._cs.disasm(self.image.read_upto(at, 16), at, 1))
                    except Exception:
                        continue
                    if ins.mnemonic not in ("call", "jmp"):
                        continue
                    o = ins.operands[0]
                    if o.type == X.X86_OP_MEM and not o.mem.base and not o.mem.index and \
                            getattr(self.image, "iat", None) and self.image.iat[0] <= o.mem.disp & 0xFFFFFFFF < \
                            self.image.iat[1]:
                        continue
                    if ins.mnemonic == "jmp" and self.jump_table(ins, o, X) is not None:
                        continue
                    if o.type == X.X86_OP_REG and o.reg in self.SAVED(X) and \
                            self.import_in_register(at, self.SAVED(X)[o.reg], X) is not None:
                        continue  # (a register holding an import)
                    if self.only_crt(at) or (self.bridge is not None and
                                             self.function_of(at).get("name") in self.FATAL):
                        continue
                    out.append((at, ins.size, ins.mnemonic))
            self._indirect = out
        return self._indirect

    def only_crt(self, at):
        """the site is the CRT's jump to its invalid parameter handler, and the handler's one setter has one caller,
        __init_pointers: no function of the program gets there"""
        if self.bridge is None or self.function_of(at).get("name") not in self.invalid_parameter:
            return False
        setter = self.bridge.call("functions", regex="^(" + "|".join(re.escape(n) for n in sorted(self.set_invalid_parameter))
                                  + ")$", limit=2)["items"]
        if len(setter) != 1:
            return False
        who = self.bridge.call("callers", at=setter[0]["entry"])
        return [c.get("name") for c in who.get("functions", [])] == ["__init_pointers"] and len(who.get("sites", [])) == 1

    def pointer_reads(self, reg):
        """the bytes of reg code of the program may read after a call through a pointer - the closed world: all such
        calls are in the code sections, a function a DLL calls back returns no value in EDX (no callback type of
        Win32, DirectX or the CRT does). The least fixpoint: first with none read; a read found (itself not through
        this rule) means all of them, the contracts worked out so far dropped"""
        if self.log is not None:
            self.log.note("closed_world", reg)
            for k in self._ptr_rules.get(reg, ()):  # the proof rules the scan used: its answer rests on them
                self.log.note(*k)
        got = self._ptr.get(reg)
        if got is not None:
            return got
        self._ptr[reg] = frozenset()
        log = self.log
        # (asked from inside a contract being worked out: nothing of that one is kept, the question is its own)
        saved = self._open, self._deps, self.steps, self._fix
        self._open, self._deps, self._fix = {}, set(), None
        try:
            with _OwnLog(self) as own:
                try:
                    found = self.pointer_scan(reg)
                finally:
                    self._ptr_rules[reg] = _rules_of(own)
        except BaseException:  # (no answer: nothing kept under the guess, as edx_in)
            del self._ptr[reg]
            for k in [k for k in self._memo if isinstance(k, int) or (isinstance(k, tuple) and k[0] in ("c", "facts", "rfacts", "nolog"))]:
                del self._memo[k]
            raise
        finally:
            self._open, self._deps, self.steps, self._fix = saved
        if log is not None:
            for k in self._ptr_rules[reg]:
                log.note(*k)
        self.pointer_found = found
        if found:
            self._ptr[reg] = ALL
            for k in [k for k in self._memo if isinstance(k, int) or (isinstance(k, tuple) and k[0] in ("c", "facts", "rfacts", "nolog"))]:
                del self._memo[k]
            if self._open or self._fix is not None:
                raise _Again
        return self._ptr[reg]

    def edx_in(self):
        """the closed world's EDX at the entry: True when a function whose address is taken (taken_functions) reads
        EDX at its entry by its code (inputs: the bridge's abi, a path into FATAL aside) - a fact ("closed_world",
        "EDX-in"), worked out with a log of its own. The least fixpoint (indirect_edx asks it from the walks it rests
        on): first none reads; a reader found drops what was worked out under that"""
        if self.log is not None:
            self.log.note("closed_world", "EDX-in")
        got = self._memo.get(("edx_in",))
        if got is None:
            self._memo[("edx_in",)] = False
            try:
                with _OwnLog(self):
                    got = self._memo[("edx_in",)] = any("EDX" in (self.inputs(g) or ()) for g in
                                                        sorted(self.taken_functions()))
            except BaseException:  # (a walk that failed - _Again, the bridge: no answer, nothing kept under the guess)
                del self._memo[("edx_in",)]
                for k in [k for k in self._memo if isinstance(k, tuple) and k[0] == "entry"]:
                    del self._memo[k]
                raise
            if got:
                for k in [k for k in self._memo if isinstance(k, tuple) and k[0] == "entry"]:
                    del self._memo[k]
        return got

    def without_edx(self, pend):
        """pend, what a call or jump through a pointer with no prototype takes: without EDX by indirect_edx"""
        if not pend["EDX"] or self.bridge is None or not equiv_rules.on("indirect_edx") or \
                not equiv_rules.indirect_edx(self.edx_in()):
            return pend
        equiv_rules.used(self.log, "indirect_edx")
        return {r: (frozenset() if r == "EDX" else b) for r, b in pend.items()}

    def pointer_scan(self, reg):
        """[(site, what read)]: the calls and jumps through a pointer whose callee's reg the code after them may read"""
        found = []
        for at, size, kind in self.indirect_sites():
            self.steps = 0
            mark = [] if self.trace is None else None
            if mark is not None:
                self.trace = mark
            try:
                if kind == "call":
                    r = self._after(at + size, 0, None, only={reg})[0]
                else:
                    r = self._at_return(at, {x: ALL if x == reg else frozenset() for x in REGS}, frozenset(), False,
                                        0, None)[0]
            finally:
                if mark is not None:
                    self.trace = None
            if r[reg]:
                found.append((at, kind, [t[:2] for t in (mark or []) if t[3:4] == (reg,)][:3]))
        return found

    def jump_table(self, ins, op, X):
        """the targets of JMP [idx*4 + table]: the table's words - as many as a CMP before it bounds the index to, else
        while each is a code address (past the table's real end they only add targets) - None for any other jump
        through a register or memory"""
        if op.type != X.X86_OP_MEM or op.mem.base or not op.mem.index or op.mem.scale != 4 or self.bridge is None:
            return None
        f = self.function_of(ins.address)
        if not f.get("entry"):
            return None
        at, out = op.mem.disp & 0xFFFFFFFF, []
        bound = self.table_bound(ins.address, op.mem.index, X)
        refs = self.computed_refs(ins.address) if bound is None else None
        for _ in range(1024 if bound is None else bound):
            w = self.image.read_upto(at, 4)
            t = struct.unpack("<I", w)[0] if len(w) == 4 else 0
            sec = self.image.section(t)
            if sec is None or not sec[3] & 0x20000000:
                if not out and at == op.mem.disp & 0xFFFFFFFF:  # (an index that is never 0: _memcpy's tables)
                    at += 4
                    continue
                break  # the table's end: a word that is no code address
            if refs and t not in refs:
                break  # past the cases the database's switch analysis has
            out.append(t)  # (code of another function too: not known whether a table's own)
            at += 4
        else:
            if bound is None:
                return None
        if not out:  # (a negative index, _memcpy's: the table below its base)
            at = (op.mem.disp & 0xFFFFFFFF) - 4
            for _ in range(16):
                w = self.image.read_upto(at, 4)
                t = struct.unpack("<I", w)[0] if len(w) == 4 else 0
                sec = self.image.section(t)
                if sec is None or not sec[3] & 0x20000000:
                    break
                out.append(t)
                at -= 4
        return out or None

    def computed_refs(self, site):
        """the targets the database has for the computed jump at site (its switch analysis), empty when it has none"""
        if self.bridge is None:
            return set()
        if self.log is not None:
            self.log.note("unit", site)
        try:
            return {int(x["to"], 16) for x in self.bridge.call("xrefs", at=hex(site), limit=2000, dir="from")["items"]
                    if "COMPUTED" in str(x.get("type"))}
        except Exception:
            return set()

    def table_bound(self, site, index, X):
        """the entries of a switch whose jump comes right after CMP index,k; JA: k + 1 - or after CMP r,k; JA;
        MOVZX index,byte [r + bytes]: the largest of the k + 1 bytes + 1 - else None. The compare bounds the index only
        if every path to the jump goes through it: nothing may jump to the jump, or to what lies between (entered)"""
        import capstone

        def entered(*places):
            if self.log is not None:
                for at in places:
                    self.log.note("unit", at)
            try:
                return any(self.bridge.call("xrefs", at=hex(at), limit=4, dir="to")["items"] for at in places)
            except Exception:  # not known: not bounded
                return True

        def guard(at, reg):  # CMP reg,k; JA right before at: k
            before = self.image.read_upto(at - 12, 12)
            n = 6 if before[-6:-4] == b"\x0f\x87" else 2 if before[-2] == 0x77 else 0
            for size in (3, 5, 6) if n else ():  # CMP r32,imm8 | CMP EAX,imm32 | CMP r32,imm32
                try:
                    i = next(self._cs.disasm(before[-n - size:-n], at - n - size, 1))
                except (StopIteration, capstone.CsError):
                    continue
                if i.mnemonic == "cmp" and i.size == size and i.operands[0].type == X.X86_OP_REG and \
                        i.operands[0].reg == reg and i.operands[1].type == X.X86_OP_IMM:
                    return None if entered(at - n, at) else i.operands[1].imm & 0xFFFFFFFF
            return None
        k = guard(site, index)
        if k is not None:
            return k + 1
        before = self.image.read_upto(site - 7, 7)
        try:
            i = next(self._cs.disasm(before, site - 7, 1))
        except (StopIteration, capstone.CsError):
            return None
        o = i.operands
        if i.mnemonic == "movzx" and i.size == 7 and o[0].type == X.X86_OP_REG and o[0].reg == index and \
                o[1].type == X.X86_OP_MEM and o[1].size == 1 and o[1].mem.base and not o[1].mem.index:
            k = guard(site - 7, o[1].mem.base)
            if k is not None and k < 4096 and not entered(site):
                return max(self.image.read_upto(o[1].mem.disp & 0xFFFFFFFF, k + 1)) + 1
        return None

    def import_in_register(self, site, reg, X):
        """the IAT word a callee-saved register holds at the call at site: a MOV r,[IAT word] on every path of the
        site's function from its entry to the site, nothing else of the function writing r after it - None when
        that is not so or not known"""
        f = self.function_of(site)
        if not f.get("entry") or not getattr(self.image, "iat", None):
            return None
        e = int(f["entry"], 16)
        states = self._kept(("iat", e), lambda: self.iat_flow(e, X))
        return (states.get(site) or {}).get(reg)

    def iat_flow(self, e, X):
        """{address: {register: IAT word}} over the function at e, by the database's walk of its code; empty when a
        path cannot be followed"""
        full = {X.X86_REG_EAX: X.X86_REG_EAX, X.X86_REG_AX: X.X86_REG_EAX, X.X86_REG_AL: X.X86_REG_EAX,
                X.X86_REG_AH: X.X86_REG_EAX, X.X86_REG_ECX: X.X86_REG_ECX, X.X86_REG_CX: X.X86_REG_ECX,
                X.X86_REG_CL: X.X86_REG_ECX, X.X86_REG_CH: X.X86_REG_ECX, X.X86_REG_EDX: X.X86_REG_EDX,
                X.X86_REG_DX: X.X86_REG_EDX, X.X86_REG_DL: X.X86_REG_EDX, X.X86_REG_DH: X.X86_REG_EDX,
                X.X86_REG_EBX: X.X86_REG_EBX, X.X86_REG_BX: X.X86_REG_EBX, X.X86_REG_BL: X.X86_REG_EBX,
                X.X86_REG_BH: X.X86_REG_EBX, X.X86_REG_ESI: X.X86_REG_ESI, X.X86_REG_SI: X.X86_REG_ESI,
                X.X86_REG_EDI: X.X86_REG_EDI, X.X86_REG_DI: X.X86_REG_EDI, X.X86_REG_EBP: X.X86_REG_EBP,
                X.X86_REG_BP: X.X86_REG_EBP}
        names = self.SAVED(X)
        at, work, steps = {}, [(e, {})], 0
        while work:
            a, st = work.pop()
            while True:
                old = at.get(a)
                if old is not None:
                    new = {k: v for k, v in old.items() if st.get(k) == v}
                    if new == old:
                        break
                    st = new
                at[a] = st
                steps += 1
                if steps > 20000:
                    return {}
                try:
                    ins = next(self._cs.disasm(self.image.read_upto(a, 16), a, 1))
                except Exception:
                    return {}
                ops, m = ins.operands, ins.mnemonic
                st = dict(st)
                if m in ("ret", "retn", "int3", "hlt", "ud2"):
                    break
                if m == "call":
                    if ops[0].type == X.X86_OP_IMM:
                        t = ops[0].imm & 0xFFFFFFFF
                        if self.fatal(t):
                            break
                    a += ins.size  # (no definition of the register but ours reaches the site: the code calls through
                    continue       # it after this call, its compiler knew the callee keeps it)
                if m == "jmp":
                    if ops[0].type == X.X86_OP_IMM:
                        t = ops[0].imm & 0xFFFFFFFF
                        g = self.function_of(t)
                        if t in self.entries or not g.get("entry") or int(g["entry"], 16) != e:
                            break  # a tail call
                        a = t
                        continue
                    cases = self.jump_table(ins, ops[0], X)
                    if cases is None:
                        break  # (the end of this function's path, or a tail call through a pointer)
                    work.extend((c, st) for c in cases)
                    break
                if m.startswith("j") or m.startswith("loop"):
                    if ops and ops[0].type == X.X86_OP_IMM:
                        work.append((ops[0].imm & 0xFFFFFFFF, st))
                    else:
                        return {}
                _, wr = ins.regs_access()
                for x in wr:
                    n = names.get(full.get(x))
                    if n in st:
                        del st[n]
                if m == "mov" and len(ops) == 2 and ops[0].type == X.X86_OP_REG and ops[0].reg in names and \
                        ops[1].type == X.X86_OP_MEM and not ops[1].mem.base and not ops[1].mem.index and \
                        self.image.iat[0] <= ops[1].mem.disp & 0xFFFFFFFF < self.image.iat[1]:
                    st[names[ops[0].reg]] = ops[1].mem.disp & 0xFFFFFFFF
                a += ins.size
        return at

    def _no_stack_args(self, t):
        """the direct callee t takes nothing on the stack: its prototype says so and its code reads nothing above its
        return address (the frame's reach: footprint of the words above it)"""
        try:
            p = self.protos.get(t)
        except Exception:
            return False
        if p.variadic or p.stack_bytes or p.purge or self.bridge is None:
            return False
        return self.stack_args_read(t) is False

    def stack_args_read(self, t):
        """whether the code of t reads a word above its return address, taken as any operand through ESP or EBP: a linear
        walk of its code to its last byte; None when the walk stops short (a jump out of it, anything through a pointer)"""
        return self._kept(("stackargs", t), lambda: self._stack_args_read(t))

    def _stack_args_read(self, t):
        import capstone
        from capstone import x86 as X
        got, a, depth, end = None, t, 0, t + 0x400
        f = self.function_of(t)
        if f.get("entry") and f.get("size"):
            end = int(f["entry"], 16) + int(f["size"])
        seen = 0
        while a < end and seen < 400:
            try:
                ins = next(self._cs.disasm(self.image.read_upto(a, 16), a, 1))
            except Exception:
                break
            seen += 1
            m, ops = ins.mnemonic, ins.operands
            if m in ("ret", "retn", "int3") and a + ins.size >= end:
                got = False
                break
            if (m.startswith("j") or m.startswith("loop") or m == "call") and (
                    not ops or ops[0].type != X.X86_OP_IMM or
                    (m != "call" and not t <= ops[0].imm & 0xFFFFFFFF < end)):
                break  # (a jump out of its code, through a pointer; a call through a pointer: the walk stops short)
            if any(o.type == X.X86_OP_MEM and X.X86_REG_ESP in (o.mem.base, o.mem.index) for o in ops) or \
                    any(o.type == X.X86_OP_REG and o.reg in (X.X86_REG_ESP, X.X86_REG_EBP) for o in ops) and \
                    m not in ("push", "pop"):
                got = True  # (an access through ESP or a frame of EBP: not told apart here)
                break
            a += ins.size
        return got

    def _at_return(self, site, pending, flags, st0, depth, cur):
        """what of pending (bytes per register), flags and the x87 value (st0: at the top) is read after the function
        holding site returns"""
        none = ({r: frozenset() for r in REGS}, frozenset(), False)
        if self.bridge is None:
            return pending, flags, st0
        f = self.function_of(site)
        if not f.get("entry"):
            return pending, flags, st0
        e = int(f["entry"], 16)
        if e == cur:
            return none
        if (f.get("name") or "").startswith("Unwind@"):  # an unwind funclet: the CRT's frame handler drops its return
            return none
        r, fl, s = self.readers(e, depth + 1)
        return {x: pending[x] & r[x] for x in REGS}, flags & fl, st0 and s

    def noreturn(self, addr):
        """the database's prototype of addr says it never returns (a fact read: ("proto", addr)); False when it
        cannot be read"""
        try:
            return bool(self.protos.get(addr).noreturn)
        except Exception:
            return False

    def returns(self, addr, limit=20000):
        """True when the code from addr may reach a RET: its direct jumps followed, a CALL of a function the database
        says never returns the end of that way (another call goes on after it), INT3/HLT/UD2 an end; an indirect
        jump, a byte not decoded or more than limit instructions - True (not known)"""
        import capstone
        if self._cs is None:
            self._cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
            self._cs.detail = True
        work, seen, n = [addr], set(), 0  # (not memoised: the prototypes of callees it reads are noted each time)
        got = False
        while work and not got:
            a = work.pop()
            while a not in seen:
                seen.add(a)
                n += 1
                if n > limit:
                    got = True
                    break
                try:
                    ins = next(self._cs.disasm(self.image.read_upto(a, 16), a, 1))
                except Exception:
                    got = True
                    break
                m, ops = ins.mnemonic, ins.operands
                if m in ("ret", "retn", "retf", "iret", "iretd"):
                    got = True
                    break
                if m in ("int3", "hlt", "ud2"):
                    break
                imm = ops[0].imm & 0xFFFFFFFF if ops and ops[0].type == 2 else None  # X86_OP_IMM
                if m == "call":
                    if imm is not None and self.noreturn(imm):
                        break
                elif m == "jmp":
                    if imm is None:
                        got = True
                        break
                    a = imm
                    continue
                elif m.startswith("j") or m.startswith("loop"):
                    if imm is None:
                        got = True
                        break
                    work.append(imm)
                a += ins.size
        return got

    def _after(self, start, depth, cur, only=None, entry=False, flags_alone=False):
        """(read, flags, st0) the code from start on may read of what was there at start; only: of these registers
        alone (no flags, no x87); entry: start a function's entry, its return the end (what it leaves is not its read)"""
        import capstone
        from capstone import x86 as X
        if self._cs is None:
            self._cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
            self._cs.detail = True
        part = {X.X86_REG_EAX: ("EAX", ALL), X.X86_REG_AX: ("EAX", {0, 1}), X.X86_REG_AL: ("EAX", {0}),
                X.X86_REG_AH: ("EAX", {1}), X.X86_REG_ECX: ("ECX", ALL), X.X86_REG_CX: ("ECX", {0, 1}),
                X.X86_REG_CL: ("ECX", {0}), X.X86_REG_CH: ("ECX", {1}), X.X86_REG_EDX: ("EDX", ALL),
                X.X86_REG_DX: ("EDX", {0, 1}), X.X86_REG_DL: ("EDX", {0}), X.X86_REG_DH: ("EDX", {1})}
        test = {f: getattr(X, f"X86_EFLAGS_TEST_{f}") for f in FLAGS}
        test_any = sum(v for k, v in vars(X).items() if k.startswith("X86_EFLAGS_TEST_"))  # DF, TF, IF... too
        kill = {f: sum(getattr(X, f"X86_EFLAGS_{k}_{f}", 0) for k in ("MODIFY", "RESET", "SET", "UNDEFINED"))
                for f in FLAGS}
        from equiv_static import regs

        def bytes_of(rs):
            out = {r: set() for r in REGS}
            for x in rs:
                if x in part:
                    out[part[x][0]] |= part[x][1]
            return out

        def args_of(p):  # the bytes of REGS among a callee's register arguments
            out = {r: set() for r in REGS}
            for loc, _ in p.args:
                if isinstance(loc, tuple):
                    continue
                lo, n = regs()[loc]
                for r in REGS:
                    o = regs()[r][0]
                    out[r] |= {i - o for i in range(lo, lo + n) if o <= i < o + 4}
            return out
        read, flags_read, st0_read = {r: set() for r in REGS}, set(), False

        def take(pend, fl, d, why=""):  # everything still pending is read
            nonlocal st0_read
            if self.trace is not None:
                self.trace.extend((hex(a), why, "", r) for r in REGS if pend[r])
            for r in REGS:
                read[r] |= pend[r]
            flags_read.update(fl)
            st0_read = st0_read or d == 0

        def at_entry(fl):  # the flags pending a callee not known (through a pointer, no abi) may read at its entry
            if fl and equiv_rules.on("call_flags") and equiv_rules.call_flags(fl):
                equiv_rules.used(self.log, "call_flags")
                return frozenset()
            return fl
        work = [(start, tuple(ALL for _ in REGS), frozenset(FLAGS), 0)] if only is None else \
            [(start, tuple(ALL if r in only else frozenset() for r in REGS), frozenset(FLAGS) if flags_alone
              else frozenset(), None)]
        seen, steps = set(), 0
        while work:
            a, pt, fl, d = work.pop()
            pend = dict(zip(REGS, pt))
            while True:
                key = (a, tuple(pend[r] for r in REGS), fl, d)
                if key in seen or (not any(pend.values()) and not fl and d is None):
                    break
                seen.add(key)
                steps += 1
                self.steps += 1
                if steps > self.WALK_STEPS:
                    if only is None and equiv_rules.on("walk_split"):  # the registers one by one: the same reads
                        got = equiv_rules.walk_split(lambda r: self._after(start, depth, cur, only={r}, entry=entry),
                                                     REGS)
                        if got is not None:
                            equiv_rules.used(self.log, "walk_split")
                            fl_read = frozenset(FLAGS)
                            if equiv_rules.on("walk_flags"):  # (the flags alone: they end at the next arithmetic)
                                alone = self._after(start, depth, cur, only=frozenset(), entry=entry, flags_alone=True)
                                if not alone[2]:
                                    equiv_rules.used(self.log, "walk_flags")
                                    fl_read = equiv_rules.walk_flags(alone[1])
                            return got, fl_read, True
                    return {r: ALL for r in REGS}, frozenset(FLAGS), True
                try:
                    ins = next(self._cs.disasm(self.image.read_upto(a, 16), a, 1))
                except Exception:  # not decoded, outside the image
                    take(pend, fl, d, "not decoded")
                    break
                rd, wr = ins.regs_access()
                ops, m = ins.operands, ins.mnemonic
                if m == "nop" or (m in ("lea", "mov") and len(ops) == 2 and ops[0].type == X.X86_OP_REG and (
                        (ops[1].type == X.X86_OP_REG and ops[1].reg == ops[0].reg) or
                        (ops[1].type == X.X86_OP_MEM and ops[1].mem.base == ops[0].reg and not ops[1].mem.index
                         and not ops[1].mem.disp and m == "lea"))):
                    a += ins.size  # padding: LEA ECX,[ECX], MOV EDI,EDI, NOP [EAX] - nothing read or written
                    continue
                zero = len(ops) == 2 and ops[0].type == X.X86_OP_REG and (
                    (m in ("xor", "sub", "sbb") and ops[1].type == X.X86_OP_REG and ops[0].reg == ops[1].reg) or
                    (m == "or" and ops[1].type == X.X86_OP_IMM and ops[1].imm & 0xFFFFFFFF == 0xFFFFFFFF
                     and ops[0].size == 4) or
                    (m == "and" and ops[1].type == X.X86_OP_IMM and ops[1].imm == 0))
                masked = {}  # byte_mask: AND/OR with an immediate - the bytes it makes 0 or 0xFF whatever they held
                if not zero and m in ("and", "or") and len(ops) == 2 and ops[0].type == X.X86_OP_REG and \
                        ops[1].type == X.X86_OP_IMM and ops[0].reg in part and equiv_rules.on("byte_mask"):
                    reg, at = part[ops[0].reg]
                    got = equiv_rules.byte_mask(m, ops[1].imm, ops[0].size, sorted(at))
                    if got and pend[reg] & got:
                        masked = {reg: got}
                        equiv_rules.used(self.log, "byte_mask")
                if not zero and m == "push" and ops[0].type == X.X86_OP_REG and ops[0].size == 4 and \
                        pend.get(part.get(ops[0].reg, (None,))[0]) and equiv_rules.on("push_slot"):
                    if equiv_rules.push_slot(self._cs.disasm(self.image.read_upto(a + ins.size, 160), a + ins.size)):
                        equiv_rules.used(self.log, "push_slot")
                        masked = {part[ops[0].reg][0]: ALL}
                    elif equiv_rules.on("push_unread") and equiv_rules.push_unread(
                            self._cs.disasm(self.image.read_upto(a + ins.size, 160), a + ins.size), self._no_stack_args):
                        equiv_rules.used(self.log, "push_unread")
                        masked = {part[ops[0].reg][0]: ALL}
                if not zero:  # (xor r,r: 0, sbb r,r: -CF, or r,-1, and r,0: whatever r held)
                    for r, b in bytes_of(rd).items():
                        b = b - masked.get(r, set())
                        read[r] |= pend[r] & b
                        if self.trace is not None and pend[r] & b:
                            self.trace.append((hex(a), m, ins.op_str, r))
                ef = ins.eflags
                tested = {f for f in fl if ef & test[f]}
                if X.X86_REG_EFLAGS in rd and not ef & sum(test.values()):  # PUSHFD, LAHF: all of them
                    if fl and equiv_rules.on("flags_named") and equiv_rules.flags_named(ef, test_any, m):
                        equiv_rules.used(self.log, "flags_named")  # (REP MOVSD: DF alone)
                    else:
                        tested = set(fl)
                flags_read.update(tested)
                if X.X86_GRP_FPU in ins.groups and d is not None:
                    pos = {o.reg - X.X86_REG_ST0 for o in ops if o.type == X.X86_OP_REG and
                           X.X86_REG_ST0 <= o.reg <= X.X86_REG_ST7}
                    if m not in X87_PUSH and m not in X87_NONE and m not in X87_EMPTY:
                        pos.add(0)
                    if d in pos:
                        st0_read = True
                        if self.trace is not None:
                            self.trace.append((hex(a), m, ins.op_str, "ST0", d))
                    if m in X87_EMPTY:
                        d = None
                    elif m in X87_PUSH:
                        d += 1
                    elif m in X87_POP1 or m in X87_POP2:
                        n = 1 if m in X87_POP1 else 2
                        d = d - n if d >= n else None
                if m == "call":
                    if ops[0].type != X.X86_OP_IMM:  # through a pointer: a callee not known may take any of them
                        p = self.through_pointer(ins.address, ops[0], X)  # (a callback reading EAX - the
                        if p is None:                                      # review's case, a false proof) -
                            take(self.without_edx(pend), at_entry(fl), d, "indirect call")  # unless the journal
                            break                                  # gives the site a prototype, or it is an import's
                        for r, b in args_of(p).items():
                            read[r] |= pend[r] & b
                        if p.noreturn:
                            break
                        k = self.kills(None, p)
                        pend = {r: (frozenset() if r in k else pend[r]) for r in REGS}
                        fl, d = frozenset(), None
                        a += ins.size
                        continue
                    t = ops[0].imm & 0xFFFFFFFF
                    if self.fatal(t):
                        break
                    try:
                        p = self.protos.get(t)
                    except Exception:  # (the CRT's: what its code reads at its entry, it changes ECX EDX)
                        p = _NO_PROTO
                    ins_ = self.inputs(t)
                    if ins_ is None:
                        take(pend, at_entry(fl) if t in self.entries else fl, d, f"callee {t:#x}: no abi")
                        break
                    for r, b in args_of(p).items():
                        read[r] |= pend[r] & b
                        if self.trace is not None and pend[r] & b:
                            self.trace.append((hex(a), f"argument of {t:#x}", "", r))
                    for r in REGS:
                        if r in ins_:
                            read[r] |= pend[r]
                            if self.trace is not None and pend[r]:
                                self.trace.append((hex(a), f"read at the entry of {t:#x}", "", r))
                    if p.noreturn:
                        break
                    k = self.kills(t, p)
                    pend = {r: (frozenset() if r in k else pend[r]) for r in REGS}
                    fl, d = frozenset(), None
                    a += ins.size
                    continue
                if m in ("ret", "retn"):
                    if entry:
                        break
                    r2, f2, s2 = self._at_return(a, pend, fl, d == 0, depth, cur)
                    for r in REGS:
                        read[r] |= r2[r]
                        if self.trace is not None and r2[r]:
                            self.trace.append((hex(a), "the return: a reader of the function", "", r))
                    flags_read.update(f2)
                    st0_read = st0_read or s2
                    break
                if m in ("int3", "hlt", "ud2"):
                    break
                if m == "jmp":
                    if ops[0].type != X.X86_OP_IMM:
                        p = self.through_pointer(ins.address, ops[0], X)
                        if p is not None:  # a tail jump to an import: its arguments, what it keeps to our return
                            for r, b in args_of(p).items():
                                read[r] |= pend[r] & b
                            if not p.noreturn and not entry:
                                k = self.kills(None, p)
                                r2, _, _ = self._at_return(a, {r: (frozenset() if r in k else pend[r]) for r in REGS},
                                                           frozenset(), False, depth, cur)
                                for r in REGS:
                                    read[r] |= r2[r]
                            break
                        cases = self.jump_table(ins, ops[0], X)
                        if cases is None:
                            take(self.without_edx(pend), fl, d, "indirect jump")
                            break
                        for t in cases:  # (every entry reached: more readers, never fewer)
                            work.append((t, tuple(pend[r] for r in REGS), fl, d))
                        break
                    t = ops[0].imm & 0xFFFFFFFF
                    if self.fatal(t):
                        break
                    if t in self.entries:  # a tail call: its arguments read, what it keeps goes on to our return
                        try:
                            p = self.protos.get(t)
                        except Exception:  # (a piece of the same code the database cut off: walked as it is)
                            a = t
                            continue
                        ins_ = self.inputs(t)
                        if ins_ is None:
                            take(pend, fl, d, f"tail call {t:#x}: no abi")
                            break
                        for r, b in args_of(p).items():
                            read[r] |= pend[r] & b
                        for r in REGS:
                            if r in ins_:
                                read[r] |= pend[r]
                        k = self.kills(t, p)
                        if entry:
                            break
                        r2, _, _ = self._at_return(a, {r: (frozenset() if r in k else pend[r]) for r in REGS},
                                                   frozenset(), False, depth, cur)
                        for r in REGS:
                            read[r] |= r2[r]
                        break
                    a = t
                    continue
                if m.startswith("j") or m.startswith("loop"):
                    if not ops or ops[0].type != X.X86_OP_IMM:
                        take(pend, fl, d)
                        break
                    work.append((ops[0].imm & 0xFFFFFFFF, tuple(pend[r] for r in REGS), fl, d))
                written = bytes_of(wr)
                pend = {r: frozenset(pend[r] - written[r]) for r in REGS}
                fl = frozenset(f for f in fl if not ef & kill[f])
                if fl and equiv_rules.on("test_flags") and equiv_rules.test_flags(m, ef):
                    equiv_rules.used(self.log, "test_flags")
                    fl = frozenset()
                a += ins.size
        return {r: frozenset(v) for r, v in read.items()}, frozenset(flags_read), st0_read

    # ------------------------------------------------------------ what a callee reaches through a pointer
    def footprint(self, g, loc, depth=0):
        """how many bytes from the pointer on the function g (and what it calls with it) reaches through its parameter
        loc (a register name, or ("stk", offset from its entry ESP)) - every access [p + c] at a known c, the pointer
        followed through registers, stack slots, LEA/ADD/SUB of constants and into callees it is passed to; None when
        that is not known: an access at a variable offset or below the pointer, the pointer stored to memory, passed
        to an indirect call or a callee without a prototype, a string instruction on it, a jump through a register,
        an aligned frame, 20 calls deep, 20000 instructions"""
        key = ("fp", g, loc)
        if key not in self._memo:
            self._memo[key] = None  # while open (recursion): not known
            with _OwnLog(self) as own:
                try:
                    self._memo[key] = self._footprint(g, loc, depth)
                except _Unknown:
                    pass
                self._memo[("fp_facts", g, loc)] = frozenset(own.keys())
        self._renote(self._memo.get(("fp_facts", g, loc), ()))  # (what its walk read, wherever the answer is taken)
        return self._memo[key]

    def _footprint(self, g, loc, depth):
        import capstone
        from capstone import x86 as X
        if depth > 20:
            raise _Unknown
        if self._cs is None:
            self._cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
            self._cs.detail = True
        cs = self._cs
        R32 = {}
        for full, parts in (("EAX", "EAX AX AL AH"), ("ECX", "ECX CX CL CH"), ("EDX", "EDX DX DL DH"),
                            ("EBX", "EBX BX BL BH"), ("ESI", "ESI SI"), ("EDI", "EDI DI"), ("EBP", "EBP BP"),
                            ("ESP", "ESP SP")):
            for n in parts.split():
                R32[getattr(X, f"X86_REG_{n}")] = (full, n == full)
        foot = [0]

        def val(st, r):
            return st["r"].get(r)

        def access(st, m, size):  # a memory operand: (stack slot offset or None, its taint)
            base = R32.get(m.base, (None,))[0] if m.base else None
            index = R32.get(m.index, (None,))[0] if m.index else None
            if index is not None and val(st, index) is not None:
                raise _Unknown
            if base is not None and val(st, base) is not None:
                v = val(st, base)
                if v == "?" or index is not None:
                    raise _Unknown
                off = v + m.disp
                if off < 0:
                    raise _Unknown
                foot[0] = max(foot[0], off + size)
                return None
            if base == "ESP" and index is None:
                if st["esp"] is None:
                    raise _Unknown
                return st["esp"] + m.disp
            if base == "EBP" and index is None and st["ebp"] is not None:
                return st["ebp"] + m.disp
            return None

        def join(a, b):
            if a["esp"] != b["esp"] or a["ebp"] != b["ebp"]:
                raise _Unknown
            out = {"esp": a["esp"], "ebp": a["ebp"], "r": {}, "s": {},
                   "c": {x: v for x, v in a["c"].items() if b["c"].get(x) == v}}
            for k in ("r", "s"):
                for x in set(a[k]) | set(b[k]):
                    va, vb = a[k].get(x), b[k].get(x)
                    out[k][x] = va if va == vb else "?"
            return out
        st0 = {"esp": 0, "ebp": None, "r": {}, "s": {}, "c": {}}  # c: registers holding a known constant
        if isinstance(loc, tuple):
            st0["s"][loc[1]] = 0
        else:
            st0["r"][loc] = 0
        seen, work, steps = {}, [(g, st0)], 0
        while work:
            a, st = work.pop()
            old = seen.get(a)
            if old is not None:
                new = join(old, st)
                if new == old:
                    continue
                st = new
            seen[a] = st
            st = {"esp": st["esp"], "ebp": st["ebp"], "r": dict(st["r"]), "s": dict(st["s"]), "c": dict(st["c"])}
            steps += 1
            if steps > 20000:
                raise _Unknown
            try:
                ins = next(cs.disasm(self.image.read_upto(a, 16), a, 1))
            except Exception:
                raise _Unknown
            m, ops = ins.mnemonic, ins.operands
            rd, wr = ins.regs_access()
            nxt = a + ins.size
            if m.startswith(("rep", "movs", "stos", "lods", "scas", "cmps")):
                touched = [r for r in ("ESI", "EDI") if val(st, r) is not None]
                if touched:  # REP MOVS/STOS with ECX a known count (DF clear: the convention) - those bytes
                    w = ops[0].size if ops else 0
                    n = st["c"].get("ECX")
                    if not m.startswith(("rep movs", "rep stos")) or n is None or not w:
                        raise _Unknown
                    for r in touched:
                        v = val(st, r)
                        if v == "?" or (r == "ESI" and "stos" in m):
                            raise _Unknown
                        foot[0] = max(foot[0], v + n * w)
                        st["r"][r] = v + n * w
                    st["c"]["ECX"] = 0
                    work.append((nxt, st))
                    continue
            loads = {}
            for k, o in enumerate(ops):
                if o.type == X.X86_OP_MEM and m != "lea":
                    loads[k] = access(st, o.mem, o.size)
            taint_in = [val(st, R32[x][0]) for x in rd if x in R32 and R32[x][0] not in ("ESP",)]
            dst = R32.get(ops[0].reg) if ops and ops[0].type == X.X86_OP_REG else None
            if m == "call":
                if ops[0].type != X.X86_OP_IMM:
                    if any(v is not None for v in st["r"].values()) or any(
                            v is not None for k, v in st["s"].items() if st["esp"] is not None and k >= st["esp"]):
                        raise _Unknown  # (a pointer about, an indirect callee may take it)
                    for r in ("EAX", "ECX", "EDX"):
                        st["r"].pop(r, None)
                    work.append((nxt, st))
                    continue
                t = ops[0].imm & 0xFFFFFFFF
                try:
                    p = self.protos.get(t)
                except Exception:
                    raise _Unknown
                if st["esp"] is None:
                    raise _Unknown
                passed = False
                for (l2, size) in p.args:
                    if isinstance(l2, tuple):
                        v = st["s"].get(st["esp"] + l2[1] - 4)
                    else:
                        if regs_of(l2) is None:
                            continue
                        v = st["r"].get(regs_of(l2))
                    if v is None:
                        continue
                    if v == "?":
                        raise _Unknown
                    sub = self.footprint(t, l2 if isinstance(l2, tuple) else regs_of(l2), depth + 1)
                    if sub is None:
                        raise _Unknown
                    foot[0] = max(foot[0], v + sub)
                    passed = True
                inputs = self.inputs(t)
                if inputs is None:
                    raise _Unknown
                for r in inputs:  # a register its code reads that its prototype does not name
                    if st["r"].get(r) is not None and not any(not isinstance(l2, tuple) and regs_of(l2) == r
                                                              for l2, _ in p.args):
                        raise _Unknown
                if p.variadic and any(v is not None for k, v in st["s"].items() if k >= st["esp"]):
                    raise _Unknown
                k_ = self.kills(t, p)
                for r in ("EAX", "ECX", "EDX"):
                    if r in k_:
                        st["r"].pop(r, None)
                if passed:
                    st["r"]["EAX"] = "?"  # it may give the pointer back
                st["esp"] += p.purge
                st["c"] = {}
                if not p.noreturn:
                    work.append((nxt, st))
                continue
            if m in ("ret", "retn"):
                continue
            if m in ("int3", "hlt", "ud2"):
                continue
            if m == "jmp" or (m.startswith("j") and m != "jmp") or m.startswith("loop"):
                if not ops or ops[0].type != X.X86_OP_IMM:
                    raise _Unknown
                t = ops[0].imm & 0xFFFFFFFF
                if m == "jmp" and t in self.entries and t != g:  # a tail call: as a call, then our return
                    try:
                        p = self.protos.get(t)
                    except Exception:
                        raise _Unknown
                    for (l2, size) in p.args:
                        v = st["s"].get(st["esp"] + l2[1]) if isinstance(l2, tuple) and st["esp"] is not None \
                            else st["r"].get(regs_of(l2)) if not isinstance(l2, tuple) else None
                        if v is None:
                            continue
                        sub = self.footprint(t, l2 if isinstance(l2, tuple) else regs_of(l2), depth + 1)
                        if v == "?" or sub is None:
                            raise _Unknown
                        foot[0] = max(foot[0], v + sub)
                    continue
                work.append((t, st))
                if m != "jmp":
                    work.append((nxt, {"esp": st["esp"], "ebp": st["ebp"], "r": dict(st["r"]),
                                       "s": dict(st["s"]), "c": dict(st["c"])}))
                continue
            # data
            if m == "push":
                if st["esp"] is None:
                    raise _Unknown
                v = None
                if ops[0].type == X.X86_OP_REG:
                    v = val(st, R32.get(ops[0].reg, (None,))[0])
                elif ops[0].type == X.X86_OP_MEM and loads.get(0) is not None:
                    v = st["s"].get(loads[0])
                st["esp"] -= 4
                if v is None:
                    st["s"].pop(st["esp"], None)
                else:
                    st["s"][st["esp"]] = v
            elif m == "pop":
                if st["esp"] is None:
                    raise _Unknown
                v = st["s"].pop(st["esp"], None)
                st["esp"] += 4
                if dst:
                    if v is None:
                        st["r"].pop(dst[0], None)
                    else:
                        st["r"][dst[0]] = v if dst[1] else "?"
            elif dst and dst[0] == "ESP":
                if m in ("add", "sub") and ops[1].type == X.X86_OP_IMM and st["esp"] is not None:
                    st["esp"] += ops[1].imm if m == "add" else -ops[1].imm
                elif m == "mov" and ops[1].type == X.X86_OP_REG and R32.get(ops[1].reg, (None,))[0] == "EBP":
                    st["esp"] = st["ebp"]
                elif m == "and" and ops[1].type == X.X86_OP_IMM and st["esp"] is not None and st["esp"] > -ALIGNED:
                    st["esp"] = -ALIGNED  # AND ESP,-2^k: an aligned frame - its slots a region of their own far
                    # below (its bytes are below the ANDed ESP; the arguments are reached through EBP then)
                else:
                    st["esp"] = None
            elif m == "leave":
                st["esp"] = st["ebp"] + 4 if st["ebp"] is not None else None
                st["ebp"] = None
            elif dst and dst[0] == "EBP" and m == "mov" and ops[1].type == X.X86_OP_REG and \
                    R32.get(ops[1].reg, (None,))[0] == "ESP":
                st["ebp"] = st["esp"]
                st["r"].pop("EBP", None)
            elif m == "mov" and ops[0].type == X.X86_OP_MEM:
                v = val(st, R32.get(ops[1].reg, (None,))[0]) if ops[1].type == X.X86_OP_REG else None
                slot = loads.get(0)
                if v is not None:
                    if slot is None or ops[1].size != 4:
                        raise _Unknown  # the pointer stored to memory
                    st["s"][slot] = v
                elif slot is not None:
                    for k in range(slot - 3, slot + ops[0].size):
                        st["s"].pop(k, None)
            elif dst:
                r, whole = dst
                v = None
                if m == "mov" and ops[1].type == X.X86_OP_REG:
                    v = val(st, R32.get(ops[1].reg, (None,))[0])
                elif m == "mov" and ops[1].type == X.X86_OP_MEM:
                    v = st["s"].get(loads[1]) if loads.get(1) is not None else None
                elif m == "lea":
                    mm = ops[1].mem
                    b = R32.get(mm.base, (None,))[0] if mm.base else None
                    i = R32.get(mm.index, (None,))[0] if mm.index else None
                    if (i is not None and val(st, i) is not None) or (b is not None and val(st, b) == "?"):
                        v = "?"
                    elif b is not None and val(st, b) is not None:
                        v = "?" if i is not None else val(st, b) + mm.disp
                elif m in ("add", "sub") and ops[1].type == X.X86_OP_IMM and isinstance(val(st, r), int):
                    v = val(st, r) + (ops[1].imm if m == "add" else -ops[1].imm)
                elif m in ("xor", "sub") and ops[1].type == X.X86_OP_REG and ops[1].reg == ops[0].reg:
                    v = None
                elif any(x is not None for x in taint_in):
                    v = "?"
                if v is not None and not whole:
                    v = "?"
                if v is None:
                    st["r"].pop(r, None)
                else:
                    st["r"][r] = v
                for x in wr:  # other registers it writes (CDQ, MUL): tainted only from tainted inputs
                    if x in R32 and R32[x][0] not in (r, "ESP"):
                        if any(t_ is not None for t_ in taint_in):
                            st["r"][R32[x][0]] = "?"
                        else:
                            st["r"].pop(R32[x][0], None)
            else:
                for x in wr:
                    if x in R32 and R32[x][0] != "ESP":
                        if any(t_ is not None for t_ in taint_in):
                            st["r"][R32[x][0]] = "?"
                        else:
                            st["r"].pop(R32[x][0], None)
            for x in wr:  # the constants registers hold: MOV r,imm and XOR r,r set one, any other write ends it
                if x in R32:
                    st["c"].pop(R32[x][0], None)
            if dst and dst[1] and m == "mov" and ops[1].type == X.X86_OP_IMM:
                st["c"][dst[0]] = ops[1].imm & 0xFFFFFFFF
            elif dst and dst[1] and m == "xor" and ops[1].type == X.X86_OP_REG and ops[1].reg == ops[0].reg:
                st["c"][dst[0]] = 0
            work.append((nxt, st))
        return foot[0]


class _NoProto:
    """a callee the database has no prototype for"""
    args, ret, noreturn, purge = (), (), False, 0


_NO_PROTO = _NoProto()


class _Unknown(Exception):
    pass


class _Bound(Exception):
    """a depth-first walk of returns past its bound: the outermost one goes on by the worklist (readers_lfp)"""


class _Again(Exception):
    pass


def regs_of(loc):
    """the 32-bit register a register argument is, None for a part of one (CX, AL)"""
    return loc if loc in ("EAX", "ECX", "EDX", "EBX", "ESI", "EDI", "EBP") else None
