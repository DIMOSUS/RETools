"""symex_world.py: what both sides of a symbolic equivalence check run in (equiv_symex.py).

The original image (its file as the loader maps it), the solution's exe for B, Ghidra's SLEIGH through pypcode for
lifting one instruction at a time (the database's own specification, x86:LE:32:default), and the contracts of the
calls out: the prototypes of the journal (names_signatures.csv, keepregs), the imports' conventions and the indirect
call sites' overrides from the boundary table the sandbox keeps (<project>/equiv/boundary.json)."""
import csv
import json
from pathlib import Path

import rt_equiv as E
from retools.core.abi import PURGING


def S_conc(e):
    """the value of a constant term, else None (symex_state.conc)"""
    import symex_state
    return symex_state.conc(e)


class OutOfScope(Exception):
    """the function does something the method does not model"""


class Contract:
    """what a call out takes and gives, from its prototype: the stack bytes of its arguments and whether it removes
    them, the registers it takes arguments in, the registers it keeps (EBX ESI EDI EBP and keepregs), whether the
    result is a float (ST0 pushed) and how wide (edx:eax for 8 bytes)"""

    def __init__(self, prototype=None, keep=(), convention=None, stack_bytes=None, name=""):
        self.name = name
        self.prototype = prototype
        if prototype:
            s = E.Spec(prototype, keep)  # the ABI model's reading (retools.core.abi)
            self.stack_bytes, self.purges, self.keep = s.stack_bytes, s.purges, s.keep
            self.float_ret = s.result == "st0"
            self.wide = s.result == "edx:eax"
            if s.abi.variadic:
                raise OutOfScope(f"{name}: variadic")
            if any(loc.kind == "st" for p in s.abi.params for loc in p.locs):
                raise OutOfScope(f"{name}: an x87 argument")
            self.regs = s.arg_registers()
            self.widths = self.widths_of(prototype)
        else:
            self.stack_bytes = stack_bytes
            self.purges = convention in PURGING
            self.keep = ("ebx", "esi", "edi", "ebp")
            self.float_ret = self.wide = False
            self.regs = {"__thiscall": ["ecx"], "__fastcall": ["ecx", "edx"]}.get(convention, [])
        if self.stack_bytes is None:
            raise OutOfScope(f"{name}: stack bytes unknown")
        if self.stack_bytes % 4:
            raise OutOfScope(f"{name}: {self.stack_bytes} stack bytes")

    widths = {}
    LOW = {"AL": "eax", "AX": "eax", "CL": "ecx", "CX": "ecx", "DL": "edx", "DX": "edx", "BL": "ebx", "BX": "ebx",
           "SI": "esi", "DI": "edi", "BP": "ebp"}

    def widths_of(self, prototype):
        """{argument ordinal (the stack words, then regs): the bytes of it the callee takes} for the ones narrower
        than a word - a char's word pushed has bytes the callee never reads (the prototype's sizes, as equiv_static
        reads them: equiv_static.Proto); {} when the prototype is not read that way (every word compared)"""
        try:
            import equiv_static
            p = equiv_static.Proto(prototype)
        except Exception:
            return {}
        out = {}
        for loc, size in p.args:
            if size >= 4:
                continue
            if isinstance(loc, tuple):
                out[(loc[1] - 4) // 4] = size
            elif self.LOW.get(loc) in self.regs and self.regs.count(self.LOW[loc]) == 1:
                out[self.stack_bytes // 4 + self.regs.index(self.LOW[loc])] = size
        return out

    def arg_names(self):
        """{argument ordinal (the stack words, then regs, as widths_of): its parameter's name} - {} when the prototype
        is not read that way"""
        try:
            import equiv_static
            p = equiv_static.Proto(self.prototype)
        except Exception:
            return {}
        out = {}
        for (loc, _), name in zip(p.args, p.arg_names):
            if isinstance(loc, tuple):
                out[(loc[1] - 4) // 4] = name
            else:
                r = self.LOW.get(loc, loc.lower())
                if r in self.regs and self.regs.count(r) == 1:
                    out[self.stack_bytes // 4 + self.regs.index(r)] = name
        return out

    @property
    def purge(self):
        return self.stack_bytes if self.purges else 0

    def shape(self):
        """what another call must share to stand in for this one at the same ordinal"""
        return (self.stack_bytes, self.purges, tuple(self.regs), self.float_ret, self.wide)


class World:
    def __init__(self, orig_path, new_path, project_dir, entry, body, code=None, own=None, extra_protos=None):
        """B from the solution's exe (new_path), or from linked code {address: bytes} over the original with `own`
        the (start, end) of its sections outside the image (equiv_source.code_of, equiv_mutate.link).
        extra_protos {address: prototype}: for callees the journal has no prototype of (the database's own, of a
        library function: callee_protos)"""
        import pypcode
        self.orig = E.PeImage(orig_path)
        self.orig_path = orig_path
        self.new = E.PeImage(new_path) if new_path else None
        self.code = code
        self.cbytes = {a + i: b for a, data in (code or {}).items() for i, b in enumerate(data)}
        self.own = own if own else (min(a for a in self.cbytes if not self.orig.contains(a)),
                                    max(a for a in self.cbytes if not self.orig.contains(a)) + 1) \
            if any(not self.orig.contains(a) for a in self.cbytes) else None
        self.entry, self.body = entry, body  # body: [(start, end)] of the original's basic blocks
        self.end = max(e for _, e in body)
        self.protos, self.keep = {}, {}
        from retools.core import resources
        res = resources.of(project_dir)  # a folder (the default layout) or ProjectResources
        self.res = res
        project_dir = res.project_dir
        with open(res.path("signatures"), encoding="utf-8", newline="") as f:
            for row in csv.reader(ln for ln in f if not ln.startswith("#")):
                if len(row) >= 3 and row[0].startswith("0x"):
                    a = int(row[0], 16)
                    if row[1] == "keepregs":
                        self.keep[a] = row[2].split()
                    else:
                        self.protos[a] = row[2]
        self.purges = {}  # the stack purge of a callee's own RET, where known (callee_protos)
        for a, p in (extra_protos or {}).items():
            if isinstance(p, tuple):
                p, purge = p
                if purge is not None:
                    self.purges[a] = purge
            if p:
                self.protos.setdefault(a, p)
        bt = Path(project_dir) / "equiv" / "boundary.json"
        t = json.loads(bt.read_text(encoding="utf-8")) if bt.exists() else {}
        self.import_conv = {k.lower(): v for k, v in t.get("imports", {}).items()}
        self.callsites = {int(k, 16): v for k, v in t.get("callsites", {}).items()}
        # imports: the IAT slot's bytes read as the emulator's stub for that import (rt_equiv binds them so)
        self.stub_name = {self.orig.stub_of[s]: n for s, n in self.orig.imports}
        self.iat_bytes = {}
        for slot, stub in self.orig.stub_of.items():
            for i, b in enumerate(stub.to_bytes(4, "little")):
                self.iat_bytes[slot + i] = b
        self.ro = [(a, a + n) for name, a, n, ch in self.orig.sections if not ch & 0x80000000]
        self.inline = set()  # callees run as code (the original's) on both sides, not as contracts: a helper one
        # side calls and the other has inlined (__alldiv, a game function LTCG inlined into the replacement)
        self.ctx = pypcode.Context("x86:LE:32:default")
        self.regs = {n: (v.offset, v.size) for n, v in self.ctx.registers.items()}
        self._code = {}
        self.patch = {}
        if self.new:
            lo = entry - self.orig.base
            self.patch = {entry + i: self.new.img[lo + i] for i in range(self.end - entry)
                          if self.new.img[lo + i] != self.orig.img[lo + i]}
            if not self.patch:
                raise OutOfScope(f"0x{entry:08x} is not replaced in {new_path}")
            self.b_range = (self.orig.base + self.orig.size, self.new.base + self.new.size)
        elif code:
            self.patch = {a: b for a, b in self.cbytes.items()
                          if entry <= a < self.end and b != self.orig.img[a - self.orig.base]}
            if not self.patch:
                raise OutOfScope(f"the code leaves 0x{entry:08x} as it is")
            self.b_range = self.own
        else:
            self.b_range = None

    def literal_arg(self, target, contract, i, value, args):
        """literal_pair, as equiv_static takes it at a call: B's argument i (value) the address of one of its own string
        literals (literal_pairs: the original's copy of the same bytes) handed to a C-string reader - a CRT one by its
        name (C_STRING_READERS), or a parameter the project's equiv_cstr.csv names (up to its NUL, or a byte count
        within the literal from there) - is the copy's address: the term to compare with A's; None otherwise"""
        import equiv_rules
        v = S_conc(value)
        if v is None or target is None or not equiv_rules.on("literal_pair") or \
                not getattr(self.code, "literals", None):
            return None
        if getattr(self, "_lit", None) is None:
            import equiv_static
            self._lit = equiv_rules.literal_pairs(equiv_static.Image(self.orig_path), self.code.literals,
                                                  (self.entry, self.end - self.entry))
            self._cstr = equiv_static.Protos(self.res).cstr
        hit = next(((lo, hi, a) for lo, hi, a in self._lit if lo <= v < hi), None)
        if hit is None:
            return None
        lo, hi, a = hit
        import re
        m = re.search(r"([A-Za-z_][\w:]*)\s*\(", contract.prototype or "")
        crt = (m.group(1) if m else contract.name).split("::")[-1].lstrip("_").lower()
        names = contract.arg_names()
        ok = not contract.regs and i in equiv_rules.C_STRING_READERS.get(crt, ())
        rows = self._cstr.get(target) or {}
        if not ok and names.get(i) in rows:
            n = rows[names[i]]
            j = next((k for k, x in names.items() if x == n), None) if n is not None else None
            count = S_conc(args[j]) if j is not None and j < len(args) else None
            ok = n is None or (count is not None and count <= hi - v)
        if not ok:
            return None
        import z3
        return z3.BitVecVal(a + (v - lo), 32)

    def has_b(self):
        return self.new is not None or self.code is not None

    def spec(self):
        if self.entry not in self.protos:
            raise OutOfScope("no prototype in the journal")
        return E.Spec(self.protos[self.entry], self.keep.get(self.entry, ()))

    def in_body(self, a):
        return any(s <= a < e for s, e in self.body)

    def own_b(self, a):
        """an address of the new exe outside the original image: B's own code and data (the solution's section)"""
        if self.orig.contains(a):
            return False
        if self.new is not None:
            return self.new.base <= a < self.new.base + self.new.size
        return a in self.cbytes or (self.own is not None and self.own[0] <= a < self.own[1])

    def read_only(self, a):
        return self.orig.contains(a) and any(s <= a < e for s, e in self.ro)

    def code_byte(self, side, a):
        if side == "B":
            if a in self.patch:
                return self.patch[a]
            if a in self.cbytes:
                return self.cbytes[a]
            if self.own_b(a):
                return self.new.img[a - self.new.base] if self.new else 0
        if self.orig.contains(a):
            return self.orig.img[a - self.orig.base]
        return None

    def const_byte(self, side, a):
        """the byte a constant address holds in the files - a read-only section of the original, B's own data (the
        slots of B's section hold their targets in the file), an IAT slot (the stub) - else None: it is memory"""
        if side == "B" and self.own_b(a):
            return self.new.img[a - self.new.base] if self.new else self.cbytes.get(a, 0)
        if self.read_only(a):
            return self.orig.img[a - self.orig.base]
        return self.iat_bytes.get(a)

    def lift(self, side, a):
        """the p-code of the instruction at a as the side's code has it: (ops, length)"""
        own = side == "B" and (self.own_b(a) or any(a <= p < a + 16 for p in self.patch))
        key = (side if own else "A", a)
        r = self._code.get(key)
        if r is None:
            data = bytearray()
            for i in range(16):
                b = self.code_byte(side, a + i)
                if b is None:
                    break
                data.append(b)
            if not data:
                raise OutOfScope(f"side {side} runs code at 0x{a:08x}, outside the images")
            tx = self.ctx.translate(bytes(data), base_address=a, max_instructions=1)
            if not tx.ops or tx.ops[0].opcode.name != "IMARK":
                raise OutOfScope(f"no instruction at 0x{a:08x} ({side})")
            r = (tx.ops, tx.ops[0].inputs[0].size)
            self._code[key] = r
        return r

    def contract(self, target):
        """the contract of a call to the constant target: an import's stub, a function of the journal; None"""
        if target in self.stub_name:
            name = self.stub_name[target]
            conv = self.import_conv.get(name.lower())
            if not conv:
                raise OutOfScope(f"import {name}: no convention in the boundary table")
            return Contract(convention=conv[0], stack_bytes=conv[1], name=name)
        if target in self.protos:
            c = Contract(self.protos[target], self.keep.get(target, ()), name=f"0x{target:08x}")
            purge = self.purges.get(target)
            if purge is None or purge >= 0x100:  # the database's "unknown" is 0x7fffffff
                purge = self.scan_purge(target)
            if purge is not None:  # the function's own RET says what it purges, not the convention written
                c.purges = purge > 0
                if purge and purge != c.stack_bytes:
                    raise OutOfScope(f"0x{target:08x} purges {purge} bytes, its prototype passes {c.stack_bytes}")
            return c
        return None

    def scan_purge(self, addr):
        """the purge of the first RET a linear sweep from addr meets (the same at every RET of a function), or
        None when none is met before a jump away or 4 KB"""
        try:
            import capstone
        except ImportError:
            return None
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        data = bytes(self.orig.img[addr - self.orig.base:addr - self.orig.base + 0x1000])
        for insn in md.disasm(data, addr):
            if insn.mnemonic == "ret":
                n = int(insn.op_str, 16) if insn.op_str else 0
                return n if n < 0x100 else None  # bytes of data read as a RET
            if insn.mnemonic in ("jmp", "int3", "hlt") and not insn.op_str.startswith("0x"):
                return None
            if insn.mnemonic == "jmp" and not addr <= int(insn.op_str, 16) < addr + 0x1000:
                return None
        return None

    def site_contract(self, site):
        """the contract of the indirect call at the site (the override of its prototype), or None"""
        s = self.callsites.get(site)
        if s:
            name, conv, words = s
            return Contract(convention=conv, stack_bytes=4 * words, name=name)
        return None
