"""The original program's bytes by address (Image), and what a function's own code shows without the database: its
callees and what stops the checker (scan), the float arguments and x87 result of its prototype (hints)."""
import re
from pathlib import Path

from retools.formats import pe

EXECUTE, WRITE = 0x20000000, 0x80000000


class Image:
    def __init__(self, path):
        self.data = Path(path).read_bytes()
        self.layout = pe.parse(self.data)
        self.base = self.layout.image_base
        self.lo = self.base
        self.hi = self.base + max((s.rva + s.extent for s in self.layout.sections), default=0)
        self._loaded = {}

    def __contains__(self, a):
        return self.lo <= a < self.hi

    def read(self, at, n):
        """up to n bytes at an address (fewer at a section's end, b"" outside the sections)"""
        rva = at - self.base
        for k, s in enumerate(self.layout.sections):
            if s.rva <= rva < s.rva + s.extent:
                if k not in self._loaded:
                    self._loaded[k] = s.file_bytes(self.data).ljust(s.extent, b"\0")
                return self._loaded[k][rva - s.rva:rva - s.rva + n]
        return b""

    def dword(self, at):
        return int.from_bytes(self.read(at, 4), "little")

    def string(self, at, encoding="ascii", limit=120):
        """the zero-ended text at an address when it is one (two characters or more, all printable), else None"""
        t = self.read(at, limit).split(b"\0")[0].decode(encoding, errors="replace")
        return t if len(t) > 1 and all(c.isprintable() and c != "�" or c in "\r\n\t" for c in t) else None

    def ranges(self, want):
        """[(start, end)] of the sections whose characteristics want() takes"""
        return [(self.base + s.rva, self.base + s.rva + s.extent) for s in self.layout.sections if want(s.chars)]

    def code(self):
        return self.ranges(lambda c: c & EXECUTE)

    def read_only(self):
        return self.ranges(lambda c: not c & EXECUTE and not c & WRITE)


def disassembler(detail=False):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = detail
    return md


def scan(img, addr, size):
    """(callees, blockers) of a function's own bytes: the direct CALL and JMP targets outside it and the import slots
    it calls; jumptable (JMP [reg*4+table]), icall (CALL reg, CALL [reg+disp]), stackaddr (LEA reg,[ESP/EBP+d]) - what
    the value-graph checker may not take"""
    from capstone import x86
    stack = {x86.X86_REG_ESP, x86.X86_REG_EBP}
    found, callees = set(), set()
    for ins in disassembler(True).disasm(img.read(addr, size), addr):
        ops = ins.operands
        if ins.mnemonic in ("call", "jmp") and ops:
            o = ops[0]
            if o.type == x86.X86_OP_IMM and not addr <= o.imm < addr + size:
                callees.add(o.imm)
            elif ins.mnemonic == "call" and (o.type == x86.X86_OP_REG
                                             or (o.type == x86.X86_OP_MEM and o.mem.base != 0)):
                found.add("icall")
            elif ins.mnemonic == "call" and o.type == x86.X86_OP_MEM and o.mem.base == 0 and o.mem.index == 0:
                callees.add(o.mem.disp & 0xFFFFFFFF)  # CALL [import slot]
            elif ins.mnemonic == "jmp" and o.type == x86.X86_OP_MEM and o.mem.index != 0 and o.mem.scale == 4:
                found.add("jumptable")
        if ins.mnemonic == "lea" and len(ops) == 2 and ops[1].type == x86.X86_OP_MEM \
                and ops[1].mem.base in stack and ops[0].reg not in stack and ops[1].mem.index == 0:
            found.add("stackaddr")
    return sorted(callees), sorted(found)


LOADS = {"fld", "fild", "fld1", "fldz", "fldpi", "fldl2e", "fldl2t", "fldlg2", "fldln2"}
POP2 = {"fcompp", "fucompp"}
POP1 = {"fstp", "fistp", "fisttp", "fbstp", "fcomp", "fucomp", "ficomp", "faddp", "fsubp", "fsubrp", "fmulp",
        "fdivp", "fdivrp", "fcomip", "fucomip", "fpatan", "fyl2x", "fyl2xp1"}
PUSH1 = {"fsincos", "fptan", "fxtract"}


def hints(img, addr, size):
    """({stack argument: "float" | "double"}, a value is left in ST0 at a RET): an argument slot an x87 instruction
    reads ([ESP+k], the offset taken back to the entry through PUSH, POP, SUB and ADD ESP and a frame pointer), and
    the x87 depth counted along the listing - a hint only: it follows the listing, not every path"""
    from capstone import x86
    delta, frame, depth = 0, None, 0  # ESP below its entry value; ESP-at-entry minus EBP once a frame is set
    floats, st0 = {}, False
    for ins in disassembler(True).disasm(img.read(addr, size), addr):
        m, ops = ins.mnemonic, ins.operands
        if m.startswith("f"):
            for o in ops:
                if o.type != x86.X86_OP_MEM or o.size not in (4, 8):
                    continue
                if o.mem.base == x86.X86_REG_ESP:
                    off = o.mem.disp - delta
                elif o.mem.base == x86.X86_REG_EBP and frame is not None:
                    off = o.mem.disp - frame
                else:
                    continue
                if off >= 4 and o.mem.index == 0:
                    floats.setdefault(off, "double" if o.size == 8 else "float")
            if m in LOADS or m in PUSH1:
                depth += 1
            elif m in POP2:
                depth -= 2
            elif m in POP1:
                depth -= 1
        if m == "push":
            delta += 4
        elif m == "pop":
            delta -= 4
        elif m in ("sub", "add") and ops and ops[0].type == x86.X86_OP_REG and ops[0].reg == x86.X86_REG_ESP \
                and ops[1].type == x86.X86_OP_IMM:
            delta += ops[1].imm if m == "sub" else -ops[1].imm
        elif m == "mov" and len(ops) == 2 and ops[0].type == x86.X86_OP_REG and ops[0].reg == x86.X86_REG_EBP \
                and ops[1].type == x86.X86_OP_REG and ops[1].reg == x86.X86_REG_ESP:
            frame = -delta
        elif m == "ret" and depth > 0:
            st0 = True
    return {f"s{off:02x}": kind for off, kind in sorted(floats.items())}, st0


def after_call(img, at, limit=8):
    """the instructions after the call at an address, a direct JMP followed, up to the next call, return or jump"""
    md = disassembler()
    size = next(md.disasm(img.read(at, 16), at)).size
    out, at = [], at + size
    for _ in range(64):
        i = next(md.disasm(img.read(at, 16), at), None) if len(out) < limit else None
        if i is None:
            break
        if i.mnemonic == "jmp" and re.fullmatch(r"0x[0-9a-f]+", i.op_str):
            at = int(i.op_str, 16)
            continue
        out.append(f"{i.mnemonic} {i.op_str}".strip().replace("dword ptr ", ""))
        if i.mnemonic in ("ret", "jmp", "call"):
            break
        at = i.address + i.size
    return out
