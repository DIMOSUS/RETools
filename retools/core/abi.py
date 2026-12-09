"""A function's calling contract in one model: FunctionAbi - what its prototype in the database places where (each
parameter's register with the bits of it, or stack slot; the result; the stack it removes, known or not; varargs;
the registers it keeps) - and ObservedContract - what the code shows (registers read on entry, stack slots read, the
purge of its RETs, which callers set what), with where that comes from. The two stay apart: a prototype does not
stand in for an observation, nor an observation for a prototype.

check_edge(callee, seen, sites, abi_of) is one operation over a call edge from both sides: the callee's code against
every call site (a register set there, or passed on unchanged from the caller's own entry - a read of the caller;
the width given against the width taken; EAX read after a void function, a tail jump's EAX being its caller's).

Translators: from_prototype (the database's prototype text: IDA notation as rt sig writes it, as Ghidra applies it),
from_resolve (the bridge's resolve answer: its custom storage when it has one), observed_from_abi (the bridge's abi
answer). Standard library only."""
import re
from dataclasses import dataclass, field, replace


class _Unknown:
    """a value the database does not know (Ghidra's stack purge 0x7fffffff: no RET found, a tail jump)"""
    _it = None

    def __new__(cls):
        if cls._it is None:
            cls._it = super().__new__(cls)
        return cls._it

    def __repr__(self):
        return "UNKNOWN"

    def __bool__(self):
        return False


UNKNOWN = _Unknown()
GHIDRA_UNKNOWN_PURGE = 0x7FFFFFFF
REGS = ("EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI")
CALLEE_SAVED = ("EBX", "ESI", "EDI", "EBP")
# a register's name -> (its 32-bit register, the first bit, bits)
PARTS = {r: (r, 0, 32) for r in REGS}
for _b in "ACDB":
    PARTS[f"{_b}L"], PARTS[f"{_b}H"], PARTS[f"{_b}X"] = (f"E{_b}X", 0, 8), (f"E{_b}X", 8, 8), (f"E{_b}X", 0, 16)
for _r in ("SI", "DI", "BP", "SP"):
    PARTS[_r] = (f"E{_r}", 0, 16)
KEEP_MODEL = re.compile(r"^(__[a-z]+)_rt_keep((?:_[A-Z0-9]+)+)$")
CONVENTIONS = ("__cdecl", "__stdcall", "__thiscall", "__fastcall", "__usercall", "__userpurge", "__pascal")
PURGING = ("__stdcall", "__thiscall", "__fastcall", "__userpurge", "__pascal")
SIZES = {"char": 1, "uchar": 1, "bool": 1, "byte": 1, "undefined1": 1, "short": 2, "ushort": 2, "word": 2,
         "wchar_t": 2, "undefined2": 2, "int": 4, "uint": 4, "long": 4, "ulong": 4, "dword": 4, "float": 4,
         "undefined4": 4, "longlong": 8, "ulonglong": 8, "__int64": 8, "int64_t": 8, "uint64_t": 8, "double": 8,
         "undefined8": 8, "qword": 8, "float10": 10, "longdouble": 10,
         # the Windows and <stdint.h> names the prototypes use
         "BYTE": 1, "BOOLEAN": 1, "int8_t": 1, "uint8_t": 1, "WORD": 2, "int16_t": 2, "uint16_t": 2,
         "DWORD": 4, "BOOL": 4, "HRESULT": 4, "errno_t": 4, "rsize_t": 4, "size_t": 4, "LONG": 4, "ULONG": 4, "UINT": 4, "int32_t": 4,
         "uint32_t": 4, "HWND": 4, "HANDLE": 4, "HMODULE": 4, "HINSTANCE": 4, "LPARAM": 4, "WPARAM": 4, "LRESULT": 4,
         "intptr_t": 4, "uintptr_t": 4, "time_t": 4, "__time32_t": 4, "D3DCOLOR": 4, "D3DFORMAT": 4, "D3DPOOL": 4,
         "LARGE_INTEGER": 8, "ULARGE_INTEGER": 8, "__time64_t": 8}
FLOATS = ("float", "double", "float10", "longdouble")


@dataclass(frozen=True)
class Loc:
    """where a value is: a register's bits (reg the 32-bit one, bit the first, bits how many) or a stack slot at
    `stack` bytes above ESP on entry (the return address at 0), `size` bytes; or an x87 register (reg: ST0, ST1..)"""
    kind: str  # "reg" | "stack" | "st"
    reg: str | None = None
    bit: int = 0
    bits: int | None = 32
    stack: int | None = None
    size: int | None = None

    def __str__(self):
        if self.kind == "st":
            return self.reg
        if self.kind == "stack":
            return f"Stack[{self.stack:#x}]:{self.size}"
        name = next((n for n, p in PARTS.items() if p == (self.reg, self.bit, self.bits)), None)
        return name or f"{self.reg}[{self.bit}:{self.bits}]"


def reg(name):
    r, bit, bits = PARTS[name.upper()]
    return Loc("reg", r, bit, bits)


ST0 = Loc("st", "ST0", bits=None)


@dataclass(frozen=True)
class Param:
    name: str
    type: str
    locs: tuple  # one Loc, two for a value split over registers (EDX:EAX: the high part first)


@dataclass(frozen=True)
class FunctionAbi:
    """the contract a prototype places: params in the order of the call (Name_call's and RT_HOOK's arguments)"""
    convention: str
    params: tuple
    result: tuple  # () void; (Loc,) one place; (EDX, EAX) a 64-bit value: high first
    purge: object  # bytes the callee removes (int), or UNKNOWN
    variadic: bool = False
    keep: tuple = ()  # registers it keeps besides the callee-saved ones (keepregs)
    implicit_this: bool = False  # a __thiscall whose `this` Ghidra adds itself (no first parameter named this)
    source: str = ""
    result_type: str = ""  # the C type of the result as the prototype writes it

    def register_inputs(self):
        """{32-bit register: (first bit, bits)} the parameters take"""
        out = {}
        for p in self.params:
            for loc in p.locs:
                if loc.kind == "reg":
                    out[loc.reg] = (loc.bit, loc.bits)
        if self.implicit_this:
            out["ECX"] = (0, 32)
        return out

    def stack_bytes(self):
        """the argument bytes on the stack: each argument in whole words (a char takes one)"""
        ends = [loc.stack + 4 * max(1, ((loc.size or 4) + 3) // 4) - 4 for p in self.params for loc in p.locs
                if loc.kind == "stack"]
        return max(ends, default=0)

    def call_order(self):
        """the places of the arguments in the order a caller passes them: the call's contract. The same registers
        in another order are another contract (every source written for the old order passes them crossed)"""
        return (("this", (reg("ECX"),)),) * self.implicit_this + tuple((p.type, p.locs) for p in self.params)


def _split(params):
    out, depth, cur = [], 0, ""
    for ch in params:
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
            continue
        depth += 1 if ch in "(<[" else -1 if ch in ")>]" else 0
        cur += ch
    return [x.strip() for x in out + [cur] if x.strip()]


def _base_type(t):
    t = re.sub(r"\b(const|volatile|struct|unsigned|signed|enum|class)\b", lambda m: "u" if m.group(1) == "unsigned"
               else "", t).strip()
    return re.sub(r"\s+", "", t)


def type_size(t, size_of=None):
    """bytes of a parameter or result type: a pointer 4, the base types, size_of(name) for the database's own (None
    when not known)"""
    if "*" in t or "&" in t or "[" in t:
        return 4
    b = _base_type(t)
    if b == "u":  # unsigned alone
        return 4
    if b.startswith("u") and b[1:] in SIZES and b not in SIZES:
        b = b[1:]
    if b in SIZES:
        return SIZES[b]
    return size_of(b) if size_of else None


def _value_locs(t, size_of=None):
    """where a result of type t is: none (void), ST0 (floating), EDX:EAX (8 bytes), the part of EAX it fills"""
    if _base_type(t) == "void" and "*" not in t:
        return ()
    if _base_type(t) in FLOATS and "*" not in t:
        return (ST0,)
    n = type_size(t, size_of)
    if n == 8:
        return (reg("EDX"), reg("EAX"))
    return (Loc("reg", "EAX", 0, 8 * n if n in (1, 2) else 32),) if n in (1, 2, 4) else (Loc("reg", "EAX", 0, None),)


TYPE_WORDS = ("unsigned", "signed", "long", "short", "const", "volatile", "struct", "enum", "union", "class")


def declaration(p):
    """(type, name, register) of one parameter's declaration: "char *text" -> ("char *", "text", None), "int a@<ecx>"
    -> ("int", "a", "ecx"), "unsigned char" -> ("unsigned char", "", None), "void (*cb)(int)" -> (all of it, "cb",
    None); name "" for none"""
    rm = re.search(r"@<(\w+)>\s*$", p)
    decl = re.sub(r"@<\w+>\s*$", "", p).strip()
    nm = re.match(r"(.*[\*&\s])([A-Za-z_]\w*)$", decl)
    words = nm.group(1).split() if nm else []
    if words and not (all(w in TYPE_WORDS for w in words) and (nm.group(2) in ("int", "char", "long", "short", "double")
                                                               or {"struct", "enum", "union", "class"} & set(words))):
        return nm.group(1).strip(), nm.group(2), rm and rm.group(1)
    fp = re.search(r"\(\s*(?:__\w+\s+)?[*&]\s*(\w+)\s*\)\s*\(", decl)  # a function pointer: the name in (*name)
    return decl, fp.group(1) if fp else "", rm and rm.group(1)


PROTO = re.compile(r"^\s*(?P<ret>.*?)\s*\b(?P<conv>__\w+)?\s*(?P<name>[^\s(*&]+?)\s*(?:@<(?P<rreg>\w+)>)?\s*"
                   r"\((?P<params>.*)\)\s*$", re.S)


def from_prototype(text, keep=(), purge=None, size_of=None, source="prototype"):
    """FunctionAbi of a prototype as the database applies it (IDA notation, rt sig): __usercall/__userpurge places
    from @<reg> (a parameter without one on the stack), __thiscall `this` in ECX - the first parameter when it is
    named this, else Ghidra's own hidden one and every parameter written on the stack -, __fastcall the first two
    integer parameters of 4 bytes or less in ECX and EDX. purge: the bridge's stack_purge (0x7fffffff: UNKNOWN);
    None - what the convention removes"""
    m = PROTO.match(text)
    if not m:
        raise ValueError(f"not a prototype: {text}")
    conv, ret = m.group("conv") or "__cdecl", m.group("ret")
    kept = KEEP_MODEL.match(conv)  # keepregs as the bridge writes them: a model named __cdecl_rt_keep_EDX
    if kept:
        conv, keep = kept.group(1), tuple(keep) + tuple(kept.group(2).strip("_").split("_"))
    if conv not in CONVENTIONS:
        if conv not in SIZES:
            raise ValueError(f"unknown calling convention {conv} in {text}")
        ret, conv = f"{ret} {conv}".strip(), "__cdecl"  # a word of the return type (__int64), no convention written
    rreg = m.group("rreg")
    if not rreg:
        result = _value_locs(ret, size_of)
    elif rreg.upper().startswith("ST"):
        result = (Loc("st", rreg.upper(), bits=None),)
    else:
        r, bit, bits = PARTS[rreg.upper()]
        n = type_size(ret, size_of)  # char f@<eax>: the type says how much of the register it is
        result = (Loc("reg", r, bit, 8 * n if bits == 32 and n in (1, 2) else bits),)
    items = _split(m.group("params"))
    variadic = bool(items) and items[-1] == "..."
    items = [p for p in items if p not in ("void", "...")]
    params, stack, implicit_this, fast = [], 4, False, 0
    if conv == "__thiscall":
        first = re.sub(r"@<\w+>", "", items[0]).split()[-1].lstrip("*&") if items else ""
        implicit_this = first != "this"
    for k, p in enumerate(items):
        ptype, pname, preg = declaration(p)
        n = type_size(ptype, size_of)
        if preg:  # an x87 argument (the CRT's _CIpow: x@<ST1>, y@<ST0>) or a register's part
            locs = (Loc("st", preg.upper(), bits=None),) if preg.upper().startswith("ST") else (reg(preg),)
        elif conv == "__thiscall" and k == 0 and not implicit_this:
            locs = (reg("ECX"),)
        elif conv == "__fastcall" and fast < 2 and n is not None and n <= 4 and _base_type(ptype) not in FLOATS:
            locs = (Loc("reg", ("ECX", "EDX")[fast], 0, 32 if n == 4 or "*" in ptype else 8 * n),)
            fast += 1
        else:
            words = max(1, ((n or 4) + 3) // 4)
            locs = (Loc("stack", stack=stack, size=n),)
            stack += 4 * words
        params.append(Param(pname, ptype, locs))
    abi = FunctionAbi(conv, tuple(params), result, UNKNOWN, variadic, tuple(r.upper() for r in keep), implicit_this,
                      source, ret.strip())
    return _with_purge(abi, purge)


def _with_purge(abi, purge):
    if purge is None:
        own = 0 if abi.convention not in PURGING else (UNKNOWN if abi.variadic else abi.stack_bytes())
    else:
        own = UNKNOWN if purge in (GHIDRA_UNKNOWN_PURGE, UNKNOWN) or purge < 0 else purge
    return replace(abi, purge=own)


def with_convention(sig, conv):
    """the prototype text sig with the calling convention conv written before the function's name (the bridge gives
    it apart); as it is when it names one itself or conv is none, unknown or default"""
    written = re.search(r"\b__\w+\s+[^\s(]+\s*\(", sig)  # the prototype names its convention itself
    if conv and conv not in ("unknown", "default") and not written:
        sig = re.sub(r"^(.*?)\s*(\b[^\s(]+\s*\()", lambda mm: f"{mm.group(1)} {conv} {mm.group(2)}", sig, count=1)
    return sig


STORAGE = re.compile(r"^(?P<name>[^:]+):\s*(?P<where>.+)$")


def _storage_locs(where):
    """Ghidra's VariableStorage text: EAX:4, AL:1, Stack[0x4]:4, EDX:4,EAX:4 (high first), ST0:10"""
    locs = []
    for part in re.findall(r"(Stack\[(-?0x[0-9a-fA-F]+)\]:(\d+)|(\w+):(\d+))", where):
        if part[1]:
            locs.append(Loc("stack", stack=int(part[1], 16), size=int(part[2])))
        elif part[3].upper().startswith("ST"):
            locs.append(Loc("st", part[3].upper(), bits=None))
        elif part[3].upper() in PARTS:
            r, bit, bits = PARTS[part[3].upper()]
            n = int(part[4])
            locs.append(Loc("reg", r, bit, min(bits, 8 * n)))
    return tuple(locs)


def storage_places(lines):
    """{name: (Loc, ...)} of the bridge's storage lines ("old: EDX:4", "return: EAX:4") in their order"""
    places = {}
    for ln in lines:
        mm = STORAGE.match(ln)
        if mm:
            places[mm.group("name").strip()] = _storage_locs(mm.group("where"))
    return places


def from_resolve(answer, keep=(), size_of=None):
    """FunctionAbi of the bridge's resolve answer for a function entry: its custom storage when it has one (each
    parameter's place as Ghidra keeps it), else its prototype read with its convention; its stack_purge"""
    sig = with_convention(answer["signature"], answer.get("convention"))
    purge = answer.get("stack_purge")
    base = from_prototype(sig, keep, purge, size_of, source="resolve")
    storage = answer.get("storage")
    if not storage:
        return base
    places = storage_places(storage)
    params = tuple(Param(p.name, p.type, places.get(p.name, p.locs)) for p in base.params)
    result = places.get("return", base.result)
    # the places Ghidra keeps; the convention as the database names it
    return replace(base, params=params, result=result, implicit_this=False, source="resolve storage")


@dataclass(frozen=True)
class ObservedContract:
    """what the code shows (provenance: where it comes from - the bridge's abi, a review)"""
    inputs: dict  # register -> bytes read before written on some path
    stack_inputs: tuple = ()  # (offset above ESP on entry, bytes)
    purge: object = UNKNOWN  # its RETs' N, or UNKNOWN (no RET: a tail jump, it never returns)
    callers_set: dict = field(default_factory=dict)  # register -> (callers that set it, call sites looked at)
    doubtful: tuple = ()  # callee-saved registers no caller sets: an uninitialised path, not an argument
    narrowed: tuple = ()  # read wider than the callers write
    eax_after_call: dict = field(default_factory=dict)  # used / unused / unclear call sites
    conflicts: tuple = ()
    provenance: str = "rt abi"


def observed_from_abi(answer):
    """ObservedContract of the bridge's abi answer for one function"""
    inputs = {}
    for r in answer.get("input_registers") or []:
        name, _, n = r.partition(":")
        inputs[name.upper()] = int(n) if n else 4
    stack = tuple((int(o, 16), int(n)) for o, n in (s.split(":") for s in answer.get("stack_inputs") or []))
    cs = {}
    for r, s in (answer.get("callers_set") or {}).items():
        mm = re.match(r"(\d+)/(\d+)", s)
        if mm:
            cs[r.upper()] = (int(mm.group(1)), int(mm.group(2)))
    p = answer.get("stack_purge")
    purge = UNKNOWN if p is None or p == GHIDRA_UNKNOWN_PURGE or p < 0 else p
    return ObservedContract(inputs, stack, purge, cs, tuple(answer.get("doubtful_registers") or ()),
                            tuple(answer.get("narrowed_registers") or ()), dict(answer.get("eax_after_call") or {}),
                            tuple(answer.get("conflicts") or ()))


# ---------------------------------------------------------------- one call edge, both sides
@dataclass(frozen=True)
class CallSite:
    """what one call site does: the registers its caller sets before the call (register -> bits written; None: a
    write not found on the straight path back), those it passes on unchanged from its own entry (`passes`), whether
    EAX is read after (None: unclear); tail: the call is a JMP (what follows is the caller's caller's)"""
    caller: int
    at: int
    sets: dict = field(default_factory=dict)
    passes: tuple = ()
    eax_read: bool | None = None
    tail: bool = False


EAX_READ = {"used": True, "unused": False, "unclear": None, "passed": True}  # passed: a tail call's caller returns it


def sites_from_abi(answer):
    """[CallSite] of the bridge's abi answer asked with sites: true (its call_sites: the bytes written, 1/2/4; 0 -
    written on every path from the caller's entry, how wide not seen: None)"""
    return [CallSite(int(s.get("caller") or "0", 16), int(s["at"], 16),
                     {r.upper(): 8 * n or None for r, n in (s.get("sets") or {}).items()},
                     tuple(r.upper() for r in s.get("passes") or ()), EAX_READ.get(s.get("eax")), bool(s.get("tail")))
            for s in answer.get("call_sites") or ()]


@dataclass(frozen=True)
class Finding:
    kind: str  # "ok" | "transit" | "weak" | "conflict"
    where: str  # "callee" | f"site 0x..." | f"caller 0x..."
    what: str


def check_edge(callee, seen, sites, abi_of=lambda caller: None, passes_on=lambda reg: ()):
    """[Finding] of a call edge seen from both sides. callee: its FunctionAbi; seen: its ObservedContract (None: not
    looked at); sites: its CallSites; abi_of(caller) -> the caller's FunctionAbi or None; passes_on(reg) -> the
    callee's own call sites that pass reg on unchanged to a callee taking it (a read of the callee all the same)"""
    out = []
    for r, (bit, bits) in sorted(callee.register_inputs().items()):
        # doubtful: read on entry, but no caller writes it right before the call - the sites below say whether they
        # pass it on (their own parameter: a callee's fx@<esi> that four callers pass on from their own ESI)
        if seen is not None and r not in seen.inputs and r not in seen.doubtful:
            onward = passes_on(r)
            out.append(Finding("transit", "callee", f"{r} passed on unchanged to {', '.join(onward)}") if onward else
                       Finding("conflict", "callee", f"{r} in the prototype, not read on entry nor passed on"))
        need = bit + bits if bits else 32
        for s in sites:
            w = f"site 0x{s.at:08x}"
            if r in s.sets:
                given = s.sets[r]
                if given is not None and given < need:
                    out.append(Finding("weak", w, f"{r}: {given} bits given, the prototype takes {need}"))
            elif r in s.passes:
                caller = abi_of(s.caller)
                if caller is not None and r in caller.register_inputs():
                    out.append(Finding("transit", w, f"{r} the caller's own parameter, passed on"))
                else:
                    out.append(Finding("weak", f"caller 0x{s.caller:08x}",
                                       f"{r} passed on from its entry: a parameter its prototype does not have"))
            else:
                out.append(Finding("weak", w, f"{r} not set before the call"))
    void = not callee.result
    for s in sites:
        if void and s.eax_read and not s.tail:
            out.append(Finding("conflict", f"site 0x{s.at:08x}", "EAX read after a void function"))
        elif void and s.eax_read and s.tail:
            caller = abi_of(s.caller)
            if caller is not None and caller.result:
                out.append(Finding("conflict", f"site 0x{s.at:08x}",
                                   "a tail jump from a function returning a value to a void one"))
    if seen is not None and callee.purge is not UNKNOWN and seen.purge is not UNKNOWN and seen.purge != callee.purge:
        out.append(Finding("conflict", "callee", f"removes {seen.purge} bytes, the prototype {callee.purge}"))
    return out or [Finding("ok", "edge", "both sides agree")]
