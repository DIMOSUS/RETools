"""A function's C++ exception frame (MSVC x86), decoded for a packet: the try blocks of its FuncInfo and, in words,
what each catch handler does - so that a source leaves out the frames without an effect and keeps the others.

The prologue pushes a stub, `MOV EAX,<FuncInfo>; JMP __CxxFrameHandler` (with /GS a check of the cookie comes first).
FuncInfo: magic 0x1993052x, maxState, pUnwindMap, nTryBlocks, pTryBlockMap; a try block is 20 bytes (tryLow, tryHigh,
catchHigh, nCatches, pHandlerArray), a handler 16 (the last dword its funclet)."""
import re

from retools.wave.image import disassembler

PROLOGUE = re.compile(r"PUSH 0x([0-9a-f]+)[^\n]*\n[^\n]*MOV EAX,FS:\[0x0\]")
STUB = re.compile(rb"\xB8(....)\xE9", re.S)
MAGIC = range(0x19930520, 0x19930530)
NO_TRY = "exception frame without try blocks (it only unwinds): leave it out"


def func_info(img, stub):
    """the FuncInfo a frame handler's stub passes, None for a frame of another kind"""
    m = STUB.search(img.read(stub, 64))
    info = int.from_bytes(m.group(1), "little") if m else 0
    return info if m and img.dword(info) in MAGIC else None


def try_blocks(img, info):
    """[(try low, try high, [handler funclet, ...])] of a FuncInfo"""
    n, table = img.dword(info + 12), img.dword(info + 16)
    out = []
    for t in range(table, table + 20 * min(n, 64), 20):
        handlers = img.dword(t + 16)
        out.append((img.dword(t), img.dword(t + 4),
                    [img.dword(handlers + 16 * k + 12) for k in range(min(img.dword(t + 12), 8))]))
    return out


def handler_actions(img, ea, throw=None, encoding="ascii"):
    """what a catch funclet does: {"strings", "calls" (None: not a direct call), "end"} - end: "rethrows", "throws a
    new exception", "goes on at 0x..." (the continuation it returns) or None (not seen)"""
    strings, calls, pushes, end, zeros, on = [], [], 0, None, {"0"}, "?"
    code = img.code()
    for i in list(disassembler().disasm(img.read(ea, 220), ea))[:60]:
        v = int(i.op_str, 16) if re.fullmatch(r"0x[0-9a-f]+", i.op_str) else None
        s = img.string(v, encoding) if i.mnemonic == "push" and v else None
        if s:
            strings.append(s)
        z = re.fullmatch(r"(\w+), (\w+)", i.op_str)
        if i.mnemonic == "xor" and z and z.group(1) == z.group(2):
            zeros.add(z.group(1))
        if i.mnemonic == "call" and v is not None and v == throw:
            end = "rethrows" if pushes >= 2 else "throws a new exception"
            break
        if i.mnemonic == "call":
            calls.append(v)
        pushes = pushes + 1 if i.mnemonic == "push" and i.op_str in zeros else 0  # _CxxThrowException(0, 0)
        c = re.fullmatch(r"eax, (0x[0-9a-f]+)", i.op_str) if i.mnemonic == "mov" else None
        if c and any(lo <= int(c.group(1), 16) < hi for lo, hi in code):
            on = c.group(1)
        if i.mnemonic == "ret":
            end = f"goes on at {on}"
            break
    return {"strings": strings, "calls": calls, "end": end}


def handler_text(act, name, call_trace=None, throw=None):
    """handler_actions in the packet's words; name(address) says what to call a function"""
    if act["end"] == "rethrows" and set(act["calls"]) <= {call_trace}:
        if not act["calls"]:
            return "only rethrows: leave it out"
        return f'only adds "{act["strings"][0] if act["strings"] else "?"}" to the call trace and rethrows: leave it out'
    names = ", ".join(name(c) if c else "an indirect call" for c in act["calls"])
    end = act["end"] or ("its end was not seen" + (" (no throw function is known: rt.json wave.throw)" if not throw else ""))
    return (f"CHANGES THE OUTCOME: strings {act['strings']}, calls {names or 'nothing'}, {end}: keep it "
            f"(__try/__except)")


def frame_text(img, listing, name, call_trace=None, throw=None, encoding="ascii"):
    """what the packet says of the frame a listing's prologue sets; None without one"""
    m = PROLOGUE.search(listing)
    if m is None:
        return None
    info = func_info(img, int(m.group(1), 16))
    if info is None:
        return "an exception frame of another kind"
    tries = try_blocks(img, info)
    if not tries:
        return NO_TRY
    out = []
    for lo, hi, handlers in tries[:12]:
        for h in handlers:
            act = handler_actions(img, h, throw, encoding)
            out.append(f"try states {lo}..{hi}, handler 0x{h:08x} {handler_text(act, name, call_trace, throw)}")
    if len(tries) > 12:
        out.append(f"and {len(tries) - 12} more try blocks")
    return "; ".join(out) + ". The state is the dword at [EBP-4]."
