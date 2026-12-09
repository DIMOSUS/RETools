"""The conventions of an LTCG match: which register or stack slot each parameter of the source takes - so that a source
matched with rt match --ltcg can stand in the solution, compiled without /GL, through the database's adapters.

A function of an LTCG object has a convention the code generator chose (arguments in registers, the stack cleaned or
not); so has every callee whose body the context gives it (`--defs`). The source says none of it: the solution
compiles it with the convention it declares, and reaches the program's code through the header's adapters
(`Name_call`, which load each database parameter into its storage, and `RT_HOOK_Name`, which hands the parameters in
their storage to a __cdecl impl). That is right only when parameter k of the source is what the database calls
parameter k - the register or stack slot of the code that matched.

check(): the match again with a probe in the link - for the function and for each function the defs files define (the
only ones the generator can give a convention of their own: one with no body in the link is called as it is
declared), an exported function calling it with a distinct constant per parameter. The disassembly of each probe says
where each constant goes; that is compared with the database's storage of the same parameter. The match must still
hold with the probes linked in (the generator chooses from all the callers). A parameter that is not an integer or a
pointer (float, double) is passed on the stack in every convention of the generator; its slot follows from the sizes.

What it gives (the record's "glue"): for the function and each such callee, the symbol the source uses, its declared
convention and return kind, its parameter kinds, and whether the solution needs an adapter for it (a register or a
callee-cleaned stack: the database's convention is not the declared one).
"""
import re
import tempfile
from pathlib import Path

from retools.core import abi

TAG = r"([A-Za-z_]\w*_([0-9a-fA-F]{8}))"
CONV = ("__cdecl", "__stdcall", "__fastcall", "__thiscall")
STD = CONV
REG32 = {"eax": "EAX", "ax": "EAX", "al": "EAX", "ecx": "ECX", "cx": "ECX", "cl": "ECX", "edx": "EDX", "dx": "EDX",
         "dl": "EDX", "ebx": "EBX", "bx": "EBX", "bl": "EBX", "esi": "ESI", "si": "ESI", "edi": "EDI", "di": "EDI",
         "ebp": "EBP", "bp": "EBP"}
KEYWORDS = {"const", "volatile", "unsigned", "signed", "struct", "enum", "class", "register"}


def strip_comments(text):
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def split_params(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch in "(<[":
            depth += 1
        elif ch in ")>]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur)
    return [p.strip() for p in out]


def kind_of(typ, structs):
    """ptr, i8, i16, i32, i64, f32, f64 - or None (by value of a structure, an array, a function pointer...)"""
    t = re.sub(r"\s+", " ", typ).strip()
    if "(" in t or "[" in t or "..." in t:
        return None
    if "*" in t or "&" in t:
        return "ptr"
    words = [w for w in re.findall(r"\w+", t) if w not in KEYWORDS]
    if not words:
        return "i32"  # "unsigned" alone
    if "double" in words:
        return "f64"
    if "float" in words:
        return "f32"
    if "__int64" in words or words.count("long") == 2:
        return "i64"
    if "char" in words or "bool" in words or "__int8" in words:
        return "i8"
    if "short" in words or "__int16" in words:
        return "i16"
    if len(words) == 1 and words[0] in structs:
        return None
    return "i32"


def param_kinds(params, structs):
    """[(kind, text)] of a parameter list, or None when one cannot be passed through an adapter"""
    ps = split_params(params)
    if ps in ([], ["void"]):
        return []
    out = []
    for p in ps:
        p = p.split("=")[0].strip()
        m = re.match(r"(.*?)(\b[A-Za-z_]\w*)$", p)
        typ = m.group(1) if m and m.group(1).strip() and m.group(2) not in KEYWORDS else p
        k = kind_of(typ, structs)
        if k is None:
            return None
        out.append(k)
    return out


def functions_of(text):
    """{addr: {"symbol", "conv", "ret", "params": [kinds] | None, "member": bool, "defined": bool}} of the tagged
    functions a source declares or defines, and the names of the structures it defines"""
    text = strip_comments(text)
    structs = set(re.findall(r"\b(?:struct|class|union)\s+([A-Za-z_]\w*)\s*(?::[^{;]*)?\{", text))
    found = {}
    pat = re.compile(r"(?:^|[;{}\n])\s*((?:extern\s+\"C\"\s+)?(?:__declspec\s*\([^)]*\)\s*|static\s+|inline\s+)*)"
                     r"([A-Za-z_][\w\s\*&:<>,]*?)\s*\b(" + "|".join(CONV) + r")?\s*\b(?:(\w+)::)?" + TAG
                     + r"\s*\(([^()]*)\)\s*(const\s*)?([;{])")
    for m in pat.finditer(text):
        ret, conv, owner, sym, addr, params, _, end = m.group(2), m.group(3), m.group(4), m.group(5), m.group(6), \
            m.group(7), m.group(8), m.group(9)
        ret = ret.strip()
        if not ret or ret.split()[-1] in ("return", "else", "new", "delete", "case", "goto"):
            continue
        depth = text.count("{", 0, m.start(5)) - text.count("}", 0, m.start(5))
        member = bool(owner) or depth > 0 and end == ";"
        a = int(addr, 16)
        rk = "void" if re.fullmatch(r"void", ret.split()[-1]) and "*" not in ret else kind_of(ret, structs)
        rec = {"symbol": sym, "conv": conv or ("__thiscall" if member else "__cdecl"), "ret": rk,
               "params": param_kinds(params, structs), "member": member, "defined": end == "{",
               "extern_c": '"C"' in m.group(1)}
        prev = found.get(a)
        if not prev or rec["defined"] and not prev["defined"]:
            found[a] = rec
    return found, structs


C_TYPE = {"ptr": "void *", "i8": "char", "i16": "short", "i32": "int", "i64": "__int64", "f32": "float",
          "f64": "double", "void": "void"}
SIZE = {"ptr": 4, "i8": 4, "i16": 4, "i32": 4, "i64": 8, "f32": 4, "f64": 8}


def const_of(kind, k, n):
    if kind == "ptr":
        return f"(void *)0x{0x5a000000 + (k << 12) + (n << 4):08x}"
    if kind == "i8":
        return f"(char)0x{0x20 + n:02x}"
    if kind == "i16":
        return f"(short)0x{0x2000 + (k << 4) + n:04x}"
    if kind == "i32":
        return f"0x{0x5a000000 + (k << 12) + (n << 4):08x}"
    if kind == "i64":
        return f"0x{0x5a000000 + (k << 12) + (n << 4):08x}LL"
    return "1.0f" if kind == "f32" else "1.0"


def value_of(kind, k, n):
    if kind == "i8":
        return 0x20 + n
    if kind == "i16":
        return 0x2000 + (k << 4) + n
    return 0x5a000000 + (k << 12) + (n << 4)


def decl_of(f, name=None):
    ps = ", ".join(C_TYPE[x] for x in f["params"]) or "void"
    conv = f["conv"] if f["conv"] != "__thiscall" else "__fastcall"
    return f'extern "C" {C_TYPE[f["ret"]]} {conv} {name or f["symbol"]}({ps})'


def probe_source(funcs):
    """an exported probe per function, each one call with its constants; extern "C" declarations of the same sizes
    (the symbol is the same; under LTCG the body the defs or the source give is the one compiled)"""
    lines = []
    for k, (addr, f) in enumerate(funcs):
        lines.append(decl_of(f) + ";")
        args = ", ".join(const_of(x, k, n) for n, x in enumerate(f["params"]))
        call = f'{f["symbol"]}({args})'
        if f["ret"] != "void":  # a result kept: a function without side effects is not dropped
            lines.append(f'extern "C" __declspec(dllexport) {C_TYPE[f["ret"]]} volatile rt_sink_{k};')
            call = f"rt_sink_{k} = {call}"
        lines.append(f'extern "C" __declspec(dllexport) void __cdecl rt_probe_{k}(void)\n{{\n\t{call};\n}}')
    return "\n".join(lines) + "\n"


def trace(asm, kinds, k):
    """where each traced parameter of probe k went: {n: "EAX" | "Stack[0x..]"} from its listing [(off, text)] -
    integer and pointer constants only; None when the call is not found"""
    want = {value_of(x, k, n): n for n, x in enumerate(kinds) if x in ("ptr", "i8", "i16", "i32", "i64")}
    regs, pushed, where = {}, [], {}
    for _, ins in asm:
        ins = ins.lower().replace("dword ptr ", "").replace("word ptr ", "").replace("byte ptr ", "")
        m = re.match(r"(\w+)\s*(.*)$", ins)
        if not m:
            continue
        op, args = m.group(1), [x.strip() for x in m.group(2).split(",")] if m.group(2) else []

        def val(x):
            mm = re.fullmatch(r"(?:0x)?([0-9a-f]+)h?", x)
            if mm and (x.endswith("h") or x.startswith("0x") or x.isdigit()):
                return int(mm.group(1), 16) if (x.endswith("h") or x.startswith("0x")) else int(x)
            if x in REG32:
                return regs.get(REG32[x])
            return None
        if op == "mov" and len(args) == 2 and args[0] in REG32:
            regs[REG32[args[0]]] = val(args[1])
        elif op == "mov" and len(args) == 2 and args[0].startswith("[esp"):
            mm = re.fullmatch(r"\[esp(?:\+([0-9a-f]+)h?)?\]", args[0])
            if mm:
                off = int(mm.group(1), 16) if mm.group(1) else 0
                pushed.append(("at", off, val(args[1])))
        elif op == "push" and args:
            pushed.append(("push", None, val(args[0])))
        elif op == "sub" and args and args[0] == "esp":
            pushed.append(("room", val(args[1]), None))
        elif op in ("call", "jmp"):
            # the stack at the call: the last push at [esp], room made by SUB below the pushes
            depth, slots = 0, {}
            for kind, off, v in reversed(pushed):
                if kind == "push":
                    slots[depth] = v
                    depth += 4
                elif kind == "room":
                    depth += off or 0
            for kind, off, v in pushed:
                if kind == "at":
                    slots[off] = v
            for r, v in regs.items():
                if v in want:
                    where[want[v]] = r
            for off, v in slots.items():
                if v in want and want[v] not in where:
                    where[want[v]] = f"Stack[0x{off + 4:x}]"
            return where
        else:
            if args and args[0] in REG32:
                regs.pop(REG32[args[0]], None)
    return None


def declared_locs(conv, kinds):
    """where a declared convention puts each parameter: __fastcall the first two of 4 bytes or less in ECX, EDX;
    __thiscall the first in ECX; the rest on the stack in order"""
    regs = {"__fastcall": ["ECX", "EDX"], "__thiscall": ["ECX"]}.get(conv, [])[:]
    out, off = [], 4
    for k in kinds:
        if regs and k in ("ptr", "i8", "i16", "i32"):
            out.append(regs.pop(0))
            continue
        out.append(f"Stack[0x{off:x}]")
        off += SIZE[k]
    return out


def _loc(loc):
    """a place as compare() names it: a 32-bit register (ECX for CL), Stack[0x4], ST0"""
    return f"Stack[0x{loc.stack:x}]" if loc.kind == "stack" else loc.reg


def _db_conv(r):
    """the database's convention of a resolve answer, keepregs off (__stdcall_rt_keep_EDX: __stdcall)"""
    return re.sub(r"_rt_keep_\w+$", "", r.get("convention") or "")


def _db_abi(r):
    """the ABI model's FunctionAbi of a resolve answer, None when it cannot be read"""
    try:
        return abi.from_resolve(r) if r.get("signature") else None
    except (ValueError, KeyError):
        return None


def db_params(r):
    """the database's storage of each parameter: ["EAX", "Stack[0x4]", ...] in order (a standard prototype without
    storage: its convention's), or None"""
    storage = r.get("storage")
    if storage:
        places = [locs for name, locs in abi.storage_places(storage).items() if name != "return"]
        n = sum(1 for s in storage if not s.startswith("return:"))
        return [_loc(locs[0]) for locs in places] if len(places) == n and all(places) else None
    a = _db_abi(r)
    m = re.search(r"\((.*)\)\s*$", r.get("signature") or "")
    if a is None or _db_conv(r) not in STD or not m or param_kinds(m.group(1), set()) is None:
        return None
    return [_loc(p.locs[0]) for p in a.params]


def db_standard(r):
    """the database's prototype places its parameters as its convention does: no adapter needed"""
    a = _db_abi(r)
    if a is None or _db_conv(r) not in STD:
        return False
    if not r.get("storage"):
        return True
    plain = _db_abi(dict(r, storage=None))
    return plain is not None and [p.locs for p in plain.params] == [p.locs for p in a.params]


def db_ret(r):
    a = _db_abi(r)
    return "void" if a is not None and not a.result else "value"


def compare(f, where, dbp, r):
    """(why not, None) or (None, perm): perm[n] the database's parameter that is the source's parameter n - the one
    the database keeps where the probe put it. A register-argument prototype's order is the database's choice, the
    storage is what counts: a source that declares the parameters in another order is mapped by storage. The stack
    slots must come in the source's order (the stack is not reordered)"""
    if dbp is None or len(dbp) != len(f["params"]):
        return (f"{f['symbol']}: {len(f['params'])} parameters in the source, the database's "
                f"{r.get('signature')!r} ({r.get('storage')})"), None
    off = 4
    perm = []
    for n, kind in enumerate(f["params"]):
        loc = where.get(n)
        if loc is None:  # not traced (float, or a constant the generator built otherwise): its stack slot
            if kind in ("f32", "f64"):
                loc = f"Stack[0x{off:x}]"
            else:
                return f"{f['symbol']}: parameter {n + 1} not found in its probe", None
        if loc not in dbp or loc in [dbp[j] for j in perm]:
            return f"{f['symbol']}: parameter {n + 1} goes in {loc} here, the database has {dbp}", None
        perm.append(dbp.index(loc))
        if loc.startswith("Stack"):
            off = int(loc[8:-1], 16) + SIZE[kind]
    stack = [j for j in perm if dbp[j].startswith("Stack")]
    if stack != sorted(stack):
        return f"{f['symbol']}: stack parameters in another order than the database's", None
    return None, perm


def check(cfg, b, addr, src_path, ltcg, cl, flags, rt, header=None):
    """the glue of an LTCG match (module docstring): {"ok": True, "functions": [...]} or {"ok": False, "why": ...}"""
    import rt_match
    src = Path(src_path).read_text(encoding="utf-8", errors="replace")
    mine, _ = functions_of(src)
    me = mine.get(addr)
    if not me or not me["defined"]:
        return {"ok": False, "why": "the source defines no function tagged with its address"}
    if me["params"] is None:
        return {"ok": False, "why": f"{me['symbol']}: a parameter an adapter cannot pass (a structure by value, an "
                                    "array, a function pointer, varargs ...)"}
    callees = {}
    for p in ltcg.get("defs") or []:
        got, _ = functions_of(Path(p).read_text(encoding="utf-8", errors="replace"))
        for a, f in got.items():
            if not f["defined"] or a == addr:
                continue
            if f["member"] or not f["extern_c"]:
                return {"ok": False, "why": f"{f['symbol']}: a body in the context that is a member or not extern "
                                            "\"C\" (its convention cannot be probed)"}
            f = mine[a] if a in mine and mine[a]["params"] is not None else f
            if f["params"] is None:
                return {"ok": False, "why": f"{f['symbol']}: a parameter an adapter cannot pass"}
            callees[a] = f
    with tempfile.TemporaryDirectory() as d:
        # the match as it was: is the function exported (its declared convention) or reached through callers only
        v0 = rt_match.match(cfg, b, addr, src_path, cl, flags, rt, header=header, ltcg=ltcg)
        if v0["verdict"] != "match":
            return {"ok": False, "why": f"no match ({v0['verdict']}: {v0.get('why') or ''})"}
        exported = v0.get("exported")
        if not exported and (me["member"] or not me["extern_c"]):
            return {"ok": False, "why": f"{me['symbol']}: not exported in its link and a member or not extern \"C\" "
                                        "(its convention cannot be probed)"}
        funcs = ([] if exported else [(addr, me)]) + list(callees.items())
        out, perms = [], {}
        if exported:
            r = b.call("resolve", at=hex(addr))
            locs = declared_locs(me["conv"], me["params"])
            why, perms[addr] = compare(me, dict(enumerate(locs)), db_params(r), r)
            if why:
                return {"ok": False, "why": why + " (its declared convention: exported)"}
        if funcs:
            probe = Path(d) / "rt_probe.defs.cpp"
            probe.write_text(probe_source(funcs), encoding="utf-8")
            work = Path(d) / "work"
            ctx = {"link": ltcg["link"], "defs": list(ltcg.get("defs") or []) + [probe],
                   "stubs": ltcg.get("stubs") or []}
            v = rt_match.match(cfg, b, addr, src_path, cl, flags, rt, keep=work, header=header, ltcg=ctx)
            if v["verdict"] != "match":
                return {"ok": False, "why": f"no match with the probes linked in ({v['verdict']}: {v.get('why') or ''})"}
            if bool(v.get("exported")) != bool(exported):
                return {"ok": False, "why": "the probes change whether the function is exported"}
            stand = set(v.get("stand_ins") or [])
            dll, mp = (work / "cand.dll").read_bytes(), (work / "cand.map").read_text(errors="replace")
            for k, (a, f) in enumerate(funcs):
                if any(x.lstrip("_").split("@")[0] == f["symbol"] for x in stand):
                    return {"ok": False, "why": f"{f['symbol']}: the probe reached a stand-in, not its body"}
                got = rt_match.linked_candidate(dll, mp, f"_rt_probe_{k}", set(), 0)
                if got is None:
                    return {"ok": False, "why": f"probe {k} ({f['symbol']}) not in the linked image"}
                secs, _, fn, _ = got
                asm = rt_match.disasm(secs[fn[0]]["data"][fn[1]:fn[2]], work, f"probe{k}", rt)
                where = trace(asm, f["params"], k)
                if where is None:
                    return {"ok": False, "why": f"{f['symbol']}: no call in its probe (inlined?)"}
                r = b.call("resolve", at=hex(a))
                why, perms[a] = compare(f, where, db_params(r), r)
                if why:
                    return {"ok": False, "why": why}
        for a, f in [(addr, me)] + list(callees.items()):
            r = b.call("resolve", at=hex(a))
            if a == addr and (f["ret"] == "void") != (db_ret(r) == "void"):
                return {"ok": False, "why": f"{f['symbol']} returns {f['ret']} in the source, the database's "
                                            f"{r.get('signature')!r} - fix the prototype first"}
            out.append({"addr": f"0x{a:08x}", "name": (r.get("function") or {}).get("name") or r.get("name"),
                        "symbol": f["symbol"], "conv": f["conv"], "ret": f["ret"], "params": f["params"],
                        "self": a == addr, "member": f["member"], "extern_c": f["extern_c"],
                        "adapter": not db_standard(r), "perm": perms.get(a),
                        "db_conv": re.sub(r"_rt_keep_\w+$", "", r.get("convention") or "")})
    return {"ok": True, "exported": bool(exported), "functions": out}
