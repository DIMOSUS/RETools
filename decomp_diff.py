"""Decompilation comparison of original functions and their C++ replacements: a whole-function hint, never a proof.

Ghidra decompiles the original from (a read-only copy of) the project's database and the replacement from the
built exe's new sections loaded into that same copy (ghidra_scripts/RtDecompare.java), so both sides print with
the same decompiler, types and callee prototypes. Both are reduced to canonical statements built from the high
pcode (names of locals dropped, arguments by slot, commutative operands sorted, constants folded, casts and copies
seen through, field accesses as base + byte offset, calls as callee address + arguments; a call of a header adapter
is a call of the original function it reaches) and aligned with a diff. Differences are classified.

CLI: python decomp_diff.py -p <project> --exe built.exe [addr ...] [--partial] [--targets FILE] --out report.json
Status per function: equal; explained (every difference has a known benign cause); shape (the facts - memory
accesses, calls, returns, comparisons - agree, only the statement lines differ, or only compiler idioms); different.
Exit 0: nothing different; 1: a function different or not decompiled; 2: invalid input or tool failure.
"""
import argparse
import difflib
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent
CACHE = ROOT / "cache" / "dcmp"


class DiffError(Exception):
    pass


def hx(n):
    return ("-" if n < 0 else "") + f"0x{abs(n):x}"


# ---------------------------------------------------------------- the built exe
def pe_sections(path):
    from retools.formats import pe
    d = Path(path).read_bytes()
    try:
        lay = pe.parse(d)
        if not lay.is_pe32:
            raise DiffError(f"{path}: expected a PE32 image")
        out = [dict(name=s.name("ascii"), va=lay.image_base + s.rva, vsize=s.vsize, rsize=s.raw_size,
                    offset=s.raw_offset, ch=s.chars) for s in lay.sections]
    except (pe.PeError, UnicodeError) as e:
        raise DiffError(f"{path}: malformed PE: {e}") from e
    return d, out


def read_va(data, sections, va, n):
    for s in sections:
        if s["va"] <= va and va + n <= s["va"] + s["rsize"]:
            o = s["offset"] + va - s["va"]
            return data[o:o+n]
    raise DiffError(f"unmapped read {hx(va)}")


def new_blocks(exe, original):
    """the built exe's sections the original has not got (by name and address), as RtDecompare blocks"""
    _, orig = pe_sections(original)
    data, secs = pe_sections(exe)
    old = {(s["name"], s["va"]) for s in orig}
    blocks = [dict(name=s["name"], va=s["va"], file=str(Path(exe).resolve()), offset=s["offset"],
                   size=max(s["vsize"], s["rsize"])) for s in secs if (s["name"], s["va"]) not in old]
    if not blocks:
        raise DiffError(f"{exe}: no section beyond the original's - not a built replacement exe")
    return data, secs, blocks


def entry_target(data, secs, ea):
    """the replacement code an original entry jumps to: JMP [rt_r_slot] or JMP rel32"""
    patch = read_va(data, secs, ea, 6)
    if patch[:2] == b"\xff\x25":
        slot = int.from_bytes(patch[2:6], "little")
        return int.from_bytes(read_va(data, secs, slot, 4), "little")
    if patch[:1] == b"\xe9":
        return (ea + 5 + int.from_bytes(patch[1:5], "little", signed=True)) & 0xffffffff
    return None


# ---------------------------------------------------------------- Ghidra
def db_stamp(src):
    h = hashlib.sha256()
    for p in sorted(src.rglob("*")):
        if p.is_file() and ".lock" not in p.name:
            st = p.stat()
            h.update(f"{p.relative_to(src)}|{st.st_size}|{st.st_mtime_ns}\n".encode())
    return h.hexdigest()


def db_copy(cfg, cache=None):
    """a copy of the project's Ghidra database (refreshed when the database changed); headless opens it read-only"""
    src = Path(cfg["ghidra_dir"])
    dst = Path(cache or CACHE / cfg["name"])
    stamp = db_stamp(src)
    mark = dst / "stamp.txt"
    if mark.exists() and mark.read_text(encoding="utf-8") == stamp:
        return dst
    db = dst / "db"
    if db.exists():
        shutil.rmtree(db)
    shutil.copytree(src, db, ignore=shutil.ignore_patterns("*.lock", "*.lock~"))
    mark.write_text(stamp, encoding="utf-8")
    return dst


def run_ghidra(cfg, exe, addrs, work, cache=None, log=None):
    """{"pairs": [...], "errors": [...], "adapters": {...}, "own": {...}} from RtDecompare.java"""
    import rt
    data, secs, blocks = new_blocks(exe, cfg["binary"])
    pairs, errors = [], []
    for ea in addrs:
        t = entry_target(data, secs, ea)
        if t is None:
            errors.append({"orig": hx(ea), "error": "no replacement entry jump in the exe"})
        else:
            pairs.append({"orig": hx(ea), "target": hx(t)})
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    job, out = work / "job.json", work / "decomp.json"
    job.write_text(json.dumps({"blocks": blocks, "pairs": pairs}), encoding="utf-8")
    if out.exists():
        out.unlink()
    copy = db_copy(cfg, cache)
    cmd = [str(rt.HEADLESS), str(copy / "db"), cfg["ghidra_project"], "-process", cfg["program"], "-noanalysis",
           "-readOnly", "-scriptPath", str(ROOT / "ghidra_scripts"), "-postScript", "RtDecompare.java",
           str(job), str(out)]
    with open(log or work / "ghidra.log", "w", encoding="utf-8", errors="replace") as lf:
        rc = subprocess.run(cmd, env=rt.ghidra_env(), cwd=str(ROOT), stdout=lf, stderr=subprocess.STDOUT,
                            stdin=subprocess.DEVNULL).returncode
    if rc != 0 or not out.exists():
        raise DiffError(f"Ghidra headless failed ({rc}): see {log or work / 'ghidra.log'}")
    res = json.loads(out.read_text(encoding="utf-8"))
    res["errors"] = errors + res.get("errors", [])
    return res


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run_context(cfg, exe, addrs):
    """what a decompilation was made from: both binaries, the database, the addresses, the tools"""
    return {"original_sha256": sha256_file(cfg["binary"]), "replacement_sha256": sha256_file(exe),
            "db_stamp": db_stamp(Path(cfg["ghidra_dir"])), "addresses": [hx(a) for a in sorted(addrs)],
            "rtdecompare_sha256": sha256_file(ROOT / "ghidra_scripts" / "RtDecompare.java"),
            "decomp_diff_sha256": sha256_file(__file__)}


# a change of the Python side alone does not make the raw output stale (--reuse is for working on it)
REUSE_KEYS = ("original_sha256", "replacement_sha256", "db_stamp", "addresses", "rtdecompare_sha256")


def stale(old, ctx):
    """why the raw output made under context old cannot stand for ctx ([] when it can)"""
    if not old:
        return ["no context.json (made before the check)"]
    return [k for k in REUSE_KEYS if old.get(k) != ctx[k]]


def decompile(cfg, exe, addrs, work, reuse=False):
    """(raw output, its context); with reuse, an earlier run's output when it was made from the same inputs"""
    work = Path(work)
    ctx = run_context(cfg, exe, addrs)
    raw, mark = work / "decomp.json", work / "context.json"
    if reuse and raw.exists():
        old = json.loads(mark.read_text(encoding="utf-8")) if mark.exists() else None
        why = stale(old, ctx)
        if not why:
            res = json.loads(raw.read_text(encoding="utf-8"))
            res.setdefault("errors", [])
            return res, dict(ctx, reused=True)
        print(f"--reuse: the earlier output is stale ({', '.join(why)}); decompiling again", flush=True)
    if mark.exists():
        mark.unlink()
    print(f"Ghidra: {len(addrs)} function(s)...", flush=True)
    res = run_ghidra(cfg, exe, sorted(addrs), work)
    changed = stale(ctx, run_context(cfg, exe, addrs))
    if changed:
        raise DiffError(f"inputs changed during the decompilation: {', '.join(changed)}")
    mark.write_text(json.dumps(ctx, indent=1) + "\n", encoding="utf-8")
    return res, dict(ctx, reused=False)


# ---------------------------------------------------------------- canonical statements
KEYWORDS = {"if", "else", "while", "do", "for", "switch", "case", "default", "break", "continue", "return", "goto"}
SKIP_PARENTS = {"ClangVariableDecl", "ClangFuncProto", "ClangReturnType"}
THROUGH = {"COPY", "CAST", "INDIRECT"}
COMMUTATIVE = {"INT_ADD", "INT_MULT", "INT_AND", "INT_OR", "INT_XOR", "BOOL_AND", "BOOL_OR", "BOOL_XOR",
               "FLOAT_ADD", "FLOAT_MULT"}
SYMMETRIC = {"INT_EQUAL", "INT_NOTEQUAL", "FLOAT_EQUAL", "FLOAT_NOTEQUAL"}
FOLD = {"INT_ADD": lambda a, b: a + b, "INT_MULT": lambda a, b: a * b, "INT_AND": lambda a, b: a & b,
        "INT_OR": lambda a, b: a | b, "INT_XOR": lambda a, b: a ^ b}
UNIT = {"INT_ADD": 0, "INT_MULT": 1, "INT_OR": 0, "INT_XOR": 0}
# !(a OP b) -> (a OP' b); True: the operands swap (!(a < b) is b <= a)
NEGATE = {"INT_EQUAL": ("INT_NOTEQUAL", False), "INT_NOTEQUAL": ("INT_EQUAL", False),
          "FLOAT_EQUAL": ("FLOAT_NOTEQUAL", False), "FLOAT_NOTEQUAL": ("FLOAT_EQUAL", False),
          "INT_LESS": ("INT_LESSEQUAL", True), "INT_LESSEQUAL": ("INT_LESS", True),
          "INT_SLESS": ("INT_SLESSEQUAL", True), "INT_SLESSEQUAL": ("INT_SLESS", True)}


def signed(v, size):
    v &= (1 << 8*size) - 1
    return v - (1 << 8*size) if v >> (8*size - 1) else v


def key(t):
    return repr(t)


class Context:
    """what a side's numbers mean: header adapters and own helpers of the replacement, literal data"""
    def __init__(self, adapters=None, own=None, literal=None, callees=None, impls=None):
        self.callees = callees or {}
        self.impls = {int(k): v for k, v in (impls or {}).items()}
        self.adapters = {int(k): v for k, v in (adapters or {}).items()}
        self.own = {int(k): v for k, v in (own or {}).items()}
        self.literal = literal or (lambda a: None)


class Side:
    """one decompiled function as canonical lines [(text, (depth, keywords, roots))]"""
    def __init__(self, fn, ctx):
        self.fn, self.ctx = fn, ctx
        self.ops = fn.get("ops", [])
        self.highs = fn.get("highs", [])
        self.explicit = {t[3] for ln in fn.get("lines", []) for t in ln["t"]
                         if t[1] == "ClangVariableToken" and t[3] >= 0 and self.highs[t[3]]["k"] != "HighConstant"}
        self.locals = {}
        self.copies = self.single_copies()
        self.lines = self.canonical()

    def single_copies(self):
        """locals assigned once from an expression without calls: read as that expression (a temporary,
        a load kept in a register, that the compiler keeps on one side only)"""
        defs = {}
        for k, o in enumerate(self.ops):
            h = o.get("out", {}).get("h", -1)
            if h >= 0 and o["m"] != "INDIRECT":
                defs.setdefault(h, []).append(k)
        self.copies, self.expanding = {}, set()
        out = {}
        for h, ks in defs.items():
            if len(ks) != 1 or self.highs[h]["k"] not in ("HighLocal", "HighOther") or h not in self.explicit:
                continue
            if self.ops[ks[0]]["m"] in ("CALLIND", "MULTIEQUAL"):
                continue
            out[h] = ks[0]
        self.copies = out
        bad = set()
        for h, k in out.items():
            if "'call'" in repr(self.op(k)):
                bad.add(h)
        return {h: k for h, k in out.items() if h not in bad}

    def leaf(self, v):
        h = v.get("h", -1)
        if h in self.copies and h not in self.expanding:
            self.expanding.add(h)
            try:
                return self.op(self.copies[h])
            finally:
                self.expanding.discard(h)
        if "c" in v:
            c = v["c"] & ((1 << 8*v["s"]) - 1)
            lit = self.ctx.literal(c) if v["s"] == 4 else None
            return ("lit", lit) if lit is not None else ("#", signed(c, v["s"]))
        h = self.highs[v["h"]] if v.get("h", -1) >= 0 else None
        if h and h["k"] == "HighParam" and v.get("def") is None:
            return ("arg", h["slot"])
        if h and h["k"] == "HighGlobal" and "a" in h:
            return ("g", h["a"])
        if "a" in v:
            return ("g", v["a"])
        if v.get("h", -1) < 0 and v.get("def") is None:
            return ("in", v.get("r", "?"))
        k = v["h"] if v.get("h", -1) >= 0 else ("vn", v.get("def"), v.get("r"))
        if k not in self.locals:
            self.locals[k] = len(self.locals)
        return ("v", self.locals[k])

    def is_leaf(self, v):
        if "c" in v or "a" in v or v.get("def") is None:
            return True
        if v.get("h", -1) in self.explicit:
            return True
        return self.ops[v["def"]]["m"] in ("MULTIEQUAL", "INDIRECT")

    def expr(self, v, depth=0):
        if self.is_leaf(v) or depth > 80:
            return self.leaf(v)
        return self.op(v["def"], depth + 1)

    def op(self, k, depth=0):
        o = self.ops[k]
        m, ins = o["m"], o["in"]
        e = lambda v: self.expr(v, depth)
        size = o["out"]["s"] if o.get("out") else 4
        if m in THROUGH or m in ("INT_ZEXT", "INT_SEXT", "FLOAT2FLOAT"):
            return e(ins[0])
        if m in ("PTRSUB", "INT_ADD", "PTRADD") and any(v.get("r") == "ESP" and v.get("def") is None for v in ins):
            return ("&stack",)
        if m == "INT_SUB":
            return assoc("INT_ADD", [e(ins[0]), assoc("INT_MULT", [e(ins[1]), ("#", -1)], size)], size)
        if m == "INT_2COMP":
            return assoc("INT_MULT", [e(ins[0]), ("#", -1)], size)
        if m == "INT_LEFT" and "c" in ins[1] and ins[1]["c"] < 8*size:
            return assoc("INT_MULT", [e(ins[0]), ("#", 1 << ins[1]["c"])], size)
        if m in BITWISE:
            return assoc(m, [("#", v["c"] & ((1 << 8*v["s"]) - 1)) if "c" in v else e(v) for v in ins], size,
                         unsigned=True)
        if m == "INT_SLESS" and ins[1].get("c") == 0:
            return sign_bit(e(ins[0]), ins[0]["s"])
        if m == "INT_SLESS" and "c" in ins[0] and signed(ins[0]["c"], ins[0]["s"]) == -1:
            return negate(sign_bit(e(ins[1]), ins[1]["s"]))
        if m == "INT_RIGHT" and ins[1].get("c") == 8*ins[0]["s"] - 1:
            return sign_bit(e(ins[0]), ins[0]["s"])
        if m == "SUBPIECE" and ins[1].get("c") == 0:
            inner = e(ins[0])
            if inner[0] in SYMMETRIC | LESS | {"BOOL_NEGATE", "BOOL_AND", "BOOL_OR"}:
                return inner
            if inner[0] == "*" and inner[1] > size:
                return ("*", size, inner[2])      # the low part of a load is a narrower load
        if m in SYMMETRIC:
            xs = [("#", v["c"] & ((1 << 8*v["s"]) - 1)) if "c" in v else e(v) for v in ins]
            return masked_compare(m, xs[0], xs[1])
        if m == "PTRSUB":
            return assoc("INT_ADD", [e(ins[0]), e(ins[1])], size)
        if m == "PTRADD":
            return assoc("INT_ADD", [e(ins[0]), assoc("INT_MULT", [e(ins[1]), e(ins[2])], size)], size)
        if m in COMMUTATIVE:
            return assoc(m, [e(v) for v in ins], size)
        if m in LESS:
            return lessify((m, e(ins[0]), e(ins[1])))
        if m == "BOOL_NEGATE":
            return negate(e(ins[0]))
        if m == "LOAD":
            return ("*", size, e(ins[1]))
        if m == "STORE":
            return ("store", ins[2]["s"], e(ins[1]), e(ins[2]))
        if m in ("CALL", "CALLIND"):
            f = self.callee(ins[0], depth)
            if f[0] == "fn" and len(ins) == 2 and FTOL.search(self.ctx.callees.get(str(f[1]), {}).get("name", "")):
                return ("TRUNC", e(ins[1]))
            return ("call", f) + tuple(e(v) for v in ins[1:])
        if m == "RETURN":
            return ("return",) + tuple(e(v) for v in ins[1:])
        if m == "CBRANCH":
            return ("cond", e(ins[1]))
        if m == "BRANCHIND":
            return ("switch", e(ins[0]))
        if m == "SUBPIECE":
            return ("SUBPIECE", ins[1].get("c"), size, e(ins[0]))
        return (m,) + tuple(e(v) for v in ins)

    def callee(self, v, depth):
        a = v.get("a", v.get("c"))
        if a is not None:
            if a in self.ctx.adapters:
                return ("fn", self.ctx.adapters[a])
            if a in self.ctx.impls:
                return ("fn", self.ctx.impls[a])
            if a in self.ctx.own:
                return ("own", self.ctx.own[a])
            return ("fn", a)
        return ("ind", self.expr(v, depth))

    def canonical(self):
        out = []
        lines = self.fn.get("lines", [])
        body = next((k for k, ln in enumerate(lines) if ln["i"] == 0 and [t[0] for t in ln["t"]] == ["{"]), None)
        if body is None:
            return out
        base = lines[body]["i"]
        for ln in lines[body+1:]:
            toks = [t for t in ln["t"] if t[4] not in SKIP_PARENTS and t[1] != "ClangCommentToken"]
            if not toks or all(t[0] in "{}" for t in toks):
                continue
            words = [t[0] for t in toks if t[0] in KEYWORDS and t[1] != "ClangVariableToken"]
            if any(t[1] == "ClangLabelToken" for t in toks) and "goto" not in words:
                words = ["label"]
            ids = []
            for t in toks:
                if t[2] >= 0 and t[2] not in ids:
                    ids.append(t[2])
            used = set()
            for k in ids:
                for v in self.ops[k]["in"]:
                    if v.get("def") in ids and not self.is_leaf(v):
                        used.add(v["def"])
            roots = []
            for k in ids:
                o = self.ops[k]
                if k in used or o["m"] in ("BRANCH", "MULTIEQUAL", "INDIRECT"):
                    continue
                if o.get("out", {}).get("h", -1) in self.copies:
                    continue
                tree = self.op(k)
                if o.get("out") and o["out"].get("h", -1) in self.explicit and o["m"] != "CBRANCH":
                    tree = ("set", self.leaf(o["out"]), tree)
                roots.append(tree)
            if not roots and not words:
                continue
            tree = (max(0, (ln["i"] - base) // 2), tuple(words), tuple(roots))
            out.append((render_line(tree), tree))
        return out


BITWISE = {"INT_AND", "INT_OR", "INT_XOR"}
# the CRT's float -> integer helpers, a TRUNC where the database injects them at the original's call sites
FTOL = re.compile(r"(?i)ftol")


def sign_bit(x, size):
    """x < 0, (x >> 31) and x & 0x80000000 != 0 alike: a test of the top bit"""
    return masked_compare("INT_NOTEQUAL", ("#", 0), ("INT_AND", x, ("#", 1 << (8*size - 1))))


def masked_compare(m, a, b):
    """(x & mask) == c with x a load: the narrowest load the mask needs, mask and c shifted alike"""
    if a[0] != "#":
        a, b = b, a
    b = bit_test(b)
    if a[0] == "#" and b[0] == "INT_AND" and len(b) == 3 and b[1][0] == "*" and b[2][0] == "#" and b[2][1] > 0:
        n, addr, mask = b[1][1], b[1][2], b[2][1]
        if a[1] & ~mask == 0:
            lo = ((mask & -mask).bit_length() - 1) // 8
            hi = (mask.bit_length() - 1) // 8
            w = next(w for w in (1, 2, 4, 8) if w >= hi - lo + 1)
            if lo + w <= n:
                b = ("INT_AND", ("*", w, assoc("INT_ADD", [addr, ("#", lo)], 4)), ("#", mask >> 8*lo))
                a = ("#", a[1] >> 8*lo)
    return (m,) + tuple(sorted([a, b], key=key))


def bit_test(x):
    """(x >> k) & 1 compared with a constant as x & (1 << k)"""
    if (x[0] == "INT_AND" and len(x) == 3 and x[2] == ("#", 1) and x[1][0] == "INT_RIGHT"
            and x[1][2][0] == "#"):
        return ("INT_AND", x[1][1], ("#", 1 << x[1][2][1]))
    return x


def assoc(m, args, size, unsigned=False):
    """a flat, sorted, constant-folded chain; integer sums and products are polynomials: products distribute
    over sums, like terms are collected ((x*5 + 0x1a41)*4 and x*20 + 0x6904 alike)"""
    flat = []
    for a in args:
        flat.extend(a[1:] if a[0] == m else [a])
    if m == "INT_MULT":
        c = 1
        for a in flat:
            if a[0] == "#":
                c *= a[1]
        rest = [a for a in flat if a[0] != "#"]
        if len(rest) == 1 and rest[0][0] == "INT_ADD":
            return assoc("INT_ADD", [assoc("INT_MULT", [t, ("#", c)], size) for t in rest[0][1:]], size)
    if m == "INT_ADD":
        coef, order = {}, []
        for a in flat:
            if a[0] == "INT_MULT" and a[-1][0] == "#":
                base, c = (a[1] if len(a) == 3 else a[:-1]), a[-1][1]
            else:
                base, c = a, 1
            if base[0] == "#":
                base, c = ("#", 1), base[1] * c
            k = key(base)
            if k not in coef:
                coef[k] = [base, 0]
                order.append(k)
            coef[k][1] += c
        flat = []
        for k in order:
            base, c = coef[k]
            c = signed(c, size)
            if base == ("#", 1):
                flat.append(("#", c))
            elif c == 1:
                flat.append(base)
            elif c:
                flat.append(("INT_MULT", base, ("#", c)))
    const = [a[1] for a in flat if a[0] == "#"]
    rest = sorted([a for a in flat if a[0] != "#"], key=key)
    if m in FOLD and const:
        c = const[0]
        for x in const[1:]:
            c = FOLD[m](c, x)
        c = c & ((1 << 8*size) - 1) if unsigned else signed(c, size)
        if not (rest and m in UNIT and c == UNIT[m]):
            rest.append(("#", c))
    else:
        rest += [("#", c) for c in const]
    if not rest:
        return ("#", UNIT.get(m, 0))
    return rest[0] if len(rest) == 1 else (m,) + tuple(rest)


LESS = {"INT_LESS", "INT_LESSEQUAL", "INT_SLESS", "INT_SLESSEQUAL", "FLOAT_LESS", "FLOAT_LESSEQUAL"}


def lessify(t):
    """an integer a <= c as a < c+1 and c <= a as c-1 < a, so x < 0 and -1 < x are negations of each other"""
    m, a, b = t
    if m in ("INT_LESSEQUAL", "INT_SLESSEQUAL"):
        strict = m.replace("EQUAL", "")
        if b[0] == "#":
            return (strict, a, ("#", b[1] + 1))
        if a[0] == "#":
            return (strict, ("#", a[1] - 1), b)
    return t


def negate(t):
    if t[0] == "BOOL_NEGATE":
        return t[1]
    if t[0] in NEGATE:
        n, swap = NEGATE[t[0]]
        a, b = (t[2], t[1]) if swap else (t[1], t[2])
        return (n,) + tuple(sorted([a, b], key=key)) if n in SYMMETRIC else lessify((n, a, b))
    return ("BOOL_NEGATE", t)


def polarity(t):
    """a comparison and its negation as one fact: whichever renders first"""
    return min(t, negate(t), key=lambda x: render(x, True))


# facts: every memory access, call, return and comparison of a function, locals anonymous
ATOMS = {"*", "store", "call", "return"} | SYMMETRIC | LESS


def render(t, anon=False):
    """anon: every local is "v" (the two sides keep different temporaries)"""
    if not isinstance(t, tuple):
        return str(t)
    h = t[0]
    if h == "#":
        return hx(t[1])
    if h == "v" and anon:
        return "v"
    if h in ("arg", "v"):
        return f"{h}{t[1]}"
    if h in ("g", "fn"):
        return f"{h}@{t[1]:08x}" if isinstance(t[1], int) else f"{h}@{t[1]}"
    if h == "own":
        return f"own:{t[1]}"
    if h == "lit":
        return f"lit{t[1]}"
    if h == "in":
        return f"in:{t[1]}"
    if h == "*":
        return f"*{t[1]}(" + render(t[2], anon) + ")"
    return h + "(" + ", ".join(render(x, anon) for x in t[1:]) + ")"


def render_line(t):
    depth, words, roots = t
    return "  " * depth + " ".join(list(words) + [render(r, True) for r in roots])


# ---------------------------------------------------------------- differences
def node_diffs(a, b, path=()):
    """[(path, a, b)] of the smallest differing subtrees"""
    if a == b:
        return []
    if (isinstance(a, tuple) and isinstance(b, tuple) and a and b and a[0] == b[0] and len(a) == len(b)
            and a[0] not in ("#", "arg", "v", "g", "fn", "own", "lit", "in")):
        out = []
        for k, (x, y) in enumerate(zip(a, b)):
            out += node_diffs(x, y, path + ((a[0], k),))
        return out
    return [(path, a, b)]


def classify_node(path, a, b):
    if path and path[-1] == ("call", 1):
        return "callee"
    if isinstance(a, tuple) and isinstance(b, tuple) and a[:1] == b[:1] == ("#",):
        addr = any(h in ("*", "store") and k == 2 for h, k in path)
        return "field" if addr and path[-1][0] == "INT_ADD" else "constant"
    if (isinstance(a, int) and isinstance(b, int)) and path and path[-1][0] in ("*", "store") and path[-1][1] == 1:
        return "access-size"
    leaves = ("arg", "v", "g", "in", "#", "lit")
    if isinstance(a, tuple) and isinstance(b, tuple) and a[:1] != () and a[0] in leaves and b[0] in leaves:
        # a local on one side: a value merged from several paths, or kept in a temporary - weak
        return "dataflow" if "v" in (a[0], b[0]) else "operand"
    return "expression"


def classify_pair(ta, tb):
    da, wa, ra = ta
    db, wb, rb = tb
    kinds = []
    if wa != wb or da != db:
        kinds.append("control")
    if len(ra) != len(rb):
        kinds.append("expression")
    else:
        for x, y in zip(ra, rb):
            kinds += [classify_node(p, u, v) for p, u, v in node_diffs(x, y)]
    return sorted(set(kinds)) or ["control"]


def pair_lines(a, b):
    """pairs of a replaced chunk by similarity; the rest are lone lines"""
    pairs, used = [], set()
    for i, (ta, _) in enumerate(a):
        best, score = None, 0.5
        for j, (tb, _) in enumerate(b):
            if j in used:
                continue
            s = difflib.SequenceMatcher(None, ta.strip(), tb.strip(), autojunk=False).ratio()
            if s > score:
                best, score = j, s
        if best is not None:
            used.add(best)
        pairs.append((i, best))
    lone_b = [j for j in range(len(b)) if j not in used]
    return pairs, lone_b


def size(t):
    return 1 + sum(size(x) for x in t[1:]) if isinstance(t, tuple) and t else 1


def pair_trees(a, b):
    """pairs of facts with the same head whose differing subtrees are smallest (at most half the fact),
    cheapest first; the rest stay lone"""
    cand = []
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            if x[0] != y[0] or (x[0] == "call" and x[1] != y[1] and len(x) != len(y)):
                continue
            d = node_diffs(x, y)
            cost = sum(size(u) + size(v) for _, u, v in d) if d else len(repr(x)) + len(repr(y))
            if cost <= size(x) + size(y) - cost:
                cand.append((cost, i, j))
    used_a, used_b, got = set(), set(), {}
    for cost, i, j in sorted(cand):
        if i not in used_a and j not in used_b:
            used_a.add(i)
            used_b.add(j)
            got[i] = j
    return [(i, got.get(i)) for i in range(len(a))], [j for j in range(len(b)) if j not in used_b]


def compare_sides(a, b):
    """[{kinds, orig, repl}] hunks of two canonical line lists"""
    ta, tb = [t for t, _ in a], [t for t, _ in b]
    sm = difflib.SequenceMatcher(None, ta, tb, autojunk=False)
    out = []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        ca, cb = a[i1:i2], b[j1:j2]
        pairs, lone_b = pair_lines(ca, cb)
        for i, j in pairs:
            if j is None:
                kind = "control" if not ca[i][1][2] else "missing"
                out.append({"kinds": [kind], "orig": ca[i][0], "repl": None, "at": i1 + i})
            else:
                out.append({"kinds": classify_pair(ca[i][1], cb[j][1]), "orig": ca[i][0], "repl": cb[j][0],
                            "at": i1 + i})
        for j in lone_b:
            kind = "control" if not cb[j][1][2] else "extra"
            out.append({"kinds": [kind], "orig": None, "repl": cb[j][0], "at": i2})
    for h in out:
        h["kinds"] = sorted(set(h["kinds"]))
    return sorted(out, key=lambda h: h["at"])


def explain(hunks, callees=None):
    """differences with a known benign cause get "explained": a call of an own helper the original inlines;
    a call of an original function F where the replacement calls one of F's own callees (it inlined F)"""
    callees = callees or {}
    calls = lambda t: {int(x, 16) for x in re.findall(r"fn@([0-9a-f]{8})", t or "")}
    for h in hunks:
        if h["repl"] and "own:" in h["repl"] and h["kinds"] in (["callee"], ["extra"]):
            h["explained"] = "the replacement calls its own helper"
            continue
        gone = calls(h["orig"]) - calls(h["repl"])
        new = calls(h["repl"]) - calls(h["orig"])
        for f in gone:
            inner = set(callees.get(str(f), {}).get("calls", []))
            if new and new <= inner:
                h["explained"] = (f"the replacement inlines {callees[str(f)]['name']} "
                                  f"(0x{f:08x}): it calls its callee(s) {', '.join(f'0x{x:08x}' for x in sorted(new))}")
    return hunks


def literal_reader(original, exe_data, exe_secs, blocks):
    """a constant pointing into read-only data of either image -> its bytes (a string up to its NUL, else 16
    bytes), so a string literal copied into the solution's section (.rt) compares equal to the original's"""
    odata, osecs = original
    ranges = [(odata, s) for s in osecs if s["name"] == ".rdata"]
    ranges += [(exe_data, s) for s in exe_secs if any(b["va"] == s["va"] for b in blocks)]

    def lit(c):
        for d, s in ranges:
            if s["va"] <= c < s["va"] + s["rsize"]:
                o = s["offset"] + c - s["va"]
                raw = d[o:o+64]
                z = raw.find(b"\0")
                if z >= 2 and all(32 <= x < 127 for x in raw[:z]):
                    return json.dumps(raw[:z].decode("ascii"))
                if s["ch"] & 0x20000000:
                    return None
                return "[" + raw[:16].hex() + "]"
        return None
    return lit


def compare_pair(pair, ctx_orig, ctx_repl):
    o, r = pair["orig"], pair["repl"]
    row = {"addr": f"0x{pair['orig_addr']:08x}", "name": o.get("name"), "replacement": f"0x{r.get('addr', 0):08x}"}
    if o.get("error") or r.get("error"):
        row.update(status="error", error=f"decompiler: {o.get('error') or r.get('error')}")
        return row
    so, sr = Side(o, ctx_orig), Side(r, ctx_repl)
    hunks = explain(compare_sides(so.lines, sr.lines), ctx_repl.callees)
    facts = explain(compare_facts(so, sr), ctx_repl.callees)
    open_ = [h for h in facts if not h.get("explained") and set(h["kinds"]) - IDIOMS]
    counts = {}
    for h in open_:
        for k in h["kinds"]:
            counts[k] = counts.get(k, 0) + 1
    shape = [h for h in hunks if not h.get("explained")]
    row.update(status="different" if open_ else "shape" if shape else "explained" if facts or hunks else "equal",
               lines=[len(so.lines), len(sr.lines)], counts=counts, shape=len(shape), facts=facts, hunks=hunks,
               c_orig=o.get("c"), c_repl=r.get("c"))
    return row


def anon(t):
    if not isinstance(t, tuple) or not t:
        return t
    if t[0] == "v":
        return ("v", 0)
    return tuple(anon(x) for x in t)


def side_atoms(side):
    out = {}
    for _, (_, _, roots) in side.lines:
        for r in roots:
            collect(r, out)
    return out


def bit_facts(t):
    """(x & mask) == 0 or == mask of a load: one fact per tested bit, each of the byte that holds it, so
    (f & 0x2000) == 0 && (f & 0x8000) == 0 and (f & 0xa000) == 0 give the same facts"""
    if t[0] not in ("INT_EQUAL", "INT_NOTEQUAL") or len(t) != 3:
        return None
    a, b = (t[1], t[2]) if t[1][0] == "#" else (t[2], t[1])
    if a[0] != "#" or b[0] != "INT_AND" or len(b) != 3 or b[2][0] != "#" or b[1][0] != "*":
        return None
    mask = b[2][1] & ((1 << 8*b[1][1]) - 1)
    if a[1] not in (0, mask) or not mask:
        return None
    return [("bit", ("*", 1, assoc("INT_ADD", [b[1][2], ("#", k // 8)], 4)), ("#", k % 8))
            for k in range(8*b[1][1]) if mask >> k & 1]


def collect(tree, out):
    if not isinstance(tree, tuple) or not tree:
        return
    if tree[0] in ATOMS:
        bits = bit_facts(tree)
        for t in bits or [polarity(tree) if tree[0] in SYMMETRIC | LESS else tree]:
            t = anon(t)
            out.setdefault(render(t, True), t)
        if bits:
            return
    for x in tree[1:]:
        collect(x, out)


def compare_facts(so, sr):
    """facts of one side only, paired with the most similar fact of the other side and classified"""
    a, b = side_atoms(so), side_atoms(sr)
    only_a = [(t, a[t]) for t in a if t not in b]
    only_b = [(t, b[t]) for t in b if t not in a]
    # a fact inside a bigger fact differs with it: keep only the smallest ones of each side
    only_a = [x for x in only_a if not any(x[0] != y[0] and y[0] in x[0] for y in only_a)]
    only_b = [x for x in only_b if not any(x[0] != y[0] and y[0] in x[0] for y in only_b)]
    pairs, lone_b = pair_trees([t for _, t in only_a], [t for _, t in only_b])
    out = []
    for i, j in pairs:
        ta, xa = only_a[i]
        if j is None:
            out.append({"kinds": ["missing"], "orig": ta, "repl": None})
            continue
        tb, xb = only_b[j]
        kinds = sorted({classify_node(p, u, v) for p, u, v in node_diffs(xa, xb)}) or ["expression"]
        out.append({"kinds": kinds, "orig": ta, "repl": tb})
    for j in lone_b:
        out.append({"kinds": ["extra"], "orig": None, "repl": only_b[j][0]})
    trees = {**a, **b}
    for h in out:
        ts = [trees[t] for t in (h["orig"], h["repl"]) if t is not None]
        if all(t[0] == "return" and all(boolish(x) for x in t[1:]) for t in ts):
            h["kinds"] = ["bool-return"]
        elif any(select(t) for t in ts):
            h["kinds"] = ["select"]
    return out


def boolish(t):
    return t in (("#", 0), ("#", 1)) or t[0] in SYMMETRIC | LESS | {"BOOL_NEGATE", "BOOL_AND", "BOOL_OR"}


def select(t):
    """a branchless select: -(cond) & x, (cond - 1) & x"""
    if not isinstance(t, tuple) or not t:
        return False
    if t[0] == "INT_MULT" and ("#", -1) in t[1:] and any(boolish(x) for x in t[1:] if x != ("#", -1)):
        return True
    if t[0] == "INT_ADD" and ("#", -1) in t[1:] and any(isinstance(x, tuple) and x and boolish(x) for x in t[1:]
                                                        if x != ("#", -1)):
        return True
    return any(select(x) for x in t[1:])


SEVERITY = ["field", "constant", "callee", "access-size", "operand", "missing", "extra", "expression", "dataflow",
            "control", "bool-return", "select"]
# compiler idioms: listed, but they leave a function "shape", not "different"
IDIOMS = {"bool-return", "select"}


def report_markdown(rep):
    c = rep["counts"]
    out = ["# Decompilation comparison", "",
           f"Replacement: `{rep['replacement']}`. Functions: {len(rep['functions'])}. " +
           ", ".join(f"{k}: {v}" for k, v in sorted(c.items())), "",
           "A hint, not a proof: the decompiler's own errors give false alarms and misses.", "",
           "| Function | Coverage | Status | Differences |", "|---|---|---|---|"]
    for r in rep["functions"]:
        d = ", ".join(f"{k} {v}" for k, v in sorted(r.get("counts", {}).items(), key=lambda kv: SEVERITY.index(kv[0])))
        if r.get("shape"):
            d += f"{'; ' if d else ''}{r['shape']} line(s) of shape"
        out.append(f"| {r['addr']} {r.get('name') or ''} | {r.get('coverage') or ''} | {r['status']} | "
                   f"{d or r.get('error', '')} |")
    for r in rep["functions"]:
        hs = [h for h in r.get("facts", []) if not h.get("explained")]
        if not hs:
            continue
        out += ["", f"## {r['addr']} {r.get('name') or ''}", "", "```"]
        for h in hs:
            out.append(f"[{', '.join(h['kinds'])}]")
            if h["orig"] is not None:
                out.append("- " + h["orig"])
            if h["repl"] is not None:
                out.append("+ " + h["repl"])
        out.append("```")
    return "\n".join(out) + "\n"


def rank(r):
    ks = r.get("counts", {})
    return (r["status"] != "different", min((SEVERITY.index(k) for k in ks), default=99), r["addr"])


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("addresses", nargs="*")
    ap.add_argument("-p", "--project")
    ap.add_argument("--exe", required=True, help="the built exe (original sections + the replacements' sections)")
    ap.add_argument("--partial", action="store_true", help="latest partial equivalences in project/match")
    ap.add_argument("--targets", help="hex address first on each line (# comments); a K/M column keeps K<M only")
    ap.add_argument("--out", required=True, help="JSON report; an adjacent .md too")
    ap.add_argument("--work", help="folder for the Ghidra job and its raw output (default: next to --out)")
    ap.add_argument("--reuse", action="store_true", help="compare the raw output of an earlier run in --work")
    a = ap.parse_args()
    import rt
    cfg = rt.load_project(rt.default_project(a.project))
    entries = {int(x, 16) for x in a.addresses}
    coverage = {}
    if a.partial:
        import rt_vs
        coverage = rt_vs.partial_equivalences(rt.project_dir(cfg["name"]) / "match")
        entries.update(coverage)
    if a.targets:
        for ln in Path(a.targets).read_text(encoding="utf-8-sig").splitlines():
            s = ln.split("#")[0].strip()
            if not s:
                continue
            parts = s.split("\t") if "\t" in s else s.split()
            km = next((p for p in parts[1:] if "/" in p and p.replace("/", "").isdigit()), None)
            if km:
                k, m = map(int, km.split("/"))
                if k >= m:
                    continue
                coverage[int(parts[0], 16)] = km
            entries.add(int(parts[0], 16))
    if not entries:
        raise DiffError("select addresses, --targets or --partial")
    out = Path(a.out)
    work = Path(a.work) if a.work else out.with_suffix(".work")
    t0 = time.time()
    res, ctx = decompile(cfg, a.exe, entries, work, a.reuse)
    data, secs, blocks = new_blocks(a.exe, cfg["binary"])
    if hashlib.sha256(data).hexdigest() != ctx["replacement_sha256"]:
        raise DiffError(f"{a.exe} changed during the run")
    lit = literal_reader(pe_sections(cfg["binary"]), data, secs, blocks)
    ctx_o = Context(literal=lit, callees=res.get("callees"))
    ctx_r = Context(res.get("adapters"), res.get("own"), lit, res.get("callees"), res.get("impls"))
    rows = [compare_pair(p, ctx_o, ctx_r) for p in res["pairs"]]
    for e in res["errors"]:
        rows.append({"addr": f"0x{int(e['orig'], 16):08x}", "status": "error", "error": e["error"]})
    for r in rows:
        r["coverage"] = coverage.get(int(r["addr"], 16))
    rows.sort(key=rank)
    counts = {}
    for r in rows:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    # the hashes are those of the inputs the raw output was made from (checked above, also on --reuse)
    rep = {"schema": 2, "tool_sha256": ctx["decomp_diff_sha256"],
           "replacement": str(Path(a.exe).resolve()), "replacement_sha256": ctx["replacement_sha256"],
           "original_sha256": ctx["original_sha256"], "db_stamp": ctx["db_stamp"],
           "rtdecompare_sha256": ctx["rtdecompare_sha256"], "reused": ctx["reused"],
           "limits": ["A hint, never acceptance: decompiler errors give false alarms and misses.",
                      "Both sides decompile in one read-only copy of the database; the new sections are read-only "
                      "there, so a mutable static of the replacement reads as its initial value."],
           "counts": counts, "seconds": round(time.time() - t0, 1),
           "names": {f"0x{int(a):08x}": c["name"] for a, c in sorted((res.get("callees") or {}).items())},
           "functions": rows}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rep, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    out.with_suffix(".md").write_text(report_markdown(rep), encoding="utf-8")
    print(json.dumps(counts))
    return 2 if counts.get("error") and len(counts) == 1 else 1 if counts.get("different") or counts.get("error") else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (DiffError, OSError, ValueError) as e:
        print(f"decomp_diff: {e}")
        raise SystemExit(2)
