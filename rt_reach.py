r"""rt reach SOLUTION: which of the original's code can still run in a solution of rt vsproj, and why - how far the
rewrite is: the functions replaced, those the program still runs, and those nothing reaches any more (dead with
the replacements: no need to rewrite them).

    rt -p <project> reach <solution> [--config Release|Unproven] [-o reach.tsv] [--why ADDR ...]

A recursive-descent walk over the original's code (capstone on the binary's bytes) from the roots:
  - the program's entry point and its exports;
  - every address the solution's C++ objects refer to (an undefined symbol named <name>_<address>, bound to the
    export's label as the build driver binds it): a function of the original the C++ calls, a global or table it
    reads or stores;
  - with --root ADDR, more (a callback the program gets from outside, an address only a debugger knows).
From live code the walk follows direct calls and jumps, and every absolute reference the MASM export (gen/asm) knows
in an instruction: into code - a function pointer taken; into data - the data object there is live (from its label to
the next), and the references inside it are followed in turn (vtables, switch tables, callback tables, exception
tables). A replaced entry stops the walk: its code is C++ (and the tables only its code referred to die with it).

reach.tsv: per function of gen/functions.tsv its status - replaced, live (with how it is reached first: entry, an
export, a C++ symbol, a call or jump from, a data object at), dead (nothing live reaches it). --why ADDR prints the
chain from a root to the address. What it cannot see: a code address computed at run time, a function found by
name (GetProcAddress of the program's own export), code reached only through a pointer the database has no
reference for - those count as dead here; add them with --root.
Needs capstone (the checkers' .venv)."""
import bisect
import collections
import json
import re
import sys
from pathlib import Path

from retools.formats import pe

LABEL = re.compile(r"^L([0-9a-f]{8}) LABEL BYTE")
COMMENT_ADDR = re.compile(r";\s*([0-9a-f]{8})\s")
EXEC = 0x20000000


class ReachError(Exception):
    pass


def parse_export(asm_dir, base):
    """(labels: set, refs: {site: target} - the absolute references of the export, code_items: set of the addresses
    of the decoded instructions) of gen/asm, the original's alternative of every guarded block taken"""
    labels, refs, insns = set(), {}, set()
    parts = sorted(Path(asm_dir).glob("part_*.inc"))
    if not parts:
        raise ReachError(f"no {asm_dir}\\part_*.inc: not a solution of rt vsproj (gen/asm)")
    for part in parts:
        addr, skip, depth = None, False, 0
        for line in part.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if not s:
                continue
            if skip:  # inside the replaced alternative of a guard: its ELSE holds the original's bytes
                if s.startswith(("IFDEF", "IFNDEF", "IF ")):
                    depth += 1
                elif s == "ENDIF":
                    depth -= 1
                    skip = depth > 0
                elif s == "ELSE" and depth == 1:
                    skip = False
                continue
            if s.startswith(("IFDEF", "IFNDEF")):
                skip, depth = True, 1
                continue
            if s in ("ELSE", "ENDIF") or s.startswith((".ERR", "INCLUDE", "ALIGN", "ASSUME")):
                continue
            if " SEGMENT " in s or s.endswith(" ENDS"):
                addr = None
                continue
            m = LABEL.match(s)
            if m:
                addr = int(m.group(1), 16)
                labels.add(addr)
                continue
            body, _, comment = s.partition(";")
            kind, _, items = body.strip().partition(" ")
            if kind not in ("db", "dw", "dd"):
                continue
            c = COMMENT_ADDR.match(";" + comment) if comment else None
            if c:  # "; <address> <instruction>" or "; <address> ds/db/... <data>": the line's address
                addr = int(c.group(1), 16)
                what = comment.strip()[9:].lstrip()
                if not what.startswith(("ds ", "db ", "dd ", "dw ", "dq ", "ibo", "float", "double")):
                    insns.add(addr)
            if addr is None:
                continue
            items = items.strip()
            width = {"db": 1, "dw": 2, "dd": 4}[kind]
            m = re.fullmatch(r"(\d+|[0-9A-Fa-f]+h) dup \([^()]*\)", items)  # (?) uninitialised, (0CCh) a fill
            if m:
                n = m.group(1)
                addr += width * (int(n[:-1], 16) if n.endswith("h") else int(n))
                continue
            if "L" in items or "___ImageBase" in items:
                t = None
                m = re.fullmatch(r"L([0-9a-f]{8})(?:\s*([+-])\s*(\d+|[0-9A-Fa-f]+h))?", items)
                if m:  # an absolute reference: dd L, dd L+N
                    t = int(m.group(1), 16)
                    if m.group(2):
                        n = m.group(3)
                        n = int(n[:-1], 16) if n.endswith("h") else int(n)
                        t = t + n if m.group(2) == "+" else t - n
                m = m or re.fullmatch(r"imagerel L([0-9a-f]{8})", items)
                if m and t is None:
                    t = int(m.group(1), 16)
                m2 = re.fullmatch(r"___ImageBase(?:\+(\d+|[0-9A-Fa-f]+h))?", items)
                if m2:
                    n = m2.group(1) or "0"
                    t = base + (int(n[:-1], 16) if n.endswith("h") else int(n))
                if t is not None and kind == "dd":
                    refs[addr] = t
                addr += width  # a reference field: one item (a rel8/rel32 one is the instruction's own)
                continue
            addr += width * len([x for x in items.split(",") if x.strip()])
    return labels, refs, insns


class Program:
    def __init__(self, binary, sol, config="Release", roots=()):
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from retools.build import driver
        self.sol = Path(sol)
        driver.use_naming(self.sol)
        data = Path(binary).read_bytes()
        lay = pe.parse(data)
        if not lay.is_pe32:
            raise ReachError(f"{binary}: not a PE32 image")
        self.base, self.data, self.lay = lay.image_base, data, lay
        self.text = [(self.base + s.rva, self.base + s.rva + s.vsize, s.loaded(data)) for s in lay.sections
                     if s.chars & EXEC]  # the code sections as loaded, read once
        self.datasecs = [(self.base + s.rva, self.base + s.rva + max(s.vsize, s.raw_size))
                         for s in lay.sections if not s.chars & EXEC]
        iat = lay.directory(12)
        self.iat = (self.base + iat[0], self.base + iat[0] + iat[1]) if iat[0] else (0, 0)
        self.entry = self.base + lay.entry_rva
        self.exports = {self.base + rva: (n or f"#{o}") for o, n, rva, fwd in pe.exports(lay, data) if rva}
        self.labels, self.refs, self.decoded = parse_export(self.sol / "gen" / "asm", self.base)
        self.replaced = set(driver.replacements(self.sol, config))
        self.functions = driver.functions(self.sol)  # {entry: (name, patch bytes, why not replaceable)}
        self.starts = sorted(self.functions)
        targets = {t for site, t in self.refs.items() if self.indata(site) and self.indata(t)}
        self.bounds = sorted(self.labels | targets)
        self.cpp = self.cpp_roots(driver, config)
        self.extra = list(roots)
        try:
            from capstone import CS_ARCH_X86, CS_MODE_32, Cs
        except ImportError as e:
            raise ReachError("rt reach needs capstone in .venv") from e
        self.md = Cs(CS_ARCH_X86, CS_MODE_32)
        self.md.detail = True

    def intext(self, a):
        return any(lo <= a < hi for lo, hi, _ in self.text)

    def indata(self, a):
        return any(lo <= a < hi for lo, hi in self.datasecs) and not self.iat[0] <= a < self.iat[1]

    def code_bytes(self, a, n=16):
        for lo, hi, body in self.text:
            if lo <= a < hi:
                return body[a - lo:a - lo + n]
        return b""

    def ins(self, a):
        return next(self.md.disasm(self.code_bytes(a), a), None)

    def cpp_roots(self, driver, config):
        """[(address, symbol, object)] of the address-named symbols the C++ objects of the configuration leave
        undefined, bound to a label of the export (as driver.aliases binds them)"""
        objdir = self.sol / "build" / config / "obj"
        lists = sorted(objdir.glob("*cpp_objs.txt"))
        if lists:
            objs = list(dict.fromkeys(Path(x.strip()) for f in lists
                                      for x in f.read_text(encoding="utf-8").splitlines() if x.strip()))
        else:
            objs = [p for p in sorted(objdir.glob("*.obj")) if p.stem.lower() != "program"]
        if not objs:
            raise ReachError(f"no C++ objects in {objdir}: build the solution's {config} first")
        defined, undefined = set(), {}
        for p in objs:
            if not p.exists():
                continue
            for name, sec, storage in driver.symbols(p):
                if storage != 2:
                    continue
                if sec > 0:
                    defined.add(name)
                elif sec == 0:
                    undefined.setdefault(name, p.name)
        out = []
        for name, obj in sorted(undefined.items()):
            tags = driver.ADDR.findall(name)
            if name in defined or not tags or name.startswith("_rt_"):
                continue
            ea = int(tags[-1], 16)
            if ea in self.labels and not self.iat[0] <= ea < self.iat[1]:
                out.append((ea, name, obj))
        return out

    def function_of(self, a):
        k = bisect.bisect_right(self.starts, a) - 1
        return self.starts[k] if k >= 0 else None

    def data_object(self, v):
        k = bisect.bisect_right(self.bounds, v) - 1
        start = self.bounds[k] if k >= 0 else v
        end = self.bounds[k + 1] if k + 1 < len(self.bounds) else v + 4
        return start, end


class Walk:
    def __init__(self, prog):
        self.p = prog
        self.visited = {}  # instruction address -> size
        self.why = {}  # code target or data object -> the first reason it became live
        self.data_live = {}
        self.into_cpp = collections.Counter()
        self.work = []

    def code(self, t, why):
        self.why.setdefault(t, why)
        self.work.append(t)

    def mark_data(self, v, why):
        p = self.p
        if not p.indata(v):
            return
        start, end = p.data_object(v)
        if start in self.data_live:
            return
        self.data_live[start] = end
        self.why.setdefault(start, why)
        for site in range(start, end):
            t = p.refs.get(site)
            if t is None:
                continue
            if p.intext(t):
                self.code(t, ("data", start))
            elif p.indata(t):
                self.mark_data(t, ("data", start))

    def run(self):
        p = self.p
        while self.work:
            a = self.work.pop()
            while True:
                if a in self.visited or not p.intext(a):
                    break
                if a in p.replaced:
                    self.into_cpp[a] += 1
                    break
                ins = p.ins(a)
                if ins is None:
                    break
                self.visited[a] = ins.size
                m = ins.mnemonic
                for site in range(a, a + ins.size):  # the absolute references of the instruction
                    t = p.refs.get(site)
                    if t is None:
                        continue
                    if p.intext(t):
                        self.code(t, ("ptr", a))  # a code address taken (push offset f), or a table in the code
                        self.mark_text_table(t, a)
                    elif p.indata(t):
                        self.mark_data(t, ("code", a))
                if m in ("ret", "retf", "int3", "hlt", "ud2"):
                    break
                if m.startswith("j") or m in ("call", "loop", "loope", "loopne", "jecxz"):
                    op = ins.operands[0] if ins.operands else None
                    if op is not None and op.type == 2:  # X86_OP_IMM
                        self.code(op.imm & 0xFFFFFFFF, ("call" if m == "call" else "jump", a))
                    if m == "jmp":
                        break
                a += ins.size

    def mark_text_table(self, t, a):
        """a table the code keeps in the code section (a switch's): its words the export knows as references"""
        if t in self.p.decoded:
            return
        k, n = t, 0
        while k in self.p.refs and n < 4096:
            v = self.p.refs[k]
            if self.p.intext(v):
                self.code(v, ("case", a))
            k += 4
            n += 1

    def chain(self, a):
        """[reason, ...] from a root to a, through the first reasons"""
        out, seen = [], set()
        cur = a
        while cur is not None and cur not in seen:
            seen.add(cur)
            r = self.why.get(cur)
            if r is None:
                f = self.p.function_of(cur)
                r = self.why.get(f) if f is not None else None
                if r is None:
                    break
                cur = f
            out.append((cur, r))
            if r[0] in ("call", "jump", "ptr", "case", "code"):
                cur = self.p.function_of(r[1])
                if cur in seen:
                    break
            elif r[0] == "data":
                cur = r[1]
            else:
                break
        return out


def describe(p, r):
    kind = r[0]
    if kind == "entry":
        return "the entry point"
    if kind == "export":
        return f"export {r[1]}"
    if kind == "cpp":
        return f"C++ {r[1]} ({r[2]})"
    if kind == "root":
        return "--root"
    if kind == "data":
        return f"data object 0x{r[1]:08x}"
    f = p.function_of(r[1])
    name = p.functions.get(f, ("?",))[0] if f is not None else "?"
    return f"{kind} at 0x{r[1]:08x} ({name})"


def walk(p):
    w = Walk(p)
    w.code(p.entry, ("entry",))
    for ea, name in p.exports.items():
        w.code(ea, ("export", name))
    for ea, name, obj in p.cpp:
        if p.intext(ea):
            w.code(ea, ("cpp", name, obj))
        else:
            w.mark_data(ea, ("cpp", name, obj))
    for ea in p.extra:
        w.code(ea, ("root",)) if p.intext(ea) else w.mark_data(ea, ("root",))
    w.run()
    return w


def report(p, w):
    """{entry: (status, reason)} of every function of gen/functions.tsv; status replaced / live / dead"""
    live_fn = collections.defaultdict(int)
    for a, size in w.visited.items():
        f = p.function_of(a)
        if f is not None:
            live_fn[f] += size
    out = {}
    for ea in p.starts:
        if ea in p.replaced:
            out[ea] = ("replaced", "")
        elif live_fn.get(ea):
            r = w.why.get(ea)
            out[ea] = ("live", describe(p, r) if r else "inside a live function's flow")
        else:
            out[ea] = ("dead", "")
    return out, live_fn


def reach_cli(cfg, a, rt):
    try:
        p = Program(a.binary or cfg["binary"], a.solution, a.config, [int(x, 16) for x in a.root or []])
        w = walk(p)
        rows, live_fn = report(p, w)
    except (ReachError, OSError, ValueError) as e:
        raise rt.RtError(f"reach: {e}") from e
    counts = collections.Counter(s for s, _ in rows.values())
    total = len(rows)
    live_bytes = sum(live_fn.values())
    dead_bytes = sum(min(p.starts[i + 1] if i + 1 < len(p.starts) else ea, ea + 0x10000) - ea
                     for i, ea in enumerate(p.starts) if rows[ea][0] == "dead")
    if a.out:
        with open(a.out, "w", encoding="utf-8", newline="\n") as f:
            f.write("entry\tname\tstatus\tlive_bytes\treached_by\n")
            for ea in p.starts:
                s, why = rows[ea]
                f.write(f"0x{ea:08x}\t{p.functions[ea][0]}\t{s}\t{live_fn.get(ea, 0)}\t{why}\n")
    print(f"{total} functions: replaced {counts['replaced']}, live {counts['live']}, dead {counts['dead']} "
          f"(nothing live reaches them: no need to rewrite); {live_bytes} bytes of the original's code live, "
          f"~{dead_bytes} in dead functions")
    print(f"roots: the entry, {len(p.exports)} exports, {len(p.cpp)} C++ references, {len(p.extra)} --root; "
          f"{len(w.data_live)} data objects live; replaced entries reached from live code: {len(w.into_cpp)}")
    for x in a.why or []:
        ea = int(x, 16)
        f = p.function_of(ea)
        print(f"why 0x{ea:08x} ({p.functions.get(f, ('?',))[0] if f is not None else '?'}):")
        if ea in p.replaced:
            print("  replaced by C++ - live code still calls the entry (the call goes to the C++):")
        ch = w.chain(ea)
        if not ch:
            print("  not live")
        for at, r in ch:
            print(f"  0x{at:08x} <- {describe(p, r)}")
    if a.out:
        print(a.out)
    return 0
