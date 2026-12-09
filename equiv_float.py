"""equiv_float.py: where a floating point value whose rounding may differ between the original and its replacement
(x87's 80 bits against SSE's 32, double rounding, the order of a sum) goes in the original's code. equiv_static's
"proven-float" accepts such rounding; the rule is that it must not change a decision or crash. This module decides
nothing and changes no verdict: it lists the sinks.

sinks(prog, addr) -> {"addr", "sinks": [{"kind", "at", "insn", ["via"]}], "note"?} - forward taint over the p-code of the
function's instruction graph (equiv_static's lifting, one semantics for every instruction):
- sources: the result of FLOAT_ADD/SUB/MUL/DIV/SQRT, FLOAT2FLOAT, INT2FLOAT and ROUND/CEIL/FLOOR; what a callee returns
  in ST0. A value only loaded, moved, negated or made absolute is exact and not one;
- taint follows every other op, registers and temporaries by the byte, the frame's slots by the byte (ESP and EBP
  followed as offsets from the entry). Memory outside the frame is not followed: a tainted store is its own sink;
- kinds: "compare" a FLOAT_LESS/EQUAL/... on a tainted value; "branch" a conditional jump on a tainted condition;
  "switch" a computed jump on one; "index" a tainted address of a load or store; "idiv" a tainted divisor; "ftol" a
  tainted float made an integer (TRUNC, _ftol*); "arg" a tainted argument of a call its callee is not known to use
  harmlessly: through a pointer, an import, too deep - a direct callee is followed with the argument tainted and its own
  sinks are given with "via"; "store" a tainted store outside the frame.

Limits, stated: a value stored to a field and read back elsewhere is the "store" here and nothing further; a callee's
own arithmetic returned in EAX is not a source for its caller (it is on the callee's own list). The original's code is
read: "proven-float" says the replacement computes the same formula, so its sinks are the same ones."""
import equiv_static as es

SOURCES = {"FLOAT_ADD", "FLOAT_SUB", "FLOAT_MULT", "FLOAT_MUL", "FLOAT_DIV", "FLOAT_SQRT", "FLOAT_FLOAT2FLOAT",
           "FLOAT_INT2FLOAT", "FLOAT_ROUND", "FLOAT_CEIL", "FLOAT_FLOOR"}
COMPARES = {"FLOAT_LESS", "FLOAT_LESSEQUAL", "FLOAT_EQUAL", "FLOAT_NOTEQUAL", "FLOAT_NAN"}
DIVS = {"INT_DIV", "INT_SDIV", "INT_REM", "INT_SREM"}
DEPTH = 5


class State:
    """t: tainted bytes of registers and temporaries {(space, offset)}; s: tainted bytes of the frame {offset from the
    entry ESP}; v: values known as an offset from the entry ESP {(space, offset, size): delta}"""
    __slots__ = ("t", "s", "v")

    def __init__(self, t=(), s=(), v=None):
        self.t, self.s, self.v = set(t), set(s), dict(v or {})

    def copy(self):
        return State(self.t, self.s, self.v)

    def join(self, o):
        changed = not (o.t <= self.t and o.s <= self.s)
        self.t |= o.t
        self.s |= o.s
        keep = {k: x for k, x in self.v.items() if o.v.get(k) == x}
        changed = changed or len(keep) != len(self.v)
        self.v = keep
        return changed


def bytes_of(v):
    return [(v[0], v[1] + i) for i in range(v[2])] if v[0] in ("register", "unique") else []


def tainted(st, v):
    return any(b in st.t for b in bytes_of(v))


def put(st, v, on):
    for b in bytes_of(v):
        (st.t.add if on else st.t.discard)(b)


def value(st, v):
    if v[0] == "const":
        return None
    return st.v.get(v)


class Walk:
    def __init__(self, prog):
        self.prog, self.memo = prog, {}
        r = es.regs()
        self.esp = ("register", r["ESP"][0], 4)
        self.st = [("register", r[f"ST{i}"][0], r[f"ST{i}"][1]) for i in range(8)]
        self.ret = {n: ("register", r[n][0], 4) for n in ("EAX", "ECX", "EDX")}

    def side(self, addr):
        proto = self.prog.protos.get(addr)
        s = es.Side("A", self.prog.image, self.prog.protos, self.prog.entries, addr, es.Frame(4 + proto.stack_bytes))
        s.ftol = self.prog.ftol
        s.imports = True
        return s, proto

    def analyse(self, addr, args=frozenset(), sources=True, depth=0):
        """(sinks {(kind, at, insn, via)}, returns tainted, note) of the function at addr; args: the indices of its
        parameters tainted on entry; sources: its own arithmetic counts (False: only what comes through args)"""
        key = (addr, args, sources)
        if key in self.memo:
            return self.memo[key]
        # recursion: the summary of a call still being worked out is not known, so it may reach anything; a result
        # made from it says so too, and no order of the functions makes it look clean
        self.memo[key] = ({("unknown", addr, "recursion", None)}, True, "recursion")
        try:
            res = self._analyse(addr, args, sources, depth)
        except es.OutOfScope as e:
            res = ({("unknown", addr, str(e)[:80], None)}, True, str(e)[:120])
        self.memo[key] = res
        return res

    def _analyse(self, addr, args, sources, depth):
        side, proto = self.side(addr)
        cfg = es.Cfg(side, ((), addr))
        start = State(v={self.esp: 0})
        for i in args:
            loc, size = proto.args[i]
            if isinstance(loc, tuple):
                start.s.update(loc[1] + k for k in range(size))
            else:
                o, n = es.regs()[loc]
                start.t.update(("register", o + k) for k in range(n))
        sinks, ret_taint, work = set(), False, [((), addr)]
        into = {((), addr): start}
        steps = 0
        while work:
            n = work.pop()
            st = into[n].copy()
            steps += 1
            if steps > 200000:
                raise es.OutOfScope("taint: too many steps")
            ins = side.lift(n[1])
            self.step(side, ins, st, sinks, sources, depth)
            if ins.ctl == "RETURN" or (ins.ctl == "BRANCHIND" and ins.mnem.startswith("RET")):
                if tainted(st, self.ret["EAX"]) or tainted(st, self.st[0]):
                    ret_taint = True
            for s in cfg.succ[n]:
                if isinstance(s, str):
                    if s == "EXIT" and (tainted(st, self.ret["EAX"]) or tainted(st, self.st[0])):
                        ret_taint = True
                    continue
                cur = into.get(s)
                if cur is None:
                    into[s] = st.copy()
                    work.append(s)
                elif cur.join(st):
                    work.append(s)
        return sinks, ret_taint, None

    def step(self, side, ins, st, sinks, sources, depth):
        at = ins.addr

        def sink(kind, via=None):
            sinks.add((kind, at, ins.mnem, via))
        for k, (name, out, inp) in enumerate(ins.ops):
            if name in ("CALL", "CALLIND"):
                self.call(ins, name, inp, st, sinks, sources, depth)
                continue
            if name == "CBRANCH":
                if tainted(st, inp[1]):
                    sink("branch")
                continue
            if name == "BRANCHIND":
                if not ins.mnem.startswith("RET") and tainted(st, inp[0]):
                    sink("switch")
                continue
            if name == "BRANCH" and ins.target is not None and side.is_tail(ins.target):
                self.call(ins, "CALL", inp, st, sinks, sources, depth)  # (the return address already there)
                continue
            if name in ("BRANCH", "RETURN", "IMARK"):
                continue
            if name == "LOAD":
                a = inp[1]
                if tainted(st, a):
                    sink("index")
                d = value(st, a)
                if d is not None:  # a slot of the frame
                    bits = [(d + i) in st.s for i in range(out[2])]
                    for i, b in enumerate(bytes_of(out)):
                        (st.t.add if bits[i] else st.t.discard)(b)
                else:
                    put(st, out, tainted(st, a))
                st.v.pop(out, None)
                continue
            if name == "STORE":
                a, x = inp[1], inp[2]
                if tainted(st, a):
                    sink("index")
                d = value(st, a)
                if d is not None:
                    bs = bytes_of(x)
                    for i in range(x[2]):
                        on = bool(bs) and bs[i] in st.t
                        (st.s.add if on else st.s.discard)(d + i)
                elif tainted(st, x):
                    sink("store")
                continue
            if out is None:
                continue
            on = any(tainted(st, v) for v in inp)
            if name in COMPARES and on:
                sink("compare")
            if name in DIVS and tainted(st, inp[1]):
                sink("idiv")
            if name == "FLOAT_TRUNC" and on:
                sink("ftol")
            if name in SOURCES and sources:
                on = True
            if name in ("INT_XOR", "BOOL_XOR", "INT_SUB") and len(inp) == 2 and inp[0] == inp[1]:
                on = False  # XOR r,r
            if name == "INT_AND" and any(v[0] == "const" and v[1] == 0 for v in inp):
                on = False
            # the frame's offsets
            d = None
            if name == "COPY":
                d = value(st, inp[0])
            elif name in ("INT_ADD", "INT_SUB") and len(inp) == 2 and inp[1][0] == "const":
                x = value(st, inp[0])
                if x is not None:
                    c = inp[1][1] if inp[1][2] == 4 else None
                    if c is not None:
                        c = c - (1 << 32) if c >= 1 << 31 else c
                        d = x + c if name == "INT_ADD" else x - c
            elif name == "INT_ADD" and len(inp) == 2 and inp[0][0] == "const":
                x = value(st, inp[1])
                if x is not None:
                    c = inp[0][1] - (1 << 32) if inp[0][1] >= 1 << 31 else inp[0][1]
                    d = x + c
            for key in [v for v in st.v if v[0] == out[0] and v[1] < out[1] + out[2] and out[1] < v[1] + v[2]]:
                del st.v[key]
            if d is not None and out[2] == 4:
                st.v[out] = d
            put(st, out, on)

    def call(self, ins, name, inp, st, sinks, sources, depth):
        at = ins.addr
        t = ins.target if name == "CALL" else ins.static
        side_protos = self.prog.protos
        esp = st.v.get(self.esp)
        p = None
        try:
            if t is not None:
                p = side_protos.get(t)
            else:
                p = side_protos.at_callsite(at)
        except Exception:
            p = None
        if t in self.prog.ftol:  # float to integer: ST0 taken and popped, EDX:EAX the result
            on = tainted(st, self.st[0])
            if on:
                sinks.add(("ftol", at, ins.mnem, None))
            for i in range(7):
                put(st, self.st[i], tainted(st, self.st[i + 1]))
            put(st, self.st[7], False)
            put(st, self.ret["EAX"], on)
            put(st, self.ret["EDX"], on)
            put(st, self.ret["ECX"], False)
            if esp is not None:
                st.v[self.esp] = esp + 4
            return
        if t is None and name == "CALL":
            return
        ret_on = False
        given = []
        if p is not None:
            for i, (loc, size) in enumerate(p.args):
                if isinstance(loc, tuple):
                    on = esp is not None and any(esp + loc[1] + k in st.s for k in range(size))
                else:
                    o, n = es.regs()[loc]
                    on = any(("register", o + k) in st.t for k in range(n))
                if on:
                    given.append(i)
        elif esp is not None and any(esp + 4 + k in st.s for k in range(64)):
            sinks.add(("arg", at, ins.mnem, "not known: no prototype"))
            ret_on = True
        if given:
            if t is None or t not in self.prog.entries or depth >= DEPTH:
                sinks.add(("arg", at, ins.mnem, "through a pointer" if t is None else
                           "an import" if t not in self.prog.entries else "too deep"))
                ret_on = True
            else:
                sub, r, note = self.analyse(t, frozenset(given), False, depth + 1)
                ret_on = r
                name_ = self.name(t)
                for kind, a2, i2, via in sub:
                    sinks.add((kind, at, ins.mnem, f"{name_} 0x{a2:08x}" + (f" < {via}" if via else "")))
        # what the call leaves: EAX ECX EDX, an ST0 it returns
        returns_st = p is not None and any(r == "ST0" for r, _ in p.ret)
        for r in ("ECX", "EDX"):
            put(st, self.ret[r], False)
        put(st, self.ret["EAX"], ret_on)
        if returns_st:
            for i in range(7, 0, -1):
                put(st, self.st[i], tainted(st, self.st[i - 1]))
            put(st, self.st[0], True)
        if esp is not None:
            st.v[self.esp] = esp + 4 + (p.purge if p is not None and isinstance(p.purge, int) else 0)
        else:
            st.v.pop(self.esp, None)

    def name(self, t):
        b = self.prog.bridge
        if b is None:
            return f"0x{t:08x}"
        return (b.call("resolve", at=hex(t)).get("function") or {}).get("name") or f"0x{t:08x}"


def main():
    """equiv_float.py <project> <addr...> [--json]"""
    import json
    import sys
    import rt
    a = [x for x in sys.argv[1:] if x != "--json"]
    cfg = rt.load_project(a[0])
    b = rt.start_bridge(cfg, quiet=True)
    prog = es.Program(cfg["binary"], rt.project_dir(a[0]), b)
    w = Walk(prog)
    for x in a[1:]:
        r = sinks(prog, int(x, 16), w)
        if len(a) != len(sys.argv) - 1:
            print(json.dumps(r))
            continue
        print(r["addr"], (b.call("resolve", at=r["addr"]).get("function") or {}).get("name"), "none" if not r["sinks"] else "")
        for s in r["sinks"]:
            print(f"  {s['kind']:8} {s['at']} {s['insn']}" + (f"  via {s['via']}" if s.get("via") else ""))


def sinks(prog, addr, walk=None):
    """{"addr", "sinks": [...], "note"?} of the function at addr, its own arithmetic the source"""
    w = walk or Walk(prog)
    es.reset()
    found, _, note = w.analyse(addr)
    out = {"addr": f"0x{addr:08x}",
           "sinks": [{"kind": k, "at": f"0x{a:08x}", "insn": i, **({"via": v} if v else {})}
                     for k, a, i, v in sorted(found, key=lambda x: (x[1], x[0], str(x[3])))]}
    if note:
        out["note"] = note
    return out


if __name__ == "__main__":
    main()
