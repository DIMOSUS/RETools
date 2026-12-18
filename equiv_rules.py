"""equiv_rules.py: the proof rules that only add - narrow knowledge equiv_static and equiv_contract take at a pattern
they recognise, each with its name and version.

A rule is a function here, called at one place of the core: `if equiv_rules.on(name): d = <rule>(...)`. When it
gives None the core goes on bit for bit as without it; when it gives a decision, `used(log, name)` notes the fact
("rule", name, version) in the check's FactLog. So a verdict with no such fact was made by a run in which the rule
changed nothing - it does not rest on it; one with it is revoked by naming (name, version) in UNSOUND, and only it:
equiv_static.unsound refuses it, and the fact's value ("revoked", fact_value) moves its facts_sha256 for every
reader of facts. RULES (the core's version) is not raised for a rule; a tightening of the core still is.

A record not proven names the rules enabled when it was made (check_linked: "rules", {name: version}): one enabled
since that selects it (Rule.selects(record)) checks it again (rt_proven.keep_reason) - a selector that misses one
loses a proof, never makes one. A memo that keeps an answer a rule changed keeps the rule's fact with it
(equiv_contract: readers' facts, pointer_reads' and reads_at_entry's rules).

tests/rules_test.py pins each rule's version to its source: an edit of a rule is a new version (its meaning changed)
or a new pin (it did not), decided in the commit that makes it."""
import contextlib
import re
from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class Rule:
    name: str
    version: int  # raised at any change of what it decides
    doc: str  # one line: what it adds and what it rests on
    selects: Callable  # record -> bool: a record not proven that it may prove (the keep policy's)
    fn: Callable  # its body, the function the core calls
    parts: tuple = ()  # the other functions of this module its meaning rests on: pinned with its body
    data: tuple = ()  # the names of this module's constants its meaning rests on: pinned with it too


RULESET = {}  # name -> Rule
# (name, version) of rules found unsound: the proofs that used them are revoked
UNSOUND = frozenset({
    ("va_format_size", 1),  # %I64p / %llp as 4 bytes (the CRT reads 8), a _l reader's locale as its format
    ("noreturn_readers", 1),  # the database's noreturn alone: a function with a reachable RET read as one that
                              # leaves nothing - its own contract empty, its outputs compared with none
    ("icall_extents", 1),  # the next touched byte of the frame taken for an object's end: a field of the structure a
                           # method fills, set before the call and read after it, kept its stored value
    ("variadic_late_add", 1),  # the first ADD ESP,N after a variadic call taken as all its arguments: a caller that
                               # removes them in parts (ADD ESP,4; ADD ESP,8) proved with two read words unkeyed
    ("contract_field", 1),  # a table's field at displacement 0 searched for as "+ 0x0]", which Ghidra never prints: the
})                          # slot of 9 native dispatchers closed with no call, the EAX an interpreter reads hidden
_disabled = set()


def rule(name, version, doc, selects, parts=(), data=()):
    """the decorator of a rule's body: it joins RULESET"""
    def add(fn):
        RULESET[name] = Rule(name, version, doc, selects, fn, tuple(parts), tuple(data))
        return fn
    return add


def pinned(r):
    """what a rule's pin is made of (tests/rules_test.py): its body's and parts' source, its constants' values (sets
    and dicts in order)"""
    import inspect
    import json

    def canonical(x):
        if isinstance(x, (set, frozenset)):
            return sorted(canonical(v) for v in x)
        if isinstance(x, dict):
            return sorted([str(k), canonical(v)] for k, v in x.items())
        if isinstance(x, re.Pattern):  # a regular expression: its text
            return x.pattern.decode("latin-1") if isinstance(x.pattern, bytes) else x.pattern
        return x
    return "".join(inspect.getsource(f) for f in (r.fn,) + r.parts) + \
        json.dumps([[n, canonical(globals()[n])] for n in r.data], sort_keys=True)


def on(name):
    """the rule is enabled (the guard at its place in the core)"""
    return name in RULESET and name not in _disabled


def enabled():
    """{name: version} of the rules enabled now: what a record is made with (check_linked's "rules")"""
    return {n: r.version for n, r in sorted(RULESET.items()) if on(n)}


def used(log, name):
    """the rule changed the course of a check: its fact in log (None - no check's facts are kept)"""
    if log is not None:
        log.note("rule", name, RULESET[name].version)


def fact_value(name, version):
    """the value of the fact ("rule", name, version): its version, "revoked" when it is found unsound or the rule is
    gone from RULESET (removed: what it decided stands on nothing now)"""
    return "revoked" if (name, version) in UNSOUND or name not in RULESET else version


def revoked(facts):
    """why a record whose facts name a rule of UNSOUND, one no longer in RULESET, or a version of it above RULESET's (a
    development branch's: its numbers are not this checker's) is unsound, else None"""
    for k in facts or ():
        if len(k) == 3 and k[0] == "rule" and (k[1], k[2]) in UNSOUND:
            return f"the rule {k[1]}@{k[2]} found unsound"
        if len(k) == 3 and k[0] == "rule" and k[1] not in RULESET:
            return f"the rule {k[1]}@{k[2]} removed"
        if len(k) == 3 and k[0] == "rule" and isinstance(k[2], int) and k[2] > RULESET[k[1]].version:
            return f"the rule {k[1]}@{k[2]} is not this checker's (it knows @{RULESET[k[1]].version})"
    return None


@contextlib.contextmanager
def disabled(*names):
    """the rules off within (tests: the verdict without the rule)"""
    was = set(_disabled)
    _disabled.update(names)
    try:
        yield
    finally:
        _disabled.clear()
        _disabled.update(was)


def why_matches(pattern, *fields):
    """a selector: a record whose why (or another of fields) matches the regular expression"""
    import re
    rx = re.compile(pattern)
    return lambda r: any(rx.search(str(r.get(f) or "")) for f in (("why",) + fields))


# ---------------------------------------------------------------- the rules


@rule("linked_slot_ro", 1,
      "a word of the hand-linked code's own memory is read-only though its bytes occur in the original where the link "
      "wrote nothing: the original was built before the link and the place of the code is the tool's choice "
      "(the MEMBER thunk's rt_r_ pointer at 0xEE000000 - 00 00 00 ee four times in a program's own bytes)",
      why_matches(r"indirect jump at .* \(JMP dword ptr \[0xee"))
def linked_slot_ro(image, addr, va):
    """True: the occurrence at va of the bytes of addr refers to nothing - addr lies in the hand-linked code's own
    range (image.placed: with_code) and va in the original's bytes the link did not write (image.patched: the entry's
    jump). False everywhere else: the linked code's bytes, the entry's jump, an image with no linked code"""
    if image.placed is None or not image.placed[0] <= addr < image.placed[1]:
        return False
    if image.placed[0] <= va < image.placed[1]:
        return False
    return not any(lo < va + 4 and va < hi for lo, hi in image.patched)


@rule("own_range", 1,
      "--exe (a solution built from the original's export, the bench of rt vsproj): an address of the solution's own "
      "section whose bytes occur outside it, where the image holds the original's very bytes, is no reference to "
      "it - the original was built before the solution and cannot name its addresses (a JMP of the original whose "
      "displacement bytes equal the address of a switch table of the solution)",
      why_matches(r"a jump table not read|constant read"))
def own_range(image, addr, va):
    """True: va's 4 bytes outside the solution's section are the original's own (the same in image.orig) and addr
    lies in it. False everywhere else: no original known, an address outside it, an occurrence in it or where the
    build wrote (bytes that differ from the original's: an entry's jump)"""
    if image.orig is None:
        return False
    own = image.solution()
    if own is None or not own[1] <= addr < own[2] or own[1] <= va < own[2]:
        return False
    try:
        return image.orig.read(va, 4) == image.read(va, 4)
    except Exception:  # noqa: BLE001 - outside the original's image: not its bytes
        return False


# the p-code operations on which an address B took for the original's copy of its literal would act as an address:
# its identity (compares), its distance (subtraction, the flags of a compare) or its bits (masks) - out of scope
LITERAL_GUARDED = frozenset({"INT_EQUAL", "INT_NOTEQUAL", "INT_LESS", "INT_LESSEQUAL", "INT_SLESS", "INT_SLESSEQUAL",
                             "INT_SUB", "INT_CARRY", "INT_SCARRY", "INT_SBORROW", "INT_AND", "INT_OR", "INT_XOR"})


CONTENT_OPS = frozenset({"load", "callr", "mcall", "mstore", "msym"})  # terms whose value is not their arguments
LITERAL_SYM = "lit."  # B's literal as a base of its own: lit.<its address in B> (literal_pair)


def literal_sym(lo):
    """the name of B's literal at lo as a base: a term of it stays one through any sum (literal_base)"""
    return f"{LITERAL_SYM}{lo:08x}"


def literal_base(t, pairs):
    """(lo, hi, the original's copy, offset) when the term t is B's literal at lo plus a constant (its base symbol,
    literal_sym, with the coefficient 1 and no other), else None"""
    by = {literal_sym(lo): (lo, hi, a) for lo, hi, a in pairs}
    if t.op == "s" and t.val in by:
        return by[t.val] + (0,)
    if t.op == "add" and isinstance(t.val, tuple) and len(t.args) == 1 and t.args[0].op == "s" and \
            t.args[0].val in by and tuple(t.val[1]) == (1,):
        return by[t.args[0].val] + (t.val[0],)
    return None


def holds_literal(t, pairs, memo):
    """the term t holds the address of one of B's literals: its base symbol is in it - through any arithmetic (a
    constant offset folded in keeps it), not through what memory or a callee gives (CONTENT_OPS)"""
    names = {literal_sym(lo) for lo, _, _ in pairs}
    stack = [(t, False)]
    while stack:
        x, done = stack.pop()
        if x.id in memo:
            continue
        if done:
            memo[x.id] = any(memo[a.id] for a in x.args)
        elif x.op == "s" and x.val in names:
            memo[x.id] = True
        elif x.op in CONTENT_OPS:  # what memory or a callee gives: no address of a literal the core passes on (the
            memo[x.id] = False     # call that was given one judged by literal_escape, a store by its guard)
        else:
            stack.append((x, True))
            stack += [(a, False) for a in x.args if a.id not in memo]
    return memo[t.id]


READ_ONLY = 0x20 | 0x20000000 | 0x80000000  # code, execute, write: a section with none of them is read-only data


def literal_pairs(orig, literals, extent):
    """[(B's literal lo, hi, the original's address)] for B's string literals ({address: bytes}, link.Placed
    .literals): the places of the original's read-only data (no code, execute or write; not the import table) that
    hold the literal's bytes whole - the one whose address A's function (extent: (entry, size)) holds as a word, or
    the only one; none else"""
    import struct
    out = []
    fn = bytes(orig.img[extent[0] - orig.base:extent[0] - orig.base + extent[1]]) if extent and extent[1] else b""
    ro = [(lo, hi) for _, lo, hi, ch in orig.sections if not ch & READ_ONLY]
    iat = getattr(orig, "iat", (0, 0))
    for b_lo, data in sorted(literals.items()):
        data = bytes(data)
        if not data:
            continue
        places = []
        for lo, hi in ro:
            buf = bytes(orig.img[lo - orig.base:hi - orig.base])
            i = buf.find(data)
            while i >= 0 and len(places) <= 64:
                a = lo + i
                if not iat[0] <= a < iat[1] and a + len(data) <= hi:
                    places.append(a)
                i = buf.find(data, i + 1)
        if len(places) > 64:
            continue
        near = [a for a in places if struct.pack("<I", a) in fn]
        pick = near[0] if len(near) == 1 else places[0] if len(places) == 1 else None
        if pick is not None:
            out.append((b_lo, b_lo + len(data), pick))
    return out


# the CRT functions that read a C string through a parameter and do nothing else with its address - by the name the
# database gives the callee (its prototype, a fact read): {name without leading underscores: the parameters' indexes}.
# Not strstr, strchr, strtok, strtol (a pointer into the string comes back), not the printf family (%p), not mem*
# (a length past the literal)
C_STRING_READERS = {"strlen": {0}, "strcmp": {0, 1}, "stricmp": {0, 1}, "strcmpi": {0, 1}, "strncmp": {0, 1},
                    "strnicmp": {0, 1}, "strcpy": {1}, "strcat": {1}, "strncpy": {1}, "strncat": {1}, "atoi": {0},
                    "atol": {0}, "atof": {0}, "atoi64": {0}}


def literal_escape(where, held, callee=None, index=None, size=None, name=None, reads=None, named=None, pairs=()):
    """None when a term holding a literal's address (held) may go where it goes, else why not: where - "call" (an
    argument: callee the prototype's text, index the argument's, name its parameter's name; reads {parameter: the
    parameter giving how many bytes, None - up to its NUL} the project's equiv_cstr.csv says the callee only reads a
    string through, named the call's arguments by their names, pairs literal_pairs - held must be the literal's base
    plus an offset inside it, a byte count a constant within the literal from there), "store" (its value written),
    "return" (in what the caller sees). A read: literal_read"""
    if where == "call":
        import re
        m = re.search(r"([A-Za-z_][\w:]*)\s*\(", callee or "")
        crt = (m.group(1).split("::")[-1].lstrip("_").lower() if m else "")
        what = f"{m.group(1) if m else 'a callee'} (argument {index + 1}" + (f", {name}" if name else "") + ")"
        base = literal_base(held, pairs)
        if base is None or not 0 <= base[3] < base[1] - base[0]:
            return f"a string literal's address, or one past it, passed to {what} as another value"
        reads = reads or {}
        if index in C_STRING_READERS.get(crt, ()) or (callee and name and reads.get(name, 0) is None):
            return None
        if callee and name and name in reads:
            n = (named or {}).get(reads[name])
            if n is not None and n.op == "c" and n.val <= base[1] - base[0] - base[3]:
                return None
            return (f"a string literal's address passed to {what} with {reads[name]} not a constant within the "
                    f"literal (equiv_cstr.csv: that many bytes read)")
        return (f"a string literal's address passed to {what}: only a C-string reader of the CRT or one "
                "equiv_cstr.csv names is known not to use it as an address")
    return {"store": "a string literal's address stored to memory",
            "return": "a string literal's address returned to the caller"}.get(where, "a string literal's address")


def literal_read(addr, size, pairs):
    """(None, the original's address) when size bytes at addr (a term) lie inside one of B's literals - its base
    plus a constant offset, the bytes within it: the original's copy holds the same - else (why not, None). Past the
    literal the original's object may go on; at an offset not known it may be read past"""
    base = literal_base(addr, pairs)
    if base is None:
        return "a read of a string literal at an offset not known", None
    lo, hi, a, off = base
    if off + size > hi - lo:
        return f"a read of {size} bytes at {off} of a string literal of {hi - lo}: past its end", None
    return None, a + off


# a constant of B's placed code in the differing terms, not the address of a node of B's (a cut pair "B 0xee...")
LITERAL_IN_DIFF = re.compile(r"(?<!B )(?<!B=)\b0xee[0-9a-f]{6}\b")


@rule("literal_pair", 1,
      "a word of B's own string literal (a ??_C@ section of its object, read-only, its bytes whole) is a base of its "
      "own (literal_sym) through any arithmetic; read within the literal at a constant offset it reads the original's "
      "copy of the same bytes (the copy A's function refers to, or the only one), handed to a C-string reader (of the "
      "CRT, or a parameter the project's equiv_cstr.csv names - a fact read) at an offset inside it it is that copy's "
      "address; a compare, subtraction or mask of it, a read past it or at an offset not known, a store of it out of "
      "the frame, a stack object holding it passed on, its return, a call of anything else with it - out of scope "
      "(B's copy is another in the exe)",
      lambda r: bool(LITERAL_IN_DIFF.search(str(r.get("diff") or ""))),
      parts=(literal_pairs, literal_sym, literal_base, holds_literal, literal_escape, literal_read),
      data=("LITERAL_GUARDED", "C_STRING_READERS", "CONTENT_OPS", "READ_ONLY", "LITERAL_SYM"))
def literal_pair(pairs, v):
    """(lo, offset) when v, a word of B's code, lies inside one of its literals (pairs: literal_pairs) - the core
    makes it the literal's base symbol plus the offset - else None"""
    for lo, hi, a in pairs:
        if lo <= v < hi:
            return lo, v - lo
    return None


EDX_READS = r"EDX, which a caller may read|EDX read by a caller"  # a record not proven by a reader of EDX


@rule("walk_split", 1,
      "a walk of the code after a call past its step limit is the walks of each register alone (the same reads of "
      "the registers: a register's reads end where it is written, whatever the others), flags and ST0 all read",
      why_matches(EDX_READS + r"|EAX, which a caller may read|EAX read by a caller", "contract_wider"))
def walk_split(walk, regs):
    """{register: its bytes read} from walk(register) of each, alone; None when one of them is past the limit too"""
    out = {}
    for r in regs:
        got = walk(r)
        if got[1]:  # (a register's walk reads no flag: one that does was past the limit)
            return None
        out[r] = got[0][r]
    return out


@rule("va_list_size", 1,
      "a parameter of type va_list, which the ABI model does not size, has the database's size of it - a char * "
      "(vadefs.h), 4 bytes - a fact (\"type\", \"va_list\")",
      why_matches(r"unknown size \(va_list\)"))
def va_list_size(name, db_size):
    """the bytes of the type name the ABI model does not know: va_list's, as the database gives it (db_size: a fact
    read) when that is a pointer's 4 - None for any other type or size"""
    if name != "va_list":
        return None
    n = db_size(name)
    return n if n == 4 else None


# the CRT functions that take a va_list and only read the arguments up from it (va_arg) - by the database's name
VA_LIST_READERS = frozenset({"vsprintf", "vsprintf_s", "vsnprintf", "vsnprintf_s", "vscprintf", "vscprintf_p",
                             "vsprintf_l", "vsprintf_s_l", "vsnprintf_l", "vscprintf_l", "vswprintf", "vprintf",
                             "vfprintf"})


def va_list_reader(ptype, callee):
    """True when ptype is va_list and callee (a prototype's text) a CRT reader of one (VA_LIST_READERS, by its name)"""
    if not ptype or re.sub(r"\s+", " ", ptype).strip() != "va_list":
        return False
    m = re.search(r"([A-Za-z_][\w:]*)\s*\(", callee or "")
    return bool(m) and m.group(1).split("::")[-1].lstrip("_").lower() in VA_LIST_READERS


@rule("va_area", 1,
      "a variadic function's address of its argument end (va_start) handed to a va_list parameter of a CRT reader of "
      "one goes as the address it is, not as an object: what is there are the caller's arguments - the same on both "
      "sides at the entry, neither side may write above its arguments - and such a reader only reads up from it",
      why_matches(r"va_list|stk\.[0-9a-f]+\.\d+\.\d+ 0 bytes"),
      parts=(va_list_reader,), data=("VA_LIST_READERS",))
def va_area(key, argend, ptype, callee):
    """True when the stack address of frame key key is the variadic function's argument end (argend), passed to a
    parameter of type va_list (ptype) of a CRT reader of one (callee: the prototype's text, by its name)"""
    return key is not None and key == argend and va_list_reader(ptype, callee)


EAX_READS = r"EAX, which a caller may read|EAX read by a caller"  # a record not proven by a reader of EAX


@rule("byte_mask", 1,
      "AND of a register with an immediate writes the bytes whose immediate byte is 0x00 without reading them, OR "
      "the bytes whose immediate byte is 0xFF - any operand size (and r,0 and 32-bit or r,-1 were such already): the "
      "result's bytes there do not depend on what the register held",
      why_matches(EAX_READS + "|" + EDX_READS, "contract_wider"))
def byte_mask(op, imm, size, at):
    """the register's bytes (at: the operand's bytes in the register, low first) the operation op ("and" / "or") with
    the immediate imm of size bytes leaves whatever they held - None when none"""
    keep = 0x00 if op == "and" else 0xFF if op == "or" else None
    if keep is None or len(at) != size:
        return None
    got = {at[k] for k in range(size) if (imm >> (8 * k)) & 0xFF == keep}
    return got or None


@rule("bounded_table", 1,
      "a byte table read at an index the node's reach condition bounds (Exec.bounds: a conjunct u < K of a u the address "
      "is a constant from): when the entries read cover the whole range the bound allows, no other address is reached "
      "there - the load past the entries is no branch of the value (a two-level jump table: its index then is the "
      "bytes alone, no memory; one such function: 'index not bounded', Z3 unknown even at 10 minutes)",
      why_matches(r"a jump table's index not bounded"))
def bounded_table(read, allowed):
    """whether the entries read, [lo, hi) read, cover the bound's whole range allowed (Exec.bounds or None)"""
    return allowed is not None and read == allowed


@rule("merged_objects", 1,
      "stack objects escaped on different paths that overlap where the paths meet (the compiler reusing a slot for the "
      "locals of two scopes, or one object given to callees reaching different extents): neither is one object from "
      "there on - each side's slots there read as a value of that side alone, free (dead.<side>.<key>), never "
      "equal to the other side's; what the callees were given stays in the memory. A read that matters is not proven",
      why_matches(r"paths with different stack objects escaped at the same place"))
def merged_objects(objects):
    """the objects (key, size, ...) that overlap another of them"""
    return [o for o in objects if any(u is not o and o[0] < u[0] + u[1] and u[0] < o[0] + o[1] for u in objects)]


@rule("indirect_edx", 1,
      "a call or jump through a pointer with no prototype for its site does not read EDX, and EDX is not kept over it: "
      "its target is a function of the image whose address is taken - none reads EDX at its entry by its code (the fact "
      "closed_world EDX-in; else the rule is off) - or a function of a DLL, whose conventions (Win32, COM, DirectX, the "
      "CRT) pass nothing in EDX; a compiler keeps nothing in EDX over a call through a pointer",
      why_matches(EDX_READS, "contract_wider"))
def indirect_edx(edx_in):
    """whether EDX is left out of what a call through a pointer with no prototype takes; edx_in: Contracts.edx_in()"""
    return not edx_in


@rule("deferred_cleanup", 1,
      "a variadic call whose caller removes its arguments later in the straight run after it (cl defers: CALL V; MOV "
      "EAX,[G]; ADD ESP,0x1c): the ADD's bytes less the words pushed since and not purged by the callees between - a "
      "word more than the arguments is only one more compared; both sides' counts go into the call's term",
      why_matches(r"its arguments not counted"))
def deferred_cleanup(steps):
    """the bytes a later ADD ESP removes of the call's arguments, None when not known; steps: what follows the call in
    its straight run - ("push", n), ("call", the callee's purge), ("add", n) - any other end: the iterator stops"""
    pushed = 0
    for kind, n in steps:
        if kind == "add":
            return n - pushed if pushed < n <= 0x1000 else None  # (ADD ESP,-16 is no removal)
        pushed += n if kind == "push" else -n
        if pushed < 0:
            return None
    return None


@rule("icall_extents", 2,
      "stack objects given to calls through a pointer (COM methods of D3D, D3DX) alone among the objects whose extents "
      "were assumed: a proof under the extents the frames' use gives stands. No row can name such a callee (its address "
      "is not known), and the extent is an upper bound only when nothing the original's frame touches lies between it and "
      "the next object that escapes (Exec.assumed_object: touched.<object>; @1 took the next touched byte for the "
      "bound: a field set before the call and read after it stayed its stored value, a branch on it dead on both "
      "sides - mutants of such a function proven), and B's frame is held to have as much room from there - the callee "
      "writes no more on B's side than on A's",
      why_matches(r"no difference, with the extents of stack objects assumed"))
def icall_extents(assumed):
    """whether the assumed objects ({name: bytes}) are all an indirect call's: stk.icall.<its prototype>.<i>.<n>"""
    return bool(assumed) and all(k.startswith("stk.icall.") for k in assumed)


@rule("icall_shape", 1,
      "a call through a pointer in the replacement whose target has the shape (printed, through if-then-else) of a target "
      "of the original's calls takes that call's prototype - the same slot read on memory joined otherwise, [0x608a00] or "
      "[[x]+0x48]. Only the prototype comes from it: the target itself is in the call's term and compared with the "
      "original's there, so another target, another memory or another prototype is a difference, never a proof",
      why_matches(r"of a target no call of the original has|no prototype for its target"))
def icall_shape(shapes, known):
    """the prototype of the first of known [(a target's shapes, its prototype)] sharing a shape with shapes, else None"""
    for theirs, p in known:
        if shapes & theirs:
            return p
    return None


@rule("tail_pointer", 1,
      "a jump through a pointer with no table, its stack at the return address, is a tail call of that pointer: a call "
      "taking the function's own arguments (the prototype of the function it is in, a forwarding stub of a COM method) "
      "- or its import's, its site's - and returning to its caller. Target and arguments go into the call's term",
      why_matches(r"an indirect jump at"))
def tail_pointer(variadic):
    """whether the function's own prototype can stand for the tail call: not a variadic function's (its arguments are
    not known)"""
    return not variadic


@rule("trap_any", 1,
      "B may fault wherever A surely faults on the same way (A's #DE or NULL page, of any kind): the game ends there "
      "either way - B reading NULL after it computed another value where A has already died on the division",
      why_matches(r"only B may make"))
def trap_any(kinds):
    """A's faults that end the game for sure: not TRAP_TBL's (past the image may be mapped)"""
    return [t for t in kinds if t in ("TRAP_DIV", "TRAP_NULL", "TRAP_NULL0")]


@rule("frame_garbage", 1,
      "what the original stores or returns as a value out of bytes of its frame nothing wrote is free for the "
      "replacement (a policy decision: it need not repeat a read of garbage): two terms are "
      "equal when they are for some value of those bytes, one value per byte on a way - at a return, a no-return call, "
      "a cut pair's memory, a location of a cut pair garbage on both sides. Everything else stays compared whole: a "
      "byte that takes part in a way's condition, a join's condition or an address is not free, nor one a call takes "
      "as a value argument",
      lambda r: r.get("verdict") == "not proven" and re.search(r"undef\.A|\.A\.w\.", str(r.get("diff") or "")) is not None)
def frame_garbage(steering, bound):
    """whether the bytes given a value (bound) leave alone those that decide anything (steering)"""
    return not (steering & bound)


@rule("congruence", 1,
      "where Z3 gives up on two terms of one head (the same operation, or the same call: every term is a function of its "
      "arguments - the solver's own reading of them), they are equal when their arguments pair up equal under the same "
      "condition, the two ways of a join each under its own; each pair by structure or a short query. Only "
      "where the whole query gave no answer; a pair not shown equal gives none either",
      lambda r: r.get("verdict") == "not proven" and "(Z3: unknown)" in (r.get("why") or ""))
def congruence(a, b):
    """the pairs of arguments of two terms of one head that must be equal for the two to be, None for two terms of
    other heads, or leaves (a constant, a symbol: their own values)"""
    if a.op != b.op or a.val != b.val or a.bits != b.bits or len(a.args) != len(b.args) or not a.args:
        return None
    return [(x, y) for x, y in zip(a.args, b.args) if x is not y]


@rule("tail_com", 1,
      "tail_pointer's target read from the vtable of the object in the first stack argument (JMP [[[ESP+4]]+k]) is a COM "
      "method's forwarding stub: the object goes on the stack, so the target takes no ECX (a __thiscall target would "
      "take the object there, and what the stub leaves in ECX is the vtable), and ECX is not compared as its argument",
      lambda r: r.get("verdict") == "not proven" and ["rule", "tail_pointer", 1] in (r.get("facts") or []))
def tail_com(offset):
    """offset: of the jump's target from the object's vtable, None when the target is read from anywhere else"""
    return offset is not None


LOOP_REFUSALS = r"two sides part|differs \(from \(A 0x|on reaching cut pair|only B may make"  # of a pair past the entry


@rule("loop_relation", 1,
      "at a cut pair, invariants beyond classes of equal terms, each a hypothesis held against every arrival (by structure, "
      "else Z3 under the arrival's condition), dropped for good when one fails and held again on the fixpoint's last "
      "arrivals (Product.verify_derived): a location = the word it was loaded from, = c + k * another location of any "
      "side (the words, a register's bytes), = a load through another location of its side at one offset. Trust added: "
      "none but induction - the base and the step are both checked",
      why_matches(LOOP_REFUSALS))
def loop_relation():
    """the invariants' shapes: the core's Product (find_derived)"""
    return ("load", "at", "lin")


@rule("merge_more", 1,
      "merge_by_value past its budget: a second pass over the classes of one side, the words first, a location with one "
      "of its own name first (the flags' classes eat 48 questions, and a class split for want of a question stays split). "
      "Equal under the arrival's condition on every arrival, or no merge: no other trust",
      why_matches(LOOP_REFUSALS))
def merge_more():
    """the pass itself: the core's Product.merge_more"""
    return True


ALIGN_ROUNDS = 8  # the regions (cut to cut) a side at a cut runs on to meet the other side's end
ALIGN_MOST = 32  # the regions in all, every way counted
ALIGN_MS = 2000  # the Z3 limit of its question "no way left" (unknown: the parting stands)


@rule("align_steps", 1,
      "where the sides part with one at a cut and the other at its end (a return, a no-return call), the side at the cut "
      "runs on from its exact state there, cut to cut, at most ALIGN_ROUNDS regions: when every way of it under the "
      "parting's condition reaches the same kind of end, those ends are compared as any other (values, memory, faults); "
      "a way still at a cut after them, or at another end, leaves the parting standing. A loop the other compiler "
      "unrolled, peeled or split in two. Trust added: none - more of the same exact execution, no invariant assumed",
      why_matches(r"two sides part: A to (EXIT|NORET), B to cut|two sides part: A to cut 0x[0-9a-f]+, B to (EXIT|NORET)"),
      data=("ALIGN_ROUNDS", "ALIGN_MOST", "ALIGN_MS"))
def align_steps():
    """the bounds of the core's Product.align: regions per way, regions in all, Z3's ms"""
    return ALIGN_ROUNDS, ALIGN_MOST, ALIGN_MS


ALIGN_SHIFTS = 6  # the checks again with a shifted pairing, at most


@rule("align_shift", 1,
      "where the sides part at loops under the default cuts, the check again with one loop of one side paired shifted: "
      "'stride' - every arrival at its cut runs on one more region (two of its rounds to one of the other side's: a "
      "string compare of 1 byte a round against one of 2), 'peel' - an arrival from outside the loop does (its first "
      "round against the other side's peeled one). Every way of both regions run exactly, the invariant at the pair "
      "found and checked as at any other. Trust added: none - another pairing of the same exact ways",
      why_matches(LOOP_REFUSALS), data=("ALIGN_SHIFTS",))
def align_shift(why, heads):
    """the shifted pairings to try for a refusal of the default cuts (why) at the loops heads {side: [header]}:
    [(side, header, mode)], peel first"""
    if re.search(LOOP_REFUSALS, why or "") is None:
        return []
    return [(s, h, m) for m in ("peel", "stride") for s in ("A", "B") for h in heads.get(s, ())][:ALIGN_SHIFTS]


@rule("euf_tier", 1,
      "where Z3 gives no answer on the query with memory as arrays, the same query with memory an uninterpreted sort and "
      "load, store and call uninterpreted functions: a weaker formula - every model of the real one is a model of it - so "
      "its unsat holds for the real one. Its sat says nothing and is not taken",
      why_matches(r"Z3: unknown|of a target no call of the original has"))
def euf_tier(answer):
    """the tier's answer as a proof: only unsat"""
    return answer == "unsat"


@rule("table_word", 1,
      "a word at a constant address inside a jump table of the replacement's own code the static graph read and checked "
      "nothing in the image writes (Side.table_entries: 'ro') is that entry - the original's tables are read-only sections "
      "and come so already; a proof by parts gives the index a constant",
      lambda r: False)
def table_word(addr, base, count):
    """whether addr is an entry of the table at base"""
    return base <= addr < base + 4 * count and (addr - base) % 4 == 0


X86_ESP = 30  # capstone's X86_REG_ESP
SLOT_WRITERS = frozenset({"fstp", "fst", "fistp", "fist", "mov", "movss", "movsd"})  # the first operand is written whole
SLOT_WALK = 24  # instructions


@rule("push_slot", 1,
      "PUSH r that only reserves a stack slot (the compiler's way of making room for a float argument: PUSH ECX, then "
      "FSTP float ptr [ESP]) does not read r: in the straight run after it - no branch, call, POP or other change of "
      "ESP but PUSH and SUB ESP,imm, no operand reaching the slot, no address of it or below taken - an instruction "
      "writes the whole slot before anything could read it",
      why_matches(r"(EAX|ECX|EDX), which a caller may read|(EAX|ECX|EDX) read by a caller", "contract_wider"))
def push_slot(following):
    """whether the word a 32-bit PUSH just stored is overwritten whole before any read; following: the capstone
    instructions (with details) after the PUSH, in order"""
    slot = 0  # the word's offset from ESP
    for n, ins in enumerate(following):
        if n >= SLOT_WALK:
            return False
        m, ops = ins.mnemonic, ins.operands
        rd, wr = ins.regs_access()
        if ins.groups and set(ins.groups) & {1, 2, 3, 4, 5, 6, 7}:  # (capstone: jump, call, ret, int, iret, ...)
            return False
        if m.startswith(("rep", "movs", "stos", "lods", "cmps", "scas")) and not (
                m in ("movss", "movsd") and any(o.type == 1 for o in ops)):  # (MOVSD with an XMM register: no string)
            return False
        if any(o.type == 1 and o.reg == X86_ESP for o in ops) and m != "sub":  # (MOV EAX,ESP: its address taken)
            return False
        for k, o in enumerate(ops):
            if o.type != 3:  # X86_OP_MEM
                continue
            if o.mem.base != X86_ESP and o.mem.index != X86_ESP:
                continue  # (the slot's address was never taken: nothing else reaches it)
            if o.mem.base != X86_ESP or o.mem.index or o.mem.segment:
                return False
            lo, hi = o.mem.disp, o.mem.disp + o.size
            if m == "lea":
                if lo < slot + 4:  # (a pointer into the slot or below it)
                    return False
                continue
            if k == 0 and m in SLOT_WRITERS and lo <= slot and slot + 4 <= hi:
                return True
            if lo < slot + 4 and slot < hi:  # (a part of it, or read)
                return False
        if m == "push" and ops[0].size == 4:
            slot += 4
        elif m == "sub" and ops[0].type == 1 and ops[0].reg == X86_ESP and ops[1].type == 2 and ops[1].imm > 0:
            slot += ops[1].imm
        elif X86_ESP in wr:
            return False
    return False


@rule("noreturn_readers", 2,
      "a function that never returns by the database's prototype (noreturn: a fact read) and whose own code reaches "
      "no RET from its entry (returns: its jumps followed, a call of a noreturn callee the end of its way, anything not "
      "known a RET) has no reader of what it leaves in the registers - the walk after a call of it ends there "
      "(_after) - not its callers' readers through a chain of returns",
      why_matches(EAX_READS + "|" + EDX_READS, "contract_wider"))
def noreturn_readers(noreturn, returns, addr):
    """True when addr's prototype says noreturn (noreturn: the database's word, a fact read) and its code reaches no
    RET (returns: the walk of its code) - a wrong flag on a function that returns is no premise"""
    return bool(noreturn(addr)) and not returns(addr)


# one conversion of a printf format: flags, width, precision, size, type (MSVC's)
PRINTF_CONVERSION = re.compile(rb"%([-+ #0]*)(\*|\d+)?(?:\.(\*|\d*))?(hh|h|ll|l|I64|I32|L|w)?([diouxXcCeEfgGaAsSpZ%])")
# {size prefix: {conversions: the bytes one takes}} - VS2005's _output: only these pairs; any other (a size on %p or
# %Z, %ll on a char or a string, %hh) is not known - the CRT may read 8 (%I64p takes the 64-bit integer path)
PRINTF_BYTES = {None: {b"diouxXcCsSpZ": 4, b"eEfgGaA": 8}, b"h": {b"diouxXcCsS": 4},
                b"l": {b"diouxXcCsS": 4, b"eEfgGaA": 8}, b"w": {b"cCsS": 4}, b"ll": {b"diouxX": 8},
                b"I64": {b"diouxX": 8}, b"I32": {b"diouxX": 4}, b"L": {b"eEfgGaA": 8}}


def printf_arg_bytes(fmt):
    """the bytes of arguments the printf format fmt (its bytes, no NUL) takes from its va_list: 4 for an int, a
    char, a pointer and a * width or precision, 8 for a double and a 64-bit int - None for a conversion not known
    (%n, %j, %z, a %I alone ...)"""
    total, i = 0, 0
    while True:
        i = fmt.find(b"%", i)
        if i < 0:
            return total
        m = PRINTF_CONVERSION.match(fmt, i)
        if m is None:
            return None
        flags, width, prec, size, kind = m.groups()
        if kind != b"%":
            n = next((v for ks, v in PRINTF_BYTES.get(size, {}).items() if kind in ks), None)
            if n is None:  # a size the CRT reads otherwise (%I64p: 8 bytes) or does not know (%hh)
                return None
            total += 4 * ((width == b"*") + (prec == b"*")) + n
        elif flags or width or prec is not None or size:
            return None
        i = m.end()


VA_FORMAT_IN_WHY = r"with the extents of stack objects assumed"  # (one also after wrapper_follow: its selector)


WIDE_FORMAT_READERS = frozenset({"vswprintf"})  # readers of VA_LIST_READERS whose format is a wchar_t string


@rule("va_format_size", 2,
      "a stack object handed to the va_list of a CRT reader of one (VA_LIST_READERS) whose format is a narrow C "
      "string (not WIDE_FORMAT_READERS) of read-only data of the image (one, or one of the constants a choice gives) "
      "has the bytes the format takes (printf_arg_bytes: the same for every format it may be) - vsprintf reads its "
      "arguments up from the va_list by the format's conversions and nothing more, as its callers rely on. A reader "
      "with a locale (_l) is none: the parameter before its va_list is the locale",
      why_matches(VA_FORMAT_IN_WHY),
      parts=(va_list_reader, printf_arg_bytes),
      data=("VA_LIST_READERS", "WIDE_FORMAT_READERS", "PRINTF_CONVERSION", "PRINTF_BYTES"))
def va_format_size(ptype, callee, formats):
    """the bytes of the object passed as the va_list (ptype, of callee's prototype text) given the formats it may
    be called with (formats: each one's bytes as a narrow C string, None for one not a read-only C string - the
    parameter before the va_list) - None when the callee is no such reader, reads a wide format, takes a locale
    there, a format is not known, or two give different sizes"""
    m = re.search(r"([A-Za-z_][\w:]*)\s*\(", callee or "")
    name = m.group(1).split("::")[-1].lstrip("_").lower() if m else ""
    if not va_list_reader(ptype, callee) or not formats or any(f is None for f in formats) or \
            name in WIDE_FORMAT_READERS or name.endswith("_l"):
        return None
    got = {printf_arg_bytes(f) for f in formats}
    return got.pop() if len(got) == 1 and None not in got else None


@rule("stack_stores_merged", 1,
      "the stores to escaped stack objects after the last call are dropped from the memory at the return on each path "
      "of a memory joined over paths (c ? a : b), as on one path: the frame is gone at the return whichever way led "
      "there - a path with no call stored into a slot the other path's object holds",
      lambda r: bool(re.match(r"memory at the (return|no-return call) differs", str(r.get("why") or "")))
      and "stk." in str(r.get("diff") or ""))
def stack_stores_merged(m, strip, ite):
    """the joined memory m (c ? a : b) with strip - the stores to escaped stack objects after the last call
    dropped - on each path's memory"""
    c, a, b = m.args
    return ite(c, strip(a), strip(b))


@rule("import_buffers", 1,
      "a stack object passed to an import (a call through its IAT word) as a parameter equiv_buffers.csv names for it "
      "(the address column the import's name, a row per parameter) has the bytes the row says - a claim like a "
      "prototype, made from the API's documentation; a term [p] is the word the object p points to holds at the call "
      "(RegQueryValueExA's lpData: [lpcbData])",
      why_matches(r"extents of stack objects assumed|stack address passed to ", "strict"))
def import_buffers(rows, params, i):
    """the size terms of the import's parameter i (rows: equiv_buffers.csv's {parameter: terms} of the import,
    params: the names of its prototype's parameters), None when no row names it"""
    if not rows or i >= len(params) or not params[i]:
        return None
    return rows.get(params[i])


@rule("out_params", 1,
      "a stack object passed to a callee (a function's entry, or the call at a site of the original and B's call of "
      "the same target) as a parameter equiv_out.csv names for it is that many bytes the callee does not read and "
      "keeps no address of - a claim like a prototype, made from the API's documentation ([out]) or the callee's "
      "code: the call is not given what the object held; after it the object is the frame's again, each byte a "
      "function of the byte the call left there and the one held before (the callee may not write it), so what was "
      "there before still counts wherever it is read afterwards",
      why_matches(r"differs|extents of stack objects assumed|stack address passed to "))
def out_params(rows, name):
    """the bytes the callee does not read through the parameter name (rows: equiv_out.csv's {parameter: bytes} of the
    callee or the call site), None when no row names it"""
    if not rows or not name:
        return None
    return rows.get(name)


FLAGS_IN_WHY = r"\b(CF|PF|AF|ZF|SF|OF)\b"


STRING_OPS = re.compile(r"(rep\w* )?(movs|stos|lods|outs|ins)[bwdq]?")  # instructions that read DF alone


@rule("flags_named", 1,
      "a string instruction that reads EFLAGS and whose decoding names the flags it tests (capstone's "
      "X86_EFLAGS_TEST_*: REP MOVSD and STOSD test DF alone) tests those, not every arithmetic flag - any other that "
      "names none (PUSHFD, LAHF) takes them all, and only STRING_OPS are taken on capstone's word",
      why_matches(FLAGS_IN_WHY), data=("STRING_OPS",))
def flags_named(eflags, test_any, mnem):
    """True when the decoding names a flag eflags tests (test_any: every X86_EFLAGS_TEST_* bit) and the instruction
    (mnem, capstone's) is a string one, DF its only flag - not on another capstone's tables alone"""
    return bool(eflags & test_any) and bool(STRING_OPS.fullmatch(mnem))


@rule("call_flags", 1,
      "a callee not known - a call through a pointer, a function's entry without the bridge's abi (not a CALL into "
      "code that is no function's entry: CALL $+5; POP) - reads no arithmetic flag "
      "(CF PF AF ZF SF OF) at its entry, as the walk takes of every direct call: no compiler passes a value in the "
      "flags, and after a call the flags are the callee's (still read: its registers, ST0)",
      why_matches(FLAGS_IN_WHY))
def call_flags(fl):
    """True: the flags fl pending at such a call are not read there"""
    return bool(fl)


LANE_REGS = ("EAX", "ECX", "EDX", "EBX", "ESI", "EDI", "EBP")  # the registers a cut may hold as four bytes


LANE_IN_DIFF = re.compile(r"\bp\d+\.[AB]\.r\.E(AX|CX|DX|BX|SI|DI|BP)\[\d+:\d+\]")  # a part of a cut's register


@rule("reg_lanes", 2,
      "at a cut, a register of one side that no location of the other side equals on every arrival, one of whose bytes "
      "does equal a byte of such a register of the other side on every arrival (the counter in DL against one in CH), "
      "is held as its four bytes, each a location of its own (a value kept or a class, as any location): the "
      "register the concatenation of their symbols. The same induction, location by location - only finer: a byte "
      "one side's code never reads after the cut is a class of its own, never required equal to anything. @2: only a "
      "register alone in its class (no word of the stack, no register equal to it: their relation would be lost), and "
      "a check that split one and proved nothing is made again without the rule - it only adds",
      lambda r: bool(re.match(r"memory differs on reaching cut pair|from \(A .*\) the two sides part|"
                              + ITE_EQ_IN_WHY, str(r.get("why") or ""))) and bool(r.get("diff")) and
      all(LANE_IN_DIFF.search(str(d)) for d in r["diff"][:2]), data=("LANE_REGS", "LANE_IN_DIFF"))
def reg_lanes(lanes_a, lanes_b):
    """True: the registers whose bytes' values (lanes_a, lanes_b: per byte, the term ids on every arrival) are to be
    held as bytes - a byte of one equal to a byte of the other, not all four equal in order"""
    return bool(set(lanes_a) & set(lanes_b)) and tuple(lanes_a) != tuple(lanes_b)


@rule("seh_unlink", 1,
      "the epilogue's unlink of the frame's C++ EH record - FS:[0] back to the head read from it at the entry (from "
      "the entry's memory) - leaves the chain as it is at the return: FS:[0] is that head wherever no record of the "
      "function heads the chain, every callee unlinking what it linked (the SEH chain's discipline). Only for a record "
      "whose FuncInfo (its handler: MOV EAX,FuncInfo; JMP) has no try block - a catch is a way out the check does not "
      "see; objects destroyed on unwind stay under 'exceptions are not modelled' as with a frame on both sides - and "
      "only on a side that stores nothing else over FS:[0..3]: a function with a C++ EH frame against one built "
      "without (no object to destroy) differs in that store alone",
      lambda r: bool(re.match(r"memory at the (return|no-return call) differs", str(r.get("why") or "")))
      and "[in.FS_OFFSET]=" in str(r.get("diff") or ""))
def seh_unlink(addr, val, fs0, tries=0):
    """True: the store [addr] = val puts FS:[0] (the address fs0) back to the head the entry's memory M0 holds, the
    record unlinked having no try block (tries: its FuncInfo's nTryBlocks, None when not read)"""
    return tries == 0 and addr is fs0 and val.op == "load" and val.bits == 32 and val.args[1] is fs0 and \
        val.args[0].op == "msym" and val.args[0].val == "M0"


ITE_EQ_IN_WHY = r"(memory|return value|register kept for the caller|\S+, which a caller may read).* differs"


@rule("ite_eq_const", 1,
      "c ? x : y with c the test x == k (a constant k), or a conjunction with it, is c ? k : y - one term for the "
      "value a path stores where it tested it (the divisor kept where it is 0) and the constant the other side stores",
      lambda r: bool(re.match(ITE_EQ_IN_WHY, str(r.get("why") or ""))))
def ite_eq_const(c, a):
    """the constant to take for a, the then-value of an ite of the condition c, else None"""
    for t in c.args if c.op == "and" else (c,):
        if t.op == "eq" and t.args[1].op == "c" and a is t.args[0]:
            return t.args[1]
    return None


@rule("shift_mask", 1,
      "(x >> k) << k (logical; the shift back a SHL, LEA [x*2^k] or a product by a multiple of 2^k, in a sum too) is "
      "x & ~(2^k - 1): one term for the shifts cl writes for one and the AND for the other",
      lambda r: r.get("verdict") == "not proven")
def shift_mask(x, k):
    """the x and the mask of a shifted back left by k when a is x's top bits from k (zext(x[k:])), else None"""
    if x.op == "zext" and x.args[0].op == "ext" and x.args[0].val == k and x.args[0].args[0].bits == x.bits and \
            x.args[0].bits == x.bits - k:
        return x.args[0].args[0], ((1 << x.bits) - 1) & ~((1 << k) - 1)
    return None


@rule("float_widen_back", 1,
      "a float widened to 80 bits (an x87 load: exact, whatever its control word) and narrowed back to its own width is "
      "itself - FLD DWORD; FSTP DWORD against a MOV of the float. Not SSE's CVTSS2SD/CVTSD2SS: MXCSR's DAZ/FTZ make "
      "a denormal 0 there. Taken: no signalling NaN comes through (FLD quiets one, sets IE, and it comes back with its "
      "quiet bit set) - so a proof with it is proven-float, under the float review as any",
      lambda r: r.get("verdict") == "not proven" and "FLOAT2FLOAT" in str(r.get("diff") or ""))
def float_widen_back(x, bits):
    """the float a FLOAT2FLOAT to bits of x gives back: x's own operand when x widened it from bits, else None"""
    if x.op == "uf" and x.val == f"FLOAT_FLOAT2FLOAT.{bits}" and x.bits == 80 and x.args[-1].bits == bits:
        return x.args[-1]
    return None


@rule("float_assoc", 1,
      "FLOAT_MODE: a sum (product) of sums (products) is one sum of all their terms, in any order - (a+b)+c and "
      "a+(b+c), the order cl writes the terms of one expression in and the order another compiler does; what it "
      "changes is rounding alone, which proven-float already sets apart (a matrix product one build sums "
      "a0*b0+a1*b3+a2*b6 and its source a1*b3+a0*b0+...)",
      lambda r: r.get("verdict") == "not proven")
def float_assoc(name, xs):
    """the terms of a real-number add/mult of xs with the operands that are the same operation opened, or None when
    none is"""
    op = f"f.{name}"
    if name not in ("add", "mult") or not any(x.op == "uf" and x.val == op for x in xs):
        return None
    out = []
    for x in xs:
        out.extend(x.args if x.op == "uf" and x.val == op else (x,))
    return tuple(out)


CALL_IN_DIFF = re.compile(r"\bcall ([0-9a-f]{8})\(")  # a call of the program in a difference (show)
WRAPPER_MAX = 24  # the instructions of a wrapper followed into, its RET included


def calls_differ(r):
    """a selector: a record not proven whose two sides' differences name calls of different functions"""
    d = r.get("diff") or []
    if r.get("verdict") != "not proven" or len(d) < 2:
        return False
    a, b = set(CALL_IN_DIFF.findall(str(d[0]))), set(CALL_IN_DIFF.findall(str(d[1])))
    return bool(a or b) and a != b


def straight(lift, f):
    """True when the code from f is a straight run of at most WRAPPER_MAX instructions to a RET: no branch, no jump,
    no repetition, no call through a pointer - direct calls of other functions only (lift: the side's)"""
    a = f
    for _ in range(WRAPPER_MAX):
        ins = lift(a)
        if ins is None:  # not lifted: no wrapper
            return False
        if any(op[0] == "CBRANCH" for op in ins.ops[:-1]):
            return False
        c = ins.ctl
        if c == "RETURN" or c == "BRANCHIND" and ins.mnem.startswith("RET"):
            return True
        if c is not None and not (c == "CALL" and ins.target is not None and ins.target != f):
            return False
        a = ins.next
    return False


@rule("wrapper_follow", 2,
      "a function of the program the original calls and the replacement does not, whose code is a straight run to "
      "its RET (no branch, at most WRAPPER_MAX instructions: a wrapper - a formatter calling vsprintf_s with the "
      "caller's arguments as the va_list), is followed into on the original's side - its own bytes run there, as "
      "they run in the program - instead of a call compared by its address: a replacement that calls what the "
      "wrapper calls meets it. @2: the replacement calls a function whose entry its code moves into a register too "
      "(MOV EAX,f; CALL EAX - a source calling a cast address): it is not followed into on the original's side",
      calls_differ, parts=(straight,), data=("WRAPPER_MAX",))
def wrapper_follow(lift, a_calls, b_calls, own):
    """the original's callees (a_calls) to follow into: those not among the replacement's (b_calls), not the
    function checked (own), whose code is straight (straight)"""
    return frozenset(f for f in a_calls - b_calls if f != own and straight(lift, f))


READS_IN_WHY = r"(EAX|ECX|EDX), which a caller may read|(EAX|ECX|EDX) read by a caller|" + FLAGS_IN_WHY


@rule("contract_field", 2,
      "a function whose address is written only to slots the program's code can be read for (a constant in a global "
      "word; in [base+index*scale+k]; in a field of the object a global holds; an argument a function only stores there; "
      "a CRT vector iterator's element function) and every load of those slots ends in a call (a test of it aside): its "
      "EAX, EDX and ST0 are read only after those calls, walked as any call - not by the compiler's convention at some "
      "call through a pointer (478 of the program's 1332 read EAX right after: COM). A slot whose address or value goes "
      "anywhere else, a load that reaches no call, a word of the address in data: the rule says nothing. Rests on: a "
      "slot read only by its own shape of operand (Contracts.slot_sites). @2: a table's field found at any displacement "
      "by what its index holds, (n+k)*3; a way cut only at a compare with a 0; what a callee keeps or takes in a register "
      "from its code; no value left in a register by a function given the address; no table reaching a global word",
      why_matches(EAX_READS + "|" + EDX_READS, "contract_wider"))
def contract_field(sites):
    """whether the calls found (Contracts.slot_sites: a list, None when a slot is not closed) stand for the convention"""
    return sites is not None


@rule("rsrc_no_address", 1,
      "a word of the resource section is no taken address: resources are data the linker copied whole, no relocation "
      "and nothing of the compiler's there (UTF-16 text whose bytes read as an address: 'AE' is 0x00450041)",
      why_matches(EAX_READS + "|" + EDX_READS, "contract_wider"))
def rsrc_no_address(section):
    """section: the name of the section the word is in"""
    return section == ".rsrc"


@rule("readers_lfp", 1,
      "a contract past the bound of its depth-first walk (40 functions of returns, 300000 steps, 30 rounds) is worked "
      "out by a worklist instead of being everything: the same equations and walks, the least fixpoint over all the "
      "functions reached. Past the worklist's own bound it is everything, as before",
      why_matches(READS_IN_WHY, "contract_wider"))
def readers_lfp(steps, limit):
    """whether the worklist may go on after steps of the walks' steps"""
    return steps <= limit


@rule("walk_flags", 1,
      "walk_split takes every flag as read at a walk past its limit; the flags have a walk of their own (no register "
      "pending: they end at the next arithmetic), its reads are what is read",
      why_matches(FLAGS_IN_WHY))
def walk_flags(alone):
    """the flags read by their own walk"""
    return alone


@rule("test_flags", 1,
      "TEST sets the flags whatever its operands; capstone's eflags leave them out for TEST of memory (85 /r with a "
      "memory operand gives 0), so the walk took the flags before it as still pending",
      why_matches(FLAGS_IN_WHY))
def test_flags(m, eflags):
    """an instruction that replaces the flags and whose capstone eflags do not say so"""
    return m == "test" and not eflags


@rule("push_unread", 1,
      "PUSH r right before a call that takes nothing on the stack (PUSH ECX; MOV ESI,k; CALL "
      "F_00401000; ADD ESP,4 - cl's slot for the next call's argument, or a leftover) does not read r: in the "
      "straight run after it no operand reaches the slot, the callee's prototype and code take no stack "
      "word, and what follows the call takes the slot off by ADD ESP",
      why_matches(r"(EAX|ECX|EDX), which a caller may read"))
def push_unread(following, no_stack_args):
    """following: capstone instructions after the PUSH; no_stack_args(t): the direct callee t reads no stack word"""
    called = False
    for n, ins in enumerate(following):
        if n >= SLOT_WALK:
            return False
        m, ops = ins.mnemonic, ins.operands
        if m == "add" and called and ops[0].type == 1 and ops[0].reg == X86_ESP and ops[1].type == 2 and ops[1].imm >= 4:
            return True
        if m == "call" and not called:
            if ops[0].type != 2 or not no_stack_args(ops[0].imm & 0xFFFFFFFF):
                return False
            called = True
            continue
        rd, wr = ins.regs_access()
        if called or set(ins.groups or ()) & {1, 2, 3, 4, 5, 6, 7} or X86_ESP in rd or X86_ESP in wr:
            return False
    return False
