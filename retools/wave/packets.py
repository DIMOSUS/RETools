"""The packets of a wave (Packets): what a writer or a reviewer needs to read, gathered once. An agent re-reads its whole
context at every step, so most of its cost is the number of steps times the context it carries; look-ups one at a time
were half of the steps. Each part of a packet fits one read (PART characters).

A writer's (packets/<k>_<part>.md), for a batch: each function's prototype, callers, whether they read EAX, its
exception frame decoded, the listing without the code bytes and the pseudocode; every callee and global by the C++ name
the solution or the wave has for it, with the header that declares it, else the database's prototype or value; the
definitions of the classes the batch touches most.

A reviewer's (review_packets/<k>_<part>.md), for the functions the checker did not prove: where it stopped, the
writer's note, the instructions after each call (what decides whether a leftover register is read), the reconstruction,
the listing and the classes the sources use."""
import json
import re
import struct
from collections import Counter
from pathlib import Path

from retools.wave import eh, sources
from retools.wave.admit import record_base
from retools.wave.config import WaveError, rows, sha256
from retools.wave.image import Image, after_call, disassembler

PART = 48000  # characters a part holds: one read
CLASSES, REVIEW_CLASSES = 26000, 40000  # characters of class definitions a packet carries
NEAR = 0x1000  # functions this close are most likely of one module
THROW_NAMES = ("_CxxThrowException", "__CxxThrowException@8")


def parts_of(texts):
    """the texts joined into parts of at most PART characters (a longer text is a part of its own)"""
    out, cur = [], ""
    for t in texts:
        if cur and len(cur) + len(t) > PART:
            out.append(cur)
            cur = ""
        cur += t + "\n"
    return out + [cur]


def compact(listing):
    """a listing without the code bytes and with short addresses, types and names left out where the operand says them"""
    out = []
    for ln in listing.splitlines():
        m = re.match(r"^\s+0x(?:00)?([0-9a-f]{6,8})\s+[0-9a-f]+\s+(.*)$", ln)
        if m:
            t = re.sub(r"\bdword ptr |\bfloat ptr ", lambda x: "float " if "float" in x.group(0) else "", m.group(2))
            out.append(f"{m.group(1)} " + re.sub(r"\s*;\s*(FUN|DAT|LAB|PTR|s)_\S*$", "", t))
        elif "::override::" not in ln:
            out.append(re.sub(r"^LAB_(?:00)?", "L", ln))
    return "\n".join(out)


LINE = re.compile(r"^\s+0x([0-9a-f]{8})\s+([0-9a-f]+)\s")
TABLE = re.compile(r"JMP dword ptr \[\w+\*0x4 \+ 0x([0-9a-f]+)\]")


def holes(listing):
    """[(index of the line after it, start, end)] of the addresses a function's listing leaves out between two of its
    instructions: the bodies of a switch whose cases the database did not follow"""
    out, end = [], None
    for k, ln in enumerate(listing.splitlines()):
        m = LINE.match(ln)
        if m:
            at = int(m.group(1), 16)
            if end is not None and at > end:
                out.append((k, end, at))
            end = at + len(m.group(2)) // 2
    return out


def groups_by_size(items, size, groups):
    """the items (in their order: neighbours together) in at most `groups` groups about equal in code"""
    total, out = sum(map(size, items)), []
    for x in items:
        if not out or sum(map(size, out[-1])) >= total / groups and len(out) < groups:
            out.append([])
        out[-1].append(x)
    return out


class Packets:
    def __init__(self, cfg, wave=None, bridge=None):
        self.cfg, self.b, self.img = cfg, bridge or cfg.bridge(), Image(cfg.binary)
        self.wave = cfg.have_wave(wave) if wave else None
        self.h = headers(cfg, wave, self.img)
        self.src = sources.replaced_names(cfg.naming, cfg.src, *cfg.wave_sources())
        self.encoding = cfg.strings.get("encoding", "ascii")
        self.plain = re.compile(r"[ -~\r\n\t" + cfg.strings.get("letters", "") + "]*")
        self.throw = cfg.throw if cfg.throw is not None else self._throw()
        self._resolved = {}

    def _throw(self):
        for e in self.b.call("funclist"):
            if e[3].split("::")[-1] in THROW_NAMES:
                return int(e[0], 16)
        return None

    def resolve(self, ea):
        if ea not in self._resolved:
            self._resolved[ea] = self.b.call("resolve", at=hex(ea))
        return self._resolved[ea]

    # ---- names
    def cpp_name(self, ea):
        """a replacement's C++ name; a hook's (Class__Name_hook, a register convention) is the database's"""
        q = self.cfg.bare(self.src[ea])
        return (self.resolve(ea).get("name") or q) if q.endswith("_hook") else q

    def name(self, ea):
        """what to call the thing at an address"""
        r = self.resolve(ea)
        fn, block = r.get("function"), r.get("block") or ""
        if ea in self.src:
            h = self.h.at.get(ea)
            return f"{self.cpp_name(ea)} [C++{', ' + h[2] if h else ''}]"
        if ea in self.h.at:
            cls, decl, rel = self.h.at[ea]
            return f"{cls + ': ' if cls else ''}{decl} [{rel}]"
        if fn and int(fn["entry"], 16) == ea:
            return f"{r.get('signature') or fn['name']} [database]"
        if not fn and block.startswith((".rdata", ".data")):
            s = self.img.string(ea, self.encoding)
            if s is not None and self.plain.fullmatch(s):
                return json.dumps(s, ensure_ascii=False)
            for n, t, f in ((4, "float", "<f"), (8, "double", "<d")) if s is not None else ():
                tail = self.img.string(ea + n, self.encoding)  # (a number, then a string)
                if tail and tail.isascii() and tail.isprintable():
                    v = struct.unpack(f, self.img.read(ea, n))[0]
                    return f"{t} {v:g}; at +{n} the string {json.dumps(tail)}"
        if block == ".rdata":
            raw = self.img.read(ea, 8).ljust(8, b"\0")
            return (f"{r.get('name')} (dword 0x{self.img.dword(ea):x}, float {struct.unpack('<f', raw[:4])[0]:g}, "
                    f"double {struct.unpack('<d', raw)[0]:g})")
        return f"{r.get('name')} [unnamed, {r.get('block')}]"

    def local(self, ea):
        """a label inside a function, or code that is no function's entry: nothing to name"""
        r = self.resolve(ea)
        fn = r.get("function")
        return (r.get("name") or "").startswith("LAB_") or r.get("block") == ".text" and not (
            fn and int(fn["entry"], 16) == ea)

    # ---- one function
    def listing(self, addr):
        """(a function's whole listing, whether the database's leaves out code): the bodies of a switch's cases it does
        not follow are put in where they lie, each case named at its label"""
        text = self.b.call("dis", at=addr, count=0)["text"]
        lines, whole, cases = text.splitlines(), True, {}
        gaps, tables = holes(text), [int(m.group(1), 16) for m in TABLE.finditer(text)]
        ends = [int(m.group(1), 16) + len(m.group(2)) // 2 for ln in lines if (m := LINE.match(ln))]
        after = [t for t in tables if ends and t > ends[-1]]
        if after:  # cases behind the last instruction the database has: up to the table, which follows the code
            gaps.append((len(lines), ends[-1], min(after)))
        for table in tables:
            for k in range(256):
                to = self.img.dword(table + 4 * k)
                if not any(lo <= to < hi for _, lo, hi in gaps) and f"0x{to:08x}  " not in text:
                    break
                cases.setdefault(to, []).append(k)
        for k, lo, hi in reversed(gaps):
            if not any(lo <= to < hi for to in cases):
                continue  # (padding, a table)
            body = self.span(lo, hi)
            have = {int(m.group(1), 16) for m in map(LINE.match, body) if m}
            unread = sorted(t for t in cases if lo <= t < hi and t not in have)
            if unread:  # cases the database never disassembled: now it does
                for to in unread:
                    self.b.call("code", at=f"0x{to:08x}")
                body = self.span(lo, hi)
            at = k - 1 if lines[k - 1].startswith("LAB_") else k
            lines[at:at] = body
            whole = False
        if whole:
            return text, False
        out = []
        for ln in lines:
            m = LINE.match(ln)
            if m and int(m.group(1), 16) in cases:
                out.append("; case " + ", ".join(map(str, cases[int(m.group(1), 16)])) + " of the table:")
            out.append(ln)
        return "\n".join(out), True

    def span(self, lo, hi):
        """the listing's lines of the instructions at lo..hi, their labels with them"""
        n = sum(1 for _ in disassembler().disasm(self.img.read(lo, hi - lo), lo))
        out, label = [], []
        for ln in self.b.call("dis", at=f"0x{lo:08x}", count=n)["text"].splitlines():
            m = LINE.match(ln)
            if not m:
                label.append(ln)
                continue
            if lo <= int(m.group(1), 16) < hi:
                out += label + [ln]
            label = []
        return out

    def function(self, addr, size, refs, pseudocode=True):
        """a function's section; the addresses its listing names are counted into refs"""
        ea = int(addr, 16)
        abi = self.b.call("abi", at=addr)
        listing, filled = self.listing(addr)
        for a in re.findall(r"0x([0-9a-f]{6,8})\b", "\n".join(x[36:] for x in listing.splitlines())):
            v = int(a, 16)
            if v in self.img and not ea <= v < ea + size:
                refs[v] += 1
        xs = self.b.call("xrefs", at=addr, limit=40).get("items", [])
        callers = Counter(x.get("function") or "data" for x in xs if "Unwind" not in (x.get("function") or ""))
        data = [f"0x{int(x['from'], 16):08x}" for x in xs if x.get("type") == "DATA"]
        e = abi.get("eax_after_call") or {}
        used, unused, unclear = (e.get(k) or 0 for k in ("used", "unused", "unclear"))
        head = [f"## {addr} {abi.get('name')} ({size} bytes)", f"`{abi.get('signature')}`",
                f"EAX after the call: read by {used} callers, unread {unused}, unclear {unclear}"
                + (" -> void" if unused and not used and not unclear else ""),
                "Callers: " + (", ".join(n + (f" x{k}" if k > 1 else "") for n, k in callers.most_common(8)) or "none")
                + (f"; address stored at {', '.join(data[:4])}" if data else "")]
        if ea in self.h.at:
            head.append(f"The repository already binds it: {self.name(ea)} - reconstruct it under that clean name.")
        fr = eh.frame_text(self.img, listing, self.name, self.cfg.call_trace, self.throw, self.encoding)
        if fr:
            head.append("Frame: " + fr)
        if filled:
            head.append("The database does not follow this switch: its cases are in the listing, not in the pseudocode.")
        out = "\n".join(head) + f"\n\n```asm\n{compact(listing)}\n```\n"
        if not pseudocode:
            return out
        try:
            c = self.b.call("decomp", at=addr, timeout=60)["c"]
            c = re.sub(r"\n\s*\n", "\n", re.sub(r"/\*.*?\*/\n?", "", c, flags=re.S)).strip()
        except self.cfg.rt.RtError as x:
            c = f"(no pseudocode: {x})"
        return out + f"\n```c\n{c}\n```\n"

    def after_calls(self, ea, limit=14):
        """the instructions after each call of a function, up to the leftover register's fate"""
        xs = self.b.call("xrefs", at=hex(ea), limit=200).get("items", [])
        sites = [x for x in xs if "CALL" in x.get("type", "") and "Unwind" not in (x.get("function") or "")]
        data = [f"0x{int(x['from'], 16):08x}" for x in xs if x.get("type") == "DATA"]
        out = []
        for x in sites[:limit]:
            at = int(x["from"], 16)
            out.append(f"- {at:06x} in {x.get('function')}: " + "; ".join(after_call(self.img, at)))
        if len(sites) > limit:
            out.append(f"- and {len(sites) - limit} more call sites: `rt xrefs {ea:#x}`")
        if data:
            out.append(f"- called through a table: its address is at {', '.join(data[:6])}")
        return "\n".join(out) or "- no direct call sites"

    # ---- packets
    def definitions(self, order, limit):
        """(class definitions in that order up to limit characters, the classes left out)"""
        defs, size, left = [], 0, []
        for c in dict.fromkeys(order):
            if c in self.h.classes:
                t = self.h.text(c)
                if size + len(t) > limit:
                    left.append(c)
                else:
                    defs.append(t)
                    size += len(t)
        return defs, left

    def batch(self, batch):
        """a writer's packet of a batch's rows, in parts"""
        refs = Counter()
        fns = [self.function(r["addr"], r["size"], refs) for r in batch]
        own = {int(r["addr"], 16) for r in batch}
        calls, data, touched, near = [], [], Counter(), Counter()
        for ea, n in sorted(refs.items()):
            if ea in own or self.local(ea):
                continue
            (calls if self.resolve(ea).get("block") == ".text" else data).append(f"- `0x{ea:08x}` {self.name(ea)}")
            cls = self.h.at.get(ea, (None,))[0]
            if cls:
                touched[cls] += n
            elif ea in self.src and "::" in self.cfg.bare(self.src[ea]):
                touched[self.cfg.bare(self.src[ea]).split("::")[0]] += n
        for ea in own:  # the classes whose functions lie next to the batch
            for a, name in self.src.items():
                if abs(a - ea) < NEAR and "::" in self.cfg.bare(name):
                    near[self.cfg.bare(name).split("::")[0]] += 1
            for a, (cls, _, _) in self.h.at.items():
                if cls and abs(a - ea) < NEAR:
                    near[cls] += 1
        defs, left = self.definitions([c for c, _ in near.most_common(3)] + [c for c, _ in touched.most_common()],
                                      CLASSES)
        lo, hi = min(own) - 0x800, max(own) + 0x1000
        by = [f"- `0x{a:08x}` {self.name(a)}" for a in sorted(set(self.src) | set(self.h.at))
              if lo <= a <= hi and a not in own and a not in refs][:40]
        ref = ("# The batch's callees\n\n" + "\n".join(calls) + "\n\n# Its globals, constants and strings\n\n"
               + "\n".join(data)
               + ("\n\n# Neighbours the repository already names (same module, most likely)\n\n" + "\n".join(by) if by else "")
               + "\n\n# Classes the repository has (inline bodies left out)\n\n"
               + ("```cpp\n" + "\n\n".join(defs) + "\n```\n" if defs else "None the batch touches.\n")
               + (f"\nAlso touched: {', '.join(left)} (`rt wave class NAME`).\n" if left else ""))
        return parts_of([ref] + fns)

    def review(self, group, size, notes):
        """a reviewer's packet of a group's verdict rows, in parts"""
        refs, words, fns = Counter(), Counter(), []
        for r in group:
            src = Path(r["source"])
            code = sources.read(src).replace("\r", "")
            words.update(re.findall(r"\b[A-Z]\w+\b", code))
            diff = "\n".join(f"  {s}: {d[:420]}" for s, d in zip("AB", r.get("diff") or []))
            fns.append(f"{self.function(r['addr'], size.get(r['addr'], 0), refs, pseudocode=False)}\n"
                       f"**The checker:** {r['verdict']}: {' '.join((r.get('why') or '').split())[:500]}\n{diff}\n\n"
                       f"**The writer:** {notes.get(r['addr'], {}).get('note') or '-'}\n\n"
                       f"**After each call:**\n{self.after_calls(int(r['addr'], 16))}\n\n"
                       f"**The reconstruction** `{src.as_posix()}` (SHA-256 {sha256(src)}):\n\n```cpp\n{code.strip()}\n```\n")
        own = {int(r["addr"], 16) for r in group}
        names = [f"- `0x{a:08x}` {self.name(a)}" for a in sorted(refs) if a not in own and not self.local(a)]
        defs, _ = self.definitions([c for c, _ in words.most_common()], REVIEW_CLASSES)
        return parts_of(["# What the listings name\n\n" + "\n".join(names) + "\n\n# The classes the sources use (inline "
                         "bodies left out)\n\n" + ("```cpp\n" + "\n\n".join(defs) + "\n```\n" if defs else "None.\n")] + fns)


def headers(cfg, wave=None, img=None):
    """the Headers of the solution, a wave's first"""
    img = img or Image(cfg.binary)
    return sources.Headers(([cfg.wave(wave) / "include"] if wave else []) + [cfg.include], cfg.naming, img.__contains__)


def show_classes(cfg, names, wave=None):
    """the definitions of classes, for what a packet does not hold"""
    h = headers(cfg, wave)
    for c in names:
        print(h.text(c) if c in h.classes else f"// no class {c} in the headers")


def _write(cfg, folder, k, parts):
    folder.mkdir(parents=True, exist_ok=True)
    for old in folder.glob(f"{k}_*.md"):
        old.unlink()
    out = []
    for i, t in enumerate(parts, 1):
        p = folder / f"{k}_{i}.md"
        p.write_text(t, encoding="utf-8")
        out.append(cfg.rel(p))
    return out


def _quoted(paths):
    return ", ".join(f"`{p}`" for p in paths)


def writers(cfg, wave):
    """packets/<k>_<part>.md, prompts/<k>.md and WRITER.md (the guide with the project's values) of every batch"""
    p = Packets(cfg, wave)
    w = p.wave
    all_ = [(int(bf.stem.split("_")[1]), rows(bf)) for bf in sorted(w.glob("batch_*.jsonl"))]
    if not all_:
        raise WaveError(f"no batch in {w}: rt wave batches {wave} first")
    record_base(cfg, w)
    (w / "prompts").mkdir(exist_ok=True)
    (w / "WRITER.md").write_text(cfg.template("WRITER.md", WAVE=wave), encoding="utf-8")
    ranges = {k: f"`{b[0]['addr']}…{b[-1]['addr']}`" for k, b in all_}
    for k, b in all_:
        parts = p.batch(b)
        names = _write(cfg, w / "packets", k, parts)
        others = [r for i, r in ranges.items() if i != k]
        (w / "prompts" / f"{k}.md").write_text(cfg.template(
            "PROMPT_WRITE.md", WAVE=wave, K=k, COUNT=len(b), FIRST=b[0]["addr"], LAST=b[-1]["addr"],
            OTHERS=len(others), RANGES=", ".join(others) or "none", PACKETS=_quoted(names)), encoding="utf-8")
        print(f"writer {k}: {len(b)} functions, {sum(r['size'] for r in b)} bytes -> {len(names)} part(s), about "
              f"{sum(map(len, parts)) // 3000}k tokens -> prompts/{k}.md")


def reviewers(cfg, wave, groups, only=()):
    """review_packets/<k>_<part>.md, prompts/review_<k>.md and REVIEWER.md for what the checker did not prove, in
    groups of about equal code; with `only` those entries, for reviewers of their own (a second pass after a fix)"""
    p = Packets(cfg, wave)
    w = p.wave
    notes = {r["addr"]: r for q in w.glob("report_*.jsonl") for r in rows(q)}
    size = {r["addr"]: r["size"] for q in w.glob("batch_*.jsonl") for r in rows(q)}
    todo = sorted((r for r in rows(w / "verdicts.jsonl")
                   if (r["addr"] in only if only else r["verdict"] != "proven")), key=lambda r: r["addr"])
    if not todo:
        print("nothing to review")
        return
    first = len(list(w.glob("review_*.jsonl"))) + 1 if only else 1
    (w / "prompts").mkdir(exist_ok=True)
    (w / "REVIEWER.md").write_text(cfg.template("REVIEWER.md", WAVE=wave), encoding="utf-8")
    for old in (w / "review_packets").glob("*.md"):
        old.unlink()
    for k, g in enumerate(groups_by_size(todo, lambda r: size.get(r["addr"], 0), groups), first):
        parts = p.review(g, size, notes)
        names = _write(cfg, w / "review_packets", k, parts)
        (w / "prompts" / f"review_{k}.md").write_text(
            cfg.template("PROMPT_REVIEW.md", WAVE=wave, K=k, COUNT=len(g), PACKETS=_quoted(names)), encoding="utf-8")
        print(f"reviewer {k}: {len(g)} functions, {sum(size.get(r['addr'], 0) for r in g)} bytes -> {len(names)} "
              f"part(s), about {sum(map(len, parts)) // 3000}k tokens -> prompts/review_{k}.md")


def one_review(cfg, source, entries):
    """a review packet of any source of the solution, printed: for a function outside a wave (wave packets --review
    does a wave's)"""
    p = Packets(cfg)
    src = Path(source).resolve()
    have = dict(sources.replacements(sources.read(src), cfg.naming))
    eas = [int(x, 16) for x in entries] or sorted(have)
    if not eas or set(eas) - set(have):
        raise WaveError(f"{source} replaces {', '.join(f'0x{x:08x}' for x in have) or 'nothing'}")
    sizes = {int(e[0], 16): int(e[1]) for e in p.b.call("funclist")}
    group = [{"addr": f"0x{ea:08x}", "source": str(src), "verdict": "not run", "why": "rt wave prove checks it"}
             for ea in eas]
    print("\n".join(p.review(group, {f"0x{ea:08x}": sizes.get(ea, 0) for ea in eas}, {})))
