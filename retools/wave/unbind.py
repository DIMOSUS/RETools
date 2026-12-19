"""Moving a solution's sources off the original program's image: the mechanical rewrites (rt wave unbind ...).

strings - each binding of a string of the original (`const char <name>_<addr>[]`, a declaration with no definition the
          build links to the original's label) becomes source:
          - used only as the value of one-line accessors (`{ return [ns::]<name>_<addr>[ + k]; }`): the literal there;
          - used once: the literal at that use;
          - else: `inline constexpr char k<Name>[] = "...";` before the namespace block that declared it, the uses renamed.
          The text is the original's bytes at the address (plus the offset every use adds), decoded with the program's
          encoding (rt.json wave.strings): the solution compiles UTF-8 sources to that code page
          (/source-charset:utf-8 /execution-charset:...). Skipped and listed: a binding whose uses add different
          offsets, whose bytes are no text, or whose new name is taken.

Nothing is written without --apply. The judgement left (names of the shared constants, a literal better at its use)
belongs to the module's pass."""
import re
from collections import defaultdict
from pathlib import Path

from retools.wave.config import WaveError
from retools.wave.image import Image

DECL = re.compile(r'^[ \t]*(?:extern[ \t]+"C"[ \t]+|extern[ \t]+)const[ \t]+char[ \t]+(\w+?)_([0-9a-f]{8})[ \t]*\[[ \t]*\][ \t]*;'
                  r'[^\n]*\n', re.M)
ESCAPES = {"\\": "\\\\", '"': '\\"', "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def literal(text):
    """a C++ string literal of text; a hex escape is closed off when a hex digit follows it"""
    out, hexed = [], False
    for c in text:
        if c in ESCAPES:
            out.append(ESCAPES[c])
            hexed = False
        elif ord(c) < 0x20 or ord(c) == 0x7f:
            out.append(f"\\x{ord(c):02x}")
            hexed = True
            continue
        else:
            out.append('""' + c if hexed and c in "0123456789abcdefABCDEF" else c)
        hexed = False
    return '"' + "".join(out) + '"'


def text_at(img, at, encoding):
    raw = img.read(at, 2048)
    if b"\0" not in raw:
        return None
    s = raw.split(b"\0")[0]
    try:
        t = s.decode(encoding)
    except UnicodeDecodeError:
        return None
    if any(not (c.isprintable() or c in "\r\n\t") for c in t):
        return None
    return t


def files(cfg):
    return [p for p in sorted(cfg.include.rglob("*.h*")) + sorted(cfg.src.rglob("*.c*")) + sorted(cfg.src.rglob("*.h*"))
            if "unproven" not in p.parts]


def k_name(name):
    return "k" + name[:1].upper() + name[1:]


def strings(cfg, apply=False):
    img = Image(cfg.binary)
    encoding = (cfg.strings or {}).get("encoding", "ascii")
    raw = {p: p.read_bytes().decode("utf-8") for p in files(cfg)}
    crlf = {p for p, t in raw.items() if "\r\n" in t}  # written back with the line ends it had
    texts = {p: t.replace("\r\n", "\n") for p, t in raw.items()}
    decls = {}  # (name, addr) -> [(file, match)]
    for p, t in texts.items():
        for m in DECL.finditer(t):
            decls.setdefault((m.group(1), m.group(2)), []).append((p, m))
    use_re = {key: re.compile(r"(?:\b\w+::)*\b%s_%s\b(?:[ \t]*\+[ \t]*(\d+))?" % key) for key in decls}
    taken = set(re.findall(r"\b(k[A-Z]\w*)\b", "\n".join(texts.values())))
    plan, skipped = {}, []
    for key, where in sorted(decls.items(), key=lambda x: x[0][1]):
        uses = []
        for p, t in texts.items():
            spans = {(m.start(), m.end()) for _, m in where if _ == p}
            for u in use_re[key].finditer(t):
                if not any(a <= u.start() < b for a, b in spans):
                    uses.append((p, u))
        offsets = {int(u.group(1) or 0) for _, u in uses}
        if len(offsets) > 1:
            skipped.append((key, f"uses add different offsets {sorted(offsets)}"))
            continue
        k = offsets.pop() if offsets else 0
        text = text_at(img, int(key[1], 16) + k, encoding)
        if text is None:
            skipped.append((key, "no text there"))
            continue
        lit = literal(text)
        accessor = all(re.search(r"\{\s*return\s*$", texts[p][:u.start()][-80:]) and
                       re.match(r"\s*;\s*\}", texts[p][u.end():]) for p, u in uses)
        # a literal at each use: the one use, the accessors, a short text ("rb", "%s"), a text two headers declare
        if uses and (accessor or len(uses) == 1 or len(text) <= 16 or len({p for p, _ in where}) > 1):
            plan[key] = ("inline", lit, uses, None)
        elif not uses:
            plan[key] = ("unused", lit, uses, None)
        else:
            kn = k_name(key[0])
            if kn in taken:
                skipped.append((key, f"{kn} is taken"))
                continue
            taken.add(kn)
            plan[key] = ("constant", lit, uses, kn)
    count = defaultdict(int)
    for v in plan.values():
        count[v[0]] += 1
    print(f"{len(decls)} string bindings: {dict(count)}, {len(skipped)} skipped")
    for key, why in skipped:
        print(f"  skipped {key[0]}_{key[1]}: {why}")
    if not apply:
        return plan, skipped
    edits = defaultdict(list)  # file -> [(start, end, new text)]
    for key, (kind, lit, uses, kn) in plan.items():
        for p, m in decls[key]:
            new = ""
            if kind == "constant":
                indent = re.match(r"[ \t]*", m.group(0)).group(0)
                new = None  # placed before the enclosing namespace block below
                edits[p].append((m.start(), m.end(), ""))
                ns = list(re.finditer(r"^namespace[ \t]+\w+[ \t]*\n\{[ \t]*\n", texts[p][:m.start()], re.M))
                at = ns[-1].start() if ns and texts[p][ns[-1].end():m.start()].count("}") <= \
                    texts[p][ns[-1].end():m.start()].count("{") else m.start()
                edits[p].append((at, at, f"{indent if at == m.start() else ''}inline constexpr char {kn}[] = {lit};\n"
                                         + ("\n" if at != m.start() else "")))
            else:
                edits[p].append((m.start(), m.end(), new))
        for p, u in uses:
            edits[p].append((u.start(), u.end(), lit if kind == "inline" else kn))
    for p, es in edits.items():
        t = texts[p]
        for a, b, new in sorted(es, key=lambda e: (e[0], e[1]), reverse=True):
            t = t[:a] + new + t[b:]
        t = re.sub(r"\nnamespace[ \t]+native[ \t]*\n\{[ \t]*\n\}[ \t]*\n", "\n", t)  # a native block left empty
        p.write_bytes((t.replace("\n", "\r\n") if p in crlf else t).encode("utf-8"))
    print(f"{len(edits)} file(s) written")
    return plan, skipped


def run(cfg, a):
    if a.what == "strings":
        strings(cfg, a.apply)
        return 0
    raise WaveError(f"unbind {a.what}: not a rewrite of this tool")
