"""The pairs of rt pair match by their decompilations (rt pair diff): what differs between the two builds' code.

Input: RtExportDecomp's exports of both databases (functions.tsv and one .c per function) and the pairs. Both texts
of a pair are normalized:
- comments and the signature line out (the parameters' names may be one side's guess);
- Ghidra's own names (iVar1, local_14, param_2, in_ECX, unaff_ESI, auStack_..) and the parameters numbered v0, v1..
  by first appearance; local declarations out (the types are each database's choice);
- casts out; FUN_/DAT_/PTR_/LAB_.. names with an address of the other build -> the name of the pair's side the
  names come from (functions by the pairs, globals by globals.tsv); string labels s_text_<address> -> s_text;
then compared, finer to coarser, and a pair gets the first class that holds:
  same       the normalized texts are equal;
  layout     equal once every struct offset (`+ 0x..` in a pointer sum, field_0x.., ->field, .field) is a placeholder;
  library    every line they differ in touches the standard library (another compiler inlines what one calls);
  consts     equal once every number is a placeholder;
  structure  the rest (inlining, other code, a wrong pair).
Standard library only."""
import csv
import difflib
import re
from collections import Counter
from pathlib import Path

# Ghidra's own names: iVar1, pCVar3, uVar1_2 (a piece), local_14, local_res8, param_2, uStack_8, auStack_14,
# in_EAX / in_FS_OFFSET / in_stack_0000000c, unaff_ESI, extraout_ECX
AUTO_NAME = (r"(?:[a-z]{1,4}[A-Z]?Var\d+(?:_\d+)?|local_res[0-9a-f]+|local_[0-9a-f]+|param_\d+|[a-z]{1,4}Stack_[0-9a-f]+|"
             r"in_(?:[A-Z][A-Z0-9_]*|stack_[0-9a-f]+)|unaff_[A-Za-z0-9_]+|extraout_[A-Za-z0-9_]+)")
AUTO = re.compile(r"\b" + AUTO_NAME + r"\b")
TYPEWORD = r"(?:const |volatile |unsigned |signed |struct |enum )*[A-Za-z_][\w:]*(?: ?\*+)?"
# a statement of two words is not a declaration: `return 1;`, `goto LAB_x;`, `delete p;`, `throw e;`
STATEMENT = r"(?!(?:return|goto|delete|throw|case|else|do|new|sizeof|co_return|co_yield|co_await)\b)"
DECLARATION = re.compile(STATEMENT + TYPEWORD + r"\s+\*?[A-Za-z_]\w*(\s*\[\w+\])?;")
# a cast: a type in parentheses before an operand - not a variable of Ghidra's own in parentheses
CAST = re.compile(r"\((?!" + AUTO_NAME + r"\))(?:" + TYPEWORD + r")\)(?=\s*[\w(*&-])")
ADDRNAME = re.compile(r"\b(FUN|DAT|PTR|LAB|SUB|switchD|caseD|code|thunk_FUN|PTR_FUN|PTR_DAT|BYTE|WORD|DWORD|"
                      r"QWORD|float|double|UNK)_([0-9a-f]{8})\b")
STRLAB = re.compile(r"\b(s|u)_(\w*?)_([0-9a-f]{8})\b")
NUM = re.compile(r"\b(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?(?:e[+-]?\d+)?)\b")
OFFSET = re.compile(r"(\+ ?)(0x[0-9a-fA-F]+|\d+)(?=\s*\))|\bfield\d*_0x[0-9a-f]+\b|(?<=->)\w+|(?<=\.)[A-Za-z_]\w*")
STD_MARK = (r"\bstd::|basic_string|_Myres|_Mysize|_Bx|\b(?:_Ptr|_Buf|c_str)\b|\boperator_new\b|\boperator_delete\b|"
            r"\b_?(?:malloc|free|memcpy|memmove|memset|strlen|strcmp)\b")
CLASSES = ("same", "layout", "library", "consts", "structure")


def library_mark(namespaces=()):
    """the pattern of a line that touches the library: std's own names and calls into the namespaces given"""
    ns = "|".join(re.escape(n) for n in namespaces)
    return re.compile(STD_MARK + (rf"|\b(?:{ns})::" if ns else ""))


def library_only(la, lb, mark):
    """every line the texts differ in matches mark, and there is such a line (a brace or an empty line is none)"""
    changed = []
    for op, i1, i2, j1, j2 in difflib.SequenceMatcher(None, la, lb, autojunk=False).get_opcodes():
        if op != "equal":
            changed += la[i1:i2] + lb[j1:j2]
    changed = [x for x in changed if x.strip() not in ("", "{", "}", "};", "else {", "} else {")]
    return bool(changed) and all(mark.search(x) for x in changed)


def read_export(d):
    """{address: row} of an export's functions.tsv (address, size, namespace, name, file)"""
    with open(Path(d) / "functions.tsv", encoding="utf-8", newline="") as f:
        return {int(r["address"], 16): r for r in csv.DictReader(f, delimiter="\t")}


def qualified(r):
    ns = r["namespace"]
    return f"{ns}::{r['name']}" if ns and ns != "Global" else r["name"]


def normalize(text, addr_map):
    """the normalized body (see the module's docstring); addr_map {address: the name it stands for}"""
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"//[^\n]*", " ", text)
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    params = set()
    if "{" in lines:  # the signature: everything before the first line that is "{"
        sig = " ".join(lines[:lines.index("{")])
        inner = sig[sig.find("(") + 1:sig.rfind(")")]
        params = {m.group(1) for m in re.finditer(r"(\w+)\s*(?:,|$)", inner.strip())} - {"void"}
        lines = lines[lines.index("{"):]
    lines = [ln for ln in lines if not DECLARATION.fullmatch(ln)]
    body = "\n".join(lines)
    body = ADDRNAME.sub(lambda m: addr_map.get(int(m.group(2), 16), f"{m.group(1)}_{m.group(2)}"), body)
    body = STRLAB.sub(lambda m: f"{m.group(1)}_{m.group(2)}", body)
    for _ in range(3):
        body = CAST.sub("", body)
    names = {}
    pat = AUTO if not params else re.compile(AUTO.pattern + r"|\b(?:" + "|".join(map(re.escape, params)) + r")\b(?!\s*::)")
    body = pat.sub(lambda m: names.setdefault(m.group(0), f"v{len(names)}"), body)
    return re.sub(r"[ \t]+", " ", body)


def classify(na, nb, mark):
    if na == nb:
        return "same"
    fa, fb = OFFSET.sub("_F_", na), OFFSET.sub("_F_", nb)
    if fa == fb:
        return "layout"
    if library_only(fa.splitlines(), fb.splitlines(), mark):
        return "library"
    if NUM.sub("_N_", fa) == NUM.sub("_N_", fb):
        return "consts"
    return "structure"


def read_pairs(path):
    """[(from, to, name)] of a pairs.tsv (the first three columns; a header line is skipped)"""
    out = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        p = line.split("\t")
        if len(p) >= 3 and p[0].lower().startswith("0x"):
            out.append((int(p[0], 16), int(p[1], 16), p[2]))
    return out


def read_globals(path):
    out = {}
    if Path(path).exists():
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            p = line.split("\t")
            if len(p) >= 2 and p[0].lower().startswith("0x"):
                out[int(p[0], 16)] = int(p[1], 16)
    return out


def diff(from_dir, to_dir, pairs, globals_map, out, library=()):
    """classes.tsv (from, to, name, class, similarity, from_lines, to_lines) and diff/<from>.diff for every pair
    that is not `same`, into the folder out; returns Counter of the classes. Pairs whose name's namespace is in
    library are left out (another compiler's library is other code)"""
    from_dir, to_dir, out = Path(from_dir), Path(to_dir), Path(out)
    (out / "diff").mkdir(parents=True, exist_ok=True)
    A, B = read_export(from_dir), read_export(to_dir)

    def own_name(a):
        return f"FUN_{a:08x}" if A[a]["name"].startswith("FUN_") else qualified(A[a])
    to2from = {b: own_name(a) for a, b, _ in pairs if a in A}
    for x, y in globals_map.items():
        to2from.setdefault(y, f"DAT_{x:08x}")
    self_map = {a: own_name(a) for a in A}
    mark = library_mark(library)
    rows = []
    for a, b, name in pairs:
        if a not in A or b not in B or name.split("::")[0] in library:
            continue
        ta = (from_dir / A[a]["file"]).read_text(encoding="utf-8", errors="replace")
        tb = (to_dir / B[b]["file"]).read_text(encoding="utf-8", errors="replace")
        na, nb = normalize(ta, self_map), normalize(tb, to2from)
        cls = classify(na, nb, mark)
        la, lb = na.splitlines(), nb.splitlines()
        sim = difflib.SequenceMatcher(None, la, lb, autojunk=False).ratio()
        if cls != "same":
            d = difflib.unified_diff(la, lb, f"from {a:08x} {name}", f"to {b:08x}", n=5, lineterm="")
            (out / "diff" / f"{a:08x}.diff").write_text("\n".join(d) + "\n", encoding="utf-8")
        rows.append((f"0x{a:08x}", f"0x{b:08x}", name, cls, f"{sim:.3f}", len(la), len(lb)))
    with open(out / "classes.tsv", "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, delimiter="\t", lineterminator="\n")
        w.writerow(("from", "to", "name", "class", "similarity", "from_lines", "to_lines"))
        w.writerows(rows)
    return Counter(r[3] for r in rows)
