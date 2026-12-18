"""End to end on a copy of a project's Ghidra base (default: selftest): writes of every kind, a dry run, a bridge
restart, undo (and its refusal when the base changed since), the journal replayed into a fresh import of the same
binary, a journal of another program refused. Nothing of the source project is changed; the copies are removed.
The project's binary is any x86 program (`setup.cmd --selftest` makes the selftest project from one): it needs
Ghidra, at least 160 functions (the test works on the 150th to 160th), one of 64 bytes or more, and the Ghidra
analysis done; the checks on MSVC idioms and on thiscall functions run when the program has such code.

    .venv\\Scripts\\python.exe tests\\integration.py [--project selftest] [--keep]
"""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import rt  # noqa: E402

FAILS = []
MULTI = "first\n\n# Important finding\nlast"  # a comment with Markdown in it


def check(cond, what):
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        FAILS.append(what)


def rtcli(*args):
    r = subprocess.run([sys.executable, str(ROOT / "rt.py"), *args], capture_output=True, text=True, encoding="utf-8")
    return r.returncode, r.stdout + r.stderr


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--project", default="selftest")
    ap.add_argument("--keep", action="store_true", help="keep the copies")
    a = ap.parse_args()
    src = rt.load_project(a.project)
    binary = src.get("binary")
    if not binary or not Path(binary).exists():
        sys.exit(f"{a.project}: needs a project made by rt new (its binary for the fresh import)")
    it, it2, it3 = "_it", "_it2", "_it3"
    for n in (it, it2, it3):
        if rt.project_dir(n).exists():
            c = rt.load_project(n) if (rt.project_dir(n) / "rt.json").exists() else None
            if c:
                rt.stop_bridge(c)
            shutil.rmtree(rt.project_dir(n))
    rt.stop_bridge(src)  # a consistent copy
    d = rt.project_dir(it)
    shutil.copytree(src["ghidra_dir"], d / "ghidra")
    rt.save_project(it, {"ghidra_dir": str(d / "ghidra"), "ghidra_project": src["ghidra_project"],
                         "program": src["program"], "binary": binary, "journal": str(d / "names.csv")})
    cfg = rt.load_project(it)
    b = rt.start_bridge(cfg, quiet=True)
    try:
        info = b.call("info")
        sha, base = info["sha256"], int(info["image_base"], 16)
        check(bool(sha), f"identity: sha256 {sha[:12]}...")
        fn = b.call("functions", limit=400)["items"]
        f1, f2 = fn[150]["entry"], fn[151]["entry"]   # two functions of the program to work on
        lbl = hex(int(f1, 16) + 1)                    # a label inside f1 (any address)
        f3, f4 = fn[152]["entry"], fn[153]["entry"]
        f5, f6 = fn[154]["entry"], fn[155]["entry"]   # register prototypes
        f7 = next(f["entry"] for f in fn[156:] if f["size"] >= 64)    # split by mkfunc, joined again by merge

        # --- what a journal replay must keep (written first: the undo checks below take the newest requests)
        b.call("rename", at=f5, name="IT::Usercall")  # the fresh import (no analysis) gets these functions by name
        b.call("rename", at=f6, name="IT::Plain")
        b.call("rename", at=f7, name="IT::Whole")
        g_at = next((hex(int(blk["start"], 16) + 0x40) for blk in b.call("info")["blocks"]
                     if blk["name"].lower() in (".data", "data") and blk["perm"].startswith("rw")), None)
        if g_at:  # a named global (settype IT_S below): the header gives it as a typed reference
            b.call("rename", at=g_at, name="IT::g_S", kind="label")
        # switches: the cases of a table switch, read from the decompiler or the JMP's table; labels + joins (written
        # here, before the undo checks, which take the newest rename requests)
        jmp = next((h for h in b.call("insn", regex=r"^JMP dword ptr \[\w+\*0x4 \+ 0x", limit=50)
                    if "address" in h and b.call("resolve", at=h["address"]).get("function")), None)
        if jmp:
            f8 = b.call("resolve", at=jmp["address"])["function"]["entry"]
            b.call("rename", at=f8, name="IT::Switch")  # the fresh import gets it (its flow lines need it)
            cs = b.call("cases", at=jmp["address"])["switches"][0]
            targets = sorted({c["target"] for c in cs["cases"]})
            check(cs["switch"] == jmp["address"] and len(cs["cases"]) >= 2, f"cases: {len(cs['cases'])} cases at {jmp['address']}")
            whole = b.call("cases", at=f8)["switches"]
            check(any(s["switch"] == jmp["address"] for s in whole), f"cases: the function's switches ({len(whole)})")
            t8 = targets[-1]
            b.call("mkfunc", at=t8)  # a case made its own function: apply must refuse to take it in
            try:
                b.call("cases", at=jmp["address"], apply=True, prefix="IT")
                check(False, "cases --apply refuses a target that is a function's entry")
            except rt.RtError as e:
                check("merge it first" in str(e), "cases --apply refuses a target that is a function's entry")
            b.call("merge", at=t8, parent=f8)
            r = b.call("cases", at=jmp["address"], apply=True, prefix="IT")
            names8 = [b.call("resolve", at=t).get("name") or "" for t in targets]
            check(r["labelled"] >= 1 and all(n.startswith("IT::case_") or not n.startswith("FUN_") for n in names8)
                  and any(n.startswith("IT::case_") for n in names8), f"cases --apply: {r['labelled']} labels ({names8[:2]})")
            fl = b.call("flow", at=jmp["address"], to=t8)
            check(fl["contains"], "flow: a jump reference, the target inside the function")
        # adapters the header makes for register functions: a high byte argument, results in ST0 and in EDX:EAX
        # (run by tests/run_adapters.py against stubs that return as the functions do: purges that fit their arguments)
        free = [x["entry"] for x in fn[300:] if x["entry"] not in (f7, locals().get("f8"))]
        purge_of = {x: b.call("resolve", at=x).get("stack_purge") for x in free[:80]}
        f9 = next(x for x in free if purge_of.get(x) in (0, 4))
        f10, f11, f12, f13 = [x for x in free if purge_of.get(x) == 0 and x != f9][:4]
        for at, nm, proto in ((f9, "IT::HighByte", "int __usercall X@<eax>(char x@<ah>, int y@<ebx>, int z)"),
                              (f10, "IT::X87", "float10 __usercall X@<ST0>(int x@<ecx>)"),  # C++ sees a double
                              (f11, "IT::Pair", "longlong __usercall X(int x@<esi>)"),
                              (f12, "IT::EbpRet", "int __usercall X@<ebp>(int x@<ecx>)"),
                              (f13, "IT::VarArgs", "int __usercall X@<eax>(int count@<ecx>, ...)")):
            b.call("rename", at=at, name=nm)
            b.call("signature", at=at, prototype=proto)
        if g_at:  # an array of arrays as a global
            b.call("rename", at=hex(int(g_at, 16) + 0x80), name="IT::g_M", kind="label")
            b.call("settype", at=hex(int(g_at, 16) + 0x80), type="int[2][3]")
        b.call("comment", at=f3, text=MULTI, type="post")            # blank and '#' lines inside a CSV field
        b.call("comment", at=f3, text="old plate", type="plate")     # then a newer plate through rename -c
        b.call("rename", at=f3, name="IT::Newest", comment="new plate")
        b.call("rename", at=f4, name="IT::Older", comment="first plate")  # and the other way round
        b.call("comment", at=f4, text="second plate", type="plate")
        b.call("field", struct="IT_M", offset=0, type="int[2][3]", name="matrix")  # nested arrays as C
        b.call("field", struct="IT_M", offset=24, type="int *[4]", name="ptrs")
        b.call("field", struct="IT_PA", offset=0, type="int[3] *", name="ptr", size=16)  # pointers to arrays
        b.call("field", struct="IT_PA", offset=4, type="int", name="tag")             # beside a plain field
        b.call("field", struct="IT_PA", offset=8, type="int[3] *[2]", name="aptr")
        pa_fields = b.call("type", name="IT_PA").get("fields", [])

        # --- writes
        b.call("rename", at=f1, name="IT::Fn", comment="функция проверки")
        b.call("rename", at=lbl, name="IT::lbl", kind="label")
        b.call("comment", at=f1, text="конец строки", type="eol")
        b.call("signature", at=f1, prototype="int __stdcall X(GUID *iid, float dt)")
        # register arguments (IDA's __usercall): a char narrows its register, the rest go on the stack in order;
        # a pointer to an unknown type gets a placeholder; a scoped type name and a C comment are taken too
        # the purge the RETs show (Ghidra's own may be unknown before a signature: then the RETs' is set)
        rets5 = {h["text"].strip() for h in b.call("insn", regex=r"^RET", at=f5) if "text" in h}
        purge5 = (0 if rets5 == {"RET"} else int(next(iter(rets5)).split()[1], 16)) if len(rets5) == 1 \
            else b.call("resolve", at=f5).get("stack_purge")
        r = b.call("signature", at=f5, prototype="int __usercall Ns::X@<eax>(int a@<ecx>, // count\n char b@<edx>, "
                                                 "IT_Unknown *p, IT_Ns::Str *s /* in */, int c)")  # replayed below
        check(r.get("placeholders") == ["IT_Unknown", "IT_Ns_Str"], f"usercall: placeholders {r.get('placeholders')}")
        want = ["return: EAX:4", "a: ECX:4", "b: DL:1", "p: Stack[0x4]:4", "s: Stack[0x8]:4", "c: Stack[0xc]:4"]
        check(r.get("storage") == want, f"usercall: storage {r.get('storage')}")
        # the layout declared later: the placeholder the prototype made gives way to it everywhere
        d_ = b.call("declare", c="struct IT_Unknown { int a; int b; };")
        t_ = b.call("type", name="IT_Unknown")
        check(any("placeholder replaced" in x for x in d_.get("result", d_)) and t_.get("type") == "/IT_Unknown"
              and t_.get("size") == 8,
              f"declare: a placeholder of rt sig replaced by the declared type ({d_}, {t_.get('type')})")
        check(b.call("resolve", at=f5).get("stack_purge") == purge5, "usercall: the RETs' stack purge kept")
        # a declaration that only refers to a structure the program has (a pointer, a forward one) leaves it as it is
        b.call("declare", c="struct IT_Unknown; struct IT_Holder { struct IT_Unknown *p; int n; };")
        t_ = b.call("type", name="IT_Unknown")
        check(t_.get("size") == 8 and len(t_.get("fields", [])) == 2,
              f"declare: a structure only referred to keeps its fields ({t_.get('size')}, {len(t_.get('fields', []))})")
        # purge_types: the unused types of the pattern go, the used ones (IT_Unknown: f5's prototype) stay
        b.call("declare", c="struct IT_Orphan { int x; };")
        p_ = b.call("purge_types", regex=r"^/IT_(Orphan|Unknown)$", dry=True)
        check(p_["types"] == ["/IT_Orphan"], f"purge_types --dry: only the unused one ({p_['types']})")
        b.call("purge_types", regex=r"^/IT_Orphan$")
        check(b.call("purge_types", regex=r"^/IT_Orphan$", dry=True)["removed"] == 0
              and b.call("type", name="IT_Unknown").get("size") == 8, "purge_types: removed, the used one kept")
        # from any convention to registers: the arguments as given, no hidden this of a __thiscall before
        for prev in ("int __thiscall X(void *this, int a)", "int __fastcall X(int a, int b)", "int __stdcall X(int a)"):
            b.call("signature", at=f6, prototype=prev)
            r = b.call("signature", at=f6, prototype="IT_A::B::C * __usercall X@<eax>(int a@<ecx>, int b@<edx>, "
                                                     "IT_A::B::C *p)")  # a nested name, whole
            check(r.get("storage") == ["return: EAX:4", "a: ECX:4", "b: EDX:4", "p: Stack[0x4]:4"]
                  and r.get("convention") == "unknown", f"usercall after {prev.split()[1]}: {r.get('storage')}")
        r = b.call("signature", at=f6, prototype="const IT_Ns::Str * __usercall X(const char *s@<eax>, "
                                                 "void (__stdcall *cb)(Node *, int), int n)")  # what Ghidra's parser refuses
        check(r.get("storage") == ["return: EAX:4", "s: EAX:4", "cb: Stack[0x4]:4", "n: Stack[0x8]:4"],
              f"usercall: const, A::B returned, a function pointer argument with its own convention ({r.get('storage')})")
        b.call("signature", at=f6, prototype="void __userpurge X(int a@<esi>)")
        for bad, why in (("int __usercall X(int a@<zz>)", "no register zz"),
                         ("int __usercall X(int a, int b@<ecx>, int c@<ecx>@<edx>)", "two registers"),
                         ("int __thiscall X(void *t@<ecx>)", "with __thiscall"),
                         ("longlong __usercall X(longlong a@<eax>)", "do not fit"),
                         ("int __usercall X(int a@<eax>, char b@<al>)", "a and b share EAX")):
            try:
                b.call("signature", at=f6, prototype=bad)
                check(False, f"usercall refused: {why}")
            except rt.RtError as e:
                check(why in str(e), f"usercall refused: {why} ({str(e)[:70]})")
        b.call("signature", at=f6, prototype="int __cdecl X(int a)")
        check("storage" not in b.call("resolve", at=f6), "a plain prototype after a register one: storage back to the convention")
        try:  # a pointer return written against the name, no convention between them (libxml2's headers)
            b.call("signature", at=f6, prototype="char *X(void *node, char *name)", log=False)
            check("char *" in b.call("resolve", at=f6).get("signature", ""), "sig: 'char *name(' is taken")
        except rt.RtError as e:
            check(False, f"sig: 'char *name(' is taken ({str(e)[:80]})")
        b.call("signature", at=f6, prototype="int __cdecl X(int a)", log=False)
        # code outside functions; a function split by a mkfunc in its middle and joined again; data made a function
        g = b.call("gaps", limit=100000)
        check(set(g.get("total", {})) >= {"ranges", "bytes", "padding", "data", "undefined", "instruction_bytes"}
              and not g["truncated"] and all("function" not in b.call("resolve", at=it["start"]) for it in g["items"][:5]),
              f"gaps: ranges outside every function ({g['total']['ranges']}, {g['total']['bytes']} bytes)")
        size7 = b.call("resolve", at=f7)["function"]["size"]
        y7 = re.findall(r"^\s+(0x[0-9a-f]+)\s", b.call("dis", at=f7, count=6)["text"], re.M)[3]  # the 4th instruction
        b.call("signature", at=f7, prototype="int __cdecl X(int parentArg)")
        b.call("mkfunc", at=y7)
        b.call("signature", at=y7, prototype="void __stdcall X(char *fragmentArg, int second)")  # stale once merged
        split = b.call("resolve", at=f7)["function"]["size"]
        m = b.call("merge", at=y7, parent=f7)
        r7 = b.call("resolve", at=y7)
        check(split < size7 and m["removed"] and m["contains"] and r7["function"]["entry"] == f7
              and r7["function"]["size"] == size7, f"merge: split {size7} -> {split}, joined -> {r7['function']['size']}")
        check("parentArg" in r7["signature"] and r7["convention"] == "__cdecl", f"merge: the parent keeps its prototype ({r7['signature']})")
        try:  # a journal record (exact: true) names an entry: one that is only inside a function is refused
            b.call("signature", at=y7, prototype="void __stdcall X(char *fragmentArg, int second)", exact=True)
            check(False, "replayed signature on a merged-away entry refused")
        except rt.RtError as e:
            check("no function starts at" in str(e), "replayed signature on a merged-away entry refused")
        stale = d / "stale_signatures.csv"  # the same through rt apply, also with --journal (logging on)
        stale.write_text(f"address,function,prototype\n{y7},X,void __stdcall X(char *fragmentArg, int second)\n", encoding="utf-8")
        rc, out = rtcli("-p", it, "apply", str(stale), "--journal")
        r7 = b.call("resolve", at=y7)
        check(rc != 0 and "no function starts at" in out and "parentArg" in r7["signature"] and r7["convention"] == "__cdecl",
              f"apply --journal of a stale signature: refused, the parent unchanged ({r7['signature']})")
        stale.unlink()
        gx = next((it for it in b.call("gaps", code=True, limit=100000)["items"] if it["instructions"] and "entry" in it), None)
        if gx:
            b.call("mkfunc", at=gx["entry"])
            m = b.call("merge", at=gx["entry"], data=True)
            r = b.call("resolve", at=gx["entry"])
            check("function" not in r and m["cleared"] > 0 and r.get("code_unit", "??").startswith("??"),
                  f"merge --data: function removed, {m['cleared']} bytes cleared ({r.get('code_unit')})")
        # basic blocks (rt_equiv counts a run's coverage against them): in order, apart, the first at the entry
        bl = [(int(s, 16), int(e, 16)) for s, e in b.call("blocks", at=hex(int(f7, 16) + 1))["blocks"]]
        check(bl and bl[0][0] == int(f7, 16) and all(s < e for s, e in bl)
              and all(bl[i][1] <= bl[i + 1][0] for i in range(len(bl) - 1)), f"blocks: {len(bl)} of {f7}, apart, in order")
        ext = b.call("externals")  # rt_equiv's boundary: the imports' conventions and stack bytes
        check(ext and all({"library", "name", "convention", "stack_bytes"} <= set(e) for e in ext)
              and any(e["stack_bytes"] > 0 for e in ext), f"externals: {len(ext)} imports with their stack bytes")
        # the calling convention from the code: one function, a page, and every suggestion is a prototype sig takes
        one = b.call("abi", at=f1)
        check({"input_registers", "stack_inputs", "stack_purge", "callers_set", "suggested", "confidence"} <= set(one),
              f"abi: one function ({one.get('suggested')}, {one.get('confidence')})")
        page = b.call("abi", limit=12)
        check(len(page["items"]) == 12 and page["truncated"] and "next" in page, "abi: a page, with where the next starts")
        nxt = b.call("abi", start=page["next"], limit=1)["items"][0]["entry"]
        check(int(nxt, 16) > int(page["items"][-1]["entry"], 16), "abi: the next page continues after the last one")
        bad_sig = []
        for row in page["items"]:
            if "suggested" not in row:
                continue
            try:
                b.call("signature", at=row["entry"], prototype=row["suggested"], log=False)  # not journaled: no replay
            except rt.RtError as e:
                bad_sig.append(f"{row['entry']} {row['suggested']}: {str(e)[:60]}")
        check(not bad_sig, f"abi: every suggestion is a prototype rt sig takes {bad_sig[:2]}")
        # applied, a suggestion puts as many arguments where the analysis saw them (a __thiscall: this in ECX, then
        # the stack ones - no second ECX argument)
        own = {f1, f2, f3, f4, f5, f6, f7, f9, f10, f11, f12, locals().get("f8")}  # this test's own functions
        wide = [r for r in b.call("abi", limit=400)["items"] if r["entry"] not in own]
        placed = []
        for row in [r for r in wide if r.get("convention") == "__thiscall"][:3] + \
                   [r for r in wide if r.get("convention") == "__usercall"][:2]:
            b.call("signature", at=row["entry"], prototype=row["suggested"], log=False)
            st = b.call("resolve", at=row["entry"]).get("storage") or []
            sig = b.call("resolve", at=row["entry"]).get("signature", "")
            want_stack = len(re.findall(r"\bs[0-9a-f]{2}\b", row["suggested"]))
            got = sig.split("(", 1)[1].rstrip(")").strip()
            nargs = 0 if got in ("", "void") else got.count(",") + 1
            ok = nargs == len(row["input_registers"]) + want_stack
            if row["convention"] == "__thiscall":
                ok = ok and "this" in got.split(",")[0]
            else:
                ok = ok and sum(1 for s in st[1:] if "Stack" not in s) == len(row["input_registers"])
            placed.append((ok, row["suggested"], sig))
        check(placed and all(p[0] for p in placed),
              f"abi: an applied suggestion has the arguments it names, where it names them {[p for p in placed if not p[0]][:1]}")
        # the convention follows the function's own RETs (where Ghidra knows no purge, too): callee-cleans ones
        # end in RET N, caller-cleans ones in a plain RET
        callee = {"__stdcall", "__userpurge", "__thiscall", "__fastcall"}
        wrong = []
        for row in [r for r in wide if r.get("suggested")][:150]:
            rets = {h["text"].strip() for h in b.call("insn", regex=r"^RET", at=row["entry"]) if "text" in h}
            if len(rets) != 1:
                continue
            plain = rets == {"RET"}
            stack_args = re.findall(r"\bs[0-9a-f]{2}\b", row["suggested"])
            if (row["convention"] in callee and plain and stack_args) or (row["convention"] not in callee and not plain):
                wrong.append(f"{row['entry']} {row['convention']} {rets}")
        check(not wrong, f"abi: the convention agrees with the function's RETs {wrong[:2]}")
        # a prototype whose arguments say another purge than the RETs: the function keeps the RETs' purge
        for row in [r for r in wide if r.get("suggested")][:150]:
            rets = {h["text"].strip() for h in b.call("insn", regex=r"^RET", at=row["entry"]) if "text" in h}
            if len(rets) == 1:
                n = 0 if rets == {"RET"} else int(next(iter(rets)).split()[1], 16)
                b.call("signature", at=row["entry"], prototype="void __stdcall X(int a, int b, int c, int d, int e)", log=False)
                got = b.call("resolve", at=row["entry"]).get("stack_purge")
                b.call("signature", at=row["entry"], prototype=row["suggested"], log=False)
                check(got == n, f"sig: the purge stays the RETs' ({got}, RET {n})")
                break
        # MSVC's PUSH ECX after AND ESP (room for a local) is no read of ECX: where ECX is next written, not an input
        res = []
        for h in b.call("insn", regex=r"^AND ESP,0xfffffff8", limit=60):
            if "address" not in h or not h.get("function"):
                continue
            body = b.call("insn", regex=".", at=h["address"], limit=40)
            texts = [x.get("text", "") for x in body]
            k = next((n for n, x in enumerate(body) if x.get("address") == h["address"]), None)
            if k is None or k + 1 >= len(texts) or texts[k + 1] != "PUSH ECX":
                continue
            nxt = next((t for t in texts[k + 2:] if "ECX" in t), "")
            if re.match(r"^(MOV|LEA) ECX,", nxt):
                ab = b.call("abi", at=h["address"])
                res.append((h["function"], "ECX" in [x.split(":")[0] for x in ab.get("input_registers", [])]))
            if len(res) >= 3:
                break
        if res:  # tests/abi_bridge_test.py has the idiom on code of its own
            check(not any(x[1] for x in res), f"abi: PUSH ECX making room for a local is no ECX argument {res}")
        else:
            print("skip abi: no AND ESP,-8; PUSH ECX frame in the program")
        # a set signature the code contradicts (one more stack argument than the RETs remove, as a this counted
        # twice): reported, the merged prototype has the code's arguments, the shifted names dropped
        def thiscall_with(n_stack):  # one with a RET of its own (a tail jump shows no purge to contradict)
            for r in wide:
                if r.get("convention") == "__thiscall" and r.get("confidence") == "high" and \
                        len(re.findall(r"\bs[0-9a-f]{2}\b", r["suggested"])) == n_stack and \
                        any("text" in h for h in b.call("insn", regex=r"^RET", at=r["entry"])):
                    return r
        for n_stack, wrong_sig, tail in ((0, "void __thiscall X(void *this, int *node)", "()"),
                                         (1, "char * __thiscall X(void *this, int *vm, uint offset)", "(int s04)")):
            r0 = thiscall_with(n_stack)
            if not r0:
                continue
            b.call("signature", at=r0["entry"], prototype=wrong_sig, log=False)
            cf = b.call("abi", at=r0["entry"])
            b.call("signature", at=r0["entry"], prototype=r0["suggested"], log=False)
            check(any("its RETs remove" in c for c in cf.get("conflicts", [])) and cf.get("merged", "").endswith(tail)
                  and "vm" not in cf.get("merged", ""),
                  f"abi: a signature's extra stack argument is a conflict, merged without it ({cf.get('merged')})")
        r0 = thiscall_with(0)
        if r0:  # the CLI over the signed functions: the one made wrong is in its journal
            b.call("signature", at=r0["entry"], prototype="void __thiscall X(void *this, int *node)", log=False)
            rc, out = rtcli("-p", it, "abi", "--all", "--conflicts", "-r", "^" + re.escape(r0["name"]) + "$",
                            "--csv", str(d / "cf.csv"), "--min", "low")
            b.call("signature", at=r0["entry"], prototype=r0["suggested"], log=False)
            lines = (d / "cf.csv").read_text(encoding="utf-8").splitlines() if (d / "cf.csv").exists() else []
            check(rc == 0 and len(lines) == 3 and lines[1] == "address,function,prototype"
                  and lines[2].startswith(r0["entry"]), f"rt abi --conflicts --csv: the merged prototype ({lines[2:]})")
        (d / "cf.csv").unlink(missing_ok=True)
        sure = [r["entry"] for r in wide if r.get("doubtful_registers") and r.get("confidence") == "high"]
        check(not sure, f"abi: a doubtful register keeps a suggestion from high {sure[:2]}")
        odd_at = wide[-1]["entry"]
        old_name = b.call("resolve", at=odd_at)["function"]["name"]
        b.call("rename", at=odd_at, name="FID_conflict:_odd@36", log=False)
        odd = b.call("abi", at=odd_at)
        try:
            b.call("signature", at=odd_at, prototype=odd["suggested"], log=False)
            kept = b.call("resolve", at=odd_at)["function"]["name"] == "FID_conflict:_odd@36"
            check(kept, f"abi: a decorated name's suggestion is taken, the name kept ({odd['suggested']})")
        except rt.RtError as e:
            check(False, f"abi: a decorated name's suggestion is taken ({odd['suggested']}: {str(e)[:80]})")
        b.call("undo")  # the name back, off the undo list (the undo checks below take the newest requests)
        check(b.call("resolve", at=odd_at)["function"]["name"] == old_name, "abi: the decorated name undone")
        rc, out = rtcli("-p", it, "abi", "--all", "-r", "^IT::", "--csv", str(d / "abi.csv"), "--min", "low", "--replace")
        lines = (d / "abi.csv").read_text(encoding="utf-8").splitlines() if (d / "abi.csv").exists() else []
        check(rc == 0 and len(lines) >= 3 and lines[0].startswith("# program") and lines[1] == "address,function,prototype",
              f"rt abi --all --csv: a signature journal ({len(lines) - 2} rows)")
        (d / "abi.csv").unlink(missing_ok=True)
        # subsystems: every group, then one in detail (IT: the functions named above)
        dp = b.call("deps", limit=1000)
        groups = {g["group"]: g for g in dp["groups"]}
        check("IT" in groups and {"functions", "bytes", "calls_in", "calls_out", "globals", "globals_shared"} <= set(groups["IT"]),
              f"deps: the groups ({len(groups)}), IT with {groups.get('IT', {}).get('functions')} functions")
        one = b.call("deps", ns="IT")
        check(one["group"] == "IT" and {"entries", "calls_out_to", "globals_shared"} <= set(one)
              and one["functions"] == groups["IT"]["functions"], f"deps IT: {one['entries_total']} entries, {one['calls_out_to_total']} outside callees")
        try:
            b.call("deps", ns="No::Such")
            check(False, "deps: an unknown group refused")
        except rt.RtError as e:
            check("no group" in str(e), "deps: an unknown group refused")
        for bad, why in (({"at": f7}, "give parent"), ({"at": f7, "parent": f7}, "is the parent"),
                         ({"at": y7, "data": True}, "no function at")):
            try:
                b.call("merge", **bad)
                check(False, f"merge refused: {why}")
            except rt.RtError as e:
                check(why in str(e), f"merge refused: {why}")
        b.call("field", struct="IT_S", offset=0, type="DWORD", name="magic", size=8)
        b.call("field", struct="IT_S", offset=4, type="float", name="scale")
        # layouts a C compiler would not give by itself: 3 bytes by hand, odd sizes in a packed structure
        b.call("field", struct="IT_Odd", offset=0, type="undefined3", name="payload", size=4)
        b.call("field", struct="IT_Odd", offset=3, type="char", name="tail")
        b.call("declare", c="struct IT_P { char a; undefined3 u; float10 f[2]; short s; };")
        data_at = None
        for blk in b.call("info")["blocks"]:
            if blk["name"].lower() in (".data", "data") and blk["perm"].startswith("rw"):
                data_at = hex(int(blk["start"], 16) + 0x40)
        if data_at:
            b.call("settype", at=data_at, type="IT_S")
        before = b.call("resolve", at=f2)["name"]
        dry = b.call("rename", at=f2, name="IT::Dry", dry=True)
        check(dry.get("dry") and dry["after"]["name"] == "IT::Dry", "dry run answers before/after")
        check(b.call("resolve", at=f2)["name"] == before, "dry run changes nothing")
        dis = b.call("decomp", at=f1)
        check("c" in dis, "decomp works on the renamed function")
        hits = b.call("insn", regex=r"^(RET|JMP)", at=f1)  # a function ends in one of them (a stub in JMP)
        check(len(hits) >= 1, f"insn finds RET or JMP in the function ({len(hits)})")
        found = b.call("find", regex="проверки")
        check(any("функция проверки" in r.get("text", "") for r in found), "find sees the plate comment")
        found = b.call("find", regex=r"^scale\b", limit=100000)  # the field's own text: any base has "scale" in comments
        check(any(r.get("kind") == "field" for r in found), "find sees the struct field")
        summ = b.call("summary", at=f1)
        check("globals" in summ and "callers" in summ, "summary answers")
        b.close()

        # --- persisted across a restart
        rt.stop_bridge(cfg)
        b = rt.start_bridge(cfg, quiet=True)
        r = b.call("resolve", at=f1)
        check(r["function"]["name"] == "IT::Fn", "rename persisted")
        check(r.get("comment_plate") == "функция проверки", "plate comment persisted (Cyrillic)")
        check(r.get("comment_eol") == "конец строки", "eol comment persisted")
        check("GUID" in r["signature"] and "float" in r["signature"], f"signature persisted: {r['signature']}")
        st5 = b.call("resolve", at=f5).get("storage")
        check(st5 == want, f"usercall storage persisted ({st5})")
        t = b.call("type", name="IT_S")
        check(any("scale" in x for x in t.get("fields", [])), "struct field persisted")
        if data_at:
            check(b.call("data", at=data_at).get("data_type") == "IT_S", "settype persisted")

        # --- undo
        jdir = d
        def journal_text():
            return "".join(p.read_text(encoding="utf-8") for p in sorted(jdir.glob("names*.csv")))
        check("конец строки" in journal_text(), "eol comment journaled")
        u = b.call("undo")  # the newest rename/comment request: the eol comment
        check(b.call("resolve", at=f1).get("comment_eol") is None, f"undo: eol comment gone ({u['undone']})")
        check("конец строки" not in journal_text(), "undo: its journal line removed")
        b.call("undo")  # the label
        check(b.call("resolve", at=lbl).get("name") != "IT::lbl", "undo: label gone")
        b.call("rename", at=f2, name="IT::A")
        first = b.call("undo", list=True)[0]["id"]
        b.call("rename", at=f2, name="IT::B")
        try:
            b.call("undo", id=first)
            check(False, "undo of a stale request refused")
        except rt.RtError as e:
            check("changed since" in str(e), "undo of a stale request refused")
        b.call("undo")  # B -> A
        check(b.call("resolve", at=f2)["function"]["name"] == "IT::A", "undo: B back to A")
        b.call("undo")  # A -> the default name
        check(b.call("resolve", at=f2)["function"]["name"] == before, f"undo: back to {before}")
        check("IT::A" not in journal_text() and "IT::B" not in journal_text(), "undo: renames out of the journal")

        # --- undo needs the journal lines its request wrote
        jf = d / "names.csv"
        b.call("rename", at=f2, name="IT::Hand", comment="hand plate")  # two journal lines: names and comments
        jf.write_text(jf.read_text(encoding="utf-8").replace("IT::Hand", "IT::Edited"), encoding="utf-8")  # by hand
        try:
            b.call("undo")
            check(False, "undo refused: the journal lost the request's line")
        except rt.RtError as e:
            check("no longer holds" in str(e) and b.call("resolve", at=f2)["function"]["name"] == "IT::Hand",
                  "undo refused: the journal lost the request's line, the base unchanged")
        snap = {p.name: p.read_bytes() for p in sorted(d.glob("names*"))}
        b.call("undo", force=True)
        check(b.call("resolve", at=f2)["function"]["name"] == before, "undo force: the base back")
        check({p.name: p.read_bytes() for p in sorted(d.glob("names*"))} == snap,
              "undo force: every journal file byte for byte as it was (the comments line kept too)")
        for p in (jf, d / "names_comments.csv"):
            p.write_text("".join(l for l in p.read_text(encoding="utf-8").splitlines(True)
                                 if "IT::Edited" not in l and "hand plate" not in l), encoding="utf-8")
        # a line that was never written (the journal read-only at the time) is not looked for
        import stat
        os.chmod(jf, stat.S_IREAD)
        try:
            r = b.call("rename", at=f2, name="IT::Unjournaled")
        finally:
            os.chmod(jf, stat.S_IREAD | stat.S_IWRITE)
        check(bool(r.get("journal_error")), "a write with an unwritable journal reports journal_error")
        b.call("undo")
        check(b.call("resolve", at=f2)["function"]["name"] == before, "undo of a write whose journal line failed")

        # --- undo is all or nothing: a target it cannot write stops it before anything changes
        import stat
        for target in (d / "names.csv", d / "undo.jsonl"):
            b.call("rename", at=f2, name="IT::RO")
            os.chmod(target, stat.S_IREAD)
            try:
                try:
                    b.call("undo")
                    check(False, f"undo refused with {target.name} read-only")
                except rt.RtError as e:
                    check("read-only" in str(e), f"undo refused with {target.name} read-only")
                check(b.call("resolve", at=f2)["function"]["name"] == "IT::RO", f"  the base unchanged ({target.name})")
                check("IT::RO" in journal_text(), f"  the journal line kept ({target.name})")
            finally:
                os.chmod(target, stat.S_IREAD | stat.S_IWRITE)
            b.call("undo")
            check(b.call("resolve", at=f2)["function"]["name"] == before and "IT::RO" not in journal_text(),
                  f"  undone once writable ({target.name})")

        # --- a failure while the files are replaced (after the base was saved): everything put back. A file held open
        # (Python opens without FILE_SHARE_DELETE) cannot be renamed on Windows, and it passes the writability check
        b.call("rename", at=f2, name="IT::Held")
        with open(d / "names.csv", encoding="utf-8"):
            try:
                b.call("undo")
                check(False, "undo failing at the files reverted")
            except rt.RtError as e:
                check("put back" in str(e), "undo failing at the files reverted")
        check(b.call("resolve", at=f2)["function"]["name"] == "IT::Held", "  the base forward again")
        check("IT::Held" in journal_text(), "  the journal intact")
        check(not list(d.glob("*.undo-tmp")) and not list(d.glob("*.undo-bak")), "  no temp or backup files left")
        b.call("undo")
        check(b.call("resolve", at=f2)["function"]["name"] == before, "  undone on a second try")
        b.close()
        rt.stop_bridge(cfg)
        b = rt.start_bridge(cfg, quiet=True)
        check(b.call("resolve", at=f2)["function"]["name"] == before, "  and so on disk (after a restart)")

        # --- one request changing one place twice: each step checked against the next, not the final state
        b.call("batch", items=[{"op": "rename", "args": {"at": f2, "name": "IT::BatchA"}},
                               {"op": "rename", "args": {"at": f2, "name": "IT::BatchB"}},
                               {"op": "comment", "args": {"at": f2, "text": "один", "type": "eol"}},
                               {"op": "comment", "args": {"at": f2, "text": "два", "type": "eol", "append": True}}])
        r = b.call("resolve", at=f2)
        check(r["function"]["name"] == "IT::BatchB" and r.get("comment_eol") == "один\nдва", "batch: two steps on one place")
        b.call("undo")
        r = b.call("resolve", at=f2)
        check(r["function"]["name"] == before and r.get("comment_eol") is None, "batch: undone to the state before it")
        check("IT::Batch" not in journal_text() and "один" not in journal_text(), "batch: its journal lines removed")

        # --- a failed batch item leaves nothing of itself (rename makes the namespace before it fails on the name)
        res = b.call("batch", items=[{"op": "rename", "args": {"at": f2, "name": "ITPart::bad name"}},
                                     {"op": "comment", "args": {"at": f2, "text": "цел", "type": "eol"}}])
        oks = [r["ok"] for r in res["results"]]
        check(oks == [False, True], f"batch: the bad item failed, the good one applied ({oks})")
        check(not b.call("names", regex="^ITPart::")["items"] and b.call("resolve", at=f2)["function"]["name"] == before,
              "batch: the failed item's namespace and name rolled back")
        check("ITPart" not in journal_text(), "batch: the failed item journaled nothing")
        b.call("undo")
        check(b.call("resolve", at=f2).get("comment_eol") is None, "batch: the good item undone")

        # --- one undo id over several batches (rt apply's group)
        pairs = [(str(i), {"op": "comment", "args": {"at": f2, "text": f"g{i}", "type": "eol"}}) for i in range(5)]
        done, failed = rt.apply_items(b, pairs, chunk=2, group="it-group")
        check(done == 5 and b.call("resolve", at=f2).get("comment_eol") == "g4", "group: 5 items in 3 batches")
        u = b.call("undo")
        check(u.get("undone") == "it-group" and b.call("resolve", at=f2).get("comment_eol") is None,
              "group: one undo takes back every batch")

        # --- lists say when they were cut
        one = b.call("functions", limit=1)
        check(one["truncated"] and len(one["items"]) == 1, "functions limit=1: truncated")
        check(not b.call("functions", limit=10_000_000)["truncated"], "functions, all: not truncated")
        b.close()
    finally:
        rt.stop_bridge(cfg)

    # --- the journal into a fresh import of the same binary
    rc, out = rtcli("new", it2, binary, "--no-analysis")
    check(rc == 0, "fresh import (no analysis)")
    journals = [str(p) for p in sorted(d.glob("names*"))]
    rc, out = rtcli("-p", it2, "apply", *journals)
    apply_out = out
    check(rc == 0, "journal applied to the fresh import")
    cfg2 = rt.load_project(it2)
    b2 = rt.start_bridge(cfg2, quiet=True)
    try:
        r = b2.call("resolve", at=f1)
        check(r.get("function", {}).get("name") == "IT::Fn", "replayed: function name")
        check(r.get("comment_plate") == "функция проверки", "replayed: plate comment")
        check(r.get("comment_eol") is None, "replayed: the undone eol comment stays out")
        check("GUID" in r.get("signature", ""), "replayed: signature")
        check(b2.call("resolve", at=f5).get("storage") == want, "replayed: usercall storage")
        check("storage" not in b2.call("resolve", at=f6), "replayed: the plain prototype after a register one")
        r7 = b2.call("resolve", at=y7)
        check(r7.get("function", {}).get("entry") == f7, f"replayed: mkfunc then merge leave one function ({r7.get('function')})")
        if jmp:
            r8 = b2.call("resolve", at=t8)
            check((r8.get("name") or "").startswith("IT::case_") and r8.get("function", {}).get("entry") == f8,
                  f"replayed: the case labels and the flow reference ({r8.get('name')}, {r8.get('function')})")
        check("parentArg" in r7.get("signature", "") and r7.get("convention") == "__cdecl",
              f"replayed: the merged-away fragment's prototype does not land on the parent ({r7.get('signature')})")
        check("merged away skipped" in apply_out, "replay: says it skipped the fragment's signature")
        if gx:
            check("function" not in b2.call("resolve", at=gx["entry"]), "replayed: merge --data")
        t = b2.call("type", name="IT_S")
        check(any("scale" in x for x in t.get("fields", [])), "replayed: struct field")
        if data_at:
            check(b2.call("data", at=data_at).get("data_type") == "IT_S", "replayed: settype")
        r3 = b2.call("resolve", at=f3)
        check(r3.get("comment_post") == MULTI, "replayed: a multi-line comment keeps its blank and '#' lines")
        check(r3.get("comment_plate") == "new plate", "replayed: plate by rename -c after comment --type plate")
        check(b2.call("resolve", at=f4).get("comment_plate") == "second plate",
              "replayed: plate by comment --type plate after rename -c")
        types_h = (d / "names_types.h").read_text(encoding="utf-8")
        check("int matrix[2][3];" in types_h and "int * ptrs[4];" in types_h, "journal: nested arrays as valid C")
        fields = b2.call("type", name="IT_M").get("fields", [])
        check(any("matrix" in x for x in fields) and any("ptrs" in x for x in fields),
              f"replayed: array fields ({fields})")
        check("int (*ptr)[3];" in types_h and "int (*aptr[2])[3];" in types_h, "journal: pointers to arrays as valid C")
        got = b2.call("type", name="IT_PA").get("fields", [])
        check(got == pa_fields and len(got) == 3, f"replayed: pointers to arrays, every field at its offset ({got})")
        b2.close()
    finally:
        rt.stop_bridge(cfg2)

    # --- a header of the base, compiled by MSVC (when Visual Studio is there)
    hdr = d / "it.h"
    rc, out = rtcli("-p", it2, "header", str(hdr))
    check(rc == 0 and hdr.exists(), f"header written ({out.strip()})")
    lines = hdr.read_text(encoding="utf-8").splitlines() if hdr.exists() else []
    at5 = [i for i, ln in enumerate(lines) if ln.startswith("constexpr uintptr_t") and ln.endswith(f"= {f5};")]
    check(len(at5) == 1 and "register arguments (" in lines[at5[0] - 1] and not lines[at5[0] + 1].startswith("using"),
          "header: a register function gets its address and storage, no _fn pointer type")
    text = "\n".join(lines)
    check("IT__Usercall_call(" in text and "#define RT_HOOK_IT__Usercall(impl)" in text and "#if defined(_M_IX86)" in text,
          "header: adapters for the register function (_call and RT_HOOK_, x86 only)")
    # the base made again from the journal, without analysis: a purge Ghidra does not know is no purge of the callee's
    rc, out = rtcli("-p", it2, "resolve", f13)
    purge13 = json.loads(out[out.index("{"):]).get("stack_purge") if rc == 0 and "{" in out else None
    check("IT__VarArgs_call(" in text and "variadic, yet it removes" not in text,
          f"header of the replayed base: the variadic function's adapters (its purge there: {purge13})")
    if g_at:
        check(f"IT__g_S = *reinterpret_cast<IT_S *>(0x{int(g_at, 16):08x});" in text, "header: a named global as a typed reference")
        check("using IT__g_M_row = int[3];" in text and "inline IT__g_M_row *const IT__g_M = reinterpret_cast<IT__g_M_row *>(" in text,
              "header: a global array of arrays, a pointer to its first row")
    vswhere = Path(r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe")
    if vswhere.exists():
        r = subprocess.run([sys.executable, str(ROOT / "tests" / "compile_header.py"), str(hdr)], capture_output=True,
                           text=True, encoding="utf-8")
        check(r.returncode == 0, "header compiles, its layout checks too: " + r.stdout.strip().splitlines()[0])
        check("static_assert(offsetof(IT_Odd, tail) == 3" in hdr.read_text(encoding="utf-8"),
              "header: layout checks from the base (IT_Odd::tail at 3)")
        r = subprocess.run([sys.executable, str(ROOT / "tests" / "run_adapters.py"), str(hdr)], capture_output=True,
                           text=True, encoding="utf-8")
        check(r.returncode == 0, "header: the adapters run against stubs - a high byte argument, results in ST0, "
                                 "EDX:EAX and EBP, both ways; a variadic _call near the stack's top: "
                                 + " / ".join(r.stdout.strip().splitlines()[-2:]))
        r = subprocess.run([sys.executable, str(ROOT / "tests" / "collector_exceptions.py")], capture_output=True,
                           text=True, encoding="utf-8")
        check(r.returncode == 0, "collector: the program's own exceptions reach its handlers (x64, x86)")

    # --- coverage (a text list and a drcov log) and the rewrite's progress
    import struct
    rtcli("-p", it2, "mkfunc", f2)  # the fresh import (no analysis) has functions only where the journal made them
    (d / "cov.txt").write_text(f"{f1}\n0x10\n", encoding="utf-8")
    rc, out = rtcli("-p", it2, "coverage", "import", "covtext", str(d / "cov.txt"))
    check(rc == 0 and '"functions": 1' in out and '"outside_functions": 1' in out, "coverage: a text list imported")
    drcov = ("DRCOV VERSION: 2\nDRCOV FLAVOR: drcov\nModule Table: version 2, count 1\n"
             "Columns: id, base, end, entry, checksum, timestamp, path\n"
             f" 0, 0x{base:x}, 0x{base + 0x100000:x}, 0x0, 0x0, 0x0, C:\\x\\{src['program']}\nBB Table: 1 bbs\n").encode()
    (d / "cov.drcov").write_bytes(drcov + struct.pack("<IHH", int(f2, 16) - base, 4, 0))
    rc, out = rtcli("-p", it2, "coverage", "import", "covdr", str(d / "cov.drcov"))
    check(rc == 0 and '"functions": 1' in out, "coverage: a drcov log imported")
    rc, out = rtcli("-p", it2, "coverage", "import", "../escape", str(d / "cov.txt"))
    check(rc != 0 and not (rt.project_dir(it2) / "escape.json").exists(), "coverage: a run name outside its folder refused")
    rc, out = rtcli("-p", it2, "coverage", "of", f1)
    check('"covtext"' in out and '"covdr"' not in out, "coverage of: the runs that entered the function")
    rtcli("-p", it2, "mark", f1, "verified", "--by", "covtext")
    (d / "src").mkdir(exist_ok=True)
    (d / "src" / "x.cpp").write_text(f"// RT: verified {f2} by covtext\n", encoding="utf-8")
    rc, out = rtcli("-p", it2, "progress", "--scan", str(d / "src"))
    rep = json.JSONDecoder().raw_decode(out[out.index("{"):])[0]  # (stderr's lines may come after it)
    check(rep["counts"]["verified"] == 2, "progress: a mark and a tag")
    check(len(rep["doubts"]) == 1 and f2 in rep["doubts"][0], "progress: 'verified by' a run that never entered it")

    # --- the MCP server over stdio: tools with their hints, a call answering with a page
    env = dict(os.environ, RT_PROJECT=it2)
    reqs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "re_functions", "arguments": {"limit": 1}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "re_functions", "arguments": {"limit": 0}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "re_coverage", "arguments": {"action": "import"}}},
            "{broken"]
    r = subprocess.run([sys.executable, "-X", "utf8", str(ROOT / "mcp_server.py")], env=env, capture_output=True,
                       text=True, encoding="utf-8",
                       input="".join((x if isinstance(x, str) else json.dumps(x)) + "\n" for x in reqs))
    resp = {m.get("id"): m for m in map(json.loads, r.stdout.splitlines())}
    tools = {t["name"]: t for t in resp.get(2, {}).get("result", {}).get("tools", [])}
    check(len(resp) == 6, f"mcp: one answer per request, none to the notification ({sorted(map(str, resp))})")
    check(tools.get("re_decomp", {}).get("annotations", {}).get("readOnlyHint") is True
          and tools.get("re_rename", {}).get("annotations", {}).get("destructiveHint") is True, "mcp: tool hints")
    page = json.loads(resp.get(3, {}).get("result", {}).get("content", [{}])[0].get("text", "{}"))
    check(page.get("truncated") is True and len(page.get("items", [])) == 1, "mcp: re_functions page, truncated")
    check(resp.get(4, {}).get("error", {}).get("code") == -32602, "mcp: limit 0 is invalid params")
    check(resp.get(5, {}).get("error", {}).get("code") == -32602, "mcp: re_coverage import without run/file is invalid params")
    check(resp.get(None, {}).get("error", {}).get("code") == -32700, "mcp: broken JSON is a parse error")

    # --- a journal of another program
    fake = d / "names_fake.csv"
    fake.write_text("# program other.exe sha256 " + "ab" * 32 + " base 0x00400000\naddress,kind,name,comment\n"
                    + f"{f2},func,IT::Fake,\n", encoding="utf-8")
    rc, out = rtcli("-p", it2, "apply", str(fake))
    check(rc != 0 and "another build" in out, "a journal of another program refused")
    rc, out = rtcli("-p", it2, "apply", str(fake), "--force")
    check(rc == 0, "--force applies it")
    fake.write_text("# program other prog.exe sha256 " + "ab" * 32 + " base 0x00400000\naddress,kind,name,comment\n",
                    encoding="utf-8")
    rc, out = rtcli("-p", it2, "apply", str(fake))
    check(rc != 0 and "another build" in out, "a name with spaces: still checked")
    fake.write_text("# program other.exe sha256 xyz\naddress,kind,name,comment\n", encoding="utf-8")
    rc, out = rtcli("-p", it2, "apply", str(fake))
    check(rc != 0 and "broken identity" in out, "a broken identity line refused")
    # the same program imported at another image base: refused, --rebase moves the addresses (same RVA)
    moved = 0x100000
    fake.write_text(f"# program {src['program']} sha256 {sha} base 0x{base + moved:08x}\naddress,kind,name,comment\n"
                    f"0x{int(f2, 16) + moved:08x},func,IT::Rebased,\n", encoding="utf-8")
    rc, out = rtcli("-p", it2, "apply", str(fake))
    check(rc != 0 and "image base" in out, "a journal of another image base refused")
    rc, out = rtcli("-p", it2, "apply", str(fake), "--rebase")
    b2 = rt.connect(it2, quiet=True)
    got = b2.call("resolve", at=f2).get("function", {}).get("name")
    b2.close()
    check(rc == 0 and "rebased" in out and got == "IT::Rebased", f"--rebase applies it at the same RVA ({got})")
    rtcli("-p", it2, "stop")

    # --- attach over an existing project: refused, --force moves to the new database for real
    gargs = ["--dir", str(d / "ghidra"), "--gpr", src["ghidra_project"], "--program", src["program"]]
    cfg2 = rt.load_project(it2)
    rc, out = rtcli("attach", it3, *gargs)
    check(rc == 0, "attach")
    b3 = rt.connect(it3, quiet=True)
    b3.call("rename", at=f2, name="IT::Attached")  # history of the first database: undo.jsonl
    b3.close()
    bargs = ["--dir", cfg2["ghidra_dir"], "--gpr", cfg2["ghidra_project"], "--program", cfg2["program"]]
    rc, out = rtcli("attach", it3, *bargs)
    check(rc != 0 and "exists" in out, "attach over an existing project refused")
    rc, out = rtcli("attach", it3, *bargs, "--force")
    check(rc == 0 and "replaced-" in out and not (rt.project_dir(it3) / "undo.jsonl").exists(),
          f"attach --force: the old bridge stopped, the old history moved aside ({out.strip()})")
    b3 = rt.connect(it3, quiet=True)
    served = b3.call("health")["project"]
    b3.close()
    check(it2 in served, f"attach --force: requests reach the new database ({served})")
    # rt.json changed under a running bridge (by hand): no request goes to the database it serves
    rt.save_project(it3, {**rt.load_project(it3), "ghidra_dir": str(d / "ghidra"), "ghidra_project": src["ghidra_project"]})
    rc, out = rtcli("-p", it3, "info")
    check(rc != 0 and "serves" in out, "a bridge serving another database than rt.json is refused")
    rc, out = rtcli("-p", it3, "stop")
    check("stopped" in out, "... and rt stop still stops it")

    if not a.keep:
        time.sleep(1)
        for n in (it, it2, it3):
            shutil.rmtree(rt.project_dir(n), ignore_errors=True)
    print("ALL OK" if not FAILS else f"{len(FAILS)} FAILED: {FAILS}")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
