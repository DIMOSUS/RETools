r"""Override Signature end-to-end on a tiny synthetic x86 binary (no game needed).

    .venv\Scripts\python.exe tests\callsites.py [--keep]

Imports two private projects, writes/replaces/clears call overrides, checks decompiler output,
persistence, replay and CLI/MCP. All generated files stay in projects/_callsites_<uuid>*.
"""
import argparse
import contextlib
import csv
import io
import json
import re
import shutil
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import rt
import mcp_server


def fixture():
    data = bytearray(b"\xcc" * 0x900)
    # Offset -> bytes. No symbols, libraries, compiler, or execution of the fixture required.
    code = {
        0x00: "55 8b ec 8b 45 08 6a 02 6a 01 ff d0 8b 45 0c 5d c2 08 00",  # stdcall site @0xa
        0x40: "55 8b ec 8b 45 08 6a 02 6a 01 ff d0 83 c4 08 03 c1 5d c2 04 00",  # cdecl @0x4a
        0x80: "83 ec 08 8b 44 24 0c 6a 02 6a 01 ff d0 83 c4 08 c3",  # local cleanup != caller cleanup
        0xc0: "55 8b ec 53 8b 45 08 6a 01 ff d0 5b 5d c2 04 00",  # prologue PUSH EBX is not an argument
        0x100: "55 8b ec 8b 45 08 8b 10 6a 01 50 ff 52 0c 5d c2 04 00",  # COM-shaped @0x10b
        0x140: "ff d0 c3",  # no known argument count
        0x180: "e8 3b 00 00 00 c3",  # direct call, rejected by callsig
        0x1c0: "c3",
        0x1e0: "8b 44 24 04 6a 02 6a 01 ff d0 8b 44 24 08 c2 08 00",  # ESP-relative read after callee cleanup
        0x240: "56 a1 00 05 00 00 8b 40 18 8b 08 6a 02 56 50 ff 11 5e c3",  # typed renderer->device, QueryInterface
        0x280: "55 8b ec 8b 45 08 8b 10 50 ff 52 08 5d c2 04 00",  # untyped vtable Release shape
        0x2c0: "55 8b ec 8b 45 08 8b 10 50 8b 52 10 ff d2 5d c2 04 00",  # method loaded into EDX
        0x300: "55 8b ec 8b 45 08 8b 10 51 ff 52 08 5d c2 04 00",  # wrong this, must refuse iface
        0x340: "55 8b ec 8b 45 08 85 c9 74 04 6a 01 eb 02 6a 02 6a 03 ff d0 83 c4 08 03 c1 5d c2 04 00",  # equal branch stacks
        0x380: "55 8b ec 8b 45 08 85 c9 74 06 6a 01 6a 04 eb 02 6a 02 6a 03 ff d0 83 c4 08 03 c1 5d c2 04 00",  # unequal branch stacks
        0x400: "55 8b ec 8b 45 08 8b 10 6a 03 6a 02 6a 01 50 ff 92 b4 01 00 00 5d c2 04 00",  # D3D SetPixelShaderConstantF
        0x440: "ba 00 12 34 56 b2 78 e8 14 00 00 00 83 c0 01 c3",  # abi: MOV EDX,..; MOV DL,..; CALL 0x460
        0x460: "8b c2 c3",  # int F(int value@<edx>)
        0x480: "51 e8 1a 00 00 00 c3",  # abi: PUSH ECX passed on to 0x4a0
        0x4a0: "8b 44 24 04 c2 04 00",  # int __stdcall F(int x)
        0x4c0: "b9 07 00 00 00 e8 b6 ff ff ff c3",  # MOV ECX,7; CALL 0x480
        0x4d0: "51 e8 0a 00 00 00 59 c3",  # abi: PUSH ECX as room for a local, 0x4e0 takes nothing
        0x4e0: "c3",
        0x4f0: "b9 07 00 00 00 e8 d6 ff ff ff c3",  # MOV ECX,7; CALL 0x4d0
        # abi: MOV EDX,..; 15 NOPs (past the look-back); MOV DL,..; CALL 0x5a0 - the rest of EDX is not proved
        0x540: "ba 00 12 34 56" + " 90" * 15 + " b2 78 e8 45 00 00 00 83 c0 01 c3",
        0x5a0: "8b c2 c3",
        0x5c0: "c7 05 80 01 00 00 80 01 00 00 c3",  # MOV [0x180],0x180: two address fields, one value
        0x5e0: "51 51 e8 b9 fe ff ff 59 c3",  # PUSH ECX room; PUSH ECX the argument of 0x4a0; POP ECX frees the room
        # MSVC SEH frame, then PUSH ECX as room for a local (freed by ADD ESP, no POP ECX)
        0x600: "6a ff 68 00 00 00 00 64 a1 00 00 00 00 50 64 89 25 00 00 00 00 51 b8 01 00 00 00 83 c4 10 c3",
        0x640: "9c 58 50 9d b8 01 00 00 00 c3",  # PUSHFD; POP EAX; PUSH EAX; POPFD: flags through EAX, EAX not kept
        0x660: "e8 db ff ff ff 85 c0 c3",  # CALL 0x640; TEST EAX,EAX: EAX is the callee's result
        0x680: "8b 44 24 04 51 d9 44 24 0c d9 1c 24 58 c3",  # PUSH ECX mid-function, FSTP [ESP] fills the slot
        0x6c0: "56 33 f6 eb fe",  # PUSH ESI; XOR ESI,ESI; JMP $ - never returns: the PUSH is a save
        # kills: walks a list calling itself (MOV EAX,[ECX]; JZ; MOV ECX,EAX; CALL 0x700): EDX kept
        0x700: "8b 01 85 c0 74 07 8b c8 e8 f3 ff ff ff c3",
        # kills: A (MOV EAX,ECX; CALL B) and B (CALL A) call each other: both write EAX only
        0x780: "8b c1 e8 19 00 00 00 c3",
        0x7a0: "e8 db ff ff ff c3",
        # icalls: PUSH 0x11 before CALL 0x7e0 (a bare RET) stays on the stack: the callback at 0x7ce takes two words
        0x7c0: "56 8b 74 24 08 6a 11 e8 14 00 00 00 6a 22 ff d6 5e c2 04 00",
        0x7e0: "c3",
        # the same with nothing pushed before the earlier call: that call is a boundary, one word
        0x7e8: "e8 f3 ff ff ff 6a 22 ff d0 c3",
        # an earlier indirect call with no override: its purge unknown, it bounds nothing
        0x7f4: "8b 74 24 04 ff d6 6a 22 ff d6 c3",
        # PUSH EBX mid-function (POP EBX later: a save) stays across the earlier call: one word all the same
        0x800: "8b 44 24 04 53 e8 d6 ff ff ff 6a 01 ff d0 5b c3",
        # PUSH ECX right at the entry, room for a local (freed by POP EDX - ECX is never popped): one word all the same
        0x820: "51 8b 44 24 08 e8 b6 ff ff ff 6a 01 ff d0 5a c3",
        # SUB ESP,4; MOV [ESP],0x11 before CALL 0x7e0 (a bare RET), never freed: the callback at 0x856 takes two words
        0x840: "56 8b 74 24 08 83 ec 04 c7 04 24 11 00 00 00 e8 8c ff ff ff 6a 22 ff d6 5e c2 04 00",
        # PUSH ECX after the prologue, never freed: the first argument of the callback at 0x88d, not room
        0x880: "56 51 8b 74 24 0c e8 55 ff ff ff 6a 22 ff d6 5e c2 04 00",
        # the 0x840 shape with the room freed by POP ECX: a local, the callback at 0x8d6 takes one word
        0x8c0: "56 8b 74 24 08 83 ec 04 c7 04 24 11 00 00 00 e8 0c ff ff ff 6a 22 ff d6 59 5e c2 04 00",
    }
    # kills: 0x720 -> 0x728 -> ... -> 0x760, a chain of 8 calls to a bare RET: nothing written at any depth
    for at in range(0x720, 0x760, 8):
        code[at] = "e8 03 00 00 00 c3"
    code[0x760] = "c3"
    for at, h in code.items():
        raw = bytes.fromhex(h)
        data[at:at + len(raw)] = raw
    return bytes(data), list(code)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--keep", action="store_true")
    args = ap.parse_args()
    name = "_callsites_" + uuid.uuid4().hex[:8]
    names = [name, name + "_replay"]
    dirs = [rt.project_dir(n).resolve() for n in names]
    root = rt.PROJECTS.resolve()
    had_current = rt.CURRENT.exists()
    assert all(d.parent == root and not d.exists() for d in dirs)
    dirs[0].mkdir(parents=True)
    binary = dirs[0] / "callsites.bin"
    raw, functions = fixture()
    binary.write_bytes(raw)
    count = 0
    bridges = []

    def check(ok, label):
        nonlocal count
        assert ok, label
        count += 1
        print("ok  " + label, flush=True)

    def cli(*argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = rt.main(list(argv))
        return rc, out.getvalue()

    def refused(b, **kw):
        try:
            b.call("callsig", **kw)
        except rt.RtError:
            return True
        return False

    try:
        for n in names:
            rc, out = cli("new", n, str(binary), "--lang", "x86:LE:32:default", "--cspec", "windows", "--no-analysis")
            check(rc == 0, "raw x86 fixture imported: " + n + (out if rc else ""))
        b = rt.start_bridge(rt.load_project(name), quiet=True)
        bridges.append(b)
        for at in functions:
            b.call("mkfunc", at=hex(at), name=f"Fixture::F{at:x}")
        b.call("declare", c="struct IDirect3DDevice9 { void *lpVtbl; }; struct RendererReview { char pad[24]; struct IDirect3DDevice9 *device; };")
        b.call("settype", at="0x500", type="RendererReview *")
        b.call("rename", at="0x500", kind="label", name="Fixture::gRenderer")
        before_caller = b.call("resolve", at="0x0")["signature"]
        page = b.call("icalls", at="0xa")
        check(len(page["items"]) == 1 and page["items"][0]["status"] == "ambiguous", "unconfirmed convention is ambiguous")
        page = b.call("icalls", at="0xa", convention="__stdcall")
        check(page["items"][0]["status"] == "ready" and page["items"][0]["argument_words"] == 2, "two PUSH args, explicit stdcall")
        check(b.call("icalls", at="0x4a", convention="__cdecl")["items"][0]["status"] == "ready", "cdecl caller cleanup")
        check(b.call("icalls", at="0x4a", convention="__stdcall")["items"][0]["status"] == "ambiguous", "cleanup conflicts with stdcall")
        check(b.call("icalls", at="0x8b", convention="__stdcall")["items"][0]["status"] == "ambiguous", "epilogue ADD ESP not mistaken for argument cleanup")
        check(b.call("icalls", at="0xc9", convention="__stdcall")["items"][0]["argument_words"] == 1, "saved EBX is not an argument")
        check(b.call("icalls", at="0x140", convention="__cdecl")["items"][0]["status"] == "ambiguous", "unknown zero-argument setup skipped")
        first = b.call("icalls", limit=2)
        second = b.call("icalls", limit=2, start=first["next"])
        check(first["truncated"] and int(second["items"][0]["address"], 16) > int(first["items"][-1]["address"], 16), "pagination without duplicates")

        typed = b.call("icalls", at="0x24f")["items"][0]
        check(typed["status"] == "ready" and typed["argument_words"] == 3 and typed["object"]["method"] == "QueryInterface",
              "typed COM arity does not guess register saves: " + json.dumps(typed))
        check("gRenderer" in typed["object"]["object_origin"] and "device" in typed["object"]["object_origin"], "global/field object provenance")
        check(b.call("icalls", at="0x289")["items"][0]["status"] == "ambiguous", "untyped C++ vtable shape does not prove stdcall")
        for iface in ("IDirect3DDevice9", "ID3DXMesh", "ID3DXEffect", "IDirectSoundBuffer", "IDirectInputDevice8"):
            row = b.call("icalls", at="0x289", iface=iface)["items"][0]
            check(row["status"] == "ready" and row["object"]["method"] == "Release" and row["argument_words"] == 1,
                  "IUnknown Release slot/arity inherited by " + iface)
        row = b.call("icalls", at="0x24f", iface="IUnknown")["items"][0]
        check(row["status"] == "ready" and row["object"]["method"] == "QueryInterface" and row["argument_words"] == 3,
              "IUnknown agrees with a typed derived interface on its own slots: " + json.dumps(row.get("reasons")))
        row = b.call("icalls", at="0x289", iface="IUnknown")["items"][0]
        check(row["status"] == "ready" and row["object"]["method"] == "Release" and row["argument_words"] == 1, "IUnknown Release by itself")
        check(b.call("icalls", at="0x2cc", iface="IUnknown")["items"][0]["status"] == "ambiguous", "IUnknown proves nothing past +8")
        row = b.call("icalls", at="0x2cc", iface="IDirect3DDevice9")["items"][0]
        check(row["status"] == "ready" and row["object"]["method"] == "GetAvailableTextureMem", "CALL register loaded from vtable")
        row = b.call("icalls", at="0x40f", iface="IDirect3DDevice9")["items"][0]
        check(row["status"] == "ready" and row["object"]["method"] == "SetPixelShaderConstantF" and row["argument_words"] == 4,
              "D3D device method at +0x1b4 includes this")
        check(b.call("icalls", at="0x309", iface="IDirect3DDevice9")["items"][0]["status"] == "ambiguous", "interface cannot bypass mismatched this")
        check(b.call("icalls", at="0x24f", iface="ID3DXMesh")["items"][0]["status"] == "ambiguous", "explicit iface cannot override a conflicting known type")
        row = b.call("icalls", at="0x352", convention="__cdecl")["items"][0]
        check(row["status"] == "ready" and row["stack_paths"]["paths"] == 2 and row["argument_words"] == 2, "equal incoming stack counts accepted")
        row = b.call("icalls", at="0x394", convention="__cdecl")["items"][0]
        check(row["status"] == "ambiguous" and len(row["stack_paths"]["word_counts"]) == 2, "unequal incoming stack counts rejected")
        for at, what in (("0x80c", "a register save"), ("0x82c", "PUSH ECX room after the entry")):
            row = b.call("icalls", at=at, convention="__stdcall")["items"][0]
            check(row["status"] == "ready" and row["argument_words"] == 1,
                  what + " across an earlier call is no argument: " + json.dumps(row.get("reasons")))
        row = b.call("icalls", at="0x7fc", convention="__stdcall")["items"][0]
        check(row["status"] == "ambiguous" and any("purge of the earlier call" in s for s in row["reasons"]),
              "an earlier call whose purge is not known does not bound the arguments: " + json.dumps(row.get("reasons")))
        row = b.call("icalls", at="0x7ce", convention="__stdcall")["items"][0]
        check(row["status"] == "ambiguous" or row.get("argument_words") == 2,
              "a PUSH left on the stack before an earlier call is not cut off by it: " + json.dumps(row.get("reasons")))
        row = b.call("icalls", at="0x7ef", convention="__stdcall")["items"][0]
        check(row["status"] == "ready" and row["argument_words"] == 1,
              "an earlier call with nothing left under it bounds the arguments: " + json.dumps(row.get("reasons")))
        for at, what in (("0x856", "SUB ESP"), ("0x88d", "PUSH ECX after the prologue")):
            row = b.call("icalls", at=at, convention="__stdcall")["items"][0]
            check(row["status"] == "ambiguous" and any("room for locals not freed" in s for s in row["reasons"]),
                  what + " the function never frees may hold arguments of a later call: " + json.dumps(row.get("reasons")))
        row = b.call("icalls", at="0x8d6", convention="__stdcall")["items"][0]
        check(row["status"] == "ready" and row["argument_words"] == 1,
              "room for a local the function frees itself bounds the arguments: " + json.dumps(row.get("reasons")))
        row = b.call("icalls", at="0x140", convention="__cdecl", argc=0)["items"][0]
        check(row["status"] == "ready" and "callsite()" in row["suggested"], "manual per-call argc/convention without writing full prototype")
        b.call("declare", c="typedef unsigned int (__stdcall *ReviewRelease)(void *self); struct IDirect3DDevice9Vtbl { void *Query; void *Add; ReviewRelease Release; };")
        row = b.call("icalls", at="0x289", iface="IDirect3DDevice9")["items"][0]
        check(row["status"] == "ready" and row["object"]["method_source"].startswith("Ghidra type:"), "program vtable signature preferred over SDK fallback")

        b.call("signature", at="0x460", prototype="int __usercall F460@<eax>(int value@<edx>)")
        r = b.call("abi", at="0x460")
        check(r["input_registers"] == ["EDX"] and not r.get("conflicts"),
              "MOV EDX then MOV DL: the caller gives all of EDX: " + json.dumps({k: r.get(k) for k in ("input_registers", "conflicts")}))
        b.call("signature", at="0x5a0", prototype="int __usercall F5a0@<eax>(int value@<edx>)")
        r = b.call("abi", at="0x5a0")
        check(r["confidence"] != "high" and r.get("narrowed_registers") == ["EDX"],
              "a partial write with no wider one found within the look-back: narrowed, never high: " + json.dumps({k: r.get(k) for k in ("input_registers", "confidence")}))
        b.call("signature", at="0x4a0", prototype="int __stdcall F4a0(int x)")
        r = b.call("abi", at="0x480")
        check("ECX" in r["input_registers"], "PUSH ECX taken as the callee's stack argument is a read: " + json.dumps(r["input_registers"]))
        r = b.call("abi", at="0x660")
        check("EAX" not in r["input_registers"], "a callee moving flags through EAX (PUSH after POP) still sets EAX: " + json.dumps(r["input_registers"]))
        r = b.call("abi", at="0x680")
        check("ECX" not in r["input_registers"], "PUSH ECX whose slot FSTP overwrites first is room: " + json.dumps(r["input_registers"]))
        r = b.call("abi", at="0x6c0")
        check("ESI" not in r["input_registers"], "a function that never returns saves with its PUSH ESI: " + json.dumps(r["input_registers"]))
        b.call("signature", at="0x6c0", prototype="noreturn void __cdecl F6c0(void)")
        check(b.call("resolve", at="0x6c0")["signature"].startswith("noreturn"), "a noreturn prototype is taken (the function's flag)")
        kills = {int(e["entry"], 16): e["kills"] for e in b.call("kills")}
        check(kills.get(0x700) == ["EAX", "ECX"], "kills: a recursive call adds nothing, EDX kept: " + json.dumps(kills.get(0x700)))
        check(kills.get(0x780) == ["EAX"] and kills.get(0x7a0) == ["EAX"],
              "kills: mutual recursion, each takes the other's writes: " + json.dumps([kills.get(0x780), kills.get(0x7a0)]))
        check(kills.get(0x720) == [], "kills: a chain of 8 calls is followed to its end: " + json.dumps(kills.get(0x720)))
        r = b.call("abi", at="0x600")
        check("ECX" not in r["input_registers"], "PUSH ECX after an SEH frame is room for a local: " + json.dumps(r["input_registers"]))
        r = b.call("abi", at="0x5e0")
        check("ECX" in r["input_registers"], "a second PUSH ECX passes ECX on, though one POP ECX frees the room: " + json.dumps(r["input_registers"]))
        b.call("signature", at="0x4e0", prototype="void __cdecl F4e0(void)")
        r = b.call("abi", at="0x4d0")
        check("ECX" not in r["input_registers"], "PUSH ECX the callee does not take stays room for a local")
        for special, proto in (("~Fixture", "void __thiscall ~Fixture(void *this)"),
                               ("`scalar_deleting_destructor'", "void * __thiscall `scalar_deleting_destructor'(void *this, uint flags)"),
                               ("operator==", "int __thiscall operator==(void *this, void *rhs)")):
            b.call("rename", at="0x4e0", kind="func", name="Fixture::" + special)
            b.call("signature", at="0x4e0", prototype=proto)
            got = b.call("resolve", at="0x4e0")
            check(got["function"]["name"] == "Fixture::" + special and got["signature"].replace(" *", "*").startswith(proto.split("(")[0].replace(" *", "*")),
                  "prototype of a C++ special name " + special + ": " + got["signature"])

        std = "int __stdcall callsite(int a, int b)"
        cdecl = "int __cdecl callsite(int a, int b)"
        # Establish a deliberately wrong convention/arity; raw Ghidra may already infer this tiny fixture correctly.
        b.call("callsig", at="0xa", prototype="int __cdecl callsite(void)")
        before_c = b.call("decomp", at="0x0")["c"]
        r = b.call("callsig", at="0xa", prototype=std, replace=True)
        check(r["changed"] and r["override_count"] == 1 and "__stdcall" in r["override"], "actual Ghidra override written")
        check(b.call("resolve", at="0x0")["signature"] == before_caller, "containing function signature untouched")
        after_c = b.call("decomp", at="0x0")["c"]
        check(after_c != before_c and ")(1,2)" in after_c.replace(" ", ""), "decompiler uses two-argument override immediately")
        b.call("callsig", at="0x1e8", prototype=cdecl)
        wrong_stack = b.call("decomp", at="0x1e0")["c"]
        b.call("callsig", at="0x1e8", prototype=std, replace=True)
        correct_stack = b.call("decomp", at="0x1e0")["c"]
        check(wrong_stack != correct_stack and "return param_2;" in correct_stack,
              "stdcall override repairs ESP-relative data after call: " + correct_stack.replace("\n", " "))
        journal = dirs[0] / "names_callsites.csv"
        snapshot = journal.read_bytes()
        rejected = b.call("callsig", at="0x1e8", prototype="int __cdecl callsite(void)", replace=True, verify=True)
        check(rejected.get("rolled_back") and rejected["verification"]["status"] == "rejected", "verify rejects a worse stack decompilation: " + json.dumps(rejected))
        check(journal.read_bytes() == snapshot and "__stdcall" in b.call("callsig", at="0x1e8")["override"], "rejected override restores old marker and leaves journal byte-for-byte")
        check(b.call("decomp", at="0x1e0")["c"] == correct_stack, "rejection flushes native decompiler cache after rollback")
        batch = b.call("batch", items=[{"op": "callsig", "args": {"at": "0x1e8", "prototype": "int __cdecl callsite(void)", "replace": True, "verify": True}}])
        check(not batch["results"][0]["ok"] and "__stdcall" in b.call("callsig", at="0x1e8")["override"], "batch verification failure also rolls back the item")
        check(journal.read_bytes() == snapshot and b.call("decomp", at="0x1e0")["c"] == correct_stack, "batch rejection preserves journal and decompiler cache")
        check(not b.call("callsig", at="0xa", prototype=std)["changed"], "same override is idempotent")
        check(refused(b, at="0xa", prototype=cdecl), "different existing override requires replace")
        b.call("callsig", at="0xa", prototype=cdecl, replace=True)
        check(b.call("callsig", at="0xa")["override_count"] == 1, "replacement leaves exactly one override")
        b.call("callsig", at="0xa", clear=True)
        check(b.call("callsig", at="0xa")["override_count"] == 0, "clear removes override")
        b.call("callsig", at="0xa", prototype=std)
        b.call("callsig", at="0x4a", prototype=cdecl)
        g = b.call("callsig_group", items=[{"at": "0x4a", "prototype": "int __cdecl callsite(int a, int c)"}], timeout=30)
        check(not g.get("rolled_back") and g.get("applied") == 1 and "int c" in b.call("callsig", at="0x4a")["override"],
              "callsig_group applies and verifies a function's overrides together: " + json.dumps(g)[:200])
        b.call("callsig", at="0x4a", prototype=cdecl, replace=True)
        # a hand-laid structure holding another by value, the outer one first in the text: the inner one's own
        # (packed) size must hold when the outer one is laid out, or a field is lost to the overlap
        b.call("declare", c="struct RtInner;\nstruct RtOuter {\n  void * next; // +0x0\n  RtInner key; // +0x4\n  RtInner value; // +0x9\n};\n"
                            "struct RtInner {\n  uchar type; // +0x0\n  uint value; // +0x1\n};")
        outer = b.call("type", name="RtOuter")
        check(outer["size"] == 14 and any("+0x4" in f and "key" in f for f in outer["fields"]),
              "declare lays out hand structures innermost first: " + json.dumps(outer)[:200])
        for at in ("0x0", "0xb", "0x180"):
            check(refused(b, at=at, prototype=std), "reject non-indirect-call site " + at)
        for proto in ("int callsite(int a)", "int __fastcall callsite(int a)", "int __stdcall callsite(int a, ...)", "broken"):
            check(refused(b, at="0x10b", prototype=proto), "reject unsupported prototype " + proto)
        # A clear must survive replay as well.
        b.call("callsig", at="0xc9", prototype="void __stdcall callsite(int a)")
        b.call("callsig", at="0xc9", clear=True)
        cfg = rt.load_project(name)
        b.close(); rt.stop_bridge(cfg)
        b = rt.start_bridge(cfg, quiet=True); bridges.append(b)
        check("__stdcall" in b.call("callsig", at="0xa")["override"], "override persists across restart")

        journals = [str(p) for p in dirs[0].glob("names*") if p.suffix in (".csv", ".h")]
        rc, out = cli("-p", names[1], "apply", *journals)
        check(rc == 0, "replay on fresh import: " + out.strip())
        b2 = rt.start_bridge(rt.load_project(names[1]), quiet=True); bridges.append(b2)
        check(b2.call("callsig", at="0xa")["override"] == b.call("callsig", at="0xa")["override"], "replayed stdcall prototype matches")
        check("__cdecl" in b2.call("callsig", at="0x4a")["override"], "replayed cdecl prototype")
        check(b2.call("callsig", at="0xc9")["override_count"] == 0, "replayed clear remains cleared")
        plan = dirs[0] / "reviewed_calls.csv"
        rc, out = cli("-p", name, "icalls", "0x10b", "--convention", "__stdcall", "--csv", str(plan))
        check(rc == 0 and rt.journal_kind(plan) == "callsites" and rt.journal_identity(plan), "CLI exports identified call-site journal")
        rc, out = cli("-p", names[1], "apply", str(plan))
        check(rc == 0 and "__stdcall" in b2.call("callsig", at="0x10b")["override"], "CSV plan applies without --journal")
        replay_journal = dirs[1] / "names_callsites.csv"
        unjournaled = replay_journal.read_text(encoding="utf-8") if replay_journal.exists() else ""
        rc, out = cli("-p", names[1], "apply", str(plan), "--journal")
        text = replay_journal.read_text(encoding="utf-8") if replay_journal.exists() else ""
        check(rc == 0 and "__stdcall" in b2.call("callsig", at="0x10b")["override"] and text.count("10b,") == unjournaled.count("10b,") + 1,
              "CSV plan applies with --journal and journals an override already in place: " + text)
        rc, out = cli("-p", names[1], "apply", str(plan), "--journal")
        check(replay_journal.read_text(encoding="utf-8") == text, "journaling it again adds nothing")
        rc, out = cli("-p", name, "icalls", "0x10b", "--apply")
        check(rc != 0 and b.call("callsig", at="0x10b")["override_count"] == 0, "bulk application requires explicit convention")
        rc, out = cli("-p", name, "icalls", "0x10b", "--convention", "__stdcall", "--apply")
        check(rc == 0 and json.loads(out)["applied"] == 1, "CLI applies reviewed ready candidate")
        rc, out = cli("-p", name, "icalls", "--all", "--convention", "__stdcall", "--apply")
        check(rc == 0 and json.loads(out)["ambiguous"] > 0, "bulk apply skips ambiguous and existing calls")
        check(b.call("callsig", at="0x8b")["override_count"] == 0, "ambiguous epilogue site remains untouched")
        answer = mcp_server.handle({"method": "tools/call", "params": {"name": "re_callsig", "arguments": {"at": "0xa", "project": name}}})
        check(not answer.get("isError") and "__stdcall" in answer["content"][0]["text"], "MCP reads existing override")
        b.call("callsig", at="0x289", clear=True)  # the preceding bulk test may have filled this ready site
        rc, out = cli("-p", name, "icalls", "0x289", "--iface", "IDirect3DDevice9", "--apply", "--verify")
        result = json.loads(out)
        check(rc == 0 and result["applied"] == 1 and result["verification"][0]["verification"]["status"] == "accepted", "CLI COM apply --verify accepts unchanged/improved metrics: " + out)
        rc, out = cli("-p", name, "icalls", "--all", "--summary")
        report = json.loads(out)
        check(rc == 0 and not report["items"] and sum(g["calls"] for g in report["functions"]) == report["calls"], "per-function report accounts for every indirect call")
        rc, out = cli("-p", name, "dataref", "0x4c0", "0x7")  # MOV ECX,7: 7 lies in this image (base 0) - an address
        r = json.loads(out) if rc == 0 else {}
        check(rc == 0 and r["op"] == 1 and r["changed"] and "0x000004c0,ref,0x00000007,1" in (dirs[0] / "names.csv").read_text(encoding="utf-8"),
              "rt dataref finds the operand holding the address and journals it: " + out.strip())
        rc, out = cli("-p", name, "dataref", "0x5c0", "0x180", "--op", "1")
        check(rc == 0 and json.loads(out)["changed"], "dataref on the immediate when the destination already refers there: " + out.strip())
        rc, out = cli("-p", name, "dataref", "0x4c0", "0x7", "--clear")
        refs = [r for r in b.call("xrefs", at="0x7")["items"] if r["from"] == "0x000004c0"]
        check(rc == 0 and json.loads(out)["changed"] and not refs and "0x000004c0,noref,0x00000007,1" in (dirs[0] / "names.csv").read_text(encoding="utf-8"),
              "dataref --clear removes the operand's reference and journals noref: " + out.strip())
        replay = [op for _, op in rt.journal_items(dirs[0] / "names.csv") if op["op"] == "dataref" and op["args"]["at"] == "0x000004c0"]
        check(replay and replay[-1]["args"]["clear"] and not replay[0]["args"]["clear"], "rt apply replays ref then noref in order")
        rc, out = cli("-p", name, "dataref", "0x4c0", "0x7")  # back: the asm checks below expect it
        rc, out = cli("-p", name, "code", "0x4c0")
        replay = [op for _, op in rt.journal_items(dirs[0] / "names.csv") if op["op"] == "code"]
        check(rc == 0 and json.loads(out)["instructions"] == 0 and replay and replay[-1]["args"]["at"] == "0x000004c0",
              "rt code on code already there changes nothing, journals code and replays as the code op: " + out.strip())
        rc, out = cli("-p", name, "callref", "0x140", "0x1c0")
        refs = [r for r in b.call("xrefs", at="0x1c0")["items"] if r["from"] == "0x00000140"]
        replay = [op for _, op in rt.journal_items(dirs[0] / "names.csv") if op["op"] == "callref"]
        check(rc == 0 and refs and "COMPUTED_CALL" in refs[0]["type"] and replay and replay[-1]["args"]["to"] == "0x000001c0",
              "rt callref adds a computed-call reference, journals it and replays as the callref op: " + out.strip()[:200])
        old = b.call("resolve", at="0x1c0")["function"]["name"]
        b.call("rename", at="0x1c0", name="_Cb@4")
        rc, out = cli("-p", name, "sig", "0x1c0", "int __stdcall _Cb_4(int a)")
        line = [r for r in csv.reader((dirs[0] / "names_signatures.csv").read_text(encoding="utf-8").splitlines())
                if r and r[0] == "0x000001c0"][-1]
        replayed = b.call("signature", at="0x1c0", prototype=line[2], exact=True)
        check(rc == 0 and "@4" in line[2] and replayed["signature"].startswith("int"),
              "a decorated name's journaled prototype (_Cb@4) replays: " + line[2])
        b.call("rename", at="0x1c0", name=old)
        body = dirs[0] / "fixup.pcode"
        body.write_text("EAX = 7;\n", encoding="utf-8")
        rc, out = cli("-p", name, "fixup", "0x1c0", "rt_seven", "--body", str(body))
        replay = [op for _, op in rt.journal_items(dirs[0] / "names.csv") if op["op"] == "fixup"]
        check(rc == 0 and json.loads(out)["fixup"] == "rt_seven" and replay and replay[-1]["args"] == {
              "at": "0x000001c0", "name": "rt_seven", "log": False, "body": "EAX = 7;"},
              "rt fixup installs a call fixup from p-code, journals it with the body and replays it: " + out.strip()[:200])
        rc, out = cli("-p", name, "fixup", "0x1c0", "no_such_fixup")
        check(rc != 0 and "no call fixup" in out, "a fixup name neither the specification nor a body gives is refused: " + out.strip()[:200])
        rc, out = cli("-p", name, "fixup", "0x1c0", "--clear")
        replay = [op for _, op in rt.journal_items(dirs[0] / "names.csv") if op["op"] == "fixup"]
        check(rc == 0 and json.loads(out).get("fixup") is None and replay[-1]["args"].get("clear"),
              "rt fixup --clear removes it and journals an empty name: " + out.strip()[:200])
        before = b.call("resolve", at="0x1c0")["signature"]
        rc, out = cli("-p", name, "keepregs", "0x1c0", "EDX ECX")
        r = json.loads(out) if rc == 0 else {}
        replay = [op for _, op in rt.journal_items(dirs[0] / "names_signatures.csv") if op["op"] == "keepregs"]
        check(rc == 0 and r["convention"].endswith("_rt_keep_ECX_EDX") and replay and replay[-1]["args"]["regs"] == "ECX EDX",
              "rt keepregs installs <convention>_rt_keep_ECX_EDX, journals it with the signatures and replays it: " + out.strip()[:200])
        rc, out = cli("-p", name, "sig", "0x1c0", r.get("signature", ""))
        check(rc == 0, "a prototype as Ghidra writes it with a keepregs model is taken (its standard convention): " + out.strip()[:200])
        rc, out = cli("-p", name, "keepregs", "0x1c0", "ESP")
        check(rc != 0 and "32-bit general register" in out, "keepregs refuses ESP: " + out.strip()[:200])
        rc, out = cli("-p", name, "keepregs", "0x1c0", "--clear")
        check(rc == 0 and "_rt_keep" not in json.loads(out)["convention"], "keepregs --clear: the standard convention again: " + out.strip()[:200])
        b.call("signature", at="0x1c0", prototype=before)
        # a name on an element of an array (inside a data unit) and one inside an instruction
        b.call("settype", at="0x8f0", type="int[4]")
        b.call("rename", at="0x8f0", kind="label", name="Fixture::gTable")
        b.call("rename", at="0x8f8", kind="label", name="Fixture::gTableTwo")
        b.call("rename", at="0x441", kind="label", name="Fixture::inMov")
        asm_dir = dirs[0] / "asm"
        rc, out = cli("-p", name, "asm", str(asm_dir))
        text = "".join(p.read_text(encoding="ascii") for p in sorted(asm_dir.glob("part_*.inc")))
        cc8 = ",".join(["0CCh"] * 8)
        check(re.search(rf"^L000008f0 LABEL BYTE\n  db {cc8} ;[^\n]*\nL000008f8 LABEL BYTE\n  db {cc8}\n", text, re.M),
              "asm export: a name on an array's element splits the array's db there with its label, the bytes the same")
        listed = json.loads((asm_dir / "export.json").read_text(encoding="utf-8"))["names_without_label_at"]
        check("L00000441" not in text and any(x.startswith("0x00000441 inside instruction") for x in listed),
              "asm export: a name inside an instruction gets no label, listed in export.json: " + repr(listed))
        two = [ln for ln in text.splitlines() if ln.startswith("  dd L00000180")]
        check(len(two) >= 2, "both address fields of MOV [0x180],0x180 through the label: " + repr(two))
        check(rc == 0 and "dd L00000460 - ($ + 4)" in text and "dd L00000500" in text and "dd L00000006+1" in text,
              "asm export writes calls rel32 and data references through labels: " + out.strip())
        if rt.VSWHERE.exists():
            cmd = f'call "{rt.vcvars_bat()}" x86 >nul && ml /nologo /c /coff /Foprogram.obj program.asm'
            r = __import__("subprocess").run(f'cmd /s /c "{cmd}"', cwd=asm_dir, capture_output=True, text=True, errors="replace")
            check(r.returncode == 0 and (asm_dir / "program.obj").exists(), "the export assembles with MASM: " + r.stdout[-500:])
        check(mcp_server.BY_NAME["re_icalls"]["annotations"]["readOnlyHint"] and not mcp_server.BY_NAME["re_callsig"]["annotations"]["readOnlyHint"], "MCP write annotations")
        print(f"ALL OK: {count} checks", flush=True)
        return 0
    finally:
        for b in bridges:
            b.close()
        for b in mcp_server._bridges.values():
            b.close()
        mcp_server._bridges.clear()
        for n in names:
            if (rt.project_dir(n) / "rt.json").exists():
                rt.stop_bridge(rt.load_project(n))
        if not had_current and rt.CURRENT.exists() and rt.CURRENT.read_text(encoding="utf-8").strip() in names:
            rt.CURRENT.unlink()
        if not args.keep:
            time.sleep(1)
            for d in dirs:
                assert d.resolve().parent == root and d.name.startswith("_callsites_")
                shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
