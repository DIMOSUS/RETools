"""Fast tests of rt match (rt_match.py) without a compiler or Ghidra: the C++ EH frame (handler stub, FuncInfo, unwind
map, funclets compared through the relocations) and the --ltcg mode's pieces (stand-ins, the linker's map, a linked
DLL turned into a candidate) on hand-made objects and images.

    .venv\\Scripts\\python.exe tests\\match_test.py
"""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import rt_match  # noqa: E402
from retools.core.naming import Naming  # noqa: E402

FH3 = 0x00d1305e  # the program's __CxxFrameHandler3
RUNTIME = {"___CxxFrameHandler3": FH3}


def reader(image):
    """read(at, n) over {address: bytes}"""
    def read(at, n):
        for base, data in image.items():
            if base <= at and at + n <= base + len(data):
                return data[at - base:at - base + n]
        return None
    return read


def rel(src, dst):
    """a rel32 field at src (the field's address) reaching dst"""
    return struct.pack("<i", dst - (src + 4))


def d32(x):
    return struct.pack("<I", x)


FUNCINFO = d32(0x19930522) + d32(1) + d32(0x00570100) + bytes(20) + d32(1)  # magic, maxState 1, unwind map, EHFlags


def original(handler=0x00530000, dtor=0x00c26000, max_state=1):
    """F at 0x401000: PUSH handler; RET - the handler MOV EAX,FuncInfo; JMP __CxxFrameHandler3, FuncInfo with one
    unwind entry (-1, the funclet MOV ECX,[EBP+4]; JMP dtor)"""
    fi = bytearray(FUNCINFO)
    fi[4:8] = d32(max_state)
    return {0x00401000: b"\x68" + d32(handler) + b"\xc3",
            handler: b"\xb8" + d32(0x00570000) + b"\xe9" + rel(handler + 6, FH3),
            0x00570000: bytes(fi), 0x00570100: d32(0xFFFFFFFF) + d32(0x0052ff00),
            0x0052ff00: bytes.fromhex("8b4d04e9") + rel(0x0052ff04, dtor)}


def candidate(dtor="??1Slot_00c26000@@QAE@XZ", max_state=1):
    """the object cl /EHsc makes of it: F, .text$x (funclet, handler), .xdata$x (unwind map, FuncInfo)"""
    fi = bytearray(FUNCINFO)
    fi[4:8], fi[8:12] = d32(max_state), d32(0)
    secs = [{"name": ".text", "data": b"\x68" + d32(0) + b"\xc3", "chars": 0x60501020, "relocs": [(1, 1, 0x06)]},
            {"name": ".text$x", "data": bytes.fromhex("8b4d04e900000000") + bytes.fromhex("b800000000e900000000"),
             "chars": 0x60501020, "relocs": [(4, 5, 0x14), (9, 3, 0x06), (14, 6, 0x14)]},
            {"name": ".xdata$x", "data": d32(0xFFFFFFFF) + d32(0) + bytes(fi), "chars": 0x40301040,
             "relocs": [(4, 2, 0x06), (16, 4, 0x06)]}]
    p = "?F_00401000@@YGXXZ"
    syms = [{"name": p, "section": 1, "value": 0, "type": 0x20, "storage": 2},
            {"name": f"__ehhandler${p}", "section": 2, "value": 8, "type": 0x20, "storage": 3},
            {"name": f"__unwindfunclet${p}$0", "section": 2, "value": 0, "type": 0x20, "storage": 3},
            {"name": f"__ehfuncinfo${p}", "section": 3, "value": 8, "type": 0, "storage": 3},
            {"name": f"__unwindtable${p}", "section": 3, "value": 0, "type": 0, "storage": 3},
            {"name": dtor, "section": 0, "value": 0, "type": 0x20, "storage": 2},
            {"name": "___CxxFrameHandler3", "section": 0, "value": 0, "type": 0x20, "storage": 2}]
    return secs, syms


def check(image, secs, syms, runtime=RUNTIME):
    fn, why = rt_match.find_function(secs, syms, 0x00401000)
    assert why is None, why
    return rt_match.check_relocs(secs, syms, fn, image[0x00401000], 0x00401000, reader(image), runtime)[0]


class EhFrameTest(unittest.TestCase):
    def test_the_parent_is_the_function_its_helpers_carry_its_tag_too(self):
        secs, syms = candidate()
        fn, why = rt_match.find_function(secs, syms, 0x00401000)
        self.assertIsNone(why)
        self.assertEqual(fn, (0, 0, 6, "?F_00401000@@YGXXZ"))

    def test_handler_funcinfo_unwind_map_and_funclet_compared(self):
        self.assertEqual(check(original(), *candidate()), [])
        # a handler the original shares with other functions: its address is the original's, its content compared
        self.assertEqual(check(original(handler=0x00d2e9b8), *candidate()), [])

    def test_what_differs_is_found(self):
        p = check(original(), *candidate(dtor="??1Slot_00c26010@@QAE@XZ"))  # the funclet calls another destructor
        self.assertTrue(p and "__unwindfunclet$" in p[0] and "0x00c26010" in p[0], p)
        p = check(original(), *candidate(max_state=2))  # FuncInfo: another number of states
        self.assertTrue(p and "__ehfuncinfo$" in p[0] and "bytes differ" in p[0], p)
        p = check(original(dtor=0x00c26010), *candidate())
        self.assertTrue(p, p)
        p = check(original(), *candidate(), runtime={})  # no address for the frame handler: not proved
        self.assertTrue(p and "___CxxFrameHandler3 carries no address" in p[0], p)

    def test_runtime_by_the_database_names(self):
        fl = [["0x00d1305e", 54, 85, "FID_conflict:___CxxFrameHandler3", ""], ["0x0050f2bd", 75, 106,
              "`eh_vector_destructor_iterator'", ""], ["0x0050f2c0", 1, 1, "`eh_vector_destructor_iterator'", ""]]
        got = rt_match.runtime_addrs(fl)
        self.assertEqual(got.get("___CxxFrameHandler3"), FH3)
        self.assertNotIn("??_M@YGXPAXIHP6EX0@Z@Z", got)  # two functions by that name: none taken


def pe(sections, relocs, base=0x10000000):
    """a minimal PE32 image: sections [(name, rva, vsize, bytes or None, chars)], base relocations (VAs, HIGHLOW)"""
    pages = {}
    for va in sorted(relocs):
        pages.setdefault((va - base) & ~0xFFF, []).append((va - base) & 0xFFF)
    blob = b""
    for page, offs in sorted(pages.items()):
        ents = b"".join(struct.pack("<H", 0x3000 | o) for o in offs)
        if len(ents) % 4:
            ents += b"\0\0"
        blob += struct.pack("<II", page, 8 + len(ents)) + ents
    rrva = max(s[1] + s[2] for s in sections + [(None, 0x1000, 0)]) + 0xFFF & ~0xFFF
    sections = sections + [(".reloc", rrva, len(blob), blob, 0x42000040)]
    hdr_end = 0x40 + 4 + 20 + 0xE0 + 40 * len(sections)
    raw_at, raws, heads = (hdr_end + 0x1FF) & ~0x1FF, b"", b""
    for nm, rva, vs, data, ch in sections:
        ptr = raw_at + len(raws) if data else 0
        size = (len(data) + 0x1FF) & ~0x1FF if data else 0
        heads += nm.encode().ljust(8, b"\0") + struct.pack("<IIIIIIHHI", vs, rva, size, ptr, 0, 0, 0, 0, ch)
        if data:
            raws += data.ljust(size, b"\0")
    opt = bytearray(0xE0)
    struct.pack_into("<H", opt, 0, 0x10B)
    struct.pack_into("<III", opt, 28, base, 0x1000, 0x200)
    struct.pack_into("<I", opt, 92, 16)
    struct.pack_into("<II", opt, 96 + 8 * 5, rrva, len(blob))
    dos = bytearray(0x40)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    fh = struct.pack("<HHIIIHH", 0x14C, len(sections), 0, 0, 0, 0xE0, 0x2102)
    head = bytes(dos) + b"PE\0\0" + fh + bytes(opt) + heads
    return head.ljust(raw_at, b"\0") + raws


MAP = """
  Address         Publics by Value              Rva+Base       Lib:Object

 0000:00000000       ___safe_se_handler_count   00000000     <absolute>
 0001:00000000       _F_00401000                10001000 f   cand_gl.obj
 0001:00000020       _Helper_00402000           10001020 f   {helper}
 0001:00000030       __rt_mark.text$w           10001030     rt_stubs.obj
 0002:00000000       __rt_mark.xdata$w          10002000     rt_stubs.obj
 0003:00000000       _g_00600000                10003000     rt_stubs.obj

 Static symbols

 0001:00000031       __unwindfunclet$?F_00401000@@YGXXZ$0 10001031 f    CIL library: CIL module
"""


class LtcgTest(unittest.TestCase):
    def test_stand_ins_and_markers(self):
        secs, syms = rt_match.coff(rt_match.stub_obj(["_g_00600000", "?f_00401000@@YAXXZ"]))
        by = {s["name"]: s for s in syms if s}
        self.assertEqual((by["_g_00600000"]["value"], by["?f_00401000@@YAXXZ"]["value"]), (0, rt_match.STUB_SPAN))
        self.assertEqual(len(secs[0]["data"]), 2 * rt_match.STUB_SPAN)
        for nm, _ in rt_match.MARKERS:
            self.assertIn(f"{rt_match.MARK}{nm}", by)
            self.assertIn(nm, [s["name"] for s in secs])

    def test_map(self):
        got = rt_match.read_map(MAP.format(helper="defs0.obj"))
        self.assertIn((0x10001000, "_F_00401000", "cand_gl.obj"), got)
        self.assertIn((0x10001031, "__unwindfunclet$?F_00401000@@YGXXZ$0", "CIL library: CIL module"), got)
        self.assertFalse([x for x in got if x[1] == "___safe_se_handler_count"])

    def linked(self, helper_obj):
        """F: MOV EAX,[g+4]; PUSH <an object of .xdata$x>; CALL Helper; RET, then int3 to the next 16 bytes"""
        f = (b"\xa1" + d32(0x10003004) + b"\x68" + d32(0x10002004) + b"\xe8" + rel(0x1000100b, 0x10001020) + b"\xc3")
        text = f.ljust(0x20, b"\xcc") + b"\xc3".ljust(0x10, b"\xcc") + b"\xcc" + b"\x90"
        rdata = b"\0\0\0\0" + b"OBJECT!\0"
        dll = pe([(".text", 0x1000, len(text), text, 0x60000020), (".rdata", 0x2000, len(rdata), rdata, 0x40000040),
                  (".bss", 0x3000, 0x20000, None, 0xC0000080)], [0x10001001, 0x10001006])
        got = rt_match.linked_candidate(dll, MAP.format(helper=helper_obj), "_F_00401000", {"defs0.obj"}, len(f))
        self.assertIsNotNone(got)
        secs, syms, fn, bounds = got
        image = {0x00401000: b"\xa1" + d32(0x00600004) + b"\x68" + d32(0x00570000) + b"\xe8" +
                 rel(0x0040100b, 0x00402000) + b"\xc3", 0x00570000: b"OBJECT!\0", 0x00402000: b"\x90"}
        listing = {0x00401000: [(0x00401000, image[0x00401000][:5]), (0x00401005, image[0x00401000][5:10]),
                                (0x0040100a, image[0x00401000][10:15]), (0x0040100f, b"\xc3")],
                   0x00402000: [(0x00402000, b"\x90")]}
        fields = rt_match.code_fields_from(secs, bounds, lambda at, n: listing.get(at, []))
        return secs, syms, fn, rt_match.check_relocs(secs, syms, fn, image[0x00401000], 0x00401000, reader(image),
                                                     {}, fields)

    def test_a_linked_function_as_a_candidate(self):
        secs, syms, fn, (problems, covered) = self.linked("defs0.obj")
        self.assertEqual(problems, [])
        self.assertEqual(len(secs[fn[0]]["data"]), 16)  # the alignment after it left out
        self.assertEqual(covered, set(range(1, 5)) | set(range(6, 10)) | set(range(11, 15)))
        names = {s["name"]: s for s in syms}
        self.assertEqual(names["_Helper_00402000"]["section"], 0)  # the context's tagged symbol: the program's
        self.assertEqual(names["_g_00600000"]["section"], 0)       # a stand-in
        self.assertGreater(names["$obj_10002004"]["section"], 0)    # found by the reference into the marker's group

    def test_a_context_exporting_a_caller_leaves_the_function_unexported(self):
        """a caller the context exports: the link exports only it (the function may take a register convention); a
        function no export reaches is dropped from the map, and the link is made again exporting it"""
        import tempfile
        links = []

        def fake_link(work, cl, link, objs, fsym, rounds=4, export_fn=True):
            links.append(export_fn)
            return b"dll", "map", [], ""
        found = iter([None, ("secs", "syms", "fn", "bounds")])
        old = rt_match.ltcg_link, rt_match.linked_candidate, rt_match.compile_src
        rt_match.ltcg_link = fake_link
        rt_match.linked_candidate = lambda *a: next(found)
        rt_match.compile_src = lambda c, work, cl, fl, rt, out: (out, "")
        try:
            with tempfile.TemporaryDirectory() as d:
                ctx = [("defs", Path("c.defs.cpp"), 'extern "C" __declspec( dllexport ) void C() { F(); }')]
                got = rt_match.ltcg_candidate(Path(d), "cl", "link", "", 0x401000, "_F_00401000", ctx, 1, None)
                self.assertEqual(links, [False, True])
                self.assertEqual(got[0], "secs")
                links.clear()
                found = iter([("secs", "syms", "fn", "bounds")])
                rt_match.ltcg_candidate(Path(d), "cl", "link", "", 0x401000, "_F_00401000",
                                        [("defs", Path("c.defs.cpp"), "int g;")], 1, None)
                self.assertEqual(links, [True])
        finally:
            rt_match.ltcg_link, rt_match.linked_candidate, rt_match.compile_src = old

    def test_a_tagged_function_of_the_source_itself_is_compared(self):
        problems = self.linked("cand_gl.obj")[3][0]
        self.assertTrue(problems and "_Helper_00402000" in problems[0] and "bytes differ" in problems[0], problems)


class LtcgGlueTest(unittest.TestCase):
    """rt_ltcg's pieces: the declarations of a source, a probe's listing traced, the database's storage"""

    def test_declarations(self):
        import rt_ltcg
        src = ('struct NodeLocal\n{\n\tint a;\n\tint Get_00401200(int k);\n};\n'
               'extern "C" short __cdecl Ship_Foo_004a1230(NodeLocal *n, unsigned char c, double d);\n'
               'extern "C" __declspec(noinline) void __cdecl Scene_Bar_00401000(NodeLocal *n, int k)\n{\n'
               '\tShip_Foo_004a1230(n, 1, 2.0);\n}\n'
               'extern "C" int __cdecl Calc_Pass_00401100(NodeLocal byValue);\n')
        got, structs = rt_ltcg.functions_of(src)
        self.assertEqual(structs, {"NodeLocal"})
        self.assertEqual(got[0x004a1230]["params"], ["ptr", "i8", "f64"])
        self.assertEqual(got[0x004a1230]["ret"], "i16")
        self.assertTrue(got[0x00401000]["defined"] and got[0x00401000]["extern_c"])
        self.assertEqual(got[0x00401000]["ret"], "void")
        self.assertTrue(got[0x00401200]["member"])
        self.assertIsNone(got[0x00401100]["params"])  # a structure by value: no adapter passes it

    def test_trace_registers_and_stack(self):
        import rt_ltcg
        k = 1
        kinds = ["ptr", "i32", "i32"]
        v = [rt_ltcg.value_of(x, k, n) for n, x in enumerate(kinds)]
        asm = [(0, f"push {v[2]:X}h"), (5, f"mov edx,{v[1]:X}h"), (10, f"mov eax,{v[0]:X}h"), (15, "call 00000000")]
        self.assertEqual(rt_ltcg.trace(asm, kinds, k), {0: "EAX", 1: "EDX", 2: "Stack[0x4]"})
        self.assertIsNone(rt_ltcg.trace(asm[:3], kinds, k))  # no call: inlined

    def test_storage_and_declared(self):
        import rt_ltcg
        r = {"storage": ["return: EAX:4", "c: EAX:4", "k: Stack[0x4]:4"], "convention": "unknown"}
        self.assertEqual(rt_ltcg.db_params(r), ["EAX", "Stack[0x4]"])
        r = {"convention": "__stdcall", "signature": "int __stdcall F(void * a, int b)"}
        self.assertEqual(rt_ltcg.db_params(r), ["Stack[0x4]", "Stack[0x8]"])
        # the ABI model's places: a longlong takes two words (a 64-bit divide helper - was Stack[0x8], one word each)
        r64 = {"convention": "__stdcall", "signature": "longlong __stdcall __alldiv(longlong dividend, longlong divisor)"}
        self.assertEqual(rt_ltcg.db_params(r64), ["Stack[0x4]", "Stack[0xc]"])
        self.assertEqual(rt_ltcg.db_params(dict(r, convention="unknown")), None)
        self.assertEqual(rt_ltcg.declared_locs("__fastcall", ["i32", "f64", "ptr", "i32"]),
                         ["ECX", "Stack[0x4]", "EDX", "Stack[0xc]"])
        f = {"symbol": "F_00401000", "params": ["ptr", "i32"]}
        self.assertEqual(rt_ltcg.compare(f, {0: "EAX", 1: "Stack[0x4]"}, ["EAX", "Stack[0x4]"], r), (None, [0, 1]))
        self.assertIn("goes in ECX", rt_ltcg.compare(f, {0: "ECX", 1: "Stack[0x4]"}, ["EAX", "Stack[0x4]"], r)[0])
        # the source's order is not the database's: mapped by storage
        self.assertEqual(rt_ltcg.compare(f, {0: "Stack[0x4]", 1: "EAX"}, ["EAX", "Stack[0x4]"], r), (None, [1, 0]))


class AsmHeaderTest(unittest.TestCase):
    """the project's pinned inline-asm helpers (rtasm.h): included only when rt.json pins its bytes; the source's own
    assembly stays refused"""

    def setUp(self):
        import hashlib
        import tempfile
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "match").mkdir()
        self.h = self.tmp / "match" / "rtasm.h"
        self.h.write_bytes(b"static __forceinline int FixMul(int a, int b) { __asm { mov eax, a } }\n")
        tmp = self.tmp

        class Rt:
            @staticmethod
            def project_dir(name):
                return tmp
        self.rt = Rt
        self.cfg = {"name": "p", "match_asm_header": {"file": "match/rtasm.h",
                                                      "sha256": hashlib.sha256(self.h.read_bytes()).hexdigest()}}

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_lint(self):
        src = '#include "rttypes.h"\n#include "rtasm.h"\nint f(int a) { return FixMul(a, a); }\n'
        self.assertEqual(rt_match.lint(src, asm_ok=True), [])
        self.assertTrue(rt_match.lint(src))  # not allowed without the pin
        own = src + "int g() { __asm { nop } }\n"
        self.assertTrue(rt_match.lint(own, asm_ok=True))  # the source's own assembly: still refused

    def test_pin(self):
        p, data = rt_match.asm_header(self.cfg, self.rt)
        self.assertEqual(p, self.h)
        self.h.write_bytes(self.h.read_bytes() + b"// edited\n")
        p, why = rt_match.asm_header(self.cfg, self.rt)
        self.assertIsNone(p)
        self.assertIn("not the pinned one", why)
        self.assertIsNone(rt_match.asm_header({"name": "p"}, self.rt)[0])


class LtcgImportTest(unittest.TestCase):
    """rt vsproj's import of LTCG matches: the program it was verified on, an exception frame, the kept registers"""

    def setUp(self):
        import hashlib
        import json
        import tempfile
        self.tmp = Path(tempfile.mkdtemp())
        self.out, self.match = self.tmp / "sol", self.tmp / "match"
        (self.out / "src").mkdir(parents=True)
        Naming.of_dict({}, "demo").write(self.out)
        rnd = self.match / "r1"
        (rnd / "src").mkdir(parents=True)
        text = 'extern "C" int __cdecl F_00401000(int a)\n{\n\treturn a + 1;\n}\n'
        (rnd / "src" / "00401000.cpp").write_text(text, encoding="utf-8", newline="\n")
        me = {"addr": "0x00401000", "name": "F", "symbol": "_F_00401000", "conv": "__cdecl", "db_conv": "__cdecl",
              "ret": "i32", "params": ["i32"], "self": True, "member": False, "extern_c": True, "adapter": False}
        rec = {"addr": "0x00401000", "name": "Calc::F", "verdict": "match", "mode": "ltcg", "binary_sha256": "b1",
               "source_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
               "glue": {"ok": True, "functions": [me]}}
        (rnd / "verified.jsonl").write_text(json.dumps(rec) + "\n", encoding="utf-8")
        self.me = me

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_import(self, **kw):
        import rt_vs
        notes = []
        taken = rt_vs.import_ltcg(self.out, self.match, {0x401000}, None, set(), notes, **kw)
        return taken, notes

    def test_program(self):
        self.assertEqual(self.run_import(binary_sha="b1")[0], {0x401000})
        taken, notes = self.run_import(binary_sha="b2")
        self.assertEqual(taken, set())
        self.assertIn("another program", notes[0][1])

    def test_framed(self):
        taken, notes = self.run_import(binary_sha="b1", framed={0x401000})
        self.assertEqual(taken, set())
        self.assertIn("exception frame", notes[0][1])

    def test_keep_wrapper(self):
        import rt_vs
        f = dict(self.me, ret="void")
        body = "\n".join(rt_vs.keep_wrapper(f, ["EAX", "ECX"], 0x401000))
        self.assertIn("push eax", body)
        self.assertIn("pop eax", body)
        self.assertIn("push dword ptr [esp + 12]", body)  # two saved, then the argument
        # a register it returns in cannot be kept: the glue refuses
        notes = []
        rec = {"addr": "0x00401000", "glue": {"functions": [self.me]}}
        self.assertIsNone(rt_vs.ltcg_glue(rec, {}, notes, keep_of=lambda a: ["EAX"]))
        self.assertIn("returns in", notes[0][1])
        rec = {"addr": "0x00401000", "glue": {"functions": [dict(self.me, ret="i64")]}}
        self.assertIsNone(rt_vs.ltcg_glue(rec, {}, [], keep_of=lambda a: ["EDX"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
