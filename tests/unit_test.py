"""Fast tests without Ghidra, dotnet or a debuggee: journal CSV records, the coverage collector's arming and its
breakpoint handling against a fake target (a page it cannot read, a byte it cannot put back), rt vsproj's entry
guards and build steps, rt match's lint and object reader.

    .venv\\Scripts\\python.exe tests\\unit_test.py
"""
import csv
import tempfile
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import cov_collect  # noqa: E402
import rt  # noqa: E402
from retools.core.naming import Naming  # noqa: E402

BASE = 0x400000
PAGE = cov_collect.PAGE


class FakeTarget(cov_collect.Collector):
    """memory as {page: bytearray}; a page missing is not readable. write_ok / rewind_ok: what the target allows"""

    def __init__(self, funcs, pages, write_ok=True, rewind_ok=True):
        super().__init__(funcs, "game.exe", BASE, "unused.txt", log=lambda s: None)
        self.mem, self.write_ok, self.rewind_ok = pages, write_ok, rewind_ok
        self.rewound = []

    def read(self, addr, n):
        page = addr & ~(PAGE - 1)
        if page not in self.mem or addr + n > page + PAGE:
            return None
        return bytes(self.mem[page][addr - page:addr - page + n])

    def write_byte(self, addr, b):
        if not self.write_ok or (addr & ~(PAGE - 1)) not in self.mem:
            return False
        self.mem[addr & ~(PAGE - 1)][addr & (PAGE - 1)] = b
        return True

    def rewind(self, tid, at):
        self.rewound.append(at)
        return self.rewind_ok


def target(**kw):
    """code pages at 0x401000 and 0x403000, a gap (not readable) at 0x402000; functions on all three"""
    pages = {0x401000: bytearray(b"\x55" * PAGE), 0x403000: bytearray(b"\x8b" * PAGE)}
    funcs = [(0x401010, 0x55), (0x402020, 0x55), (0x403030, 0x8b), (0x403040, 0x90)]
    return FakeTarget(funcs, pages, **kw)


class CollectorTest(unittest.TestCase):
    def test_a_gap_between_sections_skips_only_its_functions(self):
        c = target()
        c.arm(BASE)
        self.assertEqual(sorted(c.armed), [0x401010, 0x403030])
        self.assertEqual((c.unreadable, c.skipped), (1, 1))  # 0x402020 in the gap; 0x403040's byte differs
        self.assertEqual(c.mem[0x401000][0x10], 0xCC)

    def test_a_hit_puts_the_byte_back_and_rewinds(self):
        c = target()
        c.arm(BASE)
        self.assertEqual(c.on_breakpoint(cov_collect.EXCEPTION_BREAKPOINT, 1, 0x401010), cov_collect.DBG_CONTINUE)
        self.assertEqual(c.mem[0x401000][0x10], 0x55)
        self.assertEqual(c.rewound, [0x401010])
        self.assertIsNone(c.error)
        self.assertEqual([h for h, _ in c.hits], [0x401010])

    def test_a_byte_that_cannot_go_back_stops_collecting(self):
        c = target()
        c.arm(BASE)
        c.write_ok = False
        st = c.on_breakpoint(cov_collect.EXCEPTION_BREAKPOINT, 1, 0x401010)
        self.assertEqual(st, cov_collect.DBG_EXCEPTION_NOT_HANDLED)  # never continue on a broken instruction
        self.assertIn("0x401010", c.error)
        self.assertEqual(c.rewound, [])
        self.assertEqual(c.hits, [])
        c.write_ok = True  # the failure was passing: the clean-up at the stop still owes that byte
        c.disarm_all()
        self.assertEqual(c.read_byte(0x401010), 0x55)
        self.assertEqual(c.read_byte(0x403030), 0x8b)
        self.assertEqual(c.armed, {})

    def test_breakpoints_left_in_the_target_are_reported(self):
        c = target()
        c.arm(BASE)
        c.write_ok = False
        c.disarm_all()
        self.assertIn("2 breakpoints could not be taken out", c.error)
        self.assertEqual(sorted(c.armed), [0x401010, 0x403030])

    def test_a_thread_that_cannot_be_rewound_stops_collecting(self):
        c = target(rewind_ok=False)
        c.arm(BASE)
        st = c.on_breakpoint(cov_collect.EXCEPTION_BREAKPOINT, 1, 0x403030)
        self.assertEqual(st, cov_collect.DBG_EXCEPTION_NOT_HANDLED)
        self.assertIsNotNone(c.error)

    def test_the_programs_own_int3_is_not_ours(self):
        c = target()
        c.arm(BASE)
        first = c.on_breakpoint(cov_collect.EXCEPTION_BREAKPOINT, 1, 0x500000)  # the loader's
        again = c.on_breakpoint(cov_collect.EXCEPTION_BREAKPOINT, 1, 0x500000)  # the program's own
        self.assertEqual((first, again), (cov_collect.DBG_CONTINUE, cov_collect.DBG_EXCEPTION_NOT_HANDLED))
        self.assertIsNone(c.error)


class JournalTest(unittest.TestCase):
    def test_callsite_journal_and_rebase(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "names_callsites.csv"
            p.write_text('address,prototype\n0x401000,"int __stdcall site(int x, int y)"\n0x401010,\n', encoding="utf-8")
            self.assertEqual(rt.journal_kind(p), "callsites")
            rows = rt.journal_items(p, log=True, delta=0x1000)
            self.assertEqual(rows[0][1], {"op": "callsig", "args": {
                "at": "0x00402000", "prototype": "int __stdcall site(int x, int y)", "log": True, "replace": True}})
            self.assertEqual(rows[1][1]["args"], {"at": "0x00402010", "log": True, "replace": True, "clear": True})
            self.assertGreater(rt.APPLY_ORDER["callsites"], rt.APPLY_ORDER["signatures"])
            self.assertGreater(rt.APPLY_ORDER["callsites"], rt.APPLY_ORDER["names"])

    def test_vtbltype_replays_with_the_signatures(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "names_signatures.csv"
            p.write_text('address,function,prototype\n0x401000,Foo::Bar,"int __stdcall Bar(void * self)"\n'
                         '0x562afc,vtbltype,CDeviceState\n', encoding="utf-8")
            rows = rt.journal_items(p, log=True)
            self.assertEqual([r[1]["op"] for r in rows], ["signature", "vtbltype"])
            self.assertEqual(rows[1][1]["args"], {"at": "0x562afc", "name": "CDeviceState", "log": True})

    def test_quoted_fields_keep_blank_and_hash_lines(self):
        lines = ["# program x sha256 ? base 0x400000\n", "address,type,text\n", "\n", '0x1,eol,"first\n', "\n",
                 "# Important\n", 'with ""quotes""\n', 'last"\n', "# a note between records\n", "0x2,eol,plain\n"]
        recs = list(rt.csv_records(lines))
        self.assertEqual(len(recs), 3)
        rows = list(csv.reader(recs))
        self.assertEqual(rows[1][2], 'first\n\n# Important\nwith "quotes"\nlast')
        self.assertEqual(rows[2], ["0x2", "eol", "plain"])


def tiny_pe(sections, align=0x1000, entry=0x1000):
    """a PE32 image as bytes: sections = [(name, rva, virtual size, raw bytes)]; enough for pe_sections & co"""
    pe, nsec = 0x40, len(sections)
    hdr = 0x200
    d = bytearray(hdr)
    d[0:2] = b"MZ"
    d[0x3c:0x40] = pe.to_bytes(4, "little")
    d[pe:pe + 4] = b"PE\0\0"
    d[pe + 6:pe + 8] = nsec.to_bytes(2, "little")
    d[pe + 20:pe + 22] = (224).to_bytes(2, "little")
    opt = pe + 24
    d[opt:opt + 2] = b"\x0b\x01"
    d[opt + 16:opt + 20] = entry.to_bytes(4, "little")
    d[opt + 32:opt + 36] = align.to_bytes(4, "little")
    d[opt + 36:opt + 40] = (0x200).to_bytes(4, "little")
    so, ro = opt + 224, hdr
    for i, (name, rva, vs, raw) in enumerate(sections):
        h = bytearray(40)
        h[:8] = name.encode().ljust(8, b"\0")
        for k, v in ((8, vs), (12, rva), (16, len(raw)), (20, ro if raw else 0)):
            h[k:k + 4] = v.to_bytes(4, "little")
        d[so + 40 * i:so + 40 * i + 40] = h
        ro += len(raw)
    for _, _, _, raw in sections:
        d += raw
    return bytes(d)


class BridgeAliveTest(unittest.TestCase):
    def test_a_running_process_is_alive_an_ended_one_not(self):
        import os
        import subprocess
        self.assertTrue(rt._pid_alive(os.getpid()))
        p = subprocess.Popen([sys.executable, "-c", "pass"])
        p.wait()
        self.assertFalse(rt._pid_alive(p.pid))
        self.assertFalse(rt._pid_alive(None))
        self.assertFalse(rt._pid_alive("123"))


class PeLayoutTest(unittest.TestCase):
    """rt asm's comparison of a rebuilt image with the original"""

    def files(self, a, b):
        d = Path(tempfile.mkdtemp())
        (d / "a.exe").write_bytes(a)
        (d / "b.exe").write_bytes(b)
        return d / "a.exe", d / "b.exe"

    def test_same_image_identical(self):
        img = tiny_pe([(".text", 0x1000, 0x10, b"\xc3" * 0x200), (".bss", 0x2000, 0x1000, b"")])
        o, n = self.files(img, img)
        r = rt.compare_sections(o, n, BASE)
        self.assertEqual((r["differ"], r["layout"]), (0, []))

    def test_missing_bss_is_a_difference(self):
        o, n = self.files(tiny_pe([(".text", 0x1000, 0x10, b"\xc3" * 0x200), (".bss", 0x2000, 0x1000, b"")]),
                          tiny_pe([(".text", 0x1000, 0x10, b"\xc3" * 0x200)]))
        self.assertIn(".bss: missing", rt.compare_sections(o, n, BASE)["layout"])

    def test_smaller_virtual_size_is_a_difference(self):
        o, n = self.files(tiny_pe([(".text", 0x1000, 0x10, b"\xc3" * 0x200), (".bss", 0x2000, 0x1000, b"")]),
                          tiny_pe([(".text", 0x1000, 0x10, b"\xc3" * 0x200), (".bss", 0x2000, 1, b"")]))
        self.assertTrue(any("virtual size" in p for p in rt.compare_sections(o, n, BASE)["layout"]))

    def test_take_header_refuses_moved_sections(self):
        o, n = self.files(tiny_pe([(".text", 0x2000, 0x10, b"\xc3" * 0x200), (".rdata", 0x4000, 0x10, b"\0" * 0x200)],
                                  align=0x2000, entry=0x2010),
                          tiny_pe([(".text", 0x1000, 0x10, b"\xc3" * 0x200), (".rdata", 0x2000, 0x10, b"\0" * 0x200)]))
        with self.assertRaises(rt.RtError):
            rt.pe_take_header(o, n)
        self.assertEqual(rt.pe_alignment(o), (0x2000, 0x200))


class DumpCompareTest(unittest.TestCase):
    """rt rebuild-check's comparison of two dump_state dumps"""

    def dumps(self, *extra):
        rows = [{"k": "func", "entry": "00401000", "name": "F", "body": "00401000-00401010", "sig": "int F(void)",
                 "cc": "__cdecl", "custom": False, "storage": ["return: EAX:4"], "purge": 0, "thunk": False},
                {"k": "sym", "addr": "00401000", "type": "Function", "name": "F", "source": "USER_DEFINED"},
                {"k": "cmt", "addr": "00401000", "type": "plate", "text": "x"},
                {"k": "data", "addr": "00402000", "type": "/dword", "len": 4},
                {"k": "dtype", "path": "/S", "len": 4, "desc": "0:a:/int; "}] + list(extra)
        d = Path(tempfile.mkdtemp()) / "d.jsonl"
        d.write_text("".join(__import__("json").dumps(r) + "\n" for r in rows), encoding="utf-8")
        return rt.dump_load(d)

    def test_same(self):
        self.assertEqual(rt.dump_compare(self.dumps(), self.dumps())[1], 0)

    def test_types_ghidra_makes_itself_are_no_difference(self):
        extra = {"k": "dtype", "path": "/char[44]", "len": 44, "desc": ""}
        empty = {"k": "dtype", "path": "/rt_auto/Node", "len": 1, "desc": ""}
        self.assertEqual(rt.dump_compare(self.dumps(empty), self.dumps(extra))[1], 0)

    def test_differences_counted(self):
        sym = {"k": "sym", "addr": "00401005", "type": "Label", "name": "L", "source": "ANALYSIS"}
        purge = self.dumps()
        purge["func"]["00401000"]["purge"] = 4
        self.assertEqual(rt.dump_compare(self.dumps(sym), self.dumps())[1], 1)
        self.assertEqual(rt.dump_compare(self.dumps(), purge)[1], 1)


class VsprojTest(unittest.TestCase):
    """rt vsproj (rt_vs.py): the entry guards of the MASM parts, and the solution's build steps (retools/build/driver.py)"""

    @classmethod
    def setUpClass(cls):
        import rt_vs
        cls.vs = rt_vs
        import importlib.util
        spec = importlib.util.spec_from_file_location("rtbuild", rt_vs.BUILD / "driver.py")
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)  # the driver itself, the file the solution gets a copy of
        cls.tool = vars(tool)

    PART = "\n".join([
        "S0_text SEGMENT PARA READ EXECUTE ALIAS(\".text\") 'CODE'",
        "L00401000 LABEL BYTE",
        "  db 08Bh,054h,024h,004h ; 00401000 MOV EDX,dword ptr [ESP + 0x4]",
        "  db 0E8h ; 00401004 CALL 0x00401020",
        "  dd L00401020 - ($ + 4)",
        "  db 0C3h ; 00401009 RET",
        "  db 0CCh,0CCh,0CCh,0CCh,0CCh,0CCh",
        "  db 0C3h ; 00401010 RET",                          # 1 byte, then the next function: too short
        "  db 033h,0C0h ; 00401011 XOR EAX,EAX",
        "  db 0C3h ; 00401013 RET",
        "  db 0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh",
        "L00401020 LABEL BYTE",
        "  db 085h,0C0h ; 00401020 TEST EAX,EAX",
        "L00401022 LABEL BYTE",                               # a jump target in the first bytes
        "  db 075h ; 00401022 JNZ 0x00401022",
        "  db L00401022 - ($ + 1)",
        "  db 0C3h ; 00401024 RET",
        "  db 08Bh,0C1h,08Bh,0C1h,08Bh,0C1h ; 00401030 MOV EAX,ECX",  # nothing refers to it: no label
        "S0_text ENDS",
        "S3_rsrc SEGMENT PARA READ ALIAS(\".rsrc\") 'DATA'",
        "S3_rsrc ENDS"]) + "\n"

    def test_line_bytes(self):
        lb = self.vs.line_bytes
        self.assertEqual(lb("  db 08Bh,054h,024h,004h ; 00401000 MOV"), 4)
        self.assertEqual(lb("  dd L00401020 - ($ + 4)"), 4)
        self.assertEqual(lb("  dd L00401020,L00401030"), 8)
        self.assertEqual(lb("  db L00401022 - ($ + 1)"), 1)
        self.assertIsNone(lb("L00401020 LABEL BYTE"))

    def test_guards(self):
        d = Path(tempfile.mkdtemp())
        (d / "part_000.inc").write_text(self.PART, encoding="utf-8")
        info = self.vs.guard_parts(d, {0x401000, 0x401010, 0x401011, 0x401020, 0x401030}, {0x401030})
        self.assertEqual(info[0x401000], (9, ""))  # 4 + 1 + 4: the call's rel32 line goes with it
        self.assertIn("shorter than 6 bytes", info[0x401010][1])
        self.assertEqual(info[0x401011][0], 15)    # the INT3 filler after it counts
        # L00401022 only its own loop jumps to: no reason against the jump - its 5 bytes are what is short
        self.assertIn("shorter than 6 bytes", info[0x401020][1])
        self.assertEqual(info[0x401030], (6, ""))
        text = (d / "part_000.inc").read_text(encoding="utf-8")
        self.assertIn("IFDEF RT_R_00401000\nIFDEF RT_J_00401000\n  jmp RT_J_00401000 ; the C++ function: E9 rel32 "
                      "(an external target, so never short)\n  db 0CCh,0CCh,0CCh,0CCh\nELSE\n"
                      "  db 0FFh,025h ; JMP dword ptr [the C++ side's pointer]\n"
                      "  dd RT_T_00401000\n  db 0CCh,0CCh,0CCh\nENDIF\nELSE\n", text)
        self.assertIn("  .ERR <0x00401020 cannot be replaced", text)
        self.assertIn("L00401030 LABEL BYTE\nIFDEF RT_R_00401030", text)  # a label put where none was
        self.assertIn('ALIAS(".rsrd")', text)
        self.assertEqual(text.count("L00401000 LABEL"), 1)

    def test_jump_target_in_the_first_bytes(self):
        # a label within the first 6 bytes: kept out when another function jumps there, replaced when only the
        # function's own (once replaced, dead) code does - the label then names a place in the dead jump
        part = "\n".join([
            "S0_text SEGMENT PARA READ EXECUTE ALIAS(\".text\") 'CODE'",
            "L00401000 LABEL BYTE",
            "  db 033h,0D2h ; 00401000 XOR EDX,EDX",
            "L00401002 LABEL BYTE",
            "  db 083h,0FFh,0FFh ; 00401002 CMP EDI,-0x1",
            "  db 075h ; 00401005 JNZ 0x00401002",
            "  db L00401002 - ($ + 1)",
            "  db 0C3h ; 00401007 RET",
            "  db 090h,090h,090h,090h,090h,090h,090h,090h ; 00401008 NOP",
            "L00401010 LABEL BYTE",
            "  db 033h,0C0h ; 00401010 XOR EAX,EAX",
            "L00401012 LABEL BYTE",
            "  db 083h,0F8h,001h ; 00401012 CMP EAX,1",
            "  db 0C3h ; 00401015 RET",
            "  db 0EBh ; 00401020 JMP 0x00401012",
            "  db L00401012 - ($ + 1)",
            "  db 0C3h,090h,090h,090h,090h,090h ; 00401022 RET",
            "S0_text ENDS"]) + "\n"
        d = Path(tempfile.mkdtemp())
        (d / "part_000.inc").write_text(part, encoding="utf-8")
        info = self.vs.guard_parts(d, {0x401000, 0x401010, 0x401020})
        self.assertEqual(info[0x401000], (6, ""))
        self.assertIn("a jump target in its first 6 bytes (L00401012)", info[0x401010][1])
        text = (d / "part_000.inc").read_text(encoding="utf-8")
        self.assertIn("IFDEF RT_R_00401000\nrt_s_00401000 LABEL BYTE\nL00401002 EQU rt_s_00401000 + 2\n", text)

    @staticmethod
    def coff(names, big=False):
        """an x86 object with these sections, no data, no symbols (long names in the string table)"""
        import struct
        strtab, heads = b"", []
        for n in names:
            raw = n.encode()
            if len(raw) > 8:
                off = 4 + len(strtab)
                strtab += raw + b"\0"
                raw = f"/{off}".encode()
            heads.append(raw.ljust(8, b"\0") + bytes(28) + struct.pack("<I", 0x60500020))
        first = 56 if big else 20
        symtab = first + 40 * len(names)  # no symbols: the string table right after the section headers
        if big:
            hdr = struct.pack("<HHHH", 0, 0xFFFF, 2, 0x14C) + bytes(36) + struct.pack("<III", len(names), symtab, 0)
        else:
            hdr = struct.pack("<HHIIIHH", 0x14C, len(names), 0, symtab, 0, 0, 0)
        body = hdr + b"".join(heads)
        assert len(hdr) == first
        return bytearray(body + struct.pack("<I", 4 + len(strtab)) + strtab)

    def test_coffren(self):
        import struct
        for big in (False, True):
            d = Path(tempfile.mkdtemp()) / "a.obj"
            d.write_bytes(self.coff([".text$mn", ".rdata", ".data", ".bss", ".drectve", ".rdata$zzzlongname",
                                     ".xdata$x"], big))
            self.tool["coffren"]([str(d)])
            out = d.read_bytes()
            first = 56 if big else 20
            names = [out[first + 40 * i:first + 40 * i + 8].rstrip(b"\0") for i in range(7)]
            self.assertEqual(names[:5], [b".cdat$mn", b".crdat", b".cdat", b".cbs", b".drectve"])
            self.assertEqual(names[6], b".crdat$x")  # a C++ EH frame's tables: read-only data out of the program's
            self.assertIn(b".crdat$zzzlongname\0", out)
            ch = [struct.unpack_from("<I", out, first + 40 * i + 36)[0] for i in range(6)]
            self.assertEqual(ch[0], 0xC0500040)  # data now, the alignment kept
            self.assertEqual(ch[3], 0xC0500080)
            self.assertEqual(ch[4], 0x60500020)  # not one of the image's sections: as it was

    def test_coffren_refuses_static_initializers(self):
        d = Path(tempfile.mkdtemp()) / "a.obj"
        d.write_bytes(self.coff([".text$mn", ".CRT$XCU"]))
        with self.assertRaises(SystemExit):
            self.tool["coffren"]([str(d)])

    def test_prebuild(self):
        sol = Path(tempfile.mkdtemp())
        (sol / "gen" / "asm").mkdir(parents=True)
        (sol / "gen" / "asm" / "program.asm").write_text("", encoding="utf-8")
        (sol / "gen" / "functions.tsv").write_text(
            "entry\tname\tpatch_bytes\tnot_replaceable\n0x00ceaf50\tRec::Read16\t7\t\n"
            "0x00c3c940\tObj::IsSpecial\t0\ta jump target\n", encoding="utf-8")
        (sol / "src").mkdir()
        (sol / "src" / "a.cpp").write_text("RT_REPLACE(0x00ceaf50, Hook)\n// RT_REPLACE(0x00c3c940, Nope)\n",
                                           encoding="utf-8")
        self.tool["prebuild"](str(sol), "Release")
        inc = (sol / "gen" / "asm" / "replace.inc").read_text(encoding="utf-8")
        self.assertIn("RT_R_00ceaf50 EQU 1\nEXTERN _rt_r_0x00ceaf50:DWORD\nRT_T_00ceaf50 TEXTEQU <_rt_r_0x00ceaf50>", inc)
        self.assertNotIn("00c3c940", inc)  # commented out
        self.tool["prebuild"](str(sol), "Asm")
        self.assertNotIn("RT_R_", (sol / "gen" / "asm" / "replace.inc").read_text(encoding="utf-8"))
        (sol / "src" / "b.cpp").write_text("RT_REPLACE(0x00c3c940, Nope)\n", encoding="utf-8")
        with self.assertRaises(SystemExit):
            self.tool["prebuild"](str(sol), "Release")
        (sol / "src" / "b.cpp").unlink()
        # a function of src/matched: a direct jump to _rt_m_<addr>, the alias response file made
        (sol / "src" / "a.cpp").write_text("", encoding="utf-8")
        (sol / "src" / "matched").mkdir()
        (sol / "src" / "matched" / "00ceaf50.cpp").write_text("", encoding="utf-8")
        self.tool["prebuild"](str(sol), "Release", str(sol / "obj"))
        self.assertFalse((sol / "gen" / "asm" / "replace.inc").exists())  # the configuration's own, not shared
        inc = (sol / "obj" / "replace.inc").read_text(encoding="utf-8")
        self.assertIn("RT_R_00ceaf50 EQU 1\nEXTERN _rt_m_00ceaf50:NEAR\nRT_J_00ceaf50 TEXTEQU <_rt_m_00ceaf50>", inc)
        self.assertTrue((sol / "obj" / "rtalias.obj").exists())

    def test_aliases(self):
        import struct
        sol = Path(tempfile.mkdtemp())
        (sol / "gen" / "asm").mkdir(parents=True)
        (sol / "gen" / "asm" / "public.inc").write_text("PUBLIC L004a1230\nPUBLIC L005320dc\n", encoding="utf-8")
        (sol / "src" / "matched").mkdir(parents=True)
        (sol / "src" / "matched" / "00c69ab0.cpp").write_text("", encoding="utf-8")

        def obj(path, syms):  # (name, section) external symbols, no sections
            strtab, recs = b"", b""
            for n, sec in syms:
                raw = n.encode()
                if len(raw) > 8:
                    off = 4 + len(strtab)
                    strtab += raw + b"\0"
                    raw = b"\0\0\0\0" + struct.pack("<I", off)
                recs += raw.ljust(8, b"\0") + struct.pack("<IhHBB", 0, sec, 0x20, 2, 0)
            path.write_bytes(struct.pack("<HHIIIHH", 0x14C, 0, 0, 20, len(syms), 0, 0) + recs
                             + struct.pack("<I", 4 + len(strtab)) + strtab)
        obj(sol / "00c69ab0.obj", [("?Top_00c69ab0@V@@QAEHXZ", 1), ("_Foo_004a1230@4", 0),
                                   ("__imp__InterlockedIncrement_005320dc@4", 0), ("_memset", 0)])
        rsp = sol / "rtalias.obj"
        self.tool["aliases"](str(sol), [str(sol / "00c69ab0.obj")], str(rsp))
        raw = rsp.read_bytes()
        self.assertEqual(raw[20:28], b".drectve")
        lines = raw[60:].decode("ascii").split()
        self.assertEqual(sorted(lines), sorted(["/ALTERNATENAME:_Foo_004a1230@4=L004a1230",
                                                "/ALTERNATENAME:__imp__InterlockedIncrement_005320dc@4=L005320dc",
                                                "/ALTERNATENAME:_rt_m_00c69ab0=?Top_00c69ab0@V@@QAEHXZ"]))
        obj(sol / "00c69ab0.obj", [("?Top_00c69ab0@V@@QAEHXZ", 1), ("_g_Unknown_00600000", 0)])
        with self.assertRaises(SystemExit):  # no label at that address
            self.tool["aliases"](str(sol), [str(sol / "00c69ab0.obj")], str(rsp))

    @staticmethod
    def symobj(path, syms):
        """an x86 object of these external symbols ((name, section number[, type: 0x20 a function's, 0 data])), no
        sections"""
        import struct
        strtab, recs = b"", b""
        for n, sec, *ty in syms:
            raw = n.encode()
            if len(raw) > 8:
                off = 4 + len(strtab)
                strtab += raw + b"\0"
                raw = b"\0\0\0\0" + struct.pack("<I", off)
            recs += raw.ljust(8, b"\0") + struct.pack("<IhHBB", 0, sec, ty[0] if ty else 0x20, 2, 0)
        path.write_bytes(struct.pack("<HHIIIHH", 0x14C, 0, 0, 20, len(syms), 0, 0) + recs
                         + struct.pack("<I", 4 + len(strtab)) + strtab)

    def test_the_cpp_behind_hooks_renamed(self):
        """the C++ function behind a register convention's hook is <name>_impl to the link: another source's
        reference to the game function links to its entry (a thunk of ResetPart
        passing out in ESI would otherwise run the __cdecl C++ TurnToMatrix)"""
        sol = Path(tempfile.mkdtemp())
        (sol / "gen" / "asm").mkdir(parents=True)
        (sol / "gen" / "asm" / "public.inc").write_text("".join(f"PUBLIC L{a:08x}\n" for a in range(
            0x401000, 0x407000, 0x1000)), encoding="utf-8")
        (sol / "src" / "unproven" / "Calc").mkdir(parents=True)
        (sol / "src" / "unproven" / "Calc" / "00401000_Spin.cpp").write_text(
            "RT_HOOK_Calc__Spin(Calc_Spin_00401000);\nRT_REPLACE(0x00401000, Calc__Spin_hook);\n"
            "/* RT_REPLACE(0x00406000, Old_hook); */\nRT_REPLACE(0x00405000, Calc__Second_hook);\n",
            encoding="utf-8")  # two hooks in one file: both renamed
        (sol / "src" / "unproven" / "Calc" / "00403000_Free.glue.cpp").write_text(
            "RT_REPLACE(0x00403000, Mem__Free_hook);\n", encoding="utf-8")
        (sol / "src" / "unproven" / "Calc" / "00402000_Node.cpp").write_text(
            "RT_REPLACE(0x00402000, Node_Reset_00402000);\n", encoding="utf-8")  # its own convention: no hook
        (sol / "src" / "unproven" / "Calc" / "00404000_Read.cpp").write_text(
            "RT_REPLACE(0x00404000, Disk__Read_hook);\n", encoding="utf-8")  # a C++ name behind its hook
        o = {k: sol / f"{k}.obj" for k in ("00401000_Spin", "00403000_Free", "00403000_Free.glue", "00402000_Node",
                                           "00404000_Read")}
        self.symobj(o["00401000_Spin"], [("_Calc_Spin_00401000", 1), ("_rt_r_0x00401000", 1),
                                           ("_Calc_Second_00405000", 1), ("_g_table_00401000", 2, 0),
                                           ("_Old_00406000", 1)])
        self.symobj(o["00403000_Free"], [("_Mem_Free_00403000@4", 1)])  # an LTCG round's: the glue calls it
        self.symobj(o["00403000_Free.glue"], [("_Mem_Free_00403000@4", 0), ("_rt_r_0x00403000", 1)])
        self.symobj(o["00404000_Read"], [("?Disk_Read_00404000@@YIHPAD@Z", 1)])
        self.symobj(o["00402000_Node"], [("_Node_Reset_00402000", 1), ("_Calc_Spin_00401000", 0),
                                         ("_Mem_Free_00403000@4", 0), ("_Calc_Spin_00401000_rt00402000", 0),
                                         ("?Disk_Read_00404000@@YIHPAD@Z", 0)])
        rsp = sol / "rtalias.obj"
        objs = [str(p) for p in o.values()]
        for k in range(2):  # done once: a second link of the same objects changes nothing
            self.assertEqual(self.tool["rename_hooked"](str(sol), objs), 5 if k == 0 else 0)
            self.tool["aliases"](str(sol), objs, str(rsp))
            sym = {k: [(n, sec) for n, sec, st in self.tool["symbols"](p)] for k, p in o.items()}
            self.assertEqual(sym["00401000_Spin"], [("_Calc_Spin_00401000_impl", 1), ("_rt_r_0x00401000", 1),
                                                      ("_Calc_Second_00405000_impl", 1), ("_g_table_00401000", 2),
                                                      ("_Old_00406000", 1)])  # data, and a hook commented out: kept
            self.assertEqual(sym["00403000_Free"], [("_Mem_Free_00403000_impl@4", 1)])
            self.assertEqual(sym["00403000_Free.glue"], [("_Mem_Free_00403000_impl@4", 0), ("_rt_r_0x00403000", 1)])
            self.assertEqual(sym["00404000_Read"], [("?Disk_Read_00404000_impl@@YIHPAD@Z", 1)])
            self.assertEqual(sym["00402000_Node"][:3], [("_Node_Reset_00402000", 1), ("_Calc_Spin_00401000", 0),
                                                        ("_Mem_Free_00403000@4", 0)])
            lines = rsp.read_bytes()[60:].decode("ascii").split()
            self.assertIn("/ALTERNATENAME:_Calc_Spin_00401000=L00401000", lines)  # the entry, not the C++
            self.assertIn("/ALTERNATENAME:_Mem_Free_00403000@4=L00403000", lines)
            self.assertIn("/ALTERNATENAME:?Disk_Read_00404000@@YIHPAD@Z=L00404000", lines)
            self.assertFalse([x for x in lines if "_impl" in x])

    HEADER = ("// 0x00401000  void Out(int * out, int a)\n"
              "// register arguments (return: <VOID>, out: ESI:4, a: Stack[0x4]:4, stack purge 0): no _fn; x\n"
              "// 0x00402000  int Get(Obj * obj, int k)\n"
              "// register arguments (return: EAX:4, obj: ECX:4, k: Stack[0x4]:4, stack purge 4): no _fn; x\n"
              "// 0x00c09000  int Len(Obj * obj)\n"
              "// register arguments (return: EAX:4, obj: ECX:4, stack purge 0): no _fn; x\n"
              "// 0x0040a000  int Two(char a, char b, double d)\n"
              "// register arguments (return: EAX:4, a: CL:1, b: DL:1, d: Stack[0x4]:8, stack purge 8): no _fn; x\n")

    def sol_with_header(self):
        sol = Path(tempfile.mkdtemp())
        (sol / "gen").mkdir()
        Naming.of_dict({}, "demo").write(sol)
        self.tool["use_naming"](sol)
        self.addCleanup(self.tool["use_naming"])
        (sol / "gen" / "demo.h").write_text(self.HEADER, encoding="utf-8")
        (sol / "gen" / "functions.tsv").write_text("entry\tname\tpatch_bytes\tnot_replaceable\n" + "".join(
            f"0x{a:08x}\tF\t6\t\n" for a in range(0x401000, 0x40b000, 0x1000)), encoding="utf-8")
        return sol

    def test_abicheck_inline_assembly(self):
        import contextlib
        import io
        sol = self.sol_with_header()
        src = {
            "p/00403000_A.cpp": "extern \"C\" void __cdecl Calc_Out_00401000();\n__declspec(naked) static void T()\n"
                                "{\n\t__asm {\n\t\tmov esi, eax\n\t\tcall Calc_Out_00401000\n\t\tje Calc_Out_00401000\n"
                                "\t\tpush offset Calc_Out_00401000\n\t\tret\n\t}\n}\n"
                                "void U() { _asm jmp Calc_Out_00401000 }\n",
            # by its address, and its own function's name: not counted
            "p/00406000_D.cpp": "__declspec(naked) void g() { __asm {\n\tcall dword ptr [Out_target]\n"
                                "\tcall Self_00406000\n} }\n",
        }
        for rel, text in src.items():
            (sol / "src" / rel).parent.mkdir(parents=True, exist_ok=True)
            (sol / "src" / rel).write_text(text, encoding="utf-8")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            self.tool["abicheck"](sol, self.tool["compiled"](sol, "Release"))
        errs = [ln.split("error RTB1: ")[1].split(" in inline")[0] for ln in out.getvalue().splitlines()
                if "error RTB1" in ln]
        self.assertEqual(sorted(errs), ["call Calc_Out_00401000", "je Calc_Out_00401000", "jmp Calc_Out_00401000",
                                        "push Calc_Out_00401000"])

    def test_objcheck_by_the_decorated_names(self):
        """RTB3 on the objects: every reference of a register-convention game function under its decorated name,
        whatever form the source wrote it in (::f, (f)(x), a macro's, a callback's address)"""
        import contextlib
        import io
        sol = self.sol_with_header()
        (sol / "src" / "matched").mkdir(parents=True)
        (sol / "src" / "matched" / "00c08000.cpp").write_text("", encoding="utf-8")
        refs = {
            "00404000_B": [("_Calc_Out_00401000", 0)],  # __cdecl of an ESI function: RTB3
            "00405000_C": [("?Get_00402000@S@@QAEHH@Z", 0),  # a member: __thiscall ECX, one stack word, RET 4
                           ("@Obj_Len_00c09000@4", 0),  # __fastcall of one word: ECX
                           ("?Two_0040a000@@YIHDDN@Z", 0)],  # __fastcall char, char (CL DL), a double on the stack
            "00405100_E": [("?Get_00402000@S@@QAEHXZ", 0),  # a member without its stack word: RTB3
                           ("@Obj_Len_00c09000@8", 0)],  # __fastcall of two words: RTB3
            "00401000_Own": [("_Calc_Out_00401000", 0)],  # its own function
            "00c08000": [("_Calc_Out_00401000", 0)],  # src/matched: the original's bytes
            "00407000_F": [("_X_00401000_rt00407000", 0)],  # an LTCG glue's adapter
        }
        objs = []
        for stem, syms in refs.items():
            self.symobj(sol / f"{stem}.obj", syms)
            objs.append(str(sol / f"{stem}.obj"))
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            self.tool["objcheck"](str(sol), objs)
        errs = sorted(ln.split("error RTB3: ")[1].split(" referred")[0] for ln in out.getvalue().splitlines()
                      if "error RTB3" in ln)
        self.assertEqual(errs, ["?Get_00402000@S@@QAEHXZ (0x00402000)", "@Obj_Len_00c09000@8 (0x00c09000)",
                                "_Calc_Out_00401000 (0x00401000)"])
        fits = self.tool["abi_fits"]
        self.assertTrue(fits("__thiscall", [("o", "ECX", 4), ("k", "Stack:4", 4)], ["EAX"], 4))
        self.assertFalse(fits("__thiscall", [("o", "ECX", 4), ("k", "Stack:4", 4)], ["EAX"], 0))  # the caller pops
        self.assertTrue(fits("__fastcall", [("a", "ECX", 4), ("b", "EDX", 4), ("c", "Stack:4", 4)], ["AL"], 4))
        self.assertFalse(fits("__fastcall", [("a", "EDX", 4)], ["EAX"], 0))
        self.assertFalse(fits("__fastcall", [("a", "ECX", 4), ("b", "EDX", 4)], ["EAX"], 0, nargs=1))
        self.assertTrue(fits("__thiscall", [("o", "ECX", 4)], ["<VOID>"], 0x7FFFFFFF))  # it does not return
        self.assertEqual(self.tool["register_abis"](self.HEADER)[0x40a000][0],
                         [("a", "ECX", 1), ("b", "EDX", 1), ("d", "Stack:4", 8)])

    def test_read_map(self):
        import build_refcheck
        d = Path(tempfile.mkdtemp()) / "demo.map"
        d.write_text(
            " demo\n\n  Address         Publics by Value              Rva+Base       Lib:Object\n\n"
            " 0001:00000000       _start                     00401000 f   program.obj\n"
            " 0004:00001b90       _Calc_TurnToMatrix_00cf0270_impl 00781b90 f   00cf0270_TurnToMatrix.obj\n"
            " 0004:00000010       _g_table                   006f5010     00401000_A.obj\n\n"
            " Static symbols\n\n"
            " 0004:000017a0       ?TurnToMatrix@@YAXPAMHHH@Z 007247a0 f   00c93190_ResetPart.obj\n",
            encoding="latin-1")
        self.assertEqual(build_refcheck.read_map(d), [
            (0x401000, "_start", "program.obj", True),
            (0x781b90, "_Calc_TurnToMatrix_00cf0270_impl", "00cf0270_TurnToMatrix.obj", True),
            (0x6f5010, "_g_table", "00401000_A.obj", False),
            (0x7247a0, "?TurnToMatrix@@YAXPAMHHH@Z", "00c93190_ResetPart.obj", True)])
        self.assertEqual(build_refcheck._source_of("00403000_Free.glue.obj"), "00403000_free")

    def test_implcheck_stops_at_a_named_switch_table(self):
        """RTL9 read a switch's table as code (0x00cef000: its bytes a "jl" into the next function)"""
        import build_refcheck
        from capstone import Cs, CS_ARCH_X86, CS_MODE_32
        md = Cs(CS_ARCH_X86, CS_MODE_32)
        a, table = 0x1000, 0x1008
        jump = bytes.fromhex("ff2485") + table.to_bytes(4, "little")  # jmp dword ptr [eax*4 + 0x1008]
        code = jump + b"\xc3" + bytes.fromhex("7c4e7c4e")  # ret, then the table: its bytes decode to jl
        self.assertEqual(build_refcheck._code_end(md, code, a, {table}), table)
        # a label no instruction names may lie in front of code: the call after it is still read
        call = jump[:0] + b"\x90" * 8 + bytes.fromhex("e800010000")
        self.assertEqual(build_refcheck._code_end(md, call, a, {table}), a + len(call))
        # no table: the whole of it
        self.assertEqual(build_refcheck._code_end(md, code, a, set()), a + len(code))

    def test_import_equiv_takes_equivalent_sources_to_src_equiv(self):
        import hashlib
        import json
        import rt_vs
        match, sol = Path(tempfile.mkdtemp()), Path(tempfile.mkdtemp())
        (match / "eq1" / "src").mkdir(parents=True)
        recs = []
        for ea, t, verdict in ((0xc2f850, "RT_REPLACE(0x00c2f850, hook);\n", "equivalent"),
                               (0xc69ab0, "max\n", "equivalent"),  # matched byte for byte: src/matched's
                               (0x4e6a40, "alloc\n", "differs")):
            (match / "eq1" / "src" / f"{ea:08x}.cpp").write_text(t, encoding="utf-8", newline="\n")
            recs.append({"addr": f"{ea:#010x}", "name": "Calc::Dist", "verdict": verdict, "snapshots": 3,
                         "blocks": "5/6", "source_sha256": hashlib.sha256(t.encode()).hexdigest()})
        (match / "eq1" / "verified_equiv.jsonl").write_text("".join(json.dumps(r) + "\n" for r in recs),
                                                            encoding="utf-8")
        n = rt_vs.import_equiv(sol, match, {0xc2f850, 0xc69ab0, 0x4e6a40}, skip={0xc69ab0})
        self.assertEqual(n, (1, 0, 0, 0, 0))
        f = sol / "src" / "equiv" / "Calc" / "00c2f850_Dist.cpp"
        text = f.read_text(encoding="utf-8").split("\n")
        self.assertIn("on 3 snapshots of the game, the original's blocks 5/6 run (rt equiv, eq1, source sha256", text[0])
        self.assertEqual((text[1], text[2]), ("// RT: verified-equiv 0x00c2f850", "RT_REPLACE(0x00c2f850, hook);"))
        self.assertFalse((sol / "src" / "matched").exists())
        # another header than the solution's: run again (here: no longer equivalent) - the copy leaves src/equiv
        ctx = {"header_sha256": "2" * 64}
        recs[0]["header_sha256"] = "1" * 64
        (match / "eq1" / "verified_equiv.jsonl").write_text("".join(json.dumps(r) + "\n" for r in recs),
                                                            encoding="utf-8")
        self.assertEqual(rt_vs.import_equiv(sol, match, {0xc2f850}, ctx, lambda ea, src: False, skip={0xc69ab0}),
                         (0, 0, 0, 0, 1))
        self.assertFalse(f.exists())

    def test_import_equiv_runs_again_when_the_snapshots_changed(self):
        import hashlib
        import json
        import rt_vs
        match, sol = Path(tempfile.mkdtemp()), Path(tempfile.mkdtemp())
        (match / "eq1" / "src").mkdir(parents=True)
        t = "RT_REPLACE(0x00c2f850, hook);\n"
        (match / "eq1" / "src" / "00c2f850.cpp").write_text(t, encoding="utf-8", newline="\n")
        rec = {"addr": "0x00c2f850", "name": "Calc::Dist", "verdict": "equivalent", "snapshots": 1,
               "blocks": "5/6", "source_sha256": hashlib.sha256(t.encode()).hexdigest(), "snapshots_sha256": "a" * 64}
        (match / "eq1" / "verified_equiv.jsonl").write_text(json.dumps(rec) + "\n", encoding="utf-8")
        now, asked = {"sha": "a" * 64}, []

        def recheck(ea, src):
            asked.append(ea)
            return False  # the new snapshot shows a difference
        ctx = {"snapshots_sha256": lambda ea: now["sha"]}
        self.assertEqual(rt_vs.import_equiv(sol, match, {0xc2f850}, ctx, recheck), (1, 0, 0, 0, 0))
        self.assertEqual(asked, [])  # the snapshots it was verified on: the record holds
        now["sha"] = "b" * 64  # a snapshot added since
        self.assertEqual(rt_vs.import_equiv(sol, match, {0xc2f850}, ctx, recheck), (0, 0, 0, 0, 1))
        self.assertEqual(asked, [0xc2f850])
        self.assertFalse(any((sol / "src" / "equiv").rglob("*.cpp")))
        del rec["snapshots_sha256"]  # a record that does not say what it was run on: run again too
        (match / "eq1" / "verified_equiv.jsonl").write_text(json.dumps(rec) + "\n", encoding="utf-8")
        self.assertEqual(rt_vs.import_equiv(sol, match, {0xc2f850}, ctx, recheck), (0, 0, 0, 0, 1))

    def test_vsproj_without_unicorn_leaves_the_equiv_step_out(self):
        import contextlib
        import io
        import rt_vs
        proj, sol = Path(tempfile.mkdtemp()), Path(tempfile.mkdtemp())
        (proj / "match").mkdir()
        rtm = type("Rt", (), {"project_dir": staticmethod(lambda name: proj)})
        saved = {m: sys.modules.pop(m) for m in ("unicorn", "rt_equiv", "equiv_mutate", "equiv_source")
                 if m in sys.modules}
        sys.modules["unicorn"] = None  # not installed: import unicorn raises ImportError
        try:
            step = lambda: rt_vs.vsproj_equiv(sol, {"name": "p"}, None, rtm, None, set(), "0" * 64, [])  # noqa: E731
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertIsNone(step())  # nothing of the sandbox: not loaded at all
            self.assertEqual(out.getvalue(), "")
            (proj / "match" / "eq1").mkdir()
            (proj / "match" / "eq1" / "verified_equiv.jsonl").write_text("", encoding="utf-8")
            with contextlib.redirect_stdout(out):
                self.assertIsNone(step())  # records, no unicorn: a line why, not a crash
            self.assertIn("the equivalence sandbox is not installed", out.getvalue())
        finally:
            sys.modules.pop("unicorn", None)
            for m in ("rt_equiv", "equiv_mutate", "equiv_source"):
                sys.modules.pop(m, None)
            sys.modules.update(saved)

    def test_import_equiv_leaves_an_entry_replaced_by_hand_or_matched(self):
        import hashlib
        import json
        import rt_vs
        match, sol = Path(tempfile.mkdtemp()), Path(tempfile.mkdtemp())
        (match / "eq1" / "src").mkdir(parents=True)
        t = "RT_REPLACE(0x00ceaf50, hook);\n"
        (match / "eq1" / "src" / "00ceaf50.cpp").write_text(t, encoding="utf-8", newline="\n")
        (match / "eq1" / "verified_equiv.jsonl").write_text(json.dumps(
            {"addr": "0x00ceaf50", "name": "Rec::Read16", "verdict": "equivalent", "snapshots": 8,
             "blocks": "4/5", "source_sha256": hashlib.sha256(t.encode()).hexdigest()}) + "\n", encoding="utf-8")
        self.assertEqual(rt_vs.import_equiv(sol, match, {0xceaf50})[0], 1)
        copy = sol / "src" / "equiv" / "Rec" / "00ceaf50_Read16.cpp"
        self.assertTrue(copy.exists())
        # then the solution's own code replaces it (skip): the tool's copy leaves, the build has one RT_REPLACE
        self.assertEqual(rt_vs.import_equiv(sol, match, {0xceaf50}, skip={0xceaf50}), (0, 0, 0, 0, 1))
        self.assertFalse(copy.exists())

    def test_import_matched_takes_the_latest_round(self):
        import hashlib
        import json
        import os
        import shutil
        import rt_vs
        match, sol = Path(tempfile.mkdtemp()), Path(tempfile.mkdtemp())

        def round_(name, texts, when, header=None):
            (match / name / "src").mkdir(parents=True)
            recs = []
            for ea, t in texts.items():
                (match / name / "src" / f"{ea:08x}.cpp").write_text(t, encoding="utf-8", newline="\n")
                recs.append({"addr": f"{ea:#010x}", "name": "Calc::Top", "verdict": "match",
                             "source_sha256": hashlib.sha256(t.encode()).hexdigest()}
                            | ({"header_sha256": header} if header else {}))
            v = match / name / "verified.jsonl"
            v.write_text("".join(json.dumps(r) + "\n" for r in recs), encoding="utf-8")
            os.utime(v, (when, when))
        round_("pilot", {0xc69ab0: "old a\n", 0xc69ac0: "old b\n"}, 1000)
        self.assertEqual(rt_vs.import_matched(sol, match, {0xc69ab0, 0xc69ac0}), (2, 0, 0, 0, 0))
        edited = sol / "src" / "matched" / "Calc" / "00c69ac0_Top.cpp"
        edited.write_text(edited.read_text(encoding="utf-8") + "// mine\n", encoding="utf-8", newline="\n")
        round_("refactor", {0xc69ab0: "new a\n", 0xc69ac0: "new b\n"}, 2000)
        # the pilot's copy of a is replaced by the later round's; b, edited here, is the solution's: moved to
        # src/user_kept (not built - an edited text proves nothing) and the round's copy made in its place
        self.assertEqual(rt_vs.import_matched(sol, match, {0xc69ab0, 0xc69ac0}), (2, 0, 0, 0, 0))
        a = (sol / "src" / "matched" / "Calc" / "00c69ab0_Top.cpp").read_text(encoding="utf-8")
        self.assertTrue(a.endswith("new a\n") and "(rt match, refactor, source sha256 " in a)
        kept = sol / "src" / "user_kept" / "matched" / "Calc" / "00c69ac0_Top.cpp"
        self.assertTrue(kept.read_text(encoding="utf-8").endswith("// mine\n"))
        self.assertTrue(edited.read_text(encoding="utf-8").endswith("new b\n"))
        self.assertEqual(rt_vs.import_matched(sol, match, {0xc69ab0, 0xc69ac0}), (0, 2, 0, 0, 0))
        # the same round verified again with another text: the copies of its earlier text are replaced too
        shutil.rmtree(match / "refactor")
        round_("refactor", {0xc69ab0: "newer a\n", 0xc69ac0: "newer b\n"}, 3000)
        self.assertEqual(rt_vs.import_matched(sol, match, {0xc69ab0, 0xc69ac0}), (2, 0, 0, 0, 0))
        a = (sol / "src" / "matched" / "Calc" / "00c69ab0_Top.cpp").read_text(encoding="utf-8")
        self.assertTrue(a.endswith("newer a\n"))
        self.assertTrue(edited.read_text(encoding="utf-8").endswith("newer b\n"))
        # verified with another header than the solution's: checked again; one that no longer matches is left out and
        # its copy as verified leaves src/matched
        shutil.rmtree(match / "refactor")
        round_("refactor", {0xc69ab0: "newer a\n", 0xc69ac0: "newer b\n"}, 4000, header="1" * 64)
        ctx = {"header_sha256": "2" * 64}
        asked = []
        self.assertEqual(rt_vs.import_matched(sol, match, {0xc69ab0, 0xc69ac0}, ctx,
                                              lambda ea, src: asked.append(ea) or True), (0, 2, 0, 0, 0))
        self.assertEqual(asked, [0xc69ab0, 0xc69ac0])
        self.assertEqual(rt_vs.import_matched(sol, match, {0xc69ab0, 0xc69ac0}, ctx, lambda ea, src: False),
                         (0, 0, 0, 0, 2))
        self.assertFalse((sol / "src" / "matched" / "Calc" / "00c69ab0_Top.cpp").exists())
        self.assertFalse(edited.exists())
        self.assertTrue(kept.exists())
        self.assertEqual(rt_vs.import_matched(sol, match, {0xc69ab0, 0xc69ac0}, ctx), (0, 0, 0, 0, 2))  # no recheck


    def test_import_matched_checks_a_kept_copy_in_the_new_context(self):
        """an imported copy whose round source was edited or removed, or whose round is gone, still has to hold with
        the solution's header: its own text is checked again, a copy that fails leaves src/matched"""
        import hashlib
        import json
        import rt_vs
        h1, h2 = "1" * 64, "2" * 64
        text = "int f_00401000() { return 1; }\n"

        def setup():
            match, sol = Path(tempfile.mkdtemp()), Path(tempfile.mkdtemp())
            (match / "r" / "src").mkdir(parents=True)
            src = match / "r" / "src" / "00401000.cpp"
            src.write_text(text, encoding="utf-8", newline="\n")
            rec = {"addr": "0x00401000", "name": "Calc::F", "verdict": "match", "header_sha256": h1,
                   "source_sha256": hashlib.sha256(text.encode()).hexdigest()}
            (match / "r" / "verified.jsonl").write_text(json.dumps(rec) + "\n", encoding="utf-8")
            self.assertEqual(rt_vs.import_matched(sol, match, {0x401000}, {"header_sha256": h1}), (1, 0, 0, 0, 0))
            return match, sol, src, sol / "src" / "matched" / "Calc" / "00401000_F.cpp"
        for change in ("edited", "removed", "round gone"):
            match, sol, src, copy = setup()
            if change == "edited":
                src.write_text(text + "// next try\n", encoding="utf-8", newline="\n")
            elif change == "removed":
                src.unlink()
            else:
                (match / "r" / "verified.jsonl").unlink()
            seen = []

            def recheck(ea, p):
                seen.append(Path(p).read_text(encoding="utf-8"))
                return False
            n = rt_vs.import_matched(sol, match, {0x401000}, {"header_sha256": h2}, recheck)
            self.assertEqual(n[4], 1, change)
            self.assertFalse(copy.exists(), change)
            self.assertEqual(seen, [text], change)  # the copy's own text was checked, not the round's source
            # the same copy that still matches with the new header stays
            match, sol, src, copy = setup()
            if change == "edited":
                src.write_text(text + "// next try\n", encoding="utf-8", newline="\n")
            elif change == "removed":
                src.unlink()
            else:
                (match / "r" / "verified.jsonl").unlink()
            n = rt_vs.import_matched(sol, match, {0x401000}, {"header_sha256": h2}, lambda ea, p: True)
            self.assertEqual(n[4], 0, change)
            self.assertTrue(copy.exists(), change)

    def test_import_matched_leaves_out_what_the_solution_cannot_build(self):
        """a record of rt match's ltcg mode (cl /GL, link /LTCG) is not taken - an earlier object one is - and never
        checked again (recheck is the object mode); a function with an exception frame is not taken, the copy the tool
        made of it leaves src/matched; each with a note"""
        import hashlib
        import json
        import os
        import rt_vs
        match, sol = Path(tempfile.mkdtemp()), Path(tempfile.mkdtemp())

        def round_(name, texts, when, mode):
            (match / name / "src").mkdir(parents=True)
            recs = []
            for ea, t in texts.items():
                (match / name / "src" / f"{ea:08x}.cpp").write_text(t, encoding="utf-8", newline="\n")
                recs.append({"addr": f"{ea:#010x}", "name": "Calc::F", "verdict": "match", "header_sha256": "1" * 64,
                             "source_sha256": hashlib.sha256(t.encode()).hexdigest()} | ({"mode": mode} if mode else {}))
            v = match / name / "verified.jsonl"
            v.write_text("".join(json.dumps(r) + "\n" for r in recs), encoding="utf-8")
            os.utime(v, (when, when))
        round_("old", {0x401000: "object a\n", 0x401020: "framed c\n"}, 1000, None)  # no mode: the object one
        round_("lt", {0x401000: "ltcg a\n", 0x401010: "ltcg b\n"}, 2000, "ltcg")
        every = {0x401000, 0x401010, 0x401020}
        copy_c = sol / "src" / "matched" / "Calc" / "00401020_F.cpp"
        self.assertEqual(rt_vs.import_matched(sol, match, every), (2, 0, 0, 0, 0))  # no frames given: c is taken
        self.assertTrue(copy_c.exists())
        asked, notes = [], []
        n = rt_vs.import_matched(sol, match, every, {"header_sha256": "2" * 64},
                                 lambda ea, src: asked.append(ea) or True, framed={0x401020}, notes=notes)
        self.assertEqual(n, (0, 1, 0, 0, 0))
        self.assertEqual(asked, [0x401000])  # the object record's source, never an ltcg one
        a = (sol / "src" / "matched" / "Calc" / "00401000_F.cpp").read_text(encoding="utf-8")
        self.assertTrue(a.endswith("object a\n"))
        self.assertFalse((sol / "src" / "matched" / "Calc" / "00401010_F.cpp").exists())
        self.assertFalse(copy_c.exists())
        self.assertEqual([ea for ea, _ in notes], [0x401010, 0x401020])
        self.assertIn("ltcg mode only (lt)", notes[0][1])
        self.assertIn("does not build", notes[1][1])

    def test_frame_functions(self):
        """an entry whose code touches FS:[0] or calls an EH/SEH prolog has an exception frame: an SEH one when it
        calls the SEH prolog or pushes its handler"""
        d = Path(tempfile.mkdtemp())
        (d / "part_000.inc").write_text("\n".join([
            "  db 064h,0A1h,000h,000h,000h,000h ; 00401000 MOV EAX,FS:[0x0]",
            "  db 0C3h ; 00401006 RET",
            "  db 06Ah,008h ; 00401010 PUSH 0x8",
            "  db 0E8h ; 00401012 CALL 0xd1339c",
            "  dd L00d1339c - ($ + 4)",
            "  db 0C3h ; 00401017 RET",
            "  db 0C3h ; 00401030 RET",
            "  db 0E8h ; 00401031 CALL 0x51339c0",  # another address that begins the same
            "  dd L051339c0 - ($ + 4)",
            "  db 06Ah,010h ; 00401040 PUSH 0x10",
            "  db 0E8h ; 00401042 CALL 0xd18998",
            "  dd L00d18998 - ($ + 4)",
            "  db 0C3h ; 00401047 RET"]) + "\n", encoding="utf-8")
        entries = {0x401000, 0x401010, 0x401030, 0x401040}
        got = self.vs.frame_functions(d, entries, [0xd1339c, 0xd18998], [0xd18998])
        self.assertEqual(got, {0x401000: "eh", 0x401010: "eh", 0x401040: "seh"})
        self.assertEqual(self.vs.frame_functions(d, entries), {0x401000: "eh"})
        # built with the C++ frame only when the program has the handler
        self.assertEqual(self.vs.frame_sets(got, {"___CxxFrameHandler3": "L00d1305e"}),
                         ({0x401040}, {0x401000, 0x401010}))
        self.assertEqual(self.vs.frame_sets(got, {}), ({0x401000, 0x401010, 0x401040}, set()))


class ExtentCheckTest(unittest.TestCase):
    """extent_check.py on a listing of cl /FAs's form, the program a stub: a local passed to a game function through
    an adapter of its address (the program header's _call form) against the bytes the callee reaches (an int m[3] passed to a function that
    writes 16 bytes)"""

    LISTING = "\n".join([
        "CONST\tSEGMENT", "?Vec_target@@3QAXA DD 0cf0c00H\t; Vec_target", "CONST\tENDS",
        "_TEXT\tSEGMENT", "_a0$ = 8\t\t\t\t\t\t; size = 4", "?Vec@@YAXPAH00@Z PROC\t\t\t; Vec",
        "\tpush\tebx", "\tpush\tesi", "\tpush\tedi", "\tpush\tebp", "\tmov\tebp, esp",
        "\tmov\tecx, DWORD PTR [ebp+20]", "\tmov\tesi, DWORD PTR [ebp+24]", "\tmov\tedi, DWORD PTR [ebp+28]",
        "\tcall\tDWORD PTR ?Vec_target@@3QAXA", "\tpop\tebp", "\tpop\tedi", "\tpop\tesi", "\tpop\tebx", "\tret\t0",
        "?Vec@@YAXPAH00@Z ENDP\t\t\t; Vec", "_TEXT\tENDS",
        "_TEXT\tSEGMENT", "_m$1 = -28\t\t\t\t\t\t; size = 12", "_w$2 = -16\t\t\t\t\t\t; size = 16",
        "_n$ = 8\t\t\t\t\t\t\t; size = 4", "_F_00401000 PROC",
        "\tpush\tebp", "\tmov\tebp, esp", "\tsub\tesp, 28", "\tpush\tesi", "\tmov\tesi, DWORD PTR _n$[ebp]",
        "; 10   : \tVec(n, m, m);", "\tlea\teax, DWORD PTR _m$1[ebp]", "\tpush\teax", "\tpush\teax", "\tpush\tesi",
        "\tcall\t?Vec@@YAXPAH00@Z", "; 11   : \tVec(n, w, w);", "\tlea\tecx, DWORD PTR _w$2[ebp]", "\tpush\tecx",
        "\tpush\tecx", "\tpush\tesi", "\tcall\t?Vec@@YAXPAH00@Z", "\tadd\tesp, 24", "\ttest\tesi, esi",
        "\tje\tSHORT $LN2@F", "; 12   : \tGet(m + 1);", "\tlea\teax, DWORD PTR _m$1[ebp+4]", "\tpush\teax",
        "\tcall\t_Geo_Get_00402000", "\tadd\tesp, 4", "$LN2@F:", "\tpop\tesi", "\tmov\tesp, ebp", "\tpop\tebp",
        "\tret\t0", "_F_00401000 ENDP", "_TEXT\tENDS"]) + "\n"

    def test_a_local_shorter_than_the_callee_reaches(self):
        import extent_check as E

        class P:
            def __init__(self, args, names):
                self.args, self.arg_names, self.purge = args, names, 0

        class Protos:
            buffers = {}

            def get(self, ea):
                return {0xcf0c00: P([("ECX", 4), ("ESI", 4), ("EDI", 4)], ["m", "v", "out"]),
                        0x402000: P([(("stk", 4), 4)], ["p"])}[ea]

        class Contracts:
            def footprint(self, ea, loc):
                return {(0xcf0c00, "ECX"): 48, (0xcf0c00, "ESI"): 12, (0xcf0c00, "EDI"): 16}.get((ea, loc))

        class Prog:
            protos, contracts = Protos(), Contracts()
        p = Path(tempfile.mkdtemp()) / "00401000_F.asm"
        p.write_text(self.LISTING, encoding="latin-1")
        ck = E.Checker(Prog(), {})
        funcs, data = E.parse_listing(p)
        self.assertEqual(data, {"?Vec_target@@3QAXA": 0xcf0c00})
        for f in funcs.values():
            ck.walk(f, funcs, data)
        self.assertEqual([(r[2], r[3], r[5]) for r in ck.errors], [
            ("10: Vec(n, m, m);", 0xcf0c00, "argument 2 (EDI): _m$1 - 12 bytes, the callee reaches 16 bytes through "
                                            "it (the original's code)")])  # w's 16 bytes: enough
        self.assertEqual([(r[2], r[3]) for r in ck.unknown], [("12: Get(m + 1);", 0x402000)])
        self.assertIn("_m$1 (12 bytes)", ck.unknown[0][5])
        self.assertEqual(ck.calls, 3)

    THUNK = "\n".join([
        "CONST\tSEGMENT", "?Ang_target@@3QAXA DD 0cf0270H", "CONST\tENDS",
        "_TEXT\tSEGMENT", "?Ang@@YAXPAMHHH@Z PROC",  # a source's naked thunk: out in ESI, its arguments by ESP
        "\tpush\tesi", "\tmov\tesi, DWORD PTR [esp+8]", "\tpush\tDWORD PTR [esp+20]", "\tpush\tDWORD PTR [esp+20]",
        "\tpush\tDWORD PTR [esp+20]", "\tcall\tDWORD PTR ?Ang_target@@3QAXA", "\tadd\tesp, 12", "\tpop\tesi",
        "\tret\t0", "?Ang@@YAXPAMHHH@Z ENDP", "_TEXT\tENDS",
        "_TEXT\tSEGMENT", "_m$1 = -48\t\t\t\t\t\t; size = 48", "_s$2 = -60\t\t\t\t\t\t; size = 12",
        "_F_00401000 PROC", "\tpush\tebp", "\tmov\tebp, esp", "\tsub\tesp, 60",
        "; 5    : \tAng(s, 0, 0, 0);", "\tpush\t0", "\tpush\t0", "\tpush\t0", "\tlea\teax, DWORD PTR _s$2[ebp]",
        "\tpush\teax", "\tcall\t?Ang@@YAXPAMHHH@Z", "\tadd\tesp, 16",
        "; 6    : \tStr(&m);", "\tlea\tecx, DWORD PTR _m$1[ebp]", "\tpush\tecx", "\tcall\t_Str_00403000",
        "\tadd\tesp, 4", "\tmov\tesp, ebp", "\tpop\tebp", "\tret\t0", "_F_00401000 ENDP", "_TEXT\tENDS"]) + "\n"

    def test_a_thunk_by_esp_and_a_type_alone(self):
        """a naked thunk reading its arguments by ESP (a member function's) is followed; a
        size known only by the prototype's type is listed, never taken for a proof"""
        import extent_check as E

        class P:
            def __init__(self, args, names, types):
                self.args, self.arg_names, self.arg_types, self.purge = args, names, types, 0

        class Protos:
            buffers = {}

            def get(self, ea):
                return {0xcf0270: P([("ESI", 4), (("stk", 4), 4), (("stk", 8), 4), (("stk", 12), 4)],
                                    ["out", "a", "b", "c"], ["int *", "int", "int", "int"]),
                        0x403000: P([(("stk", 4), 4)], ["s"], ["TextBuf *"])}[ea]

            def type_size(self, name):
                return {"TextBuf": 24}.get(name)

        class Contracts:
            def footprint(self, ea, loc):
                return {(0xcf0270, "ESI"): 48}.get((ea, loc))

        class Prog:
            protos, contracts = Protos(), Contracts()
        p = Path(tempfile.mkdtemp()) / "00401000_F.asm"
        p.write_text(self.THUNK, encoding="latin-1")
        ck = E.Checker(Prog(), {})
        funcs, data = E.parse_listing(p)
        for f in funcs.values():
            ck.walk(f, funcs, data)
        self.assertEqual([(r[2], r[5]) for r in ck.errors], [
            ("5: Ang(s, 0, 0, 0);", "argument 0 (ESI): _s$2 - 12 bytes, the callee reaches 48 bytes through it "
                                    "(the original's code)")])
        self.assertEqual([r[2] for r in ck.unknown], ["6: Str(&m);"])
        self.assertIn("as large as the prototype's TextBuf (24 bytes) - only by that type", ck.unknown[0][5])


class MatchTest(unittest.TestCase):
    """rt match (rt_match.py): what the lint refuses, the object reader, the function found by its address"""

    def test_lint_refuses_what_could_fake_a_match(self):
        import rt_match
        bad = ["int f_00401000() { __asm { mov eax, 1 } }", "__declspec(naked) int f_00401000() {}",
               "#pragma code_seg(\".x\")\nint f_00401000() { return 1; }", "#define X 1\n",
               "#include <x.h>\n", "int f_00401000() { _emit 0x90; }", "int f() { __pragma(optimize(\"\", off)) }"]
        for src in bad:
            self.assertTrue(rt_match.lint(src), src)
        ok = ('extern "C" int __cdecl f_00401000(int a)\n{\n\t// __asm in a comment is no code\n'
              '\treturn a + sizeof("naked __asm");\n}\n')
        self.assertEqual(rt_match.lint(ok), [])
        self.assertEqual(rt_match.lint('#include "rttypes.h"\n' + ok), [])  # the database's header: the one allowed
        self.assertTrue(rt_match.lint('#include "rttypes.h"\n#include "other.h"\n' + ok))

    def test_header03_conventions_from_the_answer(self):
        """the bridge's export_c answer says each function's convention and which vtable slot names which function
        (function_abi, vtable_slots): the renderers take them from there, not from the text's _fn types and the slots'
        `// 0x` comments - the same text out where both agree, the answer's where they do not"""
        import rt_header03
        text = ("namespace game {\n"
                "struct CDeviceStateVtbl {\n"
                "    int (*Dev_QueryInterface)(struct CDeviceState *, void *, void **); // 0x00cb4940 Gfx::Q\n"
                "    int (*Dev_Release)(struct CDeviceState *); // 0x00cb49b0 Gfx::Dev_Release\n"
                "    int (*Member)(struct CDeviceState *); // 0x00cb4a00 Gfx::Member\n"
                "};\n"
                "// ---- functions (2): the address and the pointer type\n"
                "constexpr uintptr_t Gfx__Dev_Release_addr = 0x00cb49b0;\n"
                "using Gfx__Dev_Release_fn = int (__stdcall *)(CDeviceState *);\n"
                "constexpr uintptr_t Gfx__Member_addr = 0x00cb4a00;\n"
                "using Gfx__Member_fn = int (__thiscall *)(CDeviceState *);\n"
                "}  // namespace game\n")
        answer = {"function_abi": [{"entry": "0x00cb49b0", "id": "Gfx__Dev_Release", "convention": "__stdcall",
                                    "custom": False},
                                   {"entry": "0x00cb4a00", "id": "Gfx__Member", "convention": "__thiscall",
                                    "custom": False}],
                  "vtable_slots": [{"struct": "CDeviceStateVtbl", "field": "Dev_Release", "entry": "0x00cb49b0"},
                                   {"struct": "CDeviceStateVtbl", "field": "Member", "entry": "0x00cb4a00"}]}
        self.assertEqual(rt_header03.com_stdcall(text, answer), rt_header03.com_stdcall(text))
        self.assertEqual(rt_header03.convert(text, "", answer), rt_header03.convert(text, ""))
        # the slot's comment gone or naming another address: the answer still says which function it is
        bare = text.replace(" // 0x00cb49b0 Gfx::Dev_Release", "")
        self.assertIn("int (__stdcall *Dev_Release)(struct CDeviceState *);", rt_header03.com_stdcall(bare, answer))
        self.assertNotIn("__stdcall *Dev_Release", rt_header03.com_stdcall(bare))
        # the _fn type's convention is the text's; the answer's wins
        other = dict(answer, function_abi=[dict(answer["function_abi"][0], convention="__cdecl"),
                                           answer["function_abi"][1]])
        self.assertIn("int (__cdecl *Dev_Release)", rt_header03.com_stdcall(text, other))
        out, nf, _ = rt_header03.convert(text, "", other)
        self.assertIn("__cdecl", [ln for ln in out.splitlines() if "Dev_Release_00cb49b0" in ln][0])

    def test_header03(self):
        import rt_header03
        src = "\n".join([
            "#pragma once", "#include <stdint.h>", "namespace game {",
            "struct alignas(4) undefined3_al4 { uint8_t b[3]; };",
            "struct Node { // PlaceHolder Structure", "    int hue;", "};",
            "struct NodeVtbl {", "    int (*Release)(struct Node *); // 0x00401000 Tree::NodeRelease", "};",
            "typedef uint size_t;", "typedef undefined4 (IDev_AddRef)(struct IDev *);",
            "struct IDevVtbl {", "    void *(*QueryInterface)(struct IDev *, void *);", "    IDev_AddRef *AddRef;", "};",
            "typedef undefined4 (IBuf_QueryInterface)(struct IBuf *, void *);",
            "struct IBufVtbl {", "    IBuf_QueryInterface *QueryInterface;", "};",
            "static_assert(sizeof(Node) == 4, \"Node\");",
            "constexpr uintptr_t Tree__NodeRelease_addr = 0x00401000;",
            "using Tree__NodeRelease_fn = int (__stdcall *)(Node *);",
            "constexpr uintptr_t Tree__Visit_addr = 0x00401010;",
            "using Tree__Visit_fn = void (__thiscall *)(void *, int);",
            "inline auto &Calc__g_Scale = *reinterpret_cast<float *>(0x00d654e0);", "}"])
        out, nf, ng = rt_header03.convert(src)
        self.assertEqual((nf, ng), (2, 1))
        self.assertIn("struct __declspec(align(4)) undefined3_al4", out)
        self.assertIn("RT_CHECK(sizeof(Node) == 4);", out)
        self.assertIn("int (__stdcall *Release)(struct Node *);", out)
        self.assertIn('#ifndef RT_SELF_00401000\nextern "C" int __stdcall Tree_NodeRelease_00401000(Node *);', out)
        self.assertIn("struct TreeObj\n{\n#ifndef RT_SELF_00401010\n    void Visit_00401010(int);", out)
        self.assertIn('extern "C" float Calc_g_Scale_00d654e0;', out)
        self.assertNotIn("stdint.h", out)
        self.assertNotIn("typedef uint size_t;", out)  # the prelude's at file scope only: a second is ambiguous
        self.assertIn("typedef undefined4 (__stdcall IDev_AddRef)(struct IDev *);", out)  # a COM slot's named type
        self.assertIn("void *(__stdcall *QueryInterface)(struct IDev *, void *);", out)
        self.assertIn("typedef undefined4 (__stdcall IBuf_QueryInterface)(struct IBuf *, void *);", out)  # all named
        # a multi-dimensional global: its row type, declared in the globals section, comes along as a typedef
        out2 = rt_header03.convert("\n".join([
            "namespace p {", "struct S { int a; };", "// ---- functions (1)",
            "constexpr uintptr_t F_addr = 0x00401000;", "using F_fn = int (__cdecl *)(int);", "// ---- globals",
            "using Matrix_row = int[3];",
            "inline Matrix_row *const Matrix = reinterpret_cast<Matrix_row *>(0x00500000);", "}"]))[0]
        self.assertIn("typedef int Matrix_row[3];", out2)
        self.assertLess(out2.index("typedef int Matrix_row[3];"), out2.index("Matrix_row Matrix_00500000[];"))

    def test_object_reader_and_function_by_address(self):
        import rt_match
        code = bytes.fromhex("8b44240c3c00c3")
        secs, syms = rt_match.coff(rt_match.tiny_obj(code, "f_0046b3"))
        self.assertEqual(secs[0]["data"], code)
        self.assertEqual(syms[0]["name"], "f_0046b3")
        syms[0]["name"] = "?Top_00c69ab0@X@@QAEHXZ"   # a member function's decorated name carries it too
        fn, why = rt_match.find_function(secs, syms, 0x00c69ab0)
        self.assertIsNone(why)
        self.assertEqual(fn[1:3], (0, len(code)))
        self.assertIsNotNone(rt_match.find_function(secs, syms, 0x00c69ab1)[1])

    def test_a_constant_is_compared_whole_at_its_start(self):
        import rt_match
        # the original: MOV EAX,0x00402000 ("ORIGINAL" there); RET
        image = {0x00402000: b"ORIGINAL\0", 0x00401ffe: b"\0\0x\0"}

        def read(at, n):
            for base, data in image.items():
                if base <= at and at + n <= base + len(data):
                    return data[at - base:at - base + n]
            return None
        ref = bytes.fromhex("b800204000c3")

        def candidate(text, addend):  # MOV EAX,<text>+addend (DIR32 to a read-only section); RET
            code = bytes.fromhex("b8") + addend.to_bytes(4, "little") + b"\xc3"
            secs = [{"data": code, "relocs": [(1, 1, 0x06)], "chars": 0x60000020},
                    {"data": text, "relocs": [], "chars": 0x40000040}]
            syms = [{"name": "_F_00401000", "section": 1, "value": 0, "type": 0x20},
                    {"name": "$SG1", "section": 2, "value": 0, "type": 0}]
            return rt_match.check_relocs(secs, syms, (0, 0, len(code), "_F_00401000"), ref, 0x00401000, read)[0]
        self.assertEqual(candidate(b"ORIGINAL\0", 0), [])
        # "x" + 2: two bytes past a 2-byte constant - the whole "x\0" is not at 0x00402000 - 2
        self.assertTrue(candidate(b"x\0", 2))
        self.assertTrue(candidate(b"x\0", 6))   # past its end: nothing to compare, not proved
        self.assertTrue(candidate(b"ORIGINAL\0", 1))  # "RIGINAL" at 0x00402000 is not the original's


class BinaryBoundTest(unittest.TestCase):
    """a record holds only on the program it was proven on (binary_sha256): a proof reads more of the original than
    the function's bytes - data, a wrapper it followed (external review of 09f60da, P1-3)"""
    def test_another_program_does_not_hold_a_record(self):
        import hashlib
        import rt_proven
        with tempfile.TemporaryDirectory() as d:
            exe = Path(d) / "game.exe"
            exe.write_bytes(b"MZ one")
            import equiv_static
            r = {"binary_sha256": hashlib.sha256(b"MZ one").hexdigest(), "object_sha256": "o",
                 "rule_version": equiv_static.RULES}
            same = rt_proven.object_why(r, "", 0x401000, exe, lambda *a, **k: "o", None)
            self.assertIsNone(same)
            exe.write_bytes(b"MZ two")
            kind, why = rt_proven.object_why(r, "", 0x401000, exe, lambda *a, **k: "o", None)
            self.assertEqual(kind, "original")
            self.assertIn("binary_sha256", why)


class ProjectFlagsTest(unittest.TestCase):
    """the solution compiles a function as equiv_source.FLAGS proves it: MSBuild's defaults (/Oy-, /MD, _MBCS) built
    other objects than the proven ones (full review of 349baac, P1-1)"""
    def test_the_toolset_is_pinned_where_proofs_compile_too(self):
        from retools.platform import msvc
        t = (Path(__file__).resolve().parent.parent / "retools" / "build" / "templates" / "project.vcxproj") \
            .read_text(encoding="utf-8")
        self.assertIn(f"<PlatformToolset>{msvc.TOOLSET}</PlatformToolset>", t)
        self.assertIn(f"<VCToolsVersion>{msvc.TOOLS_VERSION}</VCToolsVersion>", t)

    def test_the_template_compiles_with_the_proofs_options(self):
        import re
        import equiv_source
        t = (Path(__file__).resolve().parent.parent / "retools" / "build" / "templates" / "project.vcxproj") \
            .read_text(encoding="utf-8")
        flags = equiv_source.FLAGS.split()
        self.assertIn("/O2", flags)  # /O2 on x86: /Oy - the frame pointer omitted
        self.assertNotIn("/Oy-", flags)
        self.assertIn("<OmitFramePointers>true</OmitFramePointers>", t)
        self.assertIn("<Optimization>MaxSpeed</Optimization>", t)
        self.assertNotIn("/MD", flags)
        self.assertIn("<RuntimeLibrary>MultiThreaded</RuntimeLibrary>", t)
        self.assertIn("/D_HAS_EXCEPTIONS=0", flags)
        self.assertRegex(t, r"<PreprocessorDefinitions>[^<]*_HAS_EXCEPTIONS=0")
        self.assertIsNone(re.search(r"<CharacterSet>(MultiByte|Unicode)</CharacterSet>", t))  # no _MBCS / _UNICODE
        self.assertIn("<BufferSecurityCheck>false</BufferSecurityCheck>", t)  # /GS-
        self.assertIn("<RuntimeTypeInfo>false</RuntimeTypeInfo>", t)  # /GR-
        self.assertIn("<EnableEnhancedInstructionSet>NoExtensions</EnableEnhancedInstructionSet>", t)  # /arch:IA32
        self.assertIn("<FloatingPointModel>Precise</FloatingPointModel>", t)  # /fp:precise
        self.assertIn("/Zc:threadSafeInit- /bigobj", t)


if __name__ == "__main__":
    unittest.main(verbosity=2)
