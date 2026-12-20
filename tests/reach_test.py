"""rt reach on a solution made here: the original (an image of six functions and a pointer in data), its MASM export
(gen/asm with an entry guard, an absolute reference into data), gen/functions.tsv, a source replacing one function
and a C++ object that refers to another by its address-named symbol. Live: the entry and what it calls, what the
C++ refers to, a callback the live data object points at; replaced: the one RT_REPLACE names; dead: what only the
replaced function reaches and what nothing reaches. --why gives the chain.

    .venv\\Scripts\\python.exe tests\\reach_test.py
"""
import importlib.util
import struct
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import pe_fixture  # noqa: E402

TEXT, DATA = 0x401000, 0x402000


def rel(op, at, to, n=5):
    return op + struct.pack("<i", to - (at + n))


# entry 0x401000: call Bar; ret | Foo 0x401010: mov eax,[DATA]; ret | Bar 0x401020: ret
# Baz 0x401030 (replaced): jmp Qux | Qux 0x401040: ret | Dead 0x401050: ret | Cb 0x401060: ret
CODE = {0x401000: rel(b"\xe8", 0x401000, 0x401020) + b"\xc3", 0x401010: b"\xa1" + struct.pack("<I", DATA) + b"\xc3",
        0x401020: b"\xc3", 0x401030: rel(b"\xe9", 0x401030, 0x401040), 0x401040: b"\xc3", 0x401050: b"\xc3",
        0x401060: b"\xc3"}
NAMES = {0x401000: "Start", 0x401010: "Foo", 0x401020: "Bar", 0x401030: "Baz", 0x401040: "Qux", 0x401050: "Dead",
         0x401060: "Cb"}

ASM = """S0_text SEGMENT PARA READ EXECUTE ALIAS(".text") 'CODE'
L00401000 LABEL BYTE
  db 0E8h ; 00401000 CALL 0x00401020
  dd L00401020 - ($ + 4)
  db 0C3h ; 00401005 RET
  db 0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh
L00401010 LABEL BYTE
  db 0A1h ; 00401010 MOV EAX,dword ptr [0x00402000]
  dd L00402000
  db 0C3h ; 00401015 RET
  db 0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh
L00401020 LABEL BYTE
  db 0C3h ; 00401020 RET
  db 0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh
L00401030 LABEL BYTE
IFDEF RT_R_00401030
  db 0FFh,025h ; JMP dword ptr [the C++ side's pointer]
  dd RT_T_00401030
ELSE
  db 0E9h ; 00401030 JMP 0x00401040
  dd L00401040 - ($ + 4)
ENDIF
  db 0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh
L00401040 LABEL BYTE
  db 0C3h ; 00401040 RET
  db 0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh
L00401050 LABEL BYTE
  db 0C3h ; 00401050 RET
  db 0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh,0CCh
L00401060 LABEL BYTE
  db 0C3h ; 00401060 RET
S0_text ENDS
S1_data SEGMENT PARA READ WRITE ALIAS(".data") 'DATA'
L00402000 LABEL BYTE
  dd L00401060
  db 000h,000h,000h,000h
L00402008 LABEL BYTE
  db 4 dup (?)
S1_data ENDS
"""


def coff_with_undefined(name):
    """an x86 object of no section whose symbol table has one undefined external symbol"""
    strtab = struct.pack("<I", 4 + len(name) + 1) + name.encode() + b"\0"
    sym = struct.pack("<IIIhHBB", 0, 4, 0, 0, 0x20, 2, 0)  # long name at string-table offset 4, undefined, external
    return struct.pack("<HHIIIHH", 0x14C, 0, 0, 20, 1, 0, 0) + sym + strtab


def make_solution(root):
    text = bytearray(b"\xcc" * 0x70)
    for at, code in CODE.items():
        text[at - TEXT:at - TEXT + len(code)] = code
    data = struct.pack("<II", 0x401060, 0) + bytes(4)
    exe = root / "game.exe"
    exe.write_bytes(pe_fixture.pe32({".text": (bytes(text), 0x60000020), ".data": (data, 0xC0000040)},
                                    entry=".text"))
    sol = root / "sol"
    (sol / "gen" / "asm").mkdir(parents=True)
    (sol / "gen" / "asm" / "part_000.inc").write_text(ASM, encoding="utf-8")
    (sol / "gen" / "asm" / "public.inc").write_text("".join(f"PUBLIC L{a:08x}\n" for a in (*NAMES, DATA, DATA + 8)),
                                                    encoding="utf-8")
    (sol / "gen" / "functions.tsv").write_text("entry\tname\tpatch_bytes\tnot_replaceable\n" + "".join(
        f"0x{a:08x}\t{n}\t5\t\n" for a, n in NAMES.items()), encoding="utf-8")
    (sol / "src").mkdir()
    (sol / "src" / "baz.cpp").write_text("RT_REPLACE(0x00401030, Baz_impl)\n// RT_REPLACE(0x00401050, x)\n",
                                         encoding="utf-8")
    obj = sol / "build" / "Release" / "obj"
    obj.mkdir(parents=True)
    (obj / "baz.obj").write_bytes(coff_with_undefined("_Foo_00401010"))
    (obj / "rt_cpp_objs.txt").write_text(str(obj / "baz.obj") + "\n", encoding="utf-8")
    return exe, sol


@unittest.skipUnless(importlib.util.find_spec("capstone"), "no capstone in .venv")
class Reach(unittest.TestCase):
    def test_live_replaced_dead(self):
        import rt_reach
        with tempfile.TemporaryDirectory() as td:
            exe, sol = make_solution(Path(td))
            p = rt_reach.Program(exe, sol)
            self.assertEqual([(a, n) for a, n, _ in p.cpp], [(0x401010, "_Foo_00401010")])
            self.assertEqual(p.refs, {0x401011: DATA, DATA: 0x401060})
            w = rt_reach.walk(p)
            rows, _ = rt_reach.report(p, w)
            status = {NAMES[a]: s for a, (s, _) in rows.items()}
            self.assertEqual(status, {"Start": "live", "Foo": "live", "Bar": "live", "Baz": "replaced", "Qux": "dead",
                                      "Dead": "dead", "Cb": "live"})
            self.assertIn("C++ _Foo_00401010", rows[0x401010][1])
            # a second list of objects (another configuration's prefix): its objects' references are roots too
            obj = sol / "build" / "Release" / "obj"
            (obj / "more.obj").write_bytes(coff_with_undefined("_Qux_00401040"))
            (obj / "zz_cpp_objs.txt").write_text(str(obj / "more.obj") + "\n", encoding="utf-8")
            p2 = rt_reach.Program(exe, sol)
            self.assertEqual(sorted(a for a, _, _ in p2.cpp), [0x401010, 0x401040])
            chain = w.chain(0x401060)
            self.assertEqual([at for at, _ in chain], [0x401060, DATA, 0x401010])
            self.assertEqual(chain[-1][1][0], "cpp")


class ExportParse(unittest.TestCase):
    def test_a_dup_with_a_fill_counts_its_bytes(self):
        import rt_reach
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "part_000.inc").write_text(
                "S1_data SEGMENT PARA READ WRITE ALIAS(\".data\") 'DATA'\nL00402000 LABEL BYTE\n  db 16 dup (0CCh)  ; layout\n"
                "  dd L00401050\n  db 2 dup (?)\n  dd L00401060\nS1_data ENDS\n", encoding="utf-8")
            labels, refs, _ = rt_reach.parse_export(d, 0x400000)
            self.assertEqual(refs, {0x402010: 0x401050, 0x402016: 0x401060})


if __name__ == "__main__":
    unittest.main()
