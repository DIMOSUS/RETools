"""retools.pair on two builds made here: the import table of retools.formats.pe, a function's features, the pairing
(an anchor by its string and import, its caller as a neighbour, the caller's other callee by call sequence, a global
by the pair's data reference) between builds whose code and data moved; and the decompilation classes of rt pair
diff (decomp.py: same, layout, library, consts, structure). The features need capstone; the rest does not.

    .venv\\Scripts\\python.exe tests\\pair_test.py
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
from retools.formats import pe  # noqa: E402
import rt_pair  # noqa: E402
from retools.pair import decomp, match  # noqa: E402

BASE = pe_fixture.IMAGE_BASE
RDATA, DATA, IDATA = (BASE + pe_fixture.section_rva(k) for k in (1, 2, 3))
HAS_CAPSTONE = importlib.util.find_spec("capstone") is not None


def build(pad, swap):
    """an image of three functions - shout (a string, an import, a global), leaf (an immediate), caller (calls both)
    - and its function list. pad: bytes before each function, the string and the global; swap: caller first"""
    rdata = b"\0" * pad + b"hello from the game\0"
    data = b"\0" * (pad * 4) + b"\x07\0\0\0"
    idata, slots, iat = pe_fixture.imports(IDATA - BASE, {"KERNEL32.dll": ["ExitProcess"]})
    s_at, g_at, slot = RDATA + pad, DATA + pad * 4, BASE + slots[("KERNEL32.dll", "ExitProcess")]
    text, funcs, at = bytearray(), {}, BASE + pe_fixture.section_rva(0)
    order = ["caller", "shout", "leaf"] if swap else ["shout", "leaf", "caller"]
    starts = {}
    pos = at
    for name in order:  # sizes are fixed, so where each starts is known before the code is written
        pos += pad
        starts[name] = pos
        pos += {"shout": 17, "leaf": 6, "caller": 11}[name]
    for name in order:
        text += b"\x90" * pad
        here = at + len(text)
        if name == "shout":
            code = b"\x68" + struct.pack("<I", s_at) + b"\xa1" + struct.pack("<I", g_at) + b"\xff\x15" + \
                struct.pack("<I", slot) + b"\xc3"
        elif name == "leaf":
            code = b"\xb8\x78\x56\x34\x12\xc3"
        else:
            code = b"\xe8" + struct.pack("<i", starts["shout"] - (here + 5)) + \
                b"\xe8" + struct.pack("<i", starts["leaf"] - (here + 10)) + b"\xc3"
        funcs[name] = (here, len(code))
        text += code
    img = pe_fixture.pe32({".text": (bytes(text), 0x60000020), ".rdata": (rdata, 0x40000040),
                           ".data": (data, 0xC0000040), ".idata": (idata, 0xC0000040)}, entry=".text",
                          directories={1: (IDATA - BASE, len(idata)), 12: iat})
    return img, sorted((a, n, size) for n, (a, size) in funcs.items()), {"string": s_at, "global": g_at, "slot": slot}


class ImportTable(unittest.TestCase):
    def test_names_and_ordinals_by_slot(self):
        idata, slots, iat = pe_fixture.imports(IDATA - BASE, {"KERNEL32.dll": ["ExitProcess", 7], "USER32.dll": ["Beep"]})
        img = pe_fixture.pe32({".text": (b"\xc3", 0x60000020), ".rdata": (b"x", 0x40000040),
                               ".data": (b"x", 0xC0000040), ".idata": (idata, 0xC0000040)},
                              directories={1: (IDATA - BASE, len(idata)), 12: iat})
        got = pe.imports(pe.parse(img), img)
        self.assertEqual(got, [(BASE + slots[("KERNEL32.dll", "ExitProcess")], "KERNEL32.dll", "ExitProcess"),
                               (BASE + slots[("KERNEL32.dll", 7)], "KERNEL32.dll", "#7"),
                               (BASE + slots[("USER32.dll", "Beep")], "USER32.dll", "Beep")])


class FunctionLists(unittest.TestCase):
    def test_rt_functions_output_and_export_tsv(self):
        self.assertEqual(match.parse_functions("0x00401000  Util::Copy  23\nnoise\n0x00400ff0  Main  5\n"),
                         [(0x400FF0, "Main", 5), (0x401000, "Util::Copy", 23)])
        tsv = "address\tsize\tnamespace\tname\tfile\n00401000\t23\tUtil\tCopy\ta.c\n00401020\t4\tGlobal\tMain\tb.c\n"
        self.assertEqual(match.parse_functions(tsv), [(0x401000, "Util::Copy", 23), (0x401020, "Main", 4)])


@unittest.skipUnless(HAS_CAPSTONE, "no capstone in .venv")
class Pairing(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def image(self, name, pad, swap):
        data, funcs, where = build(pad, swap)
        p = Path(self.tmp.name) / name
        p.write_bytes(data)
        return match.Image(p), funcs, where

    def test_features_of_a_function(self):
        img, funcs, where = self.image("a.exe", 0, False)
        f = rt_pair.features(img, funcs)
        shout, leaf, caller = funcs[0][0], funcs[1][0], funcs[2][0]
        self.assertEqual(f[shout]["strs"], {"hello from the game"})
        self.assertEqual(f[shout]["imps"], {"kernel32.dll!ExitProcess"})
        self.assertEqual(f[shout]["data"], [where["global"]])
        self.assertEqual(f[leaf]["imms"], {0x12345678})
        self.assertEqual(f[caller]["calls"], [shout, leaf])

    def test_two_builds_paired(self):
        ia, fa, wa = self.image("a.exe", 0, False)
        ib, fb, wb = self.image("b.exe", 0x10, True)
        span = (min(ia.base, ib.base), max(ia.base + ia.size, ib.base + ib.size))
        m = match.Matcher(rt_pair.features(ia, fa, span), rt_pair.features(ib, fb, span))
        m.run()
        name_a = {a: n for a, n, _ in fa}
        name_b = {b: n for b, n, _ in fb}
        got = {name_a[a]: (name_b[b], how) for a, (b, how, _) in m.match.items()}
        self.assertEqual(got, {"shout": ("shout", "anchor:strs+imps+flts"), "caller": ("caller", "neighbour"),
                               "leaf": ("leaf", "callseq")})
        self.assertEqual(m.gmap, {wa["global"]: wb["global"]})
        self.assertEqual(m.inconsistent(), [])


class Porting(unittest.TestCase):
    HEAD = "# program old.exe sha256 " + "0" * 64 + " base 0x00400000\n"

    def journals(self, d):
        files = {"names": "address,kind,name,comment\n0x00500000,label,g_Score,\n0x00500004,label,DAT_00500004,\n",
                 "comments": "address,type,text\n0x00401000,plate,\"Draws the HUD.\n# of frames: one\n[code analysis] old tag\"\n",
                 "signatures": "address,function,prototype\n0x00401000,Hud::Draw,void __cdecl Draw(int a)\n"
                               "0x00401000,keepregs,ECX\n",
                 "callsites": "address,prototype\n0x00401005,void __stdcall callsite(int x)\n",
                 "data": "address,type\n0x00500000,int\n0x00500008,float\n"}
        out = {k: d / f"{k}.csv" for k in files}
        for k, text in files.items():
            out[k].write_text(self.HEAD + text, encoding="utf-8")
        out["types"] = d / "types.h"
        out["types"].write_text("// program old.exe sha256 " + "0" * 64 + " base 0x00400000\nstruct Hud { int x; };\n",
                                encoding="utf-8")
        return out

    def test_journals_carried_over(self):
        from retools.pair import port
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        d = Path(td.name)
        pairs = [(0x401000, 0x601000, "Hud::Draw", "anchor:strs", "0.900"),  # medium: an anchor
                 (0x402000, 0x602000, "Hud::Twice", "neighbour", "0.700"),  # one name, two pairs: neither
                 (0x40a000, 0x60a000, "Hud::Twice", "neighbour", "0.700"),
                 (0x403000, 0x603000, "Crt::Free", "anchor:imps", "0.900"),  # library
                 (0x404000, 0x604000, "Menu::Open", "order", "0.600"),  # named there already
                 (0x420000, 0x630000, "Menu::Lone", "order", "0.600")]  # low: no neighbour supports it
        targets = {0x601000: "FUN_00601000", 0x604000: "Menu::Show", 0x630000: "FUN_00630000"}
        p = port.Port(self.journals(d), pairs, {0x500000: 0x700000, 0x500004: 0x700004}, targets, ("Crt",),
                      source="old", sites_from={0x401000: [0x401003, 0x401005]},
                      sites_to={0x601000: [0x601010, 0x601020]})
        names = {r[2]: r for r in p.names}
        self.assertEqual(set(names), {"Hud::Draw", "Menu::Lone", "g_Score"})
        self.assertTrue(names["Hud::Draw"][3].startswith("Draws the HUD.\n# of frames: one\n[pair, medium] from old 0x00401000"))
        self.assertIn("[pair, low]", names["Menu::Lone"][3])
        self.assertEqual(names["g_Score"][:3], ("0x00700000", "label", "g_Score"))
        self.assertEqual(p.signatures, [("0x00601000", "Hud::Draw", "void __cdecl Draw(int a)")])
        self.assertEqual(p.callsites, [("0x00601020", "void __stdcall callsite(int x)")])
        self.assertEqual(p.data, [("0x00700000", "int")])
        self.assertEqual(p.stats["left out: a name two pairs give"], 2)
        self.assertEqual(p.stats["left out: named there already"], 1)
        written = p.write(d / "out", "program new.exe sha256 " + "1" * 64 + " base 0x00400000")
        self.assertEqual([w.name for w in written], ["names.csv", "signatures.csv", "callsites.csv", "data.csv",
                                                     "types.h"])
        for w in written:
            first = w.read_text(encoding="utf-8").splitlines()[0]
            self.assertRegex(first, r"^(#|//) program new\.exe sha256 1{64} base 0x00400000$")
        self.assertIn("struct Hud", (d / "out" / "types.h").read_text(encoding="utf-8"))
        strict = port.Port(self.journals(d), pairs, {}, targets, ("Crt",), strict=True)
        self.assertEqual([r[2] for r in strict.names], ["Hud::Draw"])


class Gaps(unittest.TestCase):
    def test_candidates_by_object_order(self):
        from retools.pair import gaps
        # source: f1 [x y] f2 ... g1 [z] g2; the other build moved the object files: g1 [z'] g2 comes first
        src = [(0x1000, "M::F1", 9), (0x1010, "M::X", 9), (0x1020, "M::Y", 9), (0x1030, "M::F2", 9),
               (0x2000, "N::G1", 9), (0x2010, "N::Z", 9), (0x2020, "N::G2", 9), (0x2030, "Crt::Free", 9)]
        to = [(0x5000, "FUN_5000", 9), (0x5010, "FUN_5010", 9), (0x5020, "FUN_5020", 9),
              (0x6000, "FUN_6000", 9), (0x6010, "FUN_6010", 9), (0x6020, "FUN_6020", 9),
              (0x7000, "FUN_7000", 9)]
        pairs = [(0x2000, 0x5000), (0x2020, 0x5020), (0x1000, 0x6000), (0x1030, 0x6020)]
        rows = {r["to"]: r for r in gaps.gaps(pairs, src, to, ("Crt",))}
        self.assertEqual(rows["0x00005010"]["candidates"], "0x00002010:9:N::Z")
        self.assertEqual(rows["0x00005010"]["single"], "yes")
        self.assertEqual(rows["0x00006010"]["candidates"], "0x00001010:9:M::X 0x00001020:9:M::Y")
        self.assertEqual((rows["0x00006010"]["n"], rows["0x00006010"]["single"]), (2, ""))
        self.assertEqual(rows["0x00007000"]["n"], 0)  # past the last pair: no gap
        self.assertEqual(set(rows), {"0x00005010", "0x00006010", "0x00007000"})


class Shifts(unittest.TestCase):
    def test_an_inserted_member_by_votes(self):
        from retools.pair import shifts
        types = shifts.first_types({1: "void __thiscall Ship::Fly(Ship * this, int x)", 2: "int __cdecl F(int * p)",
                                    3: "void __thiscall Ship::Stop(Ship *this)", 4: "void G(undefined4 * p)"})
        self.assertEqual(types, {1: "Ship", 3: "Ship"})
        # both Ship functions: +0x10 unchanged, +0x40 is +0x44 in the other build
        disp = {1: {0x10, 0x40}, 3: {0x10, 0x40, 0x48}}, {11: {0x10, 0x44}, 13: {0x10, 0x44, 0x4c}}
        v, n = shifts.votes([(1, 11), (3, 13)], types, *disp)
        lines, rows = shifts.report(v, n)
        self.assertEqual(lines, ["Ship (2 pairs): 0x40+0x4x2"])
        self.assertEqual(rows, [("Ship", "0x40", "+0x4", 2, 2)])


class Decompilations(unittest.TestCase):
    MARK = decomp.library_mark(("Crt",))

    def norm(self, body, sig="void f(int param_1)", names=None):
        return decomp.normalize(f"/* a comment */\n{sig}\n\n{{\n{body}\n}}\n", names or {})

    def test_auto_names_numbered_and_addresses_named(self):
        a = self.norm("int iVar1;\niVar1 = FUN_00401000(param_1);\nreturn;", names={0x401000: "Util::Copy"})
        b = self.norm("int local_8;\nlocal_8 = FUN_00402000(param_1);\nreturn;", names={0x402000: "Util::Copy"})
        self.assertEqual(a, b)
        self.assertIn("Util::Copy(v1)", a)

    def test_statements_are_not_declarations(self):
        a = self.norm("if (param_1 == 0) {\nreturn 0;\n}\ngoto LAB_00401010;\ndelete p;\nreturn 1;")
        for kept in ("return 0;", "return 1;", "goto LAB_00401010;", "delete p;"):
            self.assertIn(kept, a)
        b = self.norm("if (param_1 == 0) {\nreturn 1;\n}\ngoto LAB_00401010;\ndelete p;\nreturn 0;")
        self.assertNotEqual(decomp.classify(a, b, self.MARK), "same")
        for var in ("iVar1", "uStack_8", "auStack_14", "uVar1_2", "pCVar3", "in_EAX", "local_res8"):
            with self.subTest(var=var):  # a variable of Ghidra's own in parentheses is not a cast
                self.assertIn("return (v0) - 1;", self.norm(f"return ({var}) - 1;"))
        self.assertIn("return y;", self.norm("return (in_addr)y;"))  # a real type of that look stays a cast

    def test_classes(self):
        base = "iVar1 = *(int *)(param_1 + 0x10);\nif (iVar1 == 5) {\nFUN_00401000();\n}"
        cases = {"same": "iVar2 = *(int *)(param_1 + 0x10);\nif (iVar2 == 5) {\nFUN_00401000();\n}",
                 "layout": "iVar1 = *(int *)(param_1 + 0x14);\nif (iVar1 == 5) {\nFUN_00401000();\n}",
                 "library": base + "\nCrt::Free(iVar1);",
                 "consts": "iVar1 = *(int *)(param_1 + 0x10);\nif (iVar1 == 6) {\nFUN_00401000();\n}",
                 "structure": "iVar1 = *(int *)(param_1 + 0x10);\nwhile (iVar1 == 5) {\nFUN_00401000();\n}"}
        na = self.norm(base)
        for want, other in cases.items():
            with self.subTest(want):
                self.assertEqual(decomp.classify(na, self.norm(other), self.MARK), want)

    def test_diff_of_two_exports(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        tmp = Path(td.name)
        for side, addr, call, body in (("a", 0x401000, 0x401100, "x = 1;"), ("b", 0x501000, 0x501100, "x = 2;")):
            d = tmp / side
            d.mkdir()
            (d / "f.c").write_text(f"void f(void)\n\n{{\n{body}\nFUN_{call:08x}();\n}}\n", encoding="utf-8")
            (d / "g.c").write_text("void g(void)\n\n{\nreturn;\n}\n", encoding="utf-8")
            (d / "functions.tsv").write_text(f"address\tsize\tnamespace\tname\tfile\n{addr:08x}\t9\tGame\tF\tf.c\n"
                                             f"{call:08x}\t1\tGame\tG\tg.c\n", encoding="utf-8")
        counts = decomp.diff(tmp / "a", tmp / "b", [(0x401000, 0x501000, "Game::F"), (0x401100, 0x501100, "Game::G")],
                             {}, tmp / "out")
        self.assertEqual(counts, {"consts": 1, "same": 1})
        rows = (tmp / "out" / "classes.tsv").read_text(encoding="utf-8").splitlines()
        self.assertEqual(rows[1].split("\t")[:4], ["0x00401000", "0x00501000", "Game::F", "consts"])
        self.assertTrue((tmp / "out" / "diff" / "00401000.diff").exists())
        self.assertFalse((tmp / "out" / "diff" / "00401100.diff").exists())


if __name__ == "__main__":
    unittest.main()
