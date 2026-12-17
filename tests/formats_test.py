"""The PE/COFF readers of RETools on images and objects the test makes itself (tests/pe_fixture.py): each reader's own
view - the file's bytes (rt.pe_sections, static_check), the loader's (rt_match.pe_image, rt_equiv.PeImage with its
IAT, equiv_static.Image through pefile), the file padding past a section's virtual size (rt_match.image) - its
address conversion, zero fill, base relocation fields, imports and its refusal of an incomplete image. The views
differ on purpose; the section table under them is one.

    .venv\\Scripts\\python.exe tests\\formats_test.py
"""
import importlib.util
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(Path(__file__).resolve().parent)]
import decomp_diff  # noqa: E402
import rt  # noqa: E402
import rt_match  # noqa: E402
import static_check  # noqa: E402
from pe_fixture import imports, pe32, relocs, section_rva  # noqa: E402

BASE = 0x400000
TEXT = bytes(range(0x40, 0x50))  # 16 bytes, virtual size 8: the other 8 are the file's padding past it
DATA = b"DATA"  # virtual size 0x20: 0x1c bytes the loader fills with zeros
IDATA_RVA, RELOC_RVA = section_rva(2), section_rva(3)
IDATA, SLOTS, IAT = imports(IDATA_RVA, {"KERNEL32.dll": ["ExitProcess", 7]})
FIELDS = (0x1004, 0x2000)
RELOC = relocs(FIELDS)


def roles(reloc=RELOC):
    """.text (code past its virtual size), .data (zero-filled tail), .idata (one dll, a name and an ordinal), .reloc"""
    return pe32({".text": (TEXT, 0x60000020), ".data": (DATA, 0xC0000040), ".idata": (IDATA, 0xC0000040),
                 ".reloc": (reloc, 0x42000040)}, entry=".text",
                vsizes={".text": 8, ".data": 0x20},
                directories={1: (IDATA_RVA, len(IDATA)), 5: (RELOC_RVA, len(reloc)), 12: IAT})


def file_of(data):
    f = tempfile.NamedTemporaryFile(suffix=".exe", delete=False)
    f.write(data)
    f.close()
    return Path(f.name)


def gone(path):
    """the file removed - once pefile's mapping of it is collected"""
    import gc
    gc.collect()
    try:
        path.unlink()
    except PermissionError:
        pass


class Fixture(unittest.TestCase):
    def setUp(self):
        self.data = roles()
        self.path = file_of(self.data)
        self.raw_at = {".text": 0x200, ".data": 0x400, ".idata": 0x600, ".reloc": 0x800}  # headers: 0x200

    def tearDown(self):
        gone(self.path)


class FileView(Fixture):
    def test_rt_pe_sections_and_alignment(self):
        s = rt.pe_sections(self.path)
        self.assertEqual(list(s), [".text", ".data", ".idata", ".reloc"])
        self.assertEqual(s[".text"][:2], (0x1000, 8))
        self.assertEqual(s[".text"][2], TEXT.ljust(0x200, b"\0"))  # the raw data as in the file, all of it
        self.assertEqual(s[".data"][:2], (0x2000, 0x20))
        self.assertEqual(rt.pe_alignment(self.path), (0x1000, 0x200))

    def test_decomp_diff_sections(self):
        d, secs = decomp_diff.pe_sections(self.path)
        self.assertEqual(d, self.data)
        self.assertEqual(secs[0], dict(name=".text", va=BASE + 0x1000, vsize=8, rsize=0x200, offset=0x200,
                                       ch=0x60000020))
        self.assertEqual([s["offset"] for s in secs], list(self.raw_at.values()))

    def test_static_check_image(self):
        img = static_check.Image(self.path)
        self.assertEqual((img.base, img.size), (BASE, 0x5000))
        self.assertEqual(img.sections[0][:4], (".text", BASE + 0x1000, 0x200, 0x60000020))  # max(virtual, raw)
        self.assertEqual(img.read(BASE + 0x1008, 4), TEXT[8:12])  # the file's bytes past the virtual size
        self.assertEqual(img.read(BASE + 0x2000, 8), DATA + bytes(4))
        self.assertTrue(img.executable(BASE + 0x1000) and not img.executable(BASE + 0x2000))
        self.assertFalse(img.contains(BASE + 0x1200))
        with self.assertRaises(static_check.AuditError):
            img.read(BASE + 0x11FE, 4)

    def test_rt_match_image(self):
        base, read = rt_match.image(self.path)
        self.assertEqual(base, BASE)
        self.assertEqual(read(BASE + 0x1008, 4), TEXT[8:12])
        self.assertEqual(read(BASE + 0x2002, 4), b"TA\0\0")
        self.assertIsNone(read(BASE + 0x1200, 1))


class Lookups(unittest.TestCase):
    """the readers that take one fact of the layout (rt_vs.type_info_vftable, equiv_why.disassembler)"""

    def descriptor(self, vft, at=0x10):
        """.text, then .data holding a type descriptor at `at`: its vftable field, a spare, the name"""
        data = bytes(at) + struct.pack("<II", vft, 0) + b".?AVtype_info@@\0"
        return pe32({".text": (TEXT, 0x60000020), ".data": (data, 0xC0000040)}, entry=".text")

    def test_type_info_vftable(self):
        import rt_vs
        for vft, want in ((BASE + 0x1004, BASE + 0x1004), (BASE + 0x3000, None), (0x1004, None)):
            p = file_of(self.descriptor(vft))
            try:
                self.assertEqual(rt_vs.type_info_vftable(p), want)  # inside the image's size, else None
            finally:
                gone(p)
        data = bytearray(self.descriptor(BASE + 0x1004))
        name = data.find(b".?AVtype_info@@")
        data[0x1A0:0x1A0 + 24] = data[name - 8:name + 16]  # the descriptor in the headers' padding, not in .data
        data[name - 8:name + 16] = bytes(24)
        for d, want in ((bytes(data), None), (b"MZ", None)):  # in no section's raw data; none at all
            p = file_of(d)
            try:
                self.assertEqual(rt_vs.type_info_vftable(p), want)
            finally:
                gone(p)
        p = file_of(b"MZ" + bytes(0x3A) + struct.pack("<I", 0x40) + struct.pack("<II", 0, 0)
                    + b".?AVtype_info@@\0")  # the headers end inside the COFF header
        try:
            with self.assertRaises(Exception):  # pe.PeError now, struct.error before the layout was shared
                rt_vs.type_info_vftable(p)
        finally:
            gone(p)

    @unittest.skipUnless(importlib.util.find_spec("capstone"), "capstone not installed (equiv_why)")
    def test_equiv_why_disassembler(self):
        import equiv_why
        code = b"\x90" * 8 + b"\xc3" + bytes(7)  # nop x8, ret
        p = file_of(pe32({".text": (code, 0x60000020)}, entry=".text", vsizes={".text": 9}))
        try:
            around = equiv_why.disassembler(p)
            got = around({}, BASE + 0x1004)
            self.assertEqual(got[0].split(), ["00401004", "nop"])
            self.assertEqual(got[4].split(), ["00401008", "ret"])  # the raw data read on past the virtual size
            self.assertEqual(around({}, BASE + 0x1009), [])  # past the virtual size: no section's
        finally:
            gone(p)


class LoaderView(Fixture):
    def test_rt_match_pe_image(self):
        base, secs, fields = rt_match.pe_image(self.data)
        self.assertEqual(base, BASE)
        self.assertEqual(secs[0], (".text", BASE + 0x1000, 8, TEXT[:8], 0x60000020))  # cut at the virtual size
        self.assertEqual(secs[1], (".data", BASE + 0x2000, 0x20, DATA + bytes(0x1c), 0xC0000040))  # zero-filled
        self.assertEqual(fields, {BASE + f for f in FIELDS})

    def test_rt_match_pe_image_refuses_a_relocation_it_cannot_apply(self):
        data = roles(relocs(FIELDS, kinds={0x2000: 10}))  # DIR64
        with self.assertRaisesRegex(ValueError, "type 10 not supported"):
            rt_match.pe_image(data)

    @unittest.skipUnless(importlib.util.find_spec("unicorn"), "unicorn not installed (rt_equiv)")
    def test_rt_equiv_pe_image_and_its_iat(self):
        import rt_equiv
        img = rt_equiv.PeImage(self.path)
        self.assertEqual((img.base, img.size), (BASE, 0x5000))
        self.assertEqual(img.sections[0], (".text", BASE + 0x1000, 0x200, 0x60000020))
        self.assertEqual(bytes(img.img[0x1000:0x1010]), TEXT)  # the raw data mapped, up to max(virtual, raw)
        self.assertEqual(bytes(img.img[0x2000:0x2008]), DATA + bytes(4))
        self.assertEqual(img.imports, [(BASE + SLOTS[("KERNEL32.dll", "ExitProcess")], "KERNEL32.dll!ExitProcess"),
                                       (BASE + SLOTS[("KERNEL32.dll", 7)], "KERNEL32.dll!#7")])
        page = img.page(BASE + IDATA_RVA)
        slot = SLOTS[("KERNEL32.dll", "ExitProcess")] - IDATA_RVA
        self.assertEqual(struct.unpack_from("<I", page, slot)[0], img.stub_of[BASE + IDATA_RVA + slot])
        self.assertIsNone(img.page(BASE + 0x5000))

    @unittest.skipUnless(importlib.util.find_spec("pefile"), "pefile not installed (equiv_static)")
    def test_equiv_static_image(self):
        import equiv_static
        img = equiv_static.Image(self.path)
        self.assertEqual(img.base, BASE)
        self.assertEqual(img.sections[0], (".text", BASE + 0x1000, BASE + 0x1008, 0x60000020))
        self.assertEqual(img.iat, (BASE + IAT[0], BASE + IAT[0] + IAT[1]))
        self.assertEqual(img.read(BASE + 0x2000, 8), DATA + bytes(4))


class Incomplete(unittest.TestCase):
    """an image cut inside its section table: the readers that check say so in their own words"""

    def setUp(self):
        self.path = file_of(roles()[:0x40 + 4 + 20 + 0xE0 + 40 + 12])

    def tearDown(self):
        gone(self.path)

    def test_refused(self):
        with self.assertRaises(decomp_diff.DiffError):
            decomp_diff.pe_sections(self.path)
        with self.assertRaises(static_check.AuditError):
            static_check.Image(self.path)

    def test_not_pe32(self):
        data = bytearray(roles())
        data[0x40 + 24:0x40 + 26] = b"\x0b\x02"  # PE32+
        p = file_of(bytes(data))
        try:
            with self.assertRaisesRegex(decomp_diff.DiffError, "expected a PE32 image"):
                decomp_diff.pe_sections(p)
            with self.assertRaisesRegex(static_check.AuditError, "expected a PE32 image"):
                static_check.Image(p)
            if importlib.util.find_spec("unicorn"):
                import rt_equiv
                with self.assertRaisesRegex(rt_equiv.EquivError, "not a PE32 image"):
                    rt_equiv.PeImage(p)
        finally:
            p.unlink()


class Coff(unittest.TestCase):
    def test_an_object_of_one_function(self):
        secs, syms = rt_match.coff(rt_match.tiny_obj(b"\x8b\xc1\xc3", "F_00401000"))
        self.assertEqual([(s["name"], s["data"], s["chars"], s["relocs"]) for s in secs],
                         [(".text", b"\x8b\xc1\xc3", 0x60500020, [])])
        self.assertEqual(syms, [{"name": "F_004010", "value": 0, "section": 1, "type": 0x20, "storage": 2}])

    def test_not_x86(self):
        obj = bytearray(rt_match.tiny_obj(b"\xc3"))
        obj[0:2] = struct.pack("<H", 0x8664)
        with self.assertRaisesRegex(ValueError, "not an x86 object"):
            rt_match.coff(bytes(obj))


if __name__ == "__main__":
    unittest.main(verbosity=2)
