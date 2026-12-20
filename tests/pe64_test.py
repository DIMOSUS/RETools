"""retools.formats.pe and its users on PE32+ (x64) images made here: the 8-byte image base and the data directories
16 bytes further on, 8-byte import thunks (a name, an ordinal with bit 63), the resources (rt rsrc), 8-byte code
pointer tables (rt ptrtables), a byte patch above 4 GB (rt bytepatch); and an export name that ends a section, read
whole (PE32 and PE32+ alike).

    .venv\\Scripts\\python.exe tests\\pe64_test.py
"""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import pe_fixture  # noqa: E402
import rsrc_test  # noqa: E402
import rt  # noqa: E402
import rt_bytes  # noqa: E402
from retools.formats import pe, rsrc  # noqa: E402

BASE64 = 0x140000000
R1 = pe_fixture.section_rva(1)


def image64(extra=None, data=b"", directories=None):
    sections = {".text": (b"\xc3" * 0x40, 0x60000020), ".data": (data or b"\0" * 16, 0xC0000040)}
    sections.update(extra or {})
    return pe_fixture.pe32(sections, entry=".text", image_base=BASE64, directories=directories or {}, plus=True)


class Pe32Plus(unittest.TestCase):
    def test_header(self):
        d = image64(directories={2: (0x3000, 0x40), 14: (0x4000, 8)})
        lay = pe.parse(d)
        self.assertEqual((lay.magic, lay.machine, lay.image_base), (pe.PE32_PLUS, 0x8664, BASE64))
        self.assertEqual((lay.section_alignment, lay.file_alignment, lay.size_of_image), (0x1000, 0x200, 0x3000))
        self.assertEqual(lay.directory(2), (0x3000, 0x40))
        self.assertEqual(lay.directory(14), (0x4000, 8))
        self.assertFalse(lay.is_pe32)

    def test_imports_with_8_byte_thunks(self):
        idata, slots, iat = pe_fixture.imports(R1, {"KERNEL32.dll": ["ExitProcess", 7], "USER32.dll": ["Beep"]},
                                               plus=True)
        d = pe_fixture.pe32({".text": (b"\xc3", 0x60000020), ".idata": (idata, 0xC0000040)}, entry=".text",
                            image_base=BASE64, directories={1: (R1, len(idata)), 12: iat}, plus=True)
        got = pe.imports(pe.parse(d), d)
        self.assertEqual(got, [(BASE64 + slots[("KERNEL32.dll", "ExitProcess")], "KERNEL32.dll", "ExitProcess"),
                               (BASE64 + slots[("KERNEL32.dll", 7)], "KERNEL32.dll", "#7"),
                               (BASE64 + slots[("USER32.dll", "Beep")], "USER32.dll", "Beep")])
        self.assertEqual(got[1][0] - got[0][0], 8)

    def test_resources(self):
        block = rsrc.encode_string_block(["x64 text"] + [""] * 15)
        body = rsrc_test.directory(R1, [(rsrc.RT_STRING, 1, 0x0409, block)])
        d = pe_fixture.pe32({".text": (b"\xc3", 0x60000020), ".rsrc": (body, 0x40000040)}, entry=".text",
                            image_base=BASE64, directories={2: (R1, len(body))}, plus=True)
        self.assertEqual(rsrc.strings(rsrc.resources(pe.parse(d), d)), [(0, 0x0409, "x64 text")])

    def test_pointer_tables_of_8_bytes(self):
        f = [BASE64 + 0x1000 + 0x10 * i for i in range(3)]
        d = image64(data=struct.pack("<4Q", f[0], f[1], f[2], 0))
        got = rt_bytes.pointer_tables(d, set(f))
        self.assertEqual([(at, [t for _, t in run]) for at, run in got], [(BASE64 + R1, f)])

    def test_bytepatch_above_4gb(self):
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            (t / "in.exe").write_bytes(image64())
            (t / "p.tsv").write_text(f"id\taddress\told\tnew\nA\t0x{BASE64 + 0x1000:x}\tc3c3\t9090\n", encoding="utf-8")
            self.assertEqual(rt.main(["bytepatch", str(t / "in.exe"), str(t / "out.exe"), str(t / "p.tsv")]), 0)
            out = (t / "out.exe").read_bytes()
            lay = pe.parse(out)
            k = rt_bytes.file_offset(lay, BASE64 + 0x1000, 2)
            self.assertEqual(out[k:k + 3], b"\x90\x90\xc3")


class ExportNames(unittest.TestCase):
    def test_a_name_that_ends_its_section_is_read_whole(self):
        for plus in (False, True):
            with self.subTest(plus=plus):
                name = b"AnExportWhoseNameIsLongerThanThirtyTwoBytes\0"
                at = R1
                # the export directory, the function and name tables, the ordinal table, then the name - last
                funcs, names, ords = at + 40, at + 44, at + 48
                name_rva = at + 50
                body = struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, 0, 1, 1, 1, funcs, names, ords)
                body += struct.pack("<IIH", 0x1000, name_rva, 0) + name
                base = BASE64 if plus else pe_fixture.IMAGE_BASE
                d = pe_fixture.pe32({".text": (b"\xc3", 0x60000020), ".edata": (body, 0x40000040)}, entry=".text",
                                    image_base=base, directories={0: (at, len(body))}, plus=plus)
                self.assertEqual(pe.exports(pe.parse(d), d), [(1, name[:-1].decode(), 0x1000, None)])


if __name__ == "__main__":
    unittest.main()
