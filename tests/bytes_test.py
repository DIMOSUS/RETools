"""rt_bytes on an image made here: tables of code pointers by their shape (runs of function entries in a data
section, a run too short or broken by another value, the code section left out), and byte patches (applied when the
old bytes are there, the whole run refused when one is not or an id is unknown).

    .venv\\Scripts\\python.exe tests\\bytes_test.py
"""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import pe_fixture  # noqa: E402
import rt  # noqa: E402
import rt_bytes  # noqa: E402

BASE = pe_fixture.IMAGE_BASE
TEXT, DATA = BASE + pe_fixture.section_rva(0), BASE + pe_fixture.section_rva(1)
F = [TEXT + 0x10 * i for i in range(5)]


def image():
    text = bytes(range(0x50)) + struct.pack("<3I", F[0], F[1], F[2])  # pointers in code: not a table
    data = struct.pack("<10I", F[0], F[1], F[2], 0, F[3], 7, F[4], F[1], F[0], 0)
    return pe_fixture.pe32({".text": (text, 0x60000020), ".data": (data, 0xC0000040)}, entry=".text")


class Tables(unittest.TestCase):
    def test_runs_of_entries(self):
        got = rt_bytes.pointer_tables(image(), set(F))
        self.assertEqual([(at, [t for _, t in run]) for at, run in got],
                         [(DATA, [F[0], F[1], F[2]]), (DATA + 24, [F[4], F[1], F[0]])])
        self.assertEqual(len(rt_bytes.pointer_tables(image(), set(F), min_run=4)), 0)


class Patches(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "in.exe").write_bytes(image())

    def table(self, rows):
        p = self.tmp / "p.tsv"
        p.write_text("id\taddress\told\tnew\tnote\n" + "".join("\t".join(r) + "\tx\n" for r in rows), encoding="utf-8")
        return p

    def test_applied_and_refused(self):
        t = self.table([("A", f"0x{TEXT + 1:08x}", "01 02", "90 90"), ("B", f"0x{TEXT + 5:08x}", "05", "cc")])
        out = self.tmp / "out.exe"
        self.assertEqual(rt.main(["bytepatch", str(self.tmp / "in.exe"), str(out), str(t), "A"]), 0)
        d = out.read_bytes()
        k = d.find(bytes([0x00, 0x90, 0x90, 0x03]))
        self.assertGreater(k, 0)
        self.assertEqual(rt.main(["bytepatch", str(out), str(self.tmp / "again.exe"), str(t), "A"]), 1)
        self.assertFalse((self.tmp / "again.exe").exists())  # not the old bytes: nothing written
        self.assertEqual(rt.main(["bytepatch", str(self.tmp / "in.exe"), str(self.tmp / "x.exe"), str(t), "Z"]), 1)
        self.assertEqual(rt.main(["bytepatch", str(self.tmp / "in.exe"), str(self.tmp / "in.exe"), str(t)]), 1)


if __name__ == "__main__":
    unittest.main()
