"""rt unpack on a packed program made here: its entry stub copies the real code to the OEP (a section the file leaves
empty) and jumps there; the real code calls an import through the IAT. run stops at the OEP (the code there, the
image dumped, the exports of the DLLs read in memory), iat names the slot (and keeps a slot a packer hooked inside
the table, unresolved), build makes an exe whose entry is the OEP and which Windows loads and runs to its exit code.
Also the export directory reader and forwarder chains (kernel32 -> an API set -> kernelbase -> ntdll).

    .venv\\Scripts\\python.exe tests\\unpack_test.py
"""
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import pe_fixture  # noqa: E402
import rt_unpack  # noqa: E402
from retools.formats import pe  # noqa: E402

BASE = pe_fixture.IMAGE_BASE
TEXT, DATA, IDATA = (BASE + pe_fixture.section_rva(k) for k in (0, 1, 2))
OEP = TEXT + 0x100
EXIT_CODE = 7
LIVE = sys.platform == "win32" and struct.calcsize("P") == 8


def packed_exe():
    """entry: copy the payload from .data to the OEP, jump there; payload: push 7; call [ExitProcess]"""
    idata, slots, iat = pe_fixture.imports(IDATA - BASE, {"KERNEL32.dll": ["ExitProcess"]})
    slot = BASE + slots[("KERNEL32.dll", "ExitProcess")]
    payload = b"\x6a" + bytes([EXIT_CODE]) + b"\xff\x15" + struct.pack("<I", slot)
    stub = (b"\xbe" + struct.pack("<I", DATA) + b"\xbf" + struct.pack("<I", OEP) +
            b"\xb9" + struct.pack("<I", len(payload)) + b"\xf3\xa4" +
            b"\xe9" + struct.pack("<i", OEP - (TEXT + 17 + 5)))
    text = stub.ljust(0x100, b"\xcc")  # the OEP's bytes are not in the file: the stub writes them
    return pe_fixture.pe32({".text": (text, 0xE0000020), ".data": (payload, 0xC0000040),
                            ".idata": (idata, 0xC0000040)}, entry=".text",
                           vsizes={".text": 0x200}, directories={1: (IDATA - BASE, len(idata)), 12: iat})


class Exports(unittest.TestCase):
    def test_a_system_dll(self):
        k32 = Path(r"C:\Windows\SysWOW64\kernel32.dll")
        if not k32.exists():
            self.skipTest("no SysWOW64")
        d = k32.read_bytes()
        ex = {e[1]: e for e in pe.exports(pe.parse(d), d) if e[1]}
        self.assertIsNotNone(ex["CreateFileA"][2])  # its own code
        self.assertTrue(ex["EnterCriticalSection"][3].upper().startswith("NTDLL."))  # forwarded

    def test_forwarder_chains_and_the_preferred_dll(self):
        mods = [{"base": "0x10000000", "path": "kernel32.dll"}, {"base": "0x20000000", "path": "kernelbase.dll"},
                {"base": "0x30000000", "path": "ntdll.dll"}, {"base": "0x7ffb00000000", "path": "ntdll.dll"}]
        taken = {"0x10000000": [[1, "EnterCriticalSection", None, "api-ms-win-core-synch-l1-1-0.EnterCriticalSection"],
                                [2, "Sleep", 0x100, None]],
                 "0x20000000": [[1, "EnterCriticalSection", None, "NTDLL.RtlEnterCriticalSection"],
                                [2, "Sleep", 0x200, None]],
                 "0x30000000": [[9, "RtlEnterCriticalSection", 0x900, None]],
                 "0x7ffb00000000": []}  # WOW64's own ntdll: out of a 32-bit program's reach
        known = rt_unpack.export_map(mods, 0x400000, taken)
        self.assertIn(("kernel32.dll", "EnterCriticalSection", 1), known[0x30000900])
        img = bytearray(16)
        struct.pack_into("<IIII", img, 0, 0x30000900, 0x10000100, 0x01230000, 0x10000100)  # the third: a hook
        groups = rt_unpack.name_slots(bytes(img) + b"\0" * 4, 0x400000, 0x400000, 0x400014, known)
        self.assertEqual(groups[0]["dll"], "kernel32.dll")  # not ntdll: the DLL a program imports by name
        names = [(e["name"], e.get("candidates")) for e in groups[0]["entries"]]
        self.assertEqual(names, [("EnterCriticalSection", None), ("Sleep", None), (None, []), ("Sleep", None)])
        img2 = struct.pack("<8I", 0, 0x30000900, 0x10000100, 0x01230000, 0x10000100, 0, 0, 0)
        self.assertEqual(rt_unpack.find_iat(img2, 0x400000, known), (0x400004, 0x400018))
        # a table that runs to the image's very end: the range stays inside it, the slots are named
        img3 = struct.pack("<3I", 0, 0x30000900, 0x10000100)
        start, end = rt_unpack.find_iat(img3, 0x400000, known)
        self.assertLessEqual(end, 0x400000 + len(img3))
        self.assertEqual(len(rt_unpack.name_slots(img3, 0x400000, start, end, known)[0]["entries"]), 2)
        with self.assertRaises(rt_unpack.UnpackError):  # a --range outside the dump: a message, not struct.error
            rt_unpack.name_slots(img3, 0x400000, 0x400000, 0x400100, known)


@unittest.skipUnless(LIVE, "Windows, a 64-bit Python (the debugger takes WOW64 targets)")
class Live(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def test_run_iat_build_and_run_again(self):
        exe = self.tmp / "packed.exe"
        exe.write_bytes(packed_exe())
        self.assertEqual(subprocess.run([str(exe)]).returncode, EXIT_CODE)  # it runs as it is
        out = self.tmp / "run"
        state = rt_unpack.OepRunner(OEP, out, 20, log=lambda s: None).launch(f'"{exe}"', str(self.tmp))
        self.assertEqual(state["registers"]["eip"], f"0x{OEP:08x}")
        dump = (out / "dump.bin").read_bytes()
        self.assertEqual(dump[OEP - BASE:OEP - BASE + 2], b"\x6a" + bytes([EXIT_CODE]))  # the stub's work
        self.assertTrue(json.loads((out / "exports.json").read_text()))
        groups, unresolved = rt_unpack.iat(out, log=lambda s: None)
        self.assertEqual(unresolved, [])
        self.assertEqual([(g["dll"].lower(), [e["name"] for e in g["entries"]]) for g in groups],
                         [("kernel32.dll", ["ExitProcess"])])
        new = self.tmp / "unpacked.exe"
        lay, imps = rt_unpack.build(out, new, log=lambda s: None)
        self.assertEqual(lay.entry_rva, OEP - BASE)
        self.assertEqual([(dll.lower(), n) for _, dll, n in imps], [("kernel32.dll", "ExitProcess")])
        self.assertEqual(subprocess.run([str(new)]).returncode, EXIT_CODE)  # loaded, imports bound, run from the OEP

    def test_wait_bytes(self):
        """--wait-bytes holds the breakpoint until the bytes are at the OEP: this stub writes them and jumps with no
        debug event between - so the program runs on to its end (the documented limit), and it does not stop early
        on the stub's entry either; without the option the same program is caught"""
        exe = self.tmp / "packed.exe"
        exe.write_bytes(packed_exe())
        payload = b"\x6a" + bytes([EXIT_CODE])
        with self.assertRaisesRegex(rt_unpack.UnpackError, "ended before the OEP.*exit code 0x00000007"):
            rt_unpack.OepRunner(OEP, self.tmp / "w", 20, wait_bytes=payload, log=lambda s: None) \
                .launch(f'"{exe}"', str(self.tmp))
        state = rt_unpack.OepRunner(OEP, self.tmp / "n", 20, log=lambda s: None).launch(f'"{exe}"', str(self.tmp))
        self.assertEqual(state["registers"]["eip"], f"0x{OEP:08x}")

    def test_a_program_that_ends_first(self):
        exe = self.tmp / "packed.exe"
        exe.write_bytes(packed_exe())
        with self.assertRaisesRegex(rt_unpack.UnpackError, "ended before the OEP.*exit code 0x00000007"):
            rt_unpack.OepRunner(OEP + 0x40, self.tmp / "x", 20, log=lambda s: None).launch(f'"{exe}"', str(self.tmp))


if __name__ == "__main__":
    unittest.main()
