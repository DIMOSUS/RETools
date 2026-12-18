r"""rt abi's registers on a program of the test's own (tests/pe_fixture.py): a register read deep down a call chain is
an input of every function above it, whichever is asked first (a function once kept no EDX: one first looked at deep
in a chain or inside a recursion kept its cut answer for every later question).

    .venv\Scripts\python.exe tests\abi_bridge_test.py
Needs Ghidra and a projects folder Ghidra accepts (no '.'-element in its path); the project is removed after.
"""
import contextlib
import io
import shutil
import struct
import sys
import time
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(Path(__file__).resolve().parent)]
import rt  # noqa: E402
from pe_fixture import pe32  # noqa: E402

BASE = 0x401000


def at(k):
    return BASE + 0x10 * k


def call(frm, to):
    return b"\xe8" + struct.pack("<i", to - (frm + 5))


def slot(k, code):
    assert len(code) <= 0x10
    return code.ljust(0x10, b"\xcc")


# 0: Main - MOV EDX,1; CALL F0; RET.  1..5: F0..F4 - CALL the next; RET.  6: F5 - MOV EAX,EDX; RET (reads EDX).
# 7: A - CALL B; RET.  8: B - TEST ECX,ECX; JZ over; CALL A; over: MOV EAX,EDX; RET (A and B: recursion).
# 9: T - JMP F5 (a tail call).  10: J - EDX written on both paths to the call, neither straight before it:
# TEST ECX,ECX; JZ l; MOV EDX,1; JMP m; l: MOV EDX,2; m: XOR EAX,EAX; CALL F5; RET.
# 12 (J takes 10 and 11): G(extra, a) - MOV EAX,[ESP+4]; ADD EAX,[ESP+8]; RET 8.  13: X(a) - POP EDX; PUSH 42; PUSH
# EDX; JMP G (adds an argument under the return address: removes 4).  14: Y(extra, a) - JMP G (removes G's 8).
# 15: R(a) - PUSH EBP; MOV EBP,ESP; AND ESP,-8; PUSH ECX (room for a local); MOV ECX,[EBP+8]; MOV EAX,ECX;
# MOV ESP,EBP; POP EBP; RET (MSVC's aligned frame: the pushed ECX is never read).
FUNCS = ["Main", "F0", "F1", "F2", "F3", "F4", "F5", "A", "B", "T", "J", None, "G", "X", "Y", "R"]
CODE = slot(0, b"\xba\x01\x00\x00\x00" + call(at(0) + 5, at(1)) + b"\xc3")
for k in range(1, 6):
    CODE += slot(k, call(at(k), at(k + 1)) + b"\xc3")
CODE += slot(6, b"\x8b\xc2\xc3")
CODE += slot(7, call(at(7), at(8)) + b"\xc3")
CODE += slot(8, b"\x85\xc9\x74\x05" + call(at(8) + 4, at(7)) + b"\x8b\xc2\xc3")
CODE += slot(9, b"\xe9" + struct.pack("<i", at(6) - (at(9) + 5)))
CODE += (b"\x85\xc9\x74\x07\xba\x01\x00\x00\x00\xeb\x05\xba\x02\x00\x00\x00\x31\xc0" + call(at(10) + 18, at(6))
         + b"\xc3")
CODE = CODE.ljust(0x10 * 12, b"\xcc")
CODE += slot(12, b"\x8b\x44\x24\x04\x03\x44\x24\x08\xc2\x08\x00")
CODE += slot(13, b"\x5a\x6a\x2a\x52\xe9" + struct.pack("<i", at(12) - (at(13) + 9)))
CODE += slot(14, b"\xe9" + struct.pack("<i", at(12) - (at(14) + 5)))
CODE += slot(15, b"\x55\x8b\xec\x83\xe4\xf8\x51\x8b\x4d\x08\x8b\xc1\x8b\xe5\x5d\xc3")


def cli(*argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        rc = rt.main(list(argv))
    return rc, out.getvalue()


class Registers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.name = "_abi_" + uuid.uuid4().hex[:8]
        cls.dir = rt.project_dir(cls.name)
        cls.dir.mkdir(parents=True)
        exe = cls.dir / "abi.exe"
        exe.write_bytes(pe32({".text": (CODE, 0x60000020)}, entry=".text"))
        rc, out = cli("new", cls.name, str(exe))
        assert rc == 0, out
        for k, n in enumerate(FUNCS):
            if n is None:
                continue
            rc, out = cli("-p", cls.name, "mkfunc", f"0x{at(k):x}", "Fixture::" + n)
            assert rc == 0, out
        cls.bridge = rt.connect(cls.name, quiet=True)

    @classmethod
    def tearDownClass(cls):
        if (cls.dir / "rt.json").exists():
            rt.stop_bridge(rt.load_project(cls.name))
        time.sleep(1)
        d = cls.dir.resolve()
        if d.exists():
            assert d.parent == rt.PROJECTS.resolve() and d.name.startswith("_")
            shutil.rmtree(d, ignore_errors=True)

    def abi(self, n, **args):
        r = self.bridge.call("abi", at=f"0x{at(FUNCS.index(n)):x}", **args)
        self.assertFalse(r.get("error"), r)
        return r

    def inputs(self, n):
        return [x.split(":")[0] for x in self.abi(n).get("input_registers", [])]

    def test_a_chain_asked_from_the_top_then_the_middle(self):
        self.assertIn("EDX", self.inputs("F0"))
        self.assertIn("EDX", self.inputs("F4"))  # computed five calls down by the first question
        self.assertNotIn("EDX", self.inputs("Main"))  # sets it

    def test_a_recursion_asked_from_either_end(self):
        self.assertEqual(self.inputs("B"), ["ECX", "EDX"])
        self.assertEqual(self.inputs("A"), ["ECX", "EDX"])  # looked at while B was busy

    def test_a_tail_jump_reads_what_its_target_reads(self):
        self.assertEqual(self.inputs("T"), ["EDX"])

    def test_push_ecx_making_room_for_a_local_is_no_ecx_argument(self):
        self.assertEqual(self.inputs("R"), [])

    def test_call_sites(self):
        """abi with sites: true - what each site sets, passes on from its caller's entry, EAX, a tail jump"""
        self.assertNotIn("call_sites", self.abi("F0"))  # asked without: the answer as it was
        main = self.abi("F0", sites=True)["call_sites"]
        self.assertEqual([(s["at"], s["caller"], s["sets"].get("EDX"), "EDX" in s["passes"]) for s in main],
                         [(f"0x{at(0) + 5:08x}", f"0x{at(0):08x}", 4, False)])
        f5 = {s["caller"]: s for s in self.abi("F5", sites=True)["call_sites"]}
        self.assertEqual(sorted(f5), [f"0x{at(k):08x}" for k in (5, 9, 10)])
        f4, t, j = (f5[f"0x{at(k):08x}"] for k in (5, 9, 10))
        self.assertEqual(("EDX" in f4["passes"], f4["tail"], "EDX" in f4["sets"]), (True, False, False))
        self.assertEqual(("EDX" in t["passes"], t["tail"], t["eax"]), (True, True, "passed"))
        self.assertEqual((j["sets"].get("EDX"), "EDX" in j["passes"]), (0, False))  # set, how wide not seen

    def sig(self, n, proto):
        r = self.bridge.call("signature", at=f"0x{at(FUNCS.index(n)):x}", prototype=proto)
        self.assertFalse(r.get("error"), r)
        return r

    def test_a_function_rt_makes_has_the_purge_its_rets_show(self):
        # made by mkfunc in an analysed program (no stack analysis runs then): G's RET 8, X's jump to G after a push
        self.assertEqual(self.bridge.call("resolve", at=f"0x{at(FUNCS.index('G')):x}")["stack_purge"], 8)
        self.assertEqual(self.bridge.call("resolve", at=f"0x{at(FUNCS.index('X')):x}")["stack_purge"], 4)
        self.assertEqual(self.bridge.call("resolve", at=f"0x{at(FUNCS.index('F5')):x}")["stack_purge"], 0)

    def test_a_tail_jump_removes_its_targets_purge_less_what_it_pushed(self):
        # X pushes an argument under its return address and jumps to G (RET 8) - X removes 4, not 8
        self.sig("G", "int __stdcall G(int extra, int a)")
        self.assertEqual(self.sig("X", "int __stdcall X(int a)")["stack_purge"], 4)
        self.assertEqual(self.sig("X", "int __usercall X@<eax>(int a)")["stack_purge"], 4)  # the RETs' purge kept
        self.assertEqual(self.sig("Y", "int __stdcall Y(int extra, int a)")["stack_purge"], 8)
        self.assertFalse([c for c in self.abi("X").get("conflicts", []) if "stack" in c], self.abi("X"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
