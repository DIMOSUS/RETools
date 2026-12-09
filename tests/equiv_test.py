"""rt equiv's emulator against the processor and rt equiv capture's debugger, on programs of the tests' own
(tests/equiv_cpu.c and tests/equiv_target.c, built with the current Visual Studio): the emulator runs each
case of equiv_cpu.c as the processor does; the debugger takes snapshots at two functions' entries, kept by
what is new, replayed without the program.

    .venv\\Scripts\\python.exe tests\\equiv_test.py
"""
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
import equiv_capture  # noqa: E402
import rt  # noqa: E402
import rt_equiv as E  # noqa: E402


CPU_CASES = ["_c_addsub", "_c_muldiv", "_c_shift", "_c_bits", "_c_string", "_c_x87", "_c_x87b", "_c_x87t"]
NAN_INPUT = 1  # equiv_cpu.c's input 1: a is a NaN - which NaN FPREM/FSCALE/FXTRACT give is the emulator's own


@unittest.skipUnless(sys.platform == "win32" and rt.VSWHERE.exists(), "no Visual Studio")
class Cpu(unittest.TestCase):
    """the emulator against the processor: tests/equiv_cpu.c run natively and in the emulator, case by case. Integer
    arithmetic and its flags, MUL/DIV, shifts and rotations, bit and string instructions (overlapping, backwards),
    x87 + - * / compare FSQRT FISTP FRNDINT under every rounding mode and precision: the same bits. The emulator's
    x87 transcendentals (FSIN FCOS FPTAN FPATAN FYL2X F2XM1) are double precision - the low 11 bits of the 80-bit
    mantissa zero, and the processor's own range reduction near multiples of pi kept apart: close, not equal. Runs A
    and B are both emulated, so this is the replay's distance from the game, not from each other."""

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        d = Path(cls.dir.name)
        exe = d / "cpu.exe"
        cmd = (f'call "{rt.vcvars_bat()}" x86 >nul && cl /nologo /Od /GS- /arch:IA32 "{ROOT / "tests" / "equiv_cpu.c"}" '
               f'/Fo"{d / "c.obj"}" /Fe"{exe}" /link /ENTRY:start /SUBSYSTEM:CONSOLE /FIXED /NODEFAULTLIB kernel32.lib '
               f'/MAP:"{d / "c.map"}"')
        r = subprocess.run(f'cmd /s /c "{cmd}"', capture_output=True, text=True, cwd=d, errors="replace")
        if r.returncode:
            raise AssertionError(r.stdout + r.stderr)
        text = (d / "c.map").read_text()
        cls.syms = {m.group(1): int(m.group(2), 16)
                    for m in re.finditer(r"^\s*000\d:[0-9a-fA-F]+\s+(\S+)\s+([0-9a-fA-F]{8}) ", text, re.M)}
        cls.native = [ln.split() for ln in subprocess.run([str(exe)], capture_output=True, text=True).stdout.split("\n")
                      if ln.strip()]
        cls.image = E.PeImage(exe)

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def emulated(self, case, i):
        f = E.Frame(self.image)
        at = self.syms["_g_inputs"] - self.image.base + 32 * i
        inp, out = f.place(bytes(self.image.img[at:at + 32])), f.place(bytes(64))
        r = E.Emulator(self.image, [E.ImageSource(self.image)]).run(f.snapshot(self.syms[CPU_CASES[case]], [inp, out]))
        self.assertEqual(r.reason, "return")
        return bytes(r.writes.get(out + k, 0) for k in range(64))

    def test_the_emulator_runs_as_the_processor(self):
        self.assertEqual(len(self.native), len(CPU_CASES) * 7)
        far = []
        for c, i, *words in self.native:
            c, i = int(c), int(i)
            want = struct.pack("<16I", *(int(w, 16) for w in words))
            got = self.emulated(c, i)
            if CPU_CASES[c] == "_c_x87t":
                for off in (0, 10, 20, 30, 40):  # the 80-bit results: close
                    a, b = E.f80(want, off), E.f80(got, off)
                    if abs(a - b) > 1e-4 * abs(a) + 1e-15:
                        far.append((i, off, a, b))
            elif CPU_CASES[c] == "_c_x87b" and i == NAN_INPUT:
                self.assertEqual(want[40:48], got[40:48])  # FILD/FISTP of the 64-bit integer: the same
            else:
                self.assertEqual(want.hex(), got.hex(), f"{CPU_CASES[c]} on input {i}")
        self.assertEqual(far, [])


def build_target(d):
    """tests/equiv_target.c as a fixed-base 32-bit exe; its functions: {name: (entry, end)} from the map"""
    exe = d / "equiv_target.exe"
    src = ROOT / "tests" / "equiv_target.c"
    cmd = (f'call "{rt.vcvars_bat()}" x86 >nul && cl /nologo /O2 /GS- /arch:IA32 "{src}" /Fo"{d / "t.obj"}" '
           f'/Fe"{exe}" /link /ENTRY:start /SUBSYSTEM:CONSOLE /FIXED /NODEFAULTLIB kernel32.lib /MAP:"{d / "t.map"}"')
    r = subprocess.run(f'cmd /s /c "{cmd}"', capture_output=True, text=True, cwd=d, errors="replace")
    if r.returncode:
        raise AssertionError(r.stdout + r.stderr)
    funcs = sorted((int(m.group(2), 16), m.group(1)) for m in
                   re.finditer(r"^\s*0001:[0-9a-fA-F]+\s+(\S+)\s+([0-9a-fA-F]{8}) f ", (d / "t.map").read_text(), re.M))
    return exe, {n: (a, funcs[i + 1][0] if i + 1 < len(funcs) else a + 0x100) for i, (a, n) in enumerate(funcs)}


def read(snap, addr, n):
    """bytes of a snapshot's own pages"""
    return bytes(snap.pages[a & ~0xFFF][a & 0xFFF] for a in range(addr, addr + n))


@unittest.skipUnless(sys.platform == "win32" and rt.VSWHERE.exists(), "no Visual Studio")
class Capture(unittest.TestCase):
    def test_snapshots_taken_in_a_running_program_replay_without_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            exe, syms = build_target(d)
            image = E.PeImage(exe)
            up, sc = syms["_Upcase"], syms["_Scale"]
            targets = {a: (image.page(a & ~0xFFF)[a & 0xFFF], (a, end)) for a, end in (up, sc)}
            c = equiv_capture.Capturer(targets, image, exe.name, d / "snaps", max_snapshots=5, patience=30,
                                       seconds=60, log=lambda s: None)
            r = c.report(c.launch(f'"{exe}"', str(d)))
            self.assertNotIn("error", r)
            ups = [E.Snapshot.load(f) for f in (d / "snaps" / f"{up[0]:08x}").glob("*.snap")]
            scs = [E.Snapshot.load(f) for f in (d / "snaps" / f"{sc[0]:08x}").glob("*.snap")]
            # three words, three results: one snapshot each; Scale's every call another result, up to --max 5
            self.assertEqual((len(ups), len(scs)), (3, 5))
            self.assertEqual(r["functions"][f"0x{up[0]:08x}"]["ends"], {"return": r["functions"][f"0x{up[0]:08x}"]["hits"]})
            emu = E.Emulator(image, [E.ImageSource(image)])
            for snap in ups:
                self.assertEqual(snap.meta["run"]["reason"], "return")
                s = struct.unpack("<I", read(snap, snap.regs["esp"] + 4, 4))[0]
                text = read(snap, s, 4).split(b"\0")[0]
                run = emu.run(snap)
                self.assertEqual((run.reason, run.missing, run.regs["eax"]), ("return", [], len(text)))
                want = text.upper().replace(b"/", b"\x5c")
                self.assertEqual(bytes(run.writes.get(s + i, text[i]) for i in range(len(text))), want)
            a = struct.unpack("<d", read(scs[0], scs[0].regs["esp"] + 4, 8))[0]
            run = emu.run(scs[0])
            self.assertEqual((run.reason, run.st0()), ("return", a * 3 + 0.5))
            self.assertEqual(scs[0].fxsave[24:28], struct.pack("<I", 0x1F80))  # the thread's own MXCSR


if __name__ == "__main__":
    unittest.main()
