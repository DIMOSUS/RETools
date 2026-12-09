"""tests of equiv_symex on programs of the test's own (tests/pe_fixture.py): how an unconfirmed candidate is
kept as a record, and a callee writing a local through the pointer it was given.

    .venv\\Scripts\\python.exe -m unittest tests.symex_test
"""
import sys
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[1]), str(Path(__file__).resolve().parent)]
import equiv_symex as X  # noqa: E402

PLACE = 0xEE000000  # where a test's own code goes (as equiv_mutate links a mutant)


def jmp(src, dst):
    return b"\xE9" + ((dst - (src + 5)) & 0xFFFFFFFF).to_bytes(4, "little")


class UnconfirmedBrief(unittest.TestCase):
    """equiv_symex.brief: an unconfirmed candidate as a record keeps it - its replay's verdict and whether the model
    went through a callee (admission: rt_proven.symex_replayed)"""

    def test_the_kinds_of_candidates(self):
        replayed = {"why": "EAX", "replay": "equivalent 3/3", "state": {"through_callee": False}}
        self.assertEqual(X.brief(replayed), {"why": "EAX", "through_callee": False, "replay": "equivalent"})
        frame = {"why": "m", "replay": "equivalent", "state": {"through_callee": False, "callee_frame_writes": [1]}}
        self.assertTrue(X.brief(frame)["through_callee"])
        callee = {"why": "m", "replay": "inconclusive x", "state": {"through_callee": True}}
        self.assertEqual((X.brief(callee)["through_callee"], X.brief(callee)["replay"]), (True, "inconclusive"))
        none = {"why": "m", "replay": {"through_callee": False}}  # the replay not made: its state only
        self.assertEqual(X.brief(none)["replay"], "not replayed")
        import rt_proven
        ok = {"symex": "unconfirmed", "unconfirmed": [X.brief(replayed)]}
        self.assertTrue(rt_proven.symex_replayed(ok))
        for bad in (frame, callee, none):
            self.assertFalse(rt_proven.symex_replayed({"symex": "unconfirmed",
                                                       "unconfirmed": [X.brief(replayed), X.brief(bad)]}))
        self.assertFalse(rt_proven.symex_replayed({"symex": "unconfirmed"}))


class EscapedLocal(unittest.TestCase):
    """tail-symex class B: a callee writes a local through the pointer it was given; A's and B's locals lie at other
    offsets. The same use of it is no difference, another is; the saved register is not the callee's to write"""
    A = bytes.fromhex("53" "83ec08" "8d442404" "50" "e800000000" "83c404" "8b442404" "83c408" "5b" "c3")
    B = bytes.fromhex("53" "83ec08" "8d0424" "50" "e800000000" "83c404" "8b0424" "83c408" "5b" "c3")
    INC = bytes.fromhex("53" "83ec08" "8d0424" "50" "e800000000" "83c404" "8b0424" "40" "83c408" "5b" "c3")
    SWAP = bytes.fromhex("53" "83ec08" "8d0424" "50" "e800000000" "83c404" "8b442404" "83c408" "5b" "c3")

    def run_it(self, b, footprint=None):
        import struct
        import tempfile
        from pe_fixture import pe32

        def linked(code, at):
            i = code.index(b"\xe8\0\0\0\0")
            return code[:i + 1] + struct.pack("<I", (0x401060 - (at + i + 5)) & 0xFFFFFFFF) + code[i + 5:]
        a = linked(self.A, 0x401000)
        d = Path(tempfile.mkdtemp())
        (d / "o.exe").write_bytes(pe32({".text": (a.ljust(0x60, b"\xcc") + b"\xc3", 0x60000020)}, entry=".text"))
        (d / "names_signatures.csv").write_text('address,function,prototype\n0x00401000,F,"int __cdecl F(int a)"\n'
                                                '0x00401060,G,"void __cdecl G(int *p)"\n')
        (d / "names.csv").write_text("address,kind,name\n0x00401000,func,F\n0x00401060,func,G\n")
        code = {0x401000: jmp(0x401000, PLACE), PLACE: linked(b, PLACE)}
        return X.check(0x401000, [(0x401000, 0x401000 + len(a))], str(d / "o.exe"), None, d, code=code,
                       own=(PLACE, PLACE + len(b)), name="F", footprint=footprint)

    def test_the_same_use_of_a_local_elsewhere(self):
        r = self.run_it(self.B)
        self.assertNotIn(r["symex"], ("counterexample", "unconfirmed", "error"), r)

    def test_another_use_of_it_is_a_difference(self):
        self.assertIn(self.run_it(self.INC)["symex"], ("counterexample", "unconfirmed"))

    def test_saved_words_are_the_prologues_only(self):
        """a local that got a copy of the entry's ESI is the callee's to write: its value after the call is not kept"""
        a = bytes.fromhex("53" "83ec08" "89742404" "8d442404" "50" "e800000000" "83c404" "8b442404" "83c408" "5b" "c3")
        self.A, keep = a, self.A
        try:  # B returns ESI itself: what the local held before the call, not what the callee left there
            b = bytes.fromhex("53" "83ec08" "89342 4" .replace(" ", "") + "8d0424" "50" "e800000000" "83c404" "8bc6" "83c408" "5b" "c3")
            self.assertIn(self.run_it(b)["symex"], ("counterexample", "unconfirmed"))
        finally:
            self.A = keep

    def test_an_arguments_slot_against_a_local(self):
        """tail-symex class Zh: the original gives the callee its own argument's slot, the replacement a local; what the
        callee's code reaches (footprint) makes them one object - another use stays a difference"""
        a = bytes.fromhex("8d442404" "50" "e800000000" "83c404" "8b442404" "c3")
        b = bytes.fromhex("51" "8d0424" "50" "e800000000" "83c404" "58" "c3")
        inc = bytes.fromhex("51" "8d0424" "50" "e800000000" "83c404" "58" "40" "c3")
        self.A, keep = a, self.A
        try:
            self.assertNotIn(self.run_it(b, footprint=lambda t, loc: 4)["symex"], ("counterexample", "unconfirmed", "error"))
            self.assertIn(self.run_it(inc, footprint=lambda t, loc: 4)["symex"], ("counterexample", "unconfirmed"))
        finally:
            self.A = keep

    def test_another_local_is_a_difference(self):
        self.assertIn(self.run_it(self.SWAP)["symex"], ("counterexample", "unconfirmed"))


if __name__ == "__main__":
    unittest.main()
