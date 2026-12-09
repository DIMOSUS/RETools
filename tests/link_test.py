"""retools.rewrite.link on objects made by hand: no compiler, no emulator.

    .venv\\Scripts\\python.exe tests\\link_test.py
"""
import importlib.util
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from retools.rewrite import link  # noqa: E402


def obj(code, name="_F_00401000", calls=()):
    """an x86 object: one code section with these bytes, the function `name` at its start, a REL32 relocation at each
    (offset, undefined symbol) of calls; every name in the string table"""
    strtab, offs = bytearray(), []
    for n in [name] + [s for _, s in calls]:
        offs.append(4 + len(strtab))
        strtab += n.encode() + b"\0"
    rel_at = 20 + 40 + len(code)
    sym_at = rel_at + 10 * len(calls)
    hdr = struct.pack("<HHIIIHH", 0x14C, 1, 0, sym_at, len(offs), 0, 0)
    sec = b".text\0\0\0" + struct.pack("<IIIIIIHHI", 0, 0, len(code), 60, rel_at, 0, len(calls), 0, 0x60500020)
    rel = b"".join(struct.pack("<IIH", off, k + 1, link.REL_REL32) for k, (off, _) in enumerate(calls))
    syms = struct.pack("<II", 0, offs[0]) + struct.pack("<IhHBB", 0, 1, 0x20, 2, 0)
    syms += b"".join(struct.pack("<II", 0, o) + struct.pack("<IhHBB", 0, 0, 0x20, 2, 0) for o in offs[1:])
    return hdr + sec + code + rel + syms + struct.pack("<I", 4 + len(strtab)) + bytes(strtab)


def obj_with_call(target_name):
    """F_00401000: CALL target_name; RET"""
    return obj(b"\xe8\0\0\0\0\xc3", calls=[(1, target_name)])


class Link(unittest.TestCase):
    def test_the_entry_jumps_to_the_placed_code(self):
        code = b"\x8b\x44\x24\x04\x40\xc3"
        out, (lo, hi) = link.link(obj(code), 0x00401000, {})
        self.assertEqual(lo, link.PLACE)
        self.assertEqual(out[link.PLACE], code)
        self.assertEqual(out[0x00401000], b"\xe9" + ((link.PLACE - 0x00401005) & 0xFFFFFFFF).to_bytes(4, "little"))

    def test_a_call_by_the_address_its_name_carries_or_an_alias(self):
        out, _ = link.link(obj_with_call("_Other_00402000"), 0x00401000, {})
        self.assertEqual(struct.unpack_from("<I", out[link.PLACE], 1)[0], (0x00402000 - (link.PLACE + 5)) & 0xFFFFFFFF)
        out, _ = link.link(obj_with_call("__ftol2_sse"), 0x00401000, {"__ftol2_sse": 0x00d2b5d0})
        self.assertEqual(struct.unpack_from("<I", out[link.PLACE], 1)[0], (0x00d2b5d0 - (link.PLACE + 5)) & 0xFFFFFFFF)

    def test_refusals(self):
        with self.assertRaisesRegex(link.LinkError, "no address for _nowhere"):
            link.link(obj_with_call("_nowhere"), 0x00401000, {})
        with self.assertRaisesRegex(link.LinkError, "0 functions named with _00401234"):
            link.link(obj(b"\xc3"), 0x00401234, {})
        with self.assertRaisesRegex(link.LinkError, "no _rt_r_0x00401000"):
            link.link(obj(b"\xc3"), 0x00401000, {}, pointer="_rt_r_0x00401000")

    @unittest.skipUnless(importlib.util.find_spec("unicorn"), "unicorn not installed (equiv_mutate)")
    def test_equiv_mutate_link_says_it_as_before(self):
        import equiv_mutate
        import rt_equiv
        with self.assertRaisesRegex(rt_equiv.EquivError, "no address for _nowhere"):
            equiv_mutate.link(obj_with_call("_nowhere"), 0x00401000, {})
        self.assertEqual(equiv_mutate.link(obj(b"\xc3"), 0x00401000, {}), link.link(obj(b"\xc3"), 0x00401000, {}))


if __name__ == "__main__":
    unittest.main(verbosity=2)
