"""retools.wave on machine code made here (capstone): the exception frames a packet decodes, what a function's code says
of its callees, blockers and float arguments, the code after a call, the vtables code stores, ECX at a method call and
the original's call tree.

    .venv\\Scripts\\python.exe tests\\wave_code_test.py
"""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import pe_fixture  # noqa: E402
from retools.wave import calltypes, checker, eh, link, select  # noqa: E402
from retools.wave.image import Image, after_call, hints, scan  # noqa: E402

TEXT, RDATA = 0x401000, 0x402000
TRACE, THROW, OTHER = TEXT + 0x800, TEXT + 0x810, TEXT + 0x820


def rel(op, at, to):
    """CALL (E8) or JMP (E9) at an address to another"""
    return op + struct.pack("<i", to - (at + 5))


def image(code, rdata=b""):
    """an Image of {offset: bytes} placed in .text (RET elsewhere) and .rdata"""
    text = bytearray(b"\xC3" * 0x900)
    for off, b in code.items():
        text[off:off + len(b)] = b
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "a.exe"
        p.write_bytes(pe_fixture.pe32({".text": (bytes(text), 0x60000020), ".rdata": (rdata.ljust(0x200, b"\0"), 0x40000040),
                                       ".data": (b"\0" * 64, 0xC0000040)}))
        return Image(p)


class Frames(unittest.TestCase):
    LISTING = "  0x00401000  68  PUSH 0x401100\n  0x00401005  64  MOV EAX,FS:[0x0]\n"
    HANDLER = TEXT + 0x200

    def frame(self, handler, stub=None, tries=1, throw=THROW, trace=TRACE, magic=0x19930520):
        info, table, handlers, text = RDATA, RDATA + 0x40, RDATA + 0x80, RDATA + 0xC0
        rdata = bytearray(0x200)
        rdata[0:20] = struct.pack("<IIIII", magic, 4, 0, tries, table)
        rdata[0x40:0x54] = struct.pack("<IIIII", 1, 2, 3, 1, handlers)
        rdata[0x80:0x90] = struct.pack("<IIII", 0, 0, 0, self.HANDLER)
        rdata[0xC0:0xCA] = b"Menu::run\0"
        stub = (stub or b"") + b"\xB8" + struct.pack("<I", info)
        stub += rel(b"\xE9", TEXT + 0x100 + len(stub), OTHER)
        img = image({0x100: stub, 0x200: handler(self.HANDLER, text)}, bytes(rdata))
        return eh.frame_text(img, self.LISTING, lambda a: f"f_{a:x}", trace, throw)

    @staticmethod
    def traced(at, text):  # PUSH text; CALL trace; XOR ECX,ECX; PUSH ECX; PUSH ECX; CALL throw
        a = b"\x68" + struct.pack("<I", text) + rel(b"\xE8", at + 5, TRACE) + b"\x31\xC9\x51\x51"
        return a + rel(b"\xE8", at + len(a), THROW)

    @staticmethod
    def goes_on(at, text):  # CALL other; MOV EAX,continuation; RET
        return rel(b"\xE8", at, OTHER) + b"\xB8" + struct.pack("<I", TEXT + 0x40) + b"\xC3"

    @staticmethod
    def new_exception(at, text):  # PUSH info; PUSH object; CALL throw
        a = b"\x68" + struct.pack("<I", RDATA) + b"\x50"
        return a + rel(b"\xE8", at + len(a), THROW)

    def test_a_call_trace_is_left_out(self):
        self.assertEqual(self.frame(self.traced), 'try states 1..2, handler 0x00401200 only adds "Menu::run" to the call '
                                                  "trace and rethrows: leave it out. The state is the dword at [EBP-4].")

    def test_one_that_goes_on_is_kept(self):
        t = self.frame(self.goes_on)
        self.assertIn("CHANGES THE OUTCOME: strings [], calls f_401820, goes on at 0x401040: keep it", t)

    def test_one_that_throws_anew_is_kept(self):
        self.assertIn("throws a new exception: keep it", self.frame(self.new_exception))

    def test_without_the_settings(self):
        self.assertIn("CHANGES THE OUTCOME: strings ['Menu::run'], calls f_401800, rethrows", self.frame(self.traced, trace=None))
        t = self.frame(self.traced, throw=None, trace=None)
        self.assertIn("CHANGES THE OUTCOME", t)

    def test_a_cookie_check_before_it(self):
        cookie = b"\x8B\x54\x24\x08\x8D\x42\x0C\x8B\x4A\xEC\x33\xC8" + rel(b"\xE8", TEXT + 0x10C, OTHER)
        self.assertIn("only adds", self.frame(self.traced, stub=cookie, magic=0x19930522))

    def test_no_try_blocks(self):
        self.assertEqual(self.frame(self.traced, tries=0), eh.NO_TRY)

    def test_other_frames(self):
        self.assertEqual(self.frame(self.traced, magic=1), "an exception frame of another kind")
        self.assertIsNone(eh.frame_text(image({}), "  0x00401000  55  PUSH EBP\n", str))


class Code(unittest.TestCase):
    def test_scan(self):
        code = rel(b"\xE8", TEXT, OTHER) + b"\xFF\x50\x08" + b"\x8D\x44\x24\x10" + b"\xFF\x24\x85" + struct.pack("<I", RDATA)
        self.assertEqual(scan(image({0: code}), TEXT, len(code)), ([OTHER], ["icall", "jumptable", "stackaddr"]))
        inside = rel(b"\xE8", TEXT, TEXT + 5) + b"\xFF\x15" + struct.pack("<I", RDATA)
        self.assertEqual(scan(image({0: inside}), TEXT, len(inside)), ([RDATA], []))

    def test_hints(self):
        # PUSH ESI; FLD dword [ESP+8]; FADD qword [ESP+0Ch]; POP ESI; RET: the arguments at +4 and +8
        code = b"\x56\xD9\x44\x24\x08\xDC\x44\x24\x0C\x5E\xC3"
        self.assertEqual(hints(image({0: code}), TEXT, len(code)), ({"s04": "float", "s08": "double"}, True))

    def test_after_call(self):
        code = rel(b"\xE8", TEXT, OTHER) + b"\xEB\x02\x90\x90" + b"\x89\x06\xC3"  # CALL; JMP +2; MOV [ESI],EAX; RET
        self.assertEqual(after_call(image({0: code}), TEXT), ["mov [esi], eax", "ret"])
        loop = rel(b"\xE8", TEXT, OTHER) + b"\xEB\xFE"
        self.assertEqual(after_call(image({0: loop}), TEXT), [])

    def test_image(self):
        img = image({}, b"Text\0\xCF\xF0\0" + struct.pack("<I", 7))
        self.assertEqual((img.string(RDATA), img.string(RDATA + 5), img.string(RDATA + 5, "cp1251"), img.dword(RDATA + 8)),
                         ("Text", None, "Пр", 7))
        self.assertEqual((img.read(0x500000, 4), RDATA in img, 0x500000 in img), (b"", True, False))

    def test_vtables(self):
        store = b"\xC7\x06" + struct.pack("<I", RDATA) + b"\xC3"  # MOV dword ptr [ESI], vtable
        other = b"\xC7\x46\x04" + struct.pack("<I", RDATA + 0x40) + b"\xC3"  # a string's address: no table
        img = image({0: store, 0x40: other}, struct.pack("<III", TEXT + 0x40, TEXT + 0x80, 5))
        found = select.find_vtables({TEXT: 7, TEXT + 0x40: 8, TEXT + 0x80: 1}, {TEXT, TEXT + 0x40, TEXT + 0x80}, img)
        self.assertEqual(found, {RDATA: {"slots": [TEXT + 0x40, TEXT + 0x80], "stores": {TEXT: 1}}})

    def test_ecx_is_the_object(self):
        call = b"\xFF\x50\x04"  # CALL [EAX+4]
        for code, want in ((b"\x8B\x01", True),  # MOV EAX,[ECX]
                           (b"\x8B\xCE\x8B\x06", True),  # MOV ECX,ESI; MOV EAX,[ESI]
                           (b"\x8B\x06\x8B\xCE", True),  # MOV EAX,[ESI]; MOV ECX,ESI
                           (b"\x8B\x06\x8B\xCF", False),  # ... MOV ECX,EDI
                           (b"\x8B\x06", False),  # ECX not seen
                           (b"\x8B\xCE\x46\x8B\x06", False)):  # ESI changed after the copy
            self.assertIs(calltypes.ecx_is_object(image({0: code + call}), TEXT, len(code) + 3, TEXT + len(code)), want,
                          code.hex())

    def test_call_tree(self):
        read = b"\xA1" + struct.pack("<I", 0x403010) + b"\xC3"  # MOV EAX,[data]; RET
        img = image({0: rel(b"\xE8", TEXT, TEXT + 0x40) + b"\xC3", 0x40: rel(b"\xE9", TEXT + 0x40, TEXT + 0x80), 0x80: read})
        tree = link.CallTree(img, {TEXT, TEXT + 0x40, TEXT + 0x80})
        self.assertEqual((tree.depth(TEXT, 0x403018), tree.depth(TEXT + 0x80, 0x403010), tree.depth(TEXT, 0x402000)),
                         (2, 0, None))
        self.assertIsNone(tree.depth(TEXT, 0x403010, limit=1))


class Templates(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32", "dbghelp")
    def test_a_template_member_is_found_by_its_decorated_name(self):
        sym = "?remove@?$CheckedArray@UGameEntry@aim@@@aim@@QAEHH@Z"
        self.assertEqual(checker.template_name(sym), "aim::CheckedArray<aim::GameEntry>::remove")
        self.assertIsNone(checker.template_name("?remove@Plain@aim@@QAEHH@Z"))
        a = checker.SolutionAliases({}, {"aim::CheckedArray<aim::GameEntry>::remove": 0x427a20})
        self.assertEqual(a.get(sym), 0x427a20)
        self.assertEqual(a.used, {0x427a20})
        self.assertIsNone(a.get("?at@?$CheckedArray@UGameEntry@aim@@@aim@@QAEHH@Z"))

    @unittest.skipUnless(sys.platform == "win32", "dbghelp")
    def test_one_overload_of_a_member_is_found_by_its_parameters(self):
        from retools.wave import sources
        self.assertEqual(sources.parameter_types("aim::String &(__thiscall aim::String::*)(const char *)"), "char*")
        self.assertEqual(sources.parameter_types("public: struct aim::String & __thiscall aim::String::assign(char const *)"),
                         "char*")
        self.assertEqual(sources.parameter_types("int (__thiscall aim::String::*)(void) const"), "")
        a = checker.SolutionAliases({}, {}, {("aim::String::assign", "char*"): 0x4473c0,
                                             ("aim::String::assign", "String&"): 0x447370})
        self.assertEqual(a.get("?assign@String@aim@@QAEAAU12@PBD@Z"), 0x4473c0)
        self.assertEqual(a.get("?assign@String@aim@@QAEAAU12@ABU12@@Z"), 0x447370)
        self.assertIsNone(a.get("?assign@String@aim@@QAEAAU12@H@Z"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
