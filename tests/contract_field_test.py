"""contract_field, rsrc_no_address, readers_lfp (equiv_contract): a function's address in a slot, on a made-up image"""
import dataclasses
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent)]
import capstone  # noqa: E402
import equiv_contract  # noqa: E402
import equiv_rules  # noqa: E402
import equiv_static as es  # noqa: E402

ALL = {0, 1, 2, 3}
F, G = 0x1000, 0x607000
MOV_EAX_1_RET = bytes([0xB8, 1, 0, 0, 0, 0xC3])
CALL_IT = bytes([0x85, 0xC0, 0x74, 0x02, 0xFF, 0xD0])  # TEST EAX,EAX; JZ +2; CALL EAX
MOV_ECX_EAX_RET = bytes([0x89, 0xC1, 0xC3])


def w(v):
    return v.to_bytes(4, "little")


def listing(i):
    """the instruction as Ghidra's listing prints it: [EDX + ECX*0x8], [EDX + ECX*0x8 + -0x4], [ECX*0x8 + 0x34]"""
    t = f"{i.mnemonic} {i.op_str}".upper()
    t = re.sub(r"\*([0-9])", lambda m: "*0x" + m.group(1), t.replace("0X", "0x"))
    t = re.sub(r"0x[0-9A-F]+", lambda m: m.group(0).lower(), t)
    return re.sub(r" - 0x", " + -0x", t)


def build(funcs, names=None, rsrc=()):
    """Contracts over funcs {entry: code}, code what the listing has; names {entry: name}"""
    base, end = 0x1000, max(funcs) + 0x100
    img = bytearray(b"\xCC" * (end - base))
    for a, c in funcs.items():
        img[a - base:a - base + len(c)] = c
    code = [(a, len(c)) for a, c in sorted(funcs.items())]
    entries = sorted(funcs)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    names = names or {}

    class Image:
        sections = [(".text", base, end, 0x60000020)]
        iat = None

        def __init__(self):
            self.base, self.img = base, img

        def read_upto(self, a, n):
            return bytes(img[a - base:a - base + n])

        def occurrences(self, pat):
            i = bytes(img).find(pat)
            while i >= 0:
                yield img, i, base + i
                i = bytes(img).find(pat, i + 1)

        def chunks(self):
            return [(base, img)]

        def section(self, a):
            return (".rsrc", 0, 0, 0) if a in rsrc else self.sections[0] if base <= a < end else None

    class Bridge:
        def call(self, op, at=None, **kw):
            a = int(at, 16) if at else None
            if op == "resolve":
                e = max((x for x in entries if x <= a), default=None)
                unit = next(cs.disasm(bytes(img[a - base:a - base + 16]), a, 1), None) if base <= a < end else None
                return {"function": {"entry": f"{e:#010x}", "name": names.get(e, f"f{e:x}")} if e else {},
                        "code_unit": f"{unit.mnemonic} {unit.op_str}" if unit else "", "stack_purge": 0}
            if op == "abi":
                return {"input_registers": []}
            if op == "kills":
                return []
            if op == "xrefs":
                return {"items": []}
            if op == "insn":
                if a is not None:  # the function's instructions
                    return [{"address": hex(i.address)} for i in cs.disasm(bytes(funcs[a]), a)]
                rx = re.compile(kw["regex"])  # (the regular expression on the instruction as Ghidra prints it)
                return [{"address": hex(i.address)} for lo, n in code for i in cs.disasm(bytes(img[lo - base:lo - base + n]), lo)
                        if rx.search(listing(i))]
            raise KeyError(op)

    class Protos:
        def get(self, a):
            return es.Proto("void __cdecl G(void)")
    return equiv_contract.Contracts(Image(), Protos(), set(entries), Bridge())


def read(funcs, **kw):
    return build(funcs, **kw).of(F).read["EAX"]


def global_slot(load):
    """F, its address written to the global G at 0x1040, and a function at 0x1080 with the code load"""
    return {F: MOV_EAX_1_RET, 0x1040: bytes([0xC7, 0x05]) + w(G) + w(F) + b"\xC3", 0x1080: load}


def table(load):
    """the address in [EAX+ECX*8+0x34] at 0x1040, the same shape in load at 0x1080"""
    return {F: MOV_EAX_1_RET, 0x1040: bytes([0xC7, 0x44, 0xC8, 0x34]) + w(F) + b"\xC3", 0x1080: load}


def object_slot(load):
    """the address in the field 0x10 of the object the global G holds, at 0x1040"""
    return {F: MOV_EAX_1_RET, 0x1040: bytes([0x8B, 0x0D]) + w(G) + bytes([0xC7, 0x41, 0x10]) + w(F) + b"\xC3",
            0x1080: load}


def param(callee):
    """PUSH F; PUSH 0; CALL the function at 0x1080 with the code callee (F its parameter 1)"""
    rel = (0x1080 - (0x1040 + 7 + 5)) & 0xFFFFFFFF
    return {F: MOV_EAX_1_RET, 0x1040: bytes([0x68]) + w(F) + bytes([0x6A, 0, 0xE8]) + w(rel) + b"\xC3", 0x1080: callee}


def chain(n, last=b"\xC3"):
    """F; 0x1040 + k*0x20: CALL the one before; RET ... n of them; last behind the last call"""
    funcs = {F: MOV_EAX_1_RET}
    prev = F
    for k in range(n):
        a = 0x1040 + k * 0x20
        funcs[a] = bytes([0xE8]) + w((prev - (a + 5)) & 0xFFFFFFFF) + (last if k == n - 1 else b"\xC3")
        prev = a
    return funcs


class Slots(unittest.TestCase):
    def test_a_global_slot_called_and_nothing_read(self):
        load = bytes([0xA1]) + w(G) + CALL_IT + b"\xC3"
        self.assertEqual(read(global_slot(load)), frozenset())
        with equiv_rules.disabled("contract_field"):  # the convention, without the rule
            self.assertEqual(read(global_slot(load)), ALL)

    def test_a_read_after_the_slots_call_is_a_read(self):
        self.assertEqual(read(global_slot(bytes([0xA1]) + w(G) + CALL_IT + MOV_ECX_EAX_RET)), ALL)

    def test_the_rule_is_a_fact_of_the_contract(self):
        c = build(global_slot(bytes([0xA1]) + w(G) + CALL_IT + b"\xC3"))
        log = c.log = es.FactLog()
        c.of(F)
        self.assertIn(("rule", "contract_field", equiv_rules.RULESET["contract_field"].version), log.keys())
        self.assertIn(("slot_sites", F), log.keys())

    def test_a_compare_with_a_zero_in_a_register_is_a_test(self):
        load = bytes([0x31, 0xF6, 0xA1]) + w(G) + bytes([0x3B, 0xC6, 0x74, 0x02, 0xFF, 0xD0, 0xC3])  # XOR ESI,ESI ...
        self.assertEqual(read(global_slot(load)), frozenset())

    def test_a_compare_with_another_value_cuts_no_way(self):
        """MOV EAX,[G]; CMP EAX,ESI; JNE skip; CALL EAX; MOV ECX,EAX - ESI not 0: the call on the way of equality is found"""
        load = bytes([0xA1]) + w(G) + bytes([0x3B, 0xC6, 0x75, 0x04, 0xFF, 0xD0, 0x89, 0xC1, 0x31, 0xC0, 0xC3])
        self.assertEqual(read(global_slot(load)), ALL)
        noxor = bytes([0xA1]) + w(G) + bytes([0x3B, 0xC6, 0x74, 0x02, 0xFF, 0xD0, 0xC3])  # the value left on the way taken
        self.assertEqual(read(global_slot(noxor)), ALL)

    def test_a_zero_on_one_way_only_is_no_zero(self):
        load = bytes([0x74, 0x02, 0x31, 0xF6, 0xA1]) + w(G) + bytes([0x3B, 0xC6, 0x74, 0x02, 0xFF, 0xD0, 0xC3])
        self.assertEqual(read(global_slot(load)), ALL)

    def test_a_callee_that_takes_or_keeps_the_register(self):
        def calling(callee, after, inputs=(), kills=None):
            rel = w((0x10C0 - (0x1080 + 5 + 5)) & 0xFFFFFFFF)
            funcs = global_slot(bytes([0xA1]) + w(G) + bytes([0xE8]) + rel + after)
            funcs[0x10C0] = callee
            c = build(funcs)
            real = c.bridge.call

            def call(op, at=None, **kw):
                if op == "abi" and int(at, 16) == 0x10C0:
                    return {"input_registers": list(inputs)}
                if op == "kills" and kills is not None:
                    return [{"entry": "0x10c0", "kills": kills}]
                return real(op, at=at, **kw)
            c.bridge.call = call
            return c.of(F).read["EAX"]
        self.assertEqual(calling(MOV_ECX_EAX_RET, b"\xC3", inputs=["EAX"], kills=["EAX"]), ALL)  # it takes it: a leak
        kept = CALL_IT + MOV_ECX_EAX_RET  # the value still there after the call: its CALL EAX found, read after it
        self.assertEqual(calling(b"\xC3", kept, kills=[]), ALL)
        self.assertEqual(calling(b"\xC3", kept, kills=["EAX"]), frozenset())  # the callee's now

    def test_a_write_between_the_test_and_its_jump(self):
        load = bytes([0xA1]) + w(G) + bytes([0x85, 0xC0, 0xC7, 0x05]) + w(0x7100) + w(1) + \
            bytes([0x74, 0x02, 0xFF, 0xD0, 0xC3])  # TEST; MOV [x],1; JZ +2; CALL EAX
        self.assertEqual(read(global_slot(load)), frozenset())

    def test_another_test_between_is_no_test_of_it(self):
        """TEST EAX,EAX; TEST ECX,ECX; JZ: the way taken has the value still - it goes back as EAX"""
        load = bytes([0xA1]) + w(G) + bytes([0x85, 0xC0, 0x85, 0xC9, 0x74, 0x02, 0xFF, 0xD0, 0xC3])
        self.assertEqual(read(global_slot(load)), ALL)

    def test_refused_the_value_of_the_slot_pushed(self):
        load = bytes([0xA1]) + w(G) + bytes([0x50]) + CALL_IT + b"\xC3"  # PUSH EAX
        self.assertEqual(read(global_slot(load)), ALL)

    def test_refused_a_load_that_reaches_no_call(self):
        store = bytes([0xA1]) + w(G) + bytes([0xA3]) + w(0x7100) + b"\xC3"  # MOV [0x7100],EAX
        self.assertEqual(read(global_slot(store)), ALL)
        self.assertEqual(read(global_slot(bytes([0xA1]) + w(G) + b"\xC3")), ALL)  # the value given back

    def test_refused_the_slots_address_taken(self):
        self.assertEqual(read(global_slot(bytes([0x68]) + w(G) + b"\xC3")), ALL)

    def test_refused_a_word_of_the_address_in_data(self):
        funcs = global_slot(b"\xC3")
        funcs[0x10C0] = w(F)
        self.assertEqual(read(funcs), ALL)

    def test_refused_the_address_in_a_register(self):
        self.assertEqual(read({F: MOV_EAX_1_RET, 0x1040: bytes([0xBF]) + w(F) + bytes([0xFF, 0xD7, 0xC3])}), ALL)

    def test_a_table_slot(self):
        self.assertEqual(read(table(bytes([0x8B, 0x44, 0xC8, 0x34]) + CALL_IT + b"\xC3")), frozenset())

    def test_a_read_after_a_table_slots_call(self):
        self.assertEqual(read(table(bytes([0x8B, 0x44, 0xC8, 0x34]) + CALL_IT + MOV_ECX_EAX_RET)), ALL)

    def test_refused_a_table_slot_that_leaks(self):
        self.assertEqual(read(table(bytes([0x8B, 0x44, 0xC8, 0x34, 0x50]) + CALL_IT + b"\xC3")), ALL)
        lea = bytes([0x8D, 0x44, 0xC8, 0x34, 0xC3])  # LEA EAX,[EAX+ECX*8+0x34]: the slot's address
        self.assertEqual(read(table(lea)), ALL)

    def test_refused_a_table_of_a_negative_displacement(self):
        funcs = {F: MOV_EAX_1_RET, 0x1040: bytes([0xC7, 0x44, 0xC8, 0xFC]) + w(F) + b"\xC3",  # [EAX+ECX*8-4]
                 0x1080: bytes([0x8B, 0x44, 0xC8, 0xFC, 0x50, 0xC3])}  # loaded, pushed
        self.assertEqual(read(funcs), ALL)

    def dispatcher(self, load):
        """the address in [EAX+ECX*8], ECX=(n+2)*3 (0x0041c8fe), and load at 0x1080"""
        funcs = {F: MOV_EAX_1_RET,
                 0x1040: bytes([0x8B, 0x48, 0x2C, 0x83, 0xC1, 2, 0x8D, 0x0C, 0x49, 0xC7, 0x04, 0xC8]) + w(F) + b"\xC3",
                 0x1080: load}
        return read(funcs)

    N2_LOAD = bytes([0x8B, 0x42, 0x2C, 0x83, 0xC0, 2, 0x8D, 0x0C, 0x40, 0x8B, 0x0C, 0xCA])  # ECX=(n+2)*3; MOV ECX,[EDX+ECX*8]

    def test_a_field_at_displacement_zero_is_found(self):
        """0x004a38ed: the load of the dispatcher's slot, read after its call (0x004a390c); @1 found no line of it"""
        call = bytes([0x85, 0xC9, 0x74, 0x02, 0xFF, 0xD1])
        self.assertEqual(self.dispatcher(self.N2_LOAD + call + MOV_ECX_EAX_RET), ALL)
        self.assertEqual(self.dispatcher(self.N2_LOAD + call + b"\xC3"), frozenset())

    def test_another_array_at_displacement_zero_is_not_the_field(self):
        other = bytes([0x8B, 0x4A, 0x10, 0x8B, 0x04, 0xCA, 0xA3]) + w(0x7100) + b"\xC3"  # MOV ECX,[EDX+0x10]; MOV EAX,[EDX+ECX*8]
        self.assertEqual(self.dispatcher(other), frozenset())
        parameter = bytes([0x8B, 0x04, 0xCA, 0xA3]) + w(0x7100) + b"\xC3"  # ECX never written here: not a product
        self.assertEqual(self.dispatcher(parameter), frozenset())

    def test_refused_an_index_not_known_at_displacement_zero(self):
        """a way with (n+k)*3 and a way without: it may be the field, and its value is stored"""
        mixed = bytes([0x74, 0x03, 0x8D, 0x0C, 0x49, 0x8B, 0x0C, 0xCA, 0x89, 0x0D]) + w(0x7100) + b"\xC3"
        self.assertEqual(self.dispatcher(mixed), ALL)

    def test_a_step_along_the_table_is_not_known(self):
        loop = bytes([0x83, 0xC1, 0x03, 0x8B, 0x04, 0xCA, 0xA3]) + w(0x7100) + bytes([0x75, 0xF4, 0x31, 0xC0, 0xC3])
        self.assertEqual(self.dispatcher(loop), ALL)  # ADD ECX,3; MOV EAX,[EDX+ECX*8]; MOV [x],EAX; JNZ back

    def test_the_same_place_by_another_displacement(self):
        """(n+1)*3 at +0x18 is the place of (n+2)*3 at +0: found, and its value going elsewhere refuses"""
        leak = bytes([0x8B, 0x42, 0x2C, 0x83, 0xC0, 1, 0x8D, 0x0C, 0x40, 0x8B, 0x4C, 0xCA, 0x18, 0x51, 0xC3])
        self.assertEqual(self.dispatcher(leak), ALL)
        other = bytes([0x8B, 0x42, 0x2C, 0x83, 0xC0, 1, 0x8D, 0x0C, 0x40, 0x8B, 0x4C, 0xCA, 0x1C, 0x51, 0xC3])  # +0x1C: another
        self.assertEqual(self.dispatcher(other), frozenset())

    def test_a_field_of_the_object_a_global_holds(self):
        load = bytes([0xA1]) + w(G) + bytes([0x8B, 0x40, 0x10]) + CALL_IT + b"\xC3"
        self.assertEqual(read(object_slot(load)), frozenset())
        self.assertEqual(read(object_slot(bytes([0xA1]) + w(G) + bytes([0x8B, 0x40, 0x14, 0xC3]))), frozenset())

    def test_refused_the_object_handed_on(self):
        for code in (bytes([0x89, 0xC6, 0xC3]),  # MOV ESI,EAX
                     bytes([0x50, 0x31, 0xC0, 0xC3]),  # PUSH EAX
                     bytes([0x8B, 0x04, 0x88, 0xC3]),  # [EAX+ECX*4]: from below the field
                     bytes([0x8D, 0x40, 0x08, 0xC3]),  # LEA EAX,[EAX+8]: a pointer below the field
                     bytes([0x8B, 0x40, 0x10, 0x50]) + CALL_IT + b"\xC3"):  # the field's value pushed
            self.assertEqual(read(object_slot(bytes([0xA1]) + w(G) + code)), ALL, code.hex())

    def test_a_field_written_or_the_object_freed(self):
        free = bytes([0xE8]) + w((0x10C0 - (0x1080 + 5 + 1 + 5)) & 0xFFFFFFFF)
        funcs = object_slot(bytes([0xA1]) + w(G) + bytes([0x50]) + free + b"\xC3")
        funcs[0x10C0] = b"\xC3"
        self.assertEqual(read(funcs, names={0x10C0: "_free"}), frozenset())

    def test_a_parameter_stored_to_a_slot(self):
        stored = bytes([0x8B, 0x44, 0x24, 0x08, 0xA3]) + w(G) + bytes([0x31, 0xC0, 0xC3])  # MOV EAX,[ESP+8]; MOV [G],EAX; XOR
        self.assertEqual(read(param(stored)), frozenset())

    def test_refused_a_parameter_left_in_a_register_at_the_return(self):
        self.assertEqual(read(param(bytes([0x8B, 0x44, 0x24, 0x08, 0xA3]) + w(G) + b"\xC3")), ALL)

    def test_refused_a_table_reaching_the_global(self):
        funcs = global_slot(bytes([0xA1]) + w(G) + CALL_IT + b"\xC3")
        funcs[0x10C0] = bytes([0x8D, 0xB7]) + w(G - 8) + bytes([0xFF, 0x36, 0xC3])  # LEA ESI,[EDI+G-8]; PUSH [ESI]
        self.assertEqual(read(funcs), ALL)
        funcs[0x1100] = bytes([0xA1]) + w(G - 4) + b"\xC3"  # a word between, a global of its own: the table ends there
        self.assertEqual(read(funcs), frozenset())

    def test_refused_a_parameter_that_goes_elsewhere(self):
        for code in (bytes([0x8B, 0x44, 0x24, 0x08, 0x89, 0x41, 0x04, 0xC3]),  # into a plain field
                     bytes([0x74, 0x01, 0x90, 0x8B, 0x44, 0x24, 0x08, 0xA3]) + w(G) + b"\xC3",  # past a branch
                     bytes([0x8D, 0x44, 0x24, 0x08, 0xA3]) + w(G) + b"\xC3",  # its address
                     bytes([0xFF, 0x54, 0x24, 0x08, 0xC3])):  # called here
            self.assertEqual(read(param(code)), ALL, code.hex())

    def test_a_crt_vector_iterator_drops_it(self):
        self.assertEqual(read(param(b"\xC3"), names={0x1080: "`eh_vector_destructor_iterator'"}), frozenset())

    def test_a_word_in_the_resources_is_no_address(self):
        funcs = {F: MOV_EAX_1_RET, 0x1040: w(F)}
        self.assertEqual(read(funcs), ALL)
        self.assertEqual(read(funcs, rsrc=(0x1040,)), frozenset())
        with equiv_rules.disabled("rsrc_no_address"):
            self.assertEqual(read(funcs, rsrc=(0x1040,)), ALL)


class Bound(unittest.TestCase):
    def test_past_the_depth_bound_nothing_read(self):
        self.assertEqual(read(chain(60)), frozenset())
        with equiv_rules.disabled("readers_lfp"):  # what the bound always gave
            c = build(chain(60)).of(F)
            self.assertEqual(c.read["EAX"], ALL)
            self.assertEqual(c.read["ECX"], ALL)

    def test_past_the_depth_bound_a_read_is_a_read(self):
        self.assertEqual(read(chain(60, MOV_ECX_EAX_RET)), ALL)

    def test_past_the_worklists_own_bound_everything(self):
        c = build(chain(60))
        c.LFP_STEPS = 10
        got = c.of(F)
        self.assertEqual(got.read["ECX"], ALL)
        self.assertEqual(got.flags, frozenset(equiv_contract.FLAGS))
        self.assertTrue(got.st0)
        self.assertEqual(c.of(0x1040).read["ECX"], ALL)  # (all it reached: no answer of a worklist cut short)

    def test_a_cycle_past_the_bound_reaches_a_read(self):
        """B and C call each other at their ends, the chain returns into them, a read behind only one of them"""
        funcs = chain(60)
        last, b, c = 0x1040 + 59 * 0x20, 0x1040 + 60 * 0x20, 0x1040 + 61 * 0x20
        funcs[b] = bytes([0xE8]) + w((last - (b + 5)) & 0xFFFFFFFF) + bytes([0xE8]) + w((c - (b + 10)) & 0xFFFFFFFF) + b"\xC3"
        funcs[c] = bytes([0xE8]) + w((b - (c + 5)) & 0xFFFFFFFF) + b"\xC3"
        funcs[0x1040 + 62 * 0x20] = bytes([0xE8]) + w((c - (0x1040 + 62 * 0x20 + 5)) & 0xFFFFFFFF) + MOV_ECX_EAX_RET
        # (F's EAX left at the chain's end is killed at b's second call: the abi lists no kills, the prototype void)
        self.assertEqual(read(funcs), ALL)

    def test_the_facts_of_a_contract_past_the_bound(self):
        """the rule's fact and the sites of what it rests on: the first answer and from the memo"""
        c = build(chain(60))
        log = c.log = es.FactLog()
        c.of(F)
        self.assertIn(("rule", "readers_lfp", 1), log.keys())
        self.assertIn(("unit", 0x1040 + 59 * 0x20), log.keys())
        for a in (F, 0x1040 + 30 * 0x20):
            log.reset()
            c.of(a)
            self.assertIn(("rule", "readers_lfp", 1), log.keys())
            self.assertIn(("unit", 0x1040 + 59 * 0x20), log.keys())

    def test_the_rules_versions_are_in_the_warm_key(self):
        from retools.core import resources
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "names_signatures.csv").write_text("0x00001000,keepregs,EBX\n")
            (Path(tmp) / "equiv_cstr.csv").write_text("address,pointer,bytes\n")
            c = build(global_slot(b"\xC3"))
            c.bridge.answers_key = lambda: ["start", 1]
            c.bridge.resources = resources.ProjectResources(tmp)
            before = c.warm_key()
            self.assertIsNotNone(before)
            r = equiv_rules.RULESET["contract_field"]
            equiv_rules.RULESET["contract_field"] = dataclasses.replace(r, version=r.version + 1)
            try:
                self.assertNotEqual(c.warm_key(), before)
            finally:
                equiv_rules.RULESET["contract_field"] = r


class Seeds(unittest.TestCase):
    """warm's hint of the contracts a past run worked out by _lfp: read back, kept once, a broken file is none"""

    def test_a_hint_and_nothing_more(self):
        import tempfile
        import types
        import equiv_contract
        with tempfile.TemporaryDirectory() as d:
            c = equiv_contract.Contracts.__new__(equiv_contract.Contracts)
            c.bridge = types.SimpleNamespace(resources=types.SimpleNamespace(project_dir=Path(d)))
            self.assertEqual(c._seeds(), [])
            c._seed(5)
            c._seed(3)
            c._seed(5)
            self.assertEqual(c._seeds(), [3, 5])
            c._seeds_path().write_text("not json", encoding="utf-8")
            self.assertEqual(c._seeds(), [])
            c.bridge = types.SimpleNamespace()
            self.assertEqual(c._seeds(), [])
            c._seed(7)  # (no project: no file)


if __name__ == "__main__":
    unittest.main()
