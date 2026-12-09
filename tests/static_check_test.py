"""Regression tests for real failure modes of the footprint audit (no Ghidra/MSVC needed)."""
import json
import struct
import unittest
from unittest import mock
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import static_check as S


class FakeImage:
    sections = [(".text", 0x400000, 0x100000, 0x60000020, b""),
                (".rt", 0x800000, 0x10000, 0xe0000060, b"")]
    def __init__(self, own=True, slots=None):
        self.own, self.slots = own, slots or {}
    def contains(self, at):
        return 0x400000 <= at < 0x500000 or self.own and 0x800000 <= at < 0x810000
    def read(self, at, n):
        if at in self.slots:
            return self.slots[at].to_bytes(4, "little")[:n]
        raise S.AuditError('not mapped')
    def u32(self, at):
        return int.from_bytes(self.read(at,4),'little')


def ins(at, text, raw=b'\x90'):
    return S.Insn(at,raw,text)


def call(at, target):
    return ins(at, 'call target', b'\xe8'+struct.pack('<i',target-at-5))


class StaticTest(unittest.TestCase):
    def scan(self, rows, entry=0x800000, slots=None, original=False):
        orig = FakeImage(False)
        image = orig if original else FakeImage(slots=slots)
        analyzer = S.Analyzer(orig,image,{i.at:i for i in rows},{0x401000:'callee'})
        return analyzer.analyze(entry, {i.at:i for i in rows} if original else None)

    def test_known_adjacent_field_bug(self):
        a=self.scan([ins(0x800000,'mov eax,dword ptr [edi+140h]'),ins(0x800001,'ret')])
        b=self.scan([ins(0x800000,'mov eax,dword ptr [edi+144h]'),ins(0x800001,'ret')])
        r=S.compare(0xc89bf0,'Scene',a,b)
        self.assertEqual(r['differences']['fields'],{'original_only':['0x140'],'replacement_only':['0x144']})
        self.assertEqual(r['status'],'review')

    def test_corrected_field_clean(self):
        a=self.scan([ins(0x800000,'mov eax,[edi+140h]'),ins(0x800001,'ret')])
        self.assertEqual(S.compare(0,'Scene',a,a)['status'],'clean')

    def test_both_untaken_paths_are_scanned(self):
        a=self.scan([ins(0x800000,'jnz branch',b'\x75\x01'),ins(0x800002,'ret'),
                     ins(0x800003,'mov eax,[edi+140h]'),ins(0x800004,'ret')])
        self.assertIn(0x140,a.sites['fields'])

    def test_stack_alias_and_frame_excluded(self):
        a=self.scan([ins(0x800000,'mov ebp,esp'),ins(0x800001,'mov esi,esp'),
                     ins(0x800002,'mov eax,[ebp+8]'),ins(0x800003,'mov ecx,[esp+10h]'),
                     ins(0x800004,'mov eax,[esi+4]'),ins(0x800005,'ret')])
        self.assertFalse(a.sites['fields'])

    def test_fpo_ebp_is_object(self):
        a=self.scan([ins(0x800000,'mov eax,[ebp+140h]'),ins(0x800001,'ret')])
        self.assertIn(0x140,a.sites['fields'])

    def test_indexed_global_and_fs(self):
        a=self.scan([ins(0x800000,'mov eax,[eax*4+00405000h]'),
                     ins(0x800001,'mov ecx,fs:[0]'),ins(0x800002,'ret')])
        self.assertEqual(set(a.sites['globals']),{0x405000})
        self.assertFalse(a.sites['fields'])

    def test_helper_closure_stops_at_original(self):
        a=self.scan([call(0x800000,0x800010),ins(0x800005,'ret'),
                     ins(0x800010,'mov eax,[edi+140h]'),call(0x800011,0x401000),ins(0x800016,'ret')])
        self.assertEqual(set(a.sites['calls']),{0x401000})
        self.assertIn(0x140,a.sites['fields'])
        self.assertFalse(a.gaps)

    def test_slot_adapter_and_import(self):
        a=self.scan([ins(0x800000,'call dword ptr [00800100h]'),
                     ins(0x800001,'call dword ptr [00406000h]'),ins(0x800002,'ret')],
                    slots={0x800100:0x401000,0x406000:0x9000})
        self.assertEqual(set(a.sites['calls']),{0x401000,0x406000})
        self.assertNotIn(0x800100,a.sites['globals'])
        self.assertIn(0x406000,a.sites['globals'])

    def test_register_constant_across_branch(self):
        a=self.scan([ins(0x800000,'mov esi,00401000h'),ins(0x800001,'jz branch',b'\x74\x00'),
                     ins(0x800003,'call esi'),ins(0x800004,'ret')])
        self.assertEqual(set(a.sites['calls']),{0x401000})

    def test_partial_register_write_kills_constant(self):
        a=self.scan([ins(0x800000,'mov eax,00401000h'),ins(0x800001,'mov al,3'),
                     ins(0x800002,'call eax'),ins(0x800003,'ret')])
        self.assertFalse(a.sites['calls'])
        self.assertTrue(a.gaps)

    def test_volatile_constant_killed_by_call(self):
        a=self.scan([ins(0x800000,'mov eax,00401000h'),call(0x800001,0x401000),
                     ins(0x800006,'call eax'),ins(0x800007,'ret')])
        self.assertTrue(any('unresolved call' in x for x in a.gaps))

    def test_disconnected_original_body_is_not_skipped(self):
        a=self.scan([ins(0x400000,'ret'),ins(0x400010,'mov eax,[edi+140h]'),ins(0x400011,'ret')],
                    entry=0x400000,original=True)
        self.assertIn(0x140,a.sites['fields'])

    def test_missing_instruction_not_clean(self):
        a=self.scan([ins(0x800000,'nop')])
        self.assertEqual(S.compare(0,'missing',a,a)['status'],'incomplete')

    def test_unresolved_switch_not_clean(self):
        a=self.scan([ins(0x800000,'jmp dword ptr [eax*4+00801000h]')])
        self.assertEqual(S.compare(0,'switch',a,a)['status'],'incomplete')

    def test_invalid_decode_not_clean(self):
        a=self.scan([ins(0x800000,'???')])
        self.assertTrue(a.gaps)

    def test_ghidra_noncontiguous_listing(self):
        a=S.ghidra_listing('Scene:\n  0x00c89bf0  8b8740010000 MOV EAX,dword ptr [EDI + 0x140] ; comment\n'
                           'label:\n  0x00c89c00 c3 RET\n')
        self.assertEqual(a[0xc89bf0].raw,bytes.fromhex('8b8740010000'))
        self.assertEqual(set(a),{0xc89bf0,0xc89c00})

    def test_dumpbin_wrapped_bytes_and_rebased_transfer(self):
        a=S.dumpbin_listing('  00000000: E8 FB 0F 00 00 call 00001000\n'
                            '  00000005: 66 0F 3A 0F 80 11 22 palignr xmm0,xmmword ptr [eax],1\n'
                            '            33 44 01\n',base=0x800000)
        self.assertEqual(a[0x800000].direct(),0x801000)
        self.assertEqual(len(a[0x800005].raw),10)

    def test_negative_field_offset(self):
        self.assertEqual(S.memory('dword ptr [eax - 0x4]'),(['eax'],-4,None))

    def test_noop_lea_does_not_reference_a_function_global(self):
        a=self.scan([ins(0x800000,'mov ecx,00401000h'),ins(0x800001,'lea ecx,[ecx]'),ins(0x800002,'ret')])
        self.assertFalse(a.sites['globals'])
        self.assertFalse(a.sites['fields'])

    def test_header_pointer_slot_is_normalized_to_original_global(self):
        a=self.scan([ins(0x800000,'mov eax,[00800100h]'),ins(0x800001,'mov eax,[eax]'),
                     ins(0x800002,'ret')],slots={0x800100:0x406000})
        self.assertEqual(set(a.sites['globals']),{0x406000})
        self.assertFalse(a.sites['fields'])

    def test_exact_review_is_invalidated_by_source_change(self):
        a=self.scan([ins(0x800000,'ret')])
        b=self.scan([ins(0x800000,'mov eax,[edi+140h]'),ins(0x800001,'ret')])
        r=S.compare(0,'review',a,b)
        binding={'source_sha256':'first'}
        accepted,fp=S.acceptance(r,binding)
        self.assertFalse(accepted)
        review={'fingerprint':fp,'decision':'approve','reason':'field was folded into an LEA; compared both listings'}
        self.assertTrue(S.acceptance(r,binding,[review])[0])
        self.assertFalse(S.acceptance(r,{'source_sha256':'changed'},[review])[0])
        self.assertFalse(S.acceptance(r,binding,[dict(review,reason=' ')])[0])

    def test_approval_key_v2_is_the_differences_of_this_source_against_this_original(self):
        # review_key_v2: the same differences of the same source and binary - whatever the headers, the tools or the
        # footprints' layout; any other difference, source, binary, function or DIFF_FORMAT is another key
        a=self.scan([ins(0x800000,'ret')])
        b=self.scan([ins(0x800000,'mov eax,[edi+140h]'),ins(0x800001,'ret')])
        r=S.compare(0,'review',a,b)
        b2={'addr':'0x00000000','source_sha256':'S','binary_sha256':'B'}
        key=S.review_key_v2(r,b2)
        moved=json.loads(json.dumps(r))
        moved['replacement']={'moved':'elsewhere in .rt'}
        moved['replacement_entry']='0x00a00000'
        self.assertEqual(S.review_key_v2(moved,b2),key)
        review={'key2':key,'decision':'approve','reason':'field was folded into an LEA; compared both listings'}
        for binding in ({'source_sha256':'S','header_sha256':'H2','tool_sha256':'T2'},{}):
            self.assertTrue(S.acceptance(moved,binding,[review],b2)[0])
        self.assertFalse(S.acceptance(r,{},[review])[0])  # v1 only: no key2 asked for
        other=json.loads(json.dumps(r))
        other['differences']['fields']['replacement_only'].append('0x144')
        keys={S.review_key_v2(other,b2)}|{S.review_key_v2(r,dict(b2,**{k:'x'})) for k in b2}
        with mock.patch.object(S,'DIFF_FORMAT',S.DIFF_FORMAT+1):
            keys.add(S.review_key_v2(r,b2))
        self.assertEqual(len(keys-{key,None}),5)
        self.assertIsNone(S.review_key_v2(dict(r,status='incomplete'),b2))
        self.assertIsNone(S.review_key_v2(dict(r,status='clean'),b2))
        self.assertFalse(S.acceptance(dict(r,status='incomplete'),{},[review],b2)[0])
        self.assertEqual(S.DIFF_FORMAT,1)  # raised only when what a difference says changes, with a reason

    def test_incomplete_analysis_cannot_be_approved(self):
        a=self.scan([ins(0x800000,'call eax'),ins(0x800001,'ret')])
        r=S.compare(0,'incomplete',a,a)
        fp=S.review_fingerprint(r,{})
        self.assertFalse(S.acceptance(r,{},[{'fingerprint':fp,'decision':'approve','reason':'ignore'}])[0])

    def test_unparseable_memory_is_reported(self):
        a=self.scan([ins(0x800000,'mov eax,[unknown_symbol]'),ins(0x800001,'ret')])
        self.assertTrue(a.gaps)

    def test_bounded_two_stage_switch_includes_every_case(self):
        class TableImage(FakeImage):
            def read(self,at,n):
                if at==0x800100 and n==3:
                    return bytes([0,1,0])
                return super().read(at,n)
        image=TableImage(slots={0x800200:0x800020,0x800204:0x800030})
        rows=[ins(0x800000,'cmp eax,2',b'\x83\xf8\x02'),
              ins(0x800003,'ja default',b'\x77\x3b'),
              ins(0x800005,'movzx ecx,byte ptr [eax+00800100h]',b'\x0f\xb6\x88\x00\x01\x80\x00'),
              ins(0x80000c,'jmp dword ptr [ecx*4+00800200h]',b'\xff\x24\x8d\x00\x02\x80\x00'),
              ins(0x800040,'ret'),ins(0x800020,'mov eax,[edi+140h]'),ins(0x800021,'ret'),
              ins(0x800030,'mov eax,[edi+144h]'),ins(0x800031,'ret')]
        a=S.Analyzer(FakeImage(False),image,{i.at:i for i in rows},{}).analyze(0x800000)
        self.assertEqual(set(a.sites['fields']),{0x140,0x144})
        self.assertFalse(a.gaps)


if __name__ == '__main__':
    unittest.main()
