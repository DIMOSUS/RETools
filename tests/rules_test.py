"""equiv_rules: a proof rule's identity, version and revocation (design_additive_rules.md, C1/C4) - what a rule's use
leaves in a check's facts, how a revoked one refuses only the proofs that used it, the memos of equiv_contract that
keep a rule's fact with their answer, and the pins: each rule's version against the source of its body.

    .venv\\Scripts\\python.exe tests\\rules_test.py
"""
import hashlib
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import equiv_rules  # noqa: E402
import equiv_static  # noqa: E402

# name: (version, sha256 of its body's source) - an edit of a rule's body is a new version (its meaning changed) or a
# new pin here (it did not), decided in the commit that makes it
PINS = {
    "linked_slot_ro": (1, "0d36dcb732cd6a1260d64cbd28f22bad4f1e8dbb347bac6d404cd8b7376f27cd"),
    "literal_pair": (1, "56d76ea1f359f3369c72a83ac3dcd4c95f1e469623d309f3ab72c64fd3da45df"),
    "walk_split": (1, "cf9d8f2a4980dc7f1505a1070667ee03ecef17a181b362e82b97ee5e208c6fca"),
    "va_list_size": (1, "82888caa0af3b84814716d28ded372c98f0cdb109637b9c2d0d87b2b97c76af4"),
    "va_area": (1, "70f5c2ee7f80f01c7dfb2f0d712ccd96995459c9f60b9431d902f21c62e37f72"),
    "byte_mask": (1, "ce37d30b72fbe89625f1898baa7c7de441225cfbb8a6c5346ae48418103c2016"),
    "noreturn_readers": (2, "fb85f2172c72e75327dc54c03875ba4f65830475aa2cf53f07ac52c54372a76b"),
    "va_format_size": (2, "5a6a19cb45763572dd23e99cd31793dcc1469c3860beb1e6d5d1cc13d32d2d89"),
    "stack_stores_merged": (1, "50a476cdff3b3cec01c9aef566789e490398c46b41854dbe12fcbca3ee6d63c4"),
    "import_buffers": (1, "f4cf94640d14d619902b9e2ffee0c46b7a484333aa839accae93fd6234d81ea3"),
    "out_params": (1, "f16032f4d4c8bf42e8e4428ef28c31ca36b74e8093489365cc8a331093987262"),
    "flags_named": (1, "48391e956742d3ea6c3dfe21f29d5e6d4743c31230556383adc61a979d47e5b8"),
    "call_flags": (1, "912542340aca09a81a3ec3e5a3cb72a6fbde4a92fb87d2506c0ac400b3fda6e1"),
    "reg_lanes": (2, "e2f0d8889c6122ceb482c361aee84feeb643a470206715fb85d757e1935d9cf8"),
    "seh_unlink": (1, "cea85e0d88b5f0d6859733a9851f9071d75c65c7c3f164712a090580f6edea97"),
    "ite_eq_const": (1, "4e569e8019791bc8b61b92dc8aedf0c4a826ea1b31d45623feca5d1aab9aa802"),
    "shift_mask": (1, "f4acc43709923cd11e479785f04120f931387c622d02cdd2dba14ff4e1f6e80d"),
    "float_widen_back": (1, "007a37e341e8385cc62e19b027cb75bb97707ce3e77246b83111f44dd1388b84"),
    "float_assoc": (1, "a16163d0f1beb0379825e81d493f8c80fcd63572c257d41c2d8a495465159e82"),
    "own_range": (1, "9f57fef81cd6fc17677c625cbae9e6a299c65ffc6f534c5ea8265cde05553906"),
    "push_slot": (1, "69e4c5eaae69a93d7c878f7d2456de68c480e085f1c1cadaead9f437b5c8c02b"),
    "bounded_table": (1, "79cd31e98b1a41e8b5cbbdc04cb26a739b67fc71917c9b5d7c631fb159e2ee73"),
    "merged_objects": (1, "d6c063271a7e5c89874af513c457f90ade5fc95c531b031f9a503f67acae88ea"),
    "indirect_edx": (1, "cd5fbaab2ac1480207fed0b1d36a5f8e087aaf16ba1773a389905627e6362203"),
    "deferred_cleanup": (1, "825fe19faa306091804780f65f33e2281618c55aa0b5f7a738dde5ed8e25d43c"),
    "icall_extents": (2, "a3562399c1ebb8215cac35d03283f3f3488b1030dfec04a5cfcc33eeb0ea429f"),
    "icall_shape": (1, "b0021878e87f4c3133f79d41fcfbe364c359eae660dbe379385a2056437bbf80"),
    "tail_pointer": (1, "883adcaa018e658198f745721130481da38b86b6bbd2ddfb71de07fed3f01d45"),
    "trap_any": (1, "9d15871f65fd958d017ae7d8be6fd5f179307c5a14e6c199870cebaca9c4cd08"),
    "frame_garbage": (1, "9ae42f985a934fb86d22c04c20c647778a5ac5d2d64ce081948c798858c58e02"),
    "congruence": (1, "221a9faba02bd2cb2279df32e7d5c685b5bd076a6832695c52a235945bccf672"),
    "tail_com": (1, "274953bb34ef6ddf5ceafdd13b04b81de9885b3c5441621f991dd697c70a7d44"),
    "contract_field": (2, "f2ed1181cff0f96a916e705d894b8b2aa64626b19ca3daed6b70548eeb162d97"),
    "rsrc_no_address": (1, "efc9c8343cb8b23ac3446911c311a0ad50cdb8b7bcf4a00991898ceb886b5438"),
    "readers_lfp": (1, "0664be27a45ce010138073f7b839eb1f3b71f1b9d5a38f967cc6e70baf2cc06a"),
    "walk_flags": (1, "b1ab8c637bb21f1cbe186fc8b34ca68f5d6b8d058b4739ee4b203ce1c52d61e7"),
    "test_flags": (1, "bd3817e6d2d8c0a2cce0d095a9b9380ab862beed05fb6e2e66d6a49502bed3ac"),
    "push_unread": (1, "6fd3a1f6c43ba49d565107a9f70ad3eba7ea6d823e5bbd26e11e0e57c1086f76"),
    "euf_tier": (1, "891cd5e76ce7c23f7a96e4880eb9939824455c5e01bf2107a4cfa085e98f9d7e"),
    "loop_relation": (1, "853726cc207e69580e24993b735fe452023e79a5329bf7b33004ef098228eacf"),
    "merge_more": (1, "622486ab51b08d753bbff3e13a2a19845088bd2457437ba8309e7c982771083d"),
    "table_word": (1, "f551578fd8b3a0074ab610040675060d9051d4a22c131e2106c132de0feeca34"),
    "wrapper_follow": (2, "87de0abff6e4f4ca6c7614c7a66554bab687e129b10dae9f856c6ab008f88d8c"),
    "align_steps": (1, "75cda4960310351c9742f4c48ec3901699b19c2811dbac2da9f59a9a31f3f531"),
    "align_shift": (1, "7f82208469df318d78cd81d6c6299a6e08419cf4b3e00ff35915665c320d33b8"),
}

# the places of the core a rule's meaning rests on beyond its body (a loosening edit there would change no rule's
# version and fail no test): an edit of one is decided like a rule's - the version of the rules
# named (and UNSOUND, when it tightens) or a new pin here
CORE = {
    "equiv_static.Exec.formats": (("va_format_size",),
                                  "fbb9feb249683788d0e61a72803d28b3b8cee5d94d3211b647feaa0089ebc8ff"),
    "equiv_static.Exec.literal_guard": (("literal_pair",),
                                        "7d429004966d125ff213a43fcaf9a4274fa0e055889d4f93217d360898c62d30"),
    "equiv_static.Exec.escape": (("va_format_size", "import_buffers", "literal_pair", "out_params"),
                                 "506f4105308f6cce168416a1decda52b33cbdb25c21fcb1de1aca6ed26266005"),
    "equiv_static.Exec.object_at": (("out_params",),
                                    "08e9148ad955863e98ad181e26d5ac6bd389cf0942d0447e48cb12b1dec50140"),
    "equiv_static.Exec.call": (("out_params",),
                               "4a75c921afff65befe51bc95a72f8617f83114e2a53ef7f7926407aefb2724d2"),
    "equiv_static.Protos.at_callsite": (("out_params",),
                                        "cb76475c96cf53ad9a98d2348a16f44b8fea36878193d2f9fe85dd1d1b117bae"),
    "equiv_static.Exec.pass_pointer": (("va_area", "import_buffers"),
                                       "32a54d87c02682eace62644ec1eba13b3bb4d4fafaba9a2a469ae48e9e3fbbad"),
    "equiv_static.Side.calls": (("wrapper_follow",),
                                "5854c1868edea722085b29ec26b2a01b3237887c2f169f5f84e913e419501357"),
    "equiv_static.strip_stack_objects": (("stack_stores_merged",),
                                         "5f3ade8ba63f70d45f614ea3d22b421b9d945d9348c58c69357a85b340f8e47f"),
    "equiv_static.strip_seh_unlink": (("seh_unlink",),
                                      "f330f2f4b101a6e506b1d399fdc30fd7a94e216ef85fd60c0f0310bacbd3dd95"),
    "equiv_contract.Contracts.returns": (("noreturn_readers",),
                                         "54af17a3707de9a665b0e6a05db65c01a3c4d442307541dd81f6ef4c02f8f164"),
    "equiv_contract._OwnLog": (("walk_split", "byte_mask"),
                               "3205bf086190d1830f2682176526cf4e35c341a681a3a3ab5585ef0f30f4d63c"),
    "equiv_static.ite": (("ite_eq_const",),
                         "06851ef2b311a5e3bd14bd27297b50de6f39cce7bb677740fabe87696c03da5d"),
    "equiv_static.mklin": (("shift_mask",),
                           "7b915dce49bad535578a52562f5d01d29f0a86c93ee13aad152abb661308b112"),
    "equiv_static.Exec.mem_write": (("seh_unlink",),
                                    "9ac4c9a665dd6bd9afec50a4f4b93e13be9414b8e9ffc5882a94dca919b18fcd"),
    "equiv_static.Exec.seh_try_blocks": (("seh_unlink",),
                                         "2c1ebadb5a9fc4858af152bd8d3b48a8da93e0856d854210f50aa6bf7eda748a"),
    "equiv_static.check_values": (("seh_unlink", "stack_stores_merged"),
                                 "7458bd2db138f64cdb5c6586165c5f03ff16bcfa7e5d35a9e50d7aa188229133"),
    "equiv_static.Exec.op": (("float_widen_back",),
                             "07d2acee71d8979ec341b320b9d453b8b7f66226ff3b39bf06ae5dc9f5c89964"),
    "equiv_static.fop_real": (("float_assoc",),
                              "75001d141e284d1f765068a3d256d32f4cd970343259bd1333d35c3dcfbee4cb"),
    "equiv_static.Image._read_only": (("linked_slot_ro", "own_range"),
                                      "5e0159f1992516c3eae46cf6d836b78a80c481d2301564b3aab639e1faa4f916"),
    "equiv_static.Image.range_read_only": (("own_range",),
                                           "3d63f357aa713cda4effb16c38e8e2bc8328d34b79872bb2b6d536e6999c515b"),
    "equiv_static.one_check": (("float_widen_back", "own_range"),
                               "8c5a66afdacc2e699b6c7109151f2d3e8726ecdce213409013c42b9badb11c63"),
    "equiv_static.import_param_names": (("import_buffers",),
                                        "eb1fe3e17ec2f750d9f5af945539ad935fbdec50c57e533e69dd409ac90eaefb"),
    "equiv_static.Protos.of_import": (("import_buffers",),
                                      "b1a77f848b3c6a84c5029b72e3734e9470b626bc31675323c36b5883e21377fd"),
    "equiv_static.same_objects": (("merged_objects",), "96665df82fd3b5ecae937f2ba9a75b0a75b03871b0c5545d0a54d37a3444c1e7"),
    "equiv_static.target_shapes": (("icall_shape",), "ff53410b36ab45d8a7bc654b5643005d705479795e9bb6dc1cc0c8745110d5e1"),
    "equiv_static.check_traps": (("trap_any",), "b58c2ac6bc5ddafbd69aaaf600e7c3cf8f4a521cfc78cdfb62b901c1fb797e5f"),
    "equiv_static.garbage_free": (("frame_garbage",), "8f25517626a06f31c71a7538de9282da85b8bbe1964cd0212dff2bffbaa1b14a"),
    "equiv_static.garbage_bindings": (("frame_garbage",), "c2db3b284eab46f54841cba47e98f8613acf899d94cfddd390c46e0f32740182"),
    "equiv_static.garbage_steers": (("frame_garbage",), "85e9463e150621dc6c97ede9831ad75763826e3936b4a13be2e11a9f83e1804e"),
    "equiv_static.direct_undef": (("frame_garbage",), "849c68b807a7b933fbedce23a541b922dfd5cfa0989bb04bd631e6d9054619f6"),
    "equiv_static.rewrite_syms": (("frame_garbage",), "e072169a1cc7e3cd4e52e4c4407741f945e4f948ed71965256c177f899c19748"),
    "equiv_static.Product.merge_by_value": (("frame_garbage",), "385a843756f1d0ecb5f58c9eb7d4d814887b35308d885ea5ee6acf34b6cde8eb"),
    "equiv_static.Solver.equal": (("congruence",), "46fda56727e13e975bc8bfe2878406f16075f6eff927e95aa6a39fe3aa2e7cf5"),
    "equiv_static.Solver.congruent": (("congruence",), "e4f6c491a927178fc4cef1eac1c4dfddb8db92765d69d913abb3a49c81344cf4"),
    "equiv_static.Euf": (("euf_tier",), "e017343e8efa06de336894d2b6d2ea9aa78d3d46bd164abdd74b5b093c5df374"),
    "equiv_static.part_value": (("table_word",), "3e548afe3a20be605b27100083d94920065a723060e751465e9bd8b24e41b60e"),
    "equiv_static.Exec.table": (("bounded_table",), "c46467590a64f4575fa35733dcb04e2c84edcceb21a2e35ba260d48ff9686e00"),
    "equiv_static.Exec.bounds": (("bounded_table",), "4e52cc33d08ddfcb13517127ff9f0533b1c0a176f6340bd1dcf9ea1557e67cf6"),
    "equiv_contract.Contracts._after": (("flags_named", "call_flags", "push_slot"),
                                        "d9efd750ed1296b6c7b711ff706d54e5942eb3f424b67f0ce3e72b0d49799185"),
    "symex_world.World.literal_arg": (("literal_pair",),
                                      "9440f9e3e95c8d3f52c3a04ad9a343cb01fa56f9bd42279e7dea72e6ee771818"),
    "equiv_static.Product.split_lanes": (("reg_lanes",),
                                         "664fa731df6dec09082d80b51d2b2d0ebaa3201a7b6b942fff5cdc36a3cea096"),
    "equiv_static.Product.template": (("reg_lanes",),
                                      "0bcb21c98ad45b6b6156fe940c78ba44b7b1039f796e11aaf3ae50db68d251fe"),
    "equiv_static.Product.materialize": (("reg_lanes",),
                                         "fc855df12c2da38562ace45a095e96c566b29e3a19477863f4f832b16c9a3a77"),
    "equiv_static.one_check_finer": (("reg_lanes",),
                                     "650e33c757eeb9e2d60f30007a6dc243177ce129655e763053d0d9a5096d9058"),
    "equiv_contract.Contracts._readers": (("contract_field", "rsrc_no_address"),
        "17c95660ea759dd0dfd773400b3e3702df7e89b2aeac12abc1227b2823d4926c"),
    "equiv_contract.Contracts._slot_sites": (("contract_field",),
        "aa0e39eaf18310f301064b64f6dd65100a53133bcdfd7bf355ddcbd2db89384a"),
    "equiv_contract.Contracts._holder_sites": (("contract_field",),
        "b899bd72dc9f62be25c4c40ffa3f954d0b9bcabf75e5b2653e183c6183c7ec67"),
    "equiv_contract.Contracts._memory_slot": (("contract_field",),
        "b7cb442891cd2106dde48cc150ff8ac8db7cb6f78f783e18846470f73a26ddb4"),
    "equiv_contract.Contracts._pushed_sites": (("contract_field",),
        "3bf7896ac8791120f45cece1997daeb4c53056f0534fe6f9e0859a803c8e17a6"),
    "equiv_contract.Contracts._param_slot": (("contract_field",),
        "3e44da7652f5c4b5db73a908d650a697b5b5b1a471d453affed1aa94e29ef03d"),
    "equiv_contract.Contracts._slot_operand": (("contract_field",),
        "48a1aeda355fd6026b7c4e848acdf2ce3929cd2968f9c30b7799a5cc87fd434b"),
    "equiv_contract.Contracts._global_uses": (("contract_field",),
        "ebbff68bf828a0d925a783613dad2eab57b5cc5833eef8ed05a286f8a11a759a"),
    "equiv_contract.Contracts.table_slot": (("contract_field",),
        "a1eff862fe23efcbe929c0e83104f8f4d1031a521ecc30eca029395277c69bd7"),
    "equiv_contract.Contracts.object_slot": (("contract_field",),
        "8900dccbdfb42d119942e50c5f2bd8fde5883ba6c99236829f8793d7d9365c9f"),
    "equiv_contract.Contracts._walk_value": (("contract_field",),
        "16e338609eedfac3ad710c5b27a1d1a9590f995a34d12d0d24410f1230f5e642"),
    "equiv_contract.Contracts._past_call": (("contract_field",),
        "8c6b4376fa44f0669bda63cf820315801ef746c56a3ddb7034f975c34a5cfa46"),
    "equiv_contract.Contracts._com_call": (("contract_field",),
        "d537153ec25befc156ddadc9971fbd3ec9e74b09db8357e32777ac010b048157"),
    "equiv_contract.Contracts.slot_load": (("contract_field",),
        "da966d3c40ae461ffe106d774d14991f173e90f13132664e2d6dfdcc67b28519"),
    "equiv_contract.Contracts._object_load": (("contract_field",),
        "2c912c2042aea1d37aa7f086fc621ca284efc271321560ae18a60f5d1d0d2940"),
    "equiv_contract.Contracts.readers": (("readers_lfp",),
        "20d2d0e28925c004da81010f77a963bd4ceaf3d13afd3a09e6245ab92bf3e81e"),
    "equiv_contract.Contracts._lfp": (("readers_lfp",),
        "bc7f10e1ca45793503aca39dfc60ca1f4aed63bca0220c9d242f2a18f16ed301"),
    "equiv_contract.Contracts._plain_use": (("contract_field",),
        "9a4fb605d21a05ab891987017b41da73e84f6c6cda09a3ee2939f12eddecdcc1"),
    "equiv_contract.Contracts._table_over": (("contract_field",),
        "50c11d91c62e3e40307acafac211b5f6b5b845959de1b9379f4906335cc9edea"),
    "equiv_contract.Contracts._scaled": (("contract_field",),
        "2a1d68ea26b83351521acf40807198b6def622950b08f699119823f3a20f7f7c"),
    "equiv_contract.Contracts._same_field": (("contract_field",),
        "9db33f4b3e750333c77316112f3ab00e0f90c7e4f928a55851b9224afca5e684"),
    "equiv_contract.Contracts._index_form": (("contract_field",),
        "98e3162f74ac565543843c06d9a6baa950a41af4f609cc4ebfb9e60ab3e75ee8"),
    "equiv_contract.Contracts.index_flow": (("contract_field",),
        "f95bcf41f9b863d52600038c27fafccf7bbb7020a47b811860c9085084f3b21a"),
    "equiv_contract.Contracts._index_step": (("contract_field",),
        "1eae1b01488637d66c49b318760761b102020b5e7d4cf67529f676606a6ff1a6"),
    "equiv_contract.Contracts._is_zero": (("contract_field",),
        "b34d9a8db5b74b203a3847c07610685045cf4269d5aa889919ba3fdc2a0cda43"),
    "equiv_contract.Contracts.zero_flow": (("contract_field",),
        "1647408fabff2cee1499b4f3e2210a6249bd64a34cfe026bbed420493e75b08d"),
    "equiv_static.check": (("reg_lanes",),
                           "f83acb5c529dba27dbd607cd7722562a511353e999bdf3fa8e170f2381f191ac"),
    "equiv_static.Product.align": (("align_steps",),
                                   "d9577c547f3c4bb106a7c922a50501bfae0af1bafc319ce90b00050a0e1af4fd"),
    "equiv_static.Product.walk": (("align_shift",),
                                  "dc19efe035eadd9736f3a31724540e04970102663c9214add40b0ee91cdf9def"),
    "equiv_static.attempts": (("align_steps", "align_shift"),
                              "ec1f9644b762d87cc96d9757ece3ea586e067b8c452b0f723c71c3e53cfb60ec"),
}


def pin(r):
    return r.version, hashlib.sha256(equiv_rules.pinned(r).encode()).hexdigest()


def dummy(name="x", version=1, selects=lambda r: False):
    return {name: equiv_rules.Rule(name, version, "a test's", selects, lambda: None)}


class Pins(unittest.TestCase):
    def test_every_rule_is_pinned_to_its_source(self):
        self.assertEqual({n: pin(r) for n, r in equiv_rules.RULESET.items()}, PINS,
                         "a rule's body changed: raise its version (its meaning) or its pin (not) - tests/rules_test.py")

    def test_the_core_places_of_rules_are_pinned(self):
        import inspect
        import equiv_contract  # noqa: F401
        import symex_world  # noqa: F401
        got = {}
        for place in CORE:
            mod, *path = place.split(".")
            o = sys.modules[mod]
            for x in path:
                o = getattr(o, x)
            got[place] = hashlib.sha256(inspect.getsource(o).encode()).hexdigest()
        self.assertEqual(got, {k: v[1] for k, v in CORE.items()},
                         "a place of the core rules rest on changed: raise their versions or its pin here")
        for names, _ in CORE.values():
            self.assertTrue(set(names) <= set(equiv_rules.RULESET), names)

    def test_every_rule_says_what_it_adds_and_selects(self):
        for r in equiv_rules.RULESET.values():
            self.assertTrue(r.doc.strip(), r.name)
            self.assertTrue(callable(r.selects), r.name)
            self.assertIsInstance(r.selects({"verdict": "not proven", "why": ""}), bool, r.name)


class Accounting(unittest.TestCase):
    def test_a_rule_used_is_a_fact_of_its_version(self):
        with mock.patch.dict(equiv_rules.RULESET, dummy(version=3)):
            log = equiv_static.FactLog()
            equiv_rules.used(log, "x")
            self.assertEqual(log.keys(), [("rule", "x", 3)])
            equiv_rules.used(None, "x")  # no check's facts kept: nothing
            self.assertEqual(equiv_static.fact_value(None, None, ("rule", "x", 3)), 3)
            self.assertEqual(equiv_rules.enabled()["x"], 3)
            with equiv_rules.disabled("x"):
                self.assertFalse(equiv_rules.on("x"))
                self.assertNotIn("x", equiv_rules.enabled())
            self.assertTrue(equiv_rules.on("x"))

    def test_a_removed_rule_is_revoked(self):
        """a rule taken out of RULESET (icall_no_edx) - what its proofs decided by it stands on
        nothing: revoked, its fact's value too"""
        used = {"rule_version": equiv_static.RULES, "facts": [["rule", "gone", 1]]}
        self.assertIn("gone@1 removed", equiv_static.unsound(used))
        self.assertEqual(equiv_static.fact_value(None, None, ("rule", "gone", 1)), "revoked")

    @mock.patch.dict(equiv_rules.RULESET, dummy("x", 2))
    def test_a_version_the_checker_does_not_know_is_revoked(self):
        """a development branch may number a rule past main's (literal_pair @1..@4 squashed to main's @1) - a record
        of the branch's @3 (or of a future checker's @3) is none of this checker's rules"""
        rec = {"rule_version": equiv_static.RULES, "facts": [["rule", "x", 3]]}
        self.assertIn("x@3 is not this checker's (it knows @2)", equiv_static.unsound(rec))
        self.assertIsNone(equiv_static.unsound(dict(rec, facts=[["rule", "x", 2]])))

    def test_the_development_checkers_of_literal_pair_1_are_unsound(self):
        """a development branch's literal_pair@1 has main's id; its checkers are unsound by tool_sha256 (TOOL_FILES as
        checked out with LF and with CRLF)"""
        rec = {"rule_version": 3, "facts": [["proto", 1], ["rule", "literal_pair", 1]],
               "tool_sha256": "bee161dfb112f5ed319a4094128a94931735569351eb7709cd9e910489aa407a"}
        with mock.patch.object(equiv_static, "UNSOUND_RULES", frozenset({1})):  # (rule 3 itself is revoked since 4)
            self.assertIn("a checker found unsound", equiv_static.unsound(rec))
            self.assertIsNone(equiv_static.unsound(dict(rec, tool_sha256="0" * 64)))

    @mock.patch.dict(equiv_rules.RULESET, dummy("x") | dummy("y"))
    def test_revoked_only_where_used(self):
        used = {"rule_version": equiv_static.RULES, "facts": [["proto", 1], ["rule", "x", 1]]}
        other = {"rule_version": equiv_static.RULES, "facts": [["proto", 1], ["rule", "y", 1]]}
        before = equiv_static.facts_sha256(None, None, used["facts"])
        self.assertIsNone(equiv_static.unsound(used))
        with mock.patch.object(equiv_rules, "UNSOUND", frozenset({("x", 1)})):
            self.assertIn("x@1 found unsound", equiv_static.unsound(used))
            self.assertIsNone(equiv_static.unsound(other))
            with mock.patch.dict(equiv_rules.RULESET, dummy("x", 2)):  # another version of it
                self.assertIsNone(equiv_static.unsound(dict(used, facts=[["rule", "x", 2]])))
            # the value moves too: a reader of facts that knows nothing of rules refuses it (facts-changed)
            self.assertNotEqual(equiv_static.facts_sha256(None, None, used["facts"]), before)
            self.assertEqual(equiv_static.fact_value(None, None, ("rule", "x", 1)), "revoked")

    def test_a_scan_keeps_the_rules_it_used_with_its_answer(self):
        """pointer_reads and reads_at_entry work out with a log of their own: a rule used there is noted wherever
        their answer is taken, the first time and from the memo (C1: the _ptr memo)"""
        import equiv_contract
        with mock.patch.dict(equiv_rules.RULESET, dummy()):
            c = equiv_contract.Contracts(None, None, set())

            def scan(reg):
                equiv_rules.used(c.log, "x")
                return []
            c.pointer_scan = scan
            for _ in range(2):
                c.log = equiv_static.FactLog()
                c.pointer_reads("EDX")
                self.assertIn(("rule", "x", 1), c.log.keys())
                self.assertIn(("closed_world", "EDX"), c.log.keys())

            c._after = lambda *a, **kw: (equiv_rules.used(c.log, "x") or {"EAX": {0}}, None, None)
            for _ in range(2):
                c.log = equiv_static.FactLog()
                self.assertTrue(c.reads_at_entry(0x1000, "EAX"))
                self.assertIn(("rule", "x", 1), c.log.keys())

    def test_a_contract_worked_out_in_a_scan_keeps_the_prototypes_it_read(self):
        """H's readers first worked out inside reads_at_entry (a log of its own) - the
        prototypes Protos noted there go with H's memo (Protos notes into the scan's log too), so a later check that
        takes H's readers from the memo notes ("proto", H) as well"""
        import equiv_contract
        main = equiv_static.FactLog()

        class Protos:
            log = main

            def get(self, a):
                equiv_static._noted(self, "proto", a)
                return types.SimpleNamespace(noreturn=False)

        class Img:
            def occurrences(self, pat):
                return iter(())
        c = equiv_contract.Contracts(Img(), Protos(), {0x1000, 0x2000})
        c.refs = lambda: {}
        c.log = main

        def after(start, depth, cur, only=None, entry=False):  # G's walk calls H: H's readers worked out there
            c.readers(0x2000)
            c.protos.get(0x2000)
            return {r: frozenset() for r in equiv_contract.REGS}, frozenset(), False
        c._after = after
        c.reads_at_entry(0x1000, "EDX")
        self.assertIs(c.protos.log, main)  # given back
        main.reset()
        c.readers(0x2000)
        self.assertIn(("proto", 0x2000), main.keys())


class LinkedSlotRo(unittest.TestCase):
    """linked_slot_ro: an occurrence in the original's bytes the link did not write, of an address of the linked
    code's own range - and nothing else"""

    class Img:
        placed, patched = (0xEE000000, 0xEE001000), [(0x00401000, 0x00401006)]

    def test_where_it_holds(self):
        ok = equiv_rules.linked_slot_ro
        img = self.Img()
        self.assertTrue(ok(img, 0xEE000000, 0x004C8A71))  # 00 00 00 ee in the original's code: nothing of the link's
        self.assertFalse(ok(img, 0xEE000000, 0xEE000040))  # in the linked code: scanned as ever
        self.assertFalse(ok(img, 0xEE000000, 0x00401002))  # the entry's jump the link wrote
        self.assertFalse(ok(img, 0xEE000000, 0x00400FFE))  # a word overlapping it
        self.assertFalse(ok(img, 0x00560000, 0x004C8A71))  # an address of the original's own
        self.assertFalse(ok(img, 0xEE001000, 0x004C8A71))  # past the linked range
        img.placed = None
        self.assertFalse(ok(img, 0xEE000000, 0x004C8A71))  # no linked code (rt equiv static --exe)

    def test_its_selector(self):
        s = equiv_rules.RULESET["linked_slot_ro"].selects
        self.assertTrue(s({"verdict": "out of scope", "why": "an indirect jump at 0x00d0eb86 (JMP dword ptr [0xee000000])"}))
        self.assertFalse(s({"verdict": "out of scope", "why": "an indirect jump at 0x00401000 (JMP EAX)"}))


class LiteralPair(unittest.TestCase):
    """literal_pair: which copy of the original pairs with B's literal, the address mapped, and the guard on a
    term that holds it"""

    class Orig:
        base = 0x400000
        iat = (0x500000, 0x500100)

        def __init__(self, code, rdata):
            self.img = bytearray(0x200000)
            self.img[0x1000:0x1000 + len(code)] = code
            self.img[0x100000:0x100000 + len(rdata)] = rdata
            self.sections = [(".text", 0x401000, 0x500000, 0x60000020), (".rdata", 0x500000, 0x5FFFFF, 0x40000040)]

    def pairs(self, code, rdata, lit=b"tga\0"):
        return equiv_rules.literal_pairs(self.Orig(code, rdata), {0xEE000050: lit}, (0x401000, 0x100))

    def test_the_copy(self):
        one = b"\0" * 0x200 + b"tga\0"
        self.assertEqual(self.pairs(b"", one), [(0xEE000050, 0xEE000054, 0x500200)])  # the only one
        two = one + b"\0" * 12 + b"tga\0"  # two copies: the one A's function names
        self.assertEqual(self.pairs(b"\x68\x10\x02\x50\x00", two), [(0xEE000050, 0xEE000054, 0x500210)])
        self.assertEqual(self.pairs(b"", two), [])  # neither named: none
        self.assertEqual(self.pairs(b"", one, b"tgb\0"), [])  # other bytes: none
        self.assertEqual(self.pairs(b"\0" * 0x10 + b"tga\0", b""), [])  # in code: no read-only data

    def base(self, lo, off=0):
        es = equiv_static
        return es.add(es.sym(32, equiv_rules.literal_sym(lo)), es.const(32, off))

    def test_the_base_and_the_guard(self):
        """@4: B's literal is a base symbol of its own, kept through any sum - an offset folded in
        past the literal is still its, found by the guard"""
        es = equiv_static
        pairs = [(0xEE000050, 0xEE000054, 0x500200)]
        self.assertEqual(equiv_rules.literal_pair(pairs, 0xEE000052), (0xEE000050, 2))
        self.assertIsNone(equiv_rules.literal_pair(pairs, 0xEE000054))
        lit = self.base(0xEE000050)
        self.assertEqual(equiv_rules.literal_base(lit, pairs), (0xEE000050, 0xEE000054, 0x500200, 0))
        self.assertEqual(equiv_rules.literal_base(es.add(lit, es.const(32, 7)), pairs)[3], 7)  # past it: its still
        self.assertIsNone(equiv_rules.literal_base(es.add(lit, es.sym(32, "i")), pairs))
        self.assertIsNone(equiv_rules.literal_base(es.const(32, 0x500200), pairs))  # the original's own: no base
        memo = {}
        for held in (lit, es.add(lit, es.const(32, 0x100)), es.add(lit, es.sym(32, "i")), es.zext(lit, 64)):
            self.assertTrue(equiv_rules.holds_literal(held, pairs, memo), held)
        self.assertFalse(equiv_rules.holds_literal(es.const(32, 0x500200), pairs, memo))
        self.assertFalse(equiv_rules.holds_literal(es.add(es.sym(32, "p"), es.const(32, 4)), pairs, memo))
        self.assertIn("INT_EQUAL", equiv_rules.LITERAL_GUARDED)
        self.assertIn("INT_SUB", equiv_rules.LITERAL_GUARDED)
        self.assertNotIn("INT_ADD", equiv_rules.LITERAL_GUARDED)

    def test_where_the_address_may_go(self):
        """read within the literal at a constant offset (the original's copy there), handed at an offset inside it
        to a C-string reader of the CRT or a parameter equiv_cstr.csv names - nothing else"""
        es = equiv_static
        pairs = [(0xEE000050, 0xEE000053, 0x500200)]  # "AB" and its NUL
        lit = self.base(0xEE000050)
        self.assertEqual(equiv_rules.literal_read(self.base(0xEE000050, 1), 2, pairs), (None, 0x500201))
        self.assertIn("past its end", equiv_rules.literal_read(self.base(0xEE000050, 2), 2, pairs)[0])
        self.assertIn("past its end", equiv_rules.literal_read(self.base(0xEE000050, 3), 1, pairs)[0])
        self.assertIn("offset not known", equiv_rules.literal_read(es.add(lit, es.sym(32, "i")), 1, pairs)[0])
        reader = "unsigned int __cdecl _strlen(char * _Str)"
        call = lambda callee, index, held=lit, **kw: equiv_rules.literal_escape(
            "call", held, callee=callee, index=index, pairs=pairs, **kw)
        self.assertIsNone(call(reader, 0))
        self.assertIsNone(call("char * __cdecl strcpy(char *d, char *s)", 1))
        self.assertIn("one past it", call(reader, 0, self.base(0xEE000050, 3)))  # past the literal: not it
        for callee, index in ((reader, 1), ("char * __cdecl strcpy(char *d, char *s)", 0),
                              ("char * __cdecl _strstr(char *s, char *t)", 0), ("int __cdecl G(char *p)", 0),
                              ("int __cdecl sprintf(char *b, char *f)", 1), (None, 0)):
            self.assertIn("passed to", call(callee, index), callee)
        # the project's equiv_cstr.csv: the parameter it names (by its name in the prototype), no other
        own = "int __cdecl CallByName(int module, int a, int b, char *name)"
        self.assertIsNone(call(own, 3, name="name", reads={"name": None}))
        self.assertIn("passed to", call(own, 2, name="b", reads={"name": None}))
        self.assertIn("passed to", call(None, 0, name="name", reads={"name": None}))  # a call through a pointer
        # a parameter read for a count of bytes another gives: a constant within the literal from where it points
        assign = "void * __thiscall StrAssignN(void * this, char * s, uint count)"
        for n, ok in ((2, True), (1, True), (3, False)):
            got = call(assign, 1, self.base(0xEE000050, 1), name="s", reads={"s": "count"},
                       named={"count": es.const(32, n)})
            self.assertEqual(got is None, ok, (n, got))
        self.assertIn("not a constant within", call(assign, 1, name="s", reads={"s": "count"},
                                                    named={"count": es.sym(32, "n")}))
        self.assertIn("stored", equiv_rules.literal_escape("store", None))
        self.assertIn("returned", equiv_rules.literal_escape("return", None))

    def test_content_is_no_address(self):
        """a load's value or a call's result holds no address of a literal for the guard (what went into the call
        was judged there)"""
        es = equiv_static
        pairs = [(0xEE000050, 0xEE000053, 0x500200)]
        lit = self.base(0xEE000050)
        loaded = es.mk("load", 8, (es.sym(-1, "M0"), lit))
        self.assertFalse(equiv_rules.holds_literal(loaded, pairs, {}))
        self.assertTrue(equiv_rules.holds_literal(es.add(lit, es.const(32, 1)), pairs, {}))

    def test_its_selector(self):
        s = equiv_rules.RULESET["literal_pair"].selects
        self.assertTrue(s({"verdict": "not proven", "why": "x", "diff": ["call 0x49f570(0xee000050)", "y"]}))
        # B's own code addresses (a cut pair, a node) are no literal: not this rule's
        self.assertFalse(s({"verdict": "not proven", "why": "from (A 0x004881c0, B 0xee000070) the two sides part",
                            "diff": ["A to cut 0x004881c0, B 0xee000070"]}))
        self.assertFalse(s({"verdict": "not proven", "why": "EDX, which a caller may read"}))


class WalkSplit(unittest.TestCase):
    """walk_split's selector: a record not proven by a reader of EAX or EDX"""

    def test_the_selectors(self):
        eax = {"verdict": "not proven", "why": "EAX, which a caller may read (...): EAX differs"}
        edx = {"verdict": "not proven", "why": "EDX, which a caller may read (the prototype says void ...): EDX differs"}
        self.assertTrue(equiv_rules.RULESET["walk_split"].selects(eax) and equiv_rules.RULESET["walk_split"].selects(edx))


class VaList(unittest.TestCase):
    """va_list_size and va_area (their use: tests/proven_test.py VaListMadeUp): va_list's size only, a pointer's;
    the argument end only, to a va_list parameter of a CRT reader only"""

    def test_the_size(self):
        self.assertEqual(equiv_rules.va_list_size("va_list", lambda n: 4), 4)
        self.assertIsNone(equiv_rules.va_list_size("va_list", lambda n: 8))
        self.assertIsNone(equiv_rules.va_list_size("HKEY", lambda n: 4))  # no other type

    def test_the_area(self):
        reader = "int __cdecl _vsprintf_s(char * b, size_t n, char * f, va_list a)"
        self.assertTrue(equiv_rules.va_area(0xc, 0xc, "va_list", reader))
        self.assertFalse(equiv_rules.va_area(0x8, 0xc, "va_list", reader))  # not the argument end
        self.assertFalse(equiv_rules.va_area(0xc, 0xc, "char *", reader))  # not a va_list parameter
        self.assertFalse(equiv_rules.va_area(0xc, 0xc, "va_list", "int __cdecl G(va_list a)"))  # not a CRT reader
        self.assertFalse(equiv_rules.va_area(None, 0xc, "va_list", reader))

    def test_the_selectors(self):
        self.assertTrue(equiv_rules.RULESET["va_list_size"].selects(
            {"verdict": "out of scope", "why": "callee 0x0050f76b: argument: a type of unknown size (va_list)"}))
        self.assertTrue(equiv_rules.RULESET["va_area"].selects(
            {"verdict": "not proven", "why": "no difference, extents assumed: stk.00cee3a0.2.0 0 bytes"}))
        s = equiv_rules.RULESET["va_format_size"].selects  # @2: the records compared with extents assumed alone
        self.assertTrue(s({"verdict": "not proven", "why": "no difference, with the extents of stack objects assumed "
                                                           "from the frames' use (no proof): stk.00cb8900.3.0 8 bytes"}))
        self.assertFalse(s({"verdict": "not proven", "why": "memory at the return differs: stk.00cb8900.3.0"}))


class ByteMask(unittest.TestCase):
    """byte_mask (its use: tests/static_test.py Contract): the bytes an immediate makes 0 (AND) or 0xFF (OR)"""

    def test_the_bytes(self):
        self.assertEqual(equiv_rules.byte_mask("and", 0x3f, 4, [0, 1, 2, 3]), {1, 2, 3})
        self.assertEqual(equiv_rules.byte_mask("and", -16, 4, [0, 1, 2, 3]), None)  # 0xFFFFFFF0: nothing 0
        self.assertEqual(equiv_rules.byte_mask("or", 0xFFFF, 2, [0, 1]), {0, 1})
        self.assertEqual(equiv_rules.byte_mask("or", 0xFF, 1, [1]), {1})  # OR AH,0xff
        self.assertIsNone(equiv_rules.byte_mask("or", 0x0F, 1, [0]))
        self.assertIsNone(equiv_rules.byte_mask("xor", 0, 4, [0, 1, 2, 3]))

    def test_noreturn(self):
        self.assertTrue(equiv_rules.noreturn_readers(lambda a: a == 1, lambda a: False, 1))
        self.assertFalse(equiv_rules.noreturn_readers(lambda a: a == 1, lambda a: False, 2))
        self.assertFalse(equiv_rules.noreturn_readers(lambda a: a == 1, lambda a: True, 1))  # its code returns


class PrintfBytes(unittest.TestCase):
    """va_format_size's printf_arg_bytes (its use: tests/proven_test.py VaFormatMadeUp)"""

    def test_the_conversions(self):
        f = equiv_rules.printf_arg_bytes
        self.assertEqual(f(b"%d"), 4)
        self.assertEqual(f(b"cut\\%05d"), 4)
        self.assertEqual(f(b"%s=%-8.3f %%"), 12)
        self.assertEqual(f(b"%*d %I64x %lld %p"), 4 + 4 + 8 + 8 + 4)
        self.assertEqual(f(b"no conversion"), 0)
        self.assertIsNone(f(b"%n"))
        self.assertIsNone(f(b"%zd"))
        self.assertIsNone(f(b"%"))
        # a size on %p takes the CRT's 64-bit integer path (8 bytes) - not known here
        for x in (b"%I64p", b"%llp", b"%lp", b"%llc", b"%I64s", b"%hhd", b"%wd", b"%I32f", b"%hZ"):
            self.assertIsNone(f(x), x)
        self.assertEqual(f(b"%hd %ls %lf %Lf %I32x %wc"), 4 + 4 + 8 + 8 + 4 + 4)

    def test_a_reader_with_a_locale(self):
        """_vscprintf_l(format, locale, va_list) - the argument before the va_list is the locale"""
        r = "int __cdecl _vscprintf_l(char * f, _locale_t l, va_list a)"
        self.assertIsNone(equiv_rules.va_format_size("va_list", r, [b"%d"]))

    def test_a_choice_of_formats(self):
        r = "int __cdecl _vsprintf_s(char * b, int n, char * f, va_list a)"
        self.assertEqual(equiv_rules.va_format_size("va_list", r, [b"%d", b"cut\\%05d"]), 4)
        self.assertIsNone(equiv_rules.va_format_size("va_list", r, [b"%d", b"%d %d"]))
        self.assertIsNone(equiv_rules.va_format_size("va_list", r, [b"%d", None]))
        self.assertIsNone(equiv_rules.va_format_size("va_list", r.replace("_vsprintf_s", "Mine"), [b"%d"]))
        self.assertIsNone(equiv_rules.va_format_size("char *", r, [b"%d"]))
        # vswprintf's format is wide - L"h%d" read as a narrow string is "h": no size
        w = "int __cdecl vswprintf(wchar_t * b, unsigned int n, const wchar_t * fmt, va_list a)"
        self.assertIsNone(equiv_rules.va_format_size("va_list", w, [b"h"]))
        self.assertIsNone(equiv_rules.va_format_size("va_list", w, [b"%d"]))
        self.assertEqual(equiv_rules.va_format_size("va_list", r, [b"h%d"]), 4)


class StackStoresMerged(unittest.TestCase):
    """stack_stores_merged: the stores to escaped stack objects after the last call, on each path of joined memory"""

    def test_each_path(self):
        import equiv_static as E
        m0, stk = E.msym("M0"), E.sym(32, "stk.00401040.3.0")
        kept = E.mstore(m0, E.const(32, 0x403000), E.const(32, 1))
        m = E.ite(E.sym(1, "c"), E.mstore(m0, stk, E.sym(32, "in.EDX")), kept)
        self.assertIs(E.strip_stack_objects(m), m)
        self.assertIs(E.strip_stack_objects(m, True), E.ite(E.sym(1, "c"), m0, kept))  # the other store stays


class WrapperSelector(unittest.TestCase):
    """wrapper_follow's selector (its use: tests/proven_test.py WrapperMadeUp): the differences name calls of
    different functions"""

    def test_calls_of_different_functions(self):
        d = ["call 00c96c60(0x7a1140, 0x7a2088) @(M0)", "call 0050f76b(0x7a1140, 0x14) @(M0)"]
        self.assertTrue(equiv_rules.calls_differ({"verdict": "not proven", "diff": d}))
        self.assertFalse(equiv_rules.calls_differ({"verdict": "not proven", "diff": [d[0], d[0]]}))
        self.assertFalse(equiv_rules.calls_differ({"verdict": "out of scope", "diff": d}))
        self.assertFalse(equiv_rules.calls_differ({"verdict": "not proven", "diff": ["M0", "M1"]}))


class OwnRange(unittest.TestCase):
    """own_range: an occurrence of an address of the solution's section in the original's own bytes (the same in
    the original's image) is no reference; one in that section, one where the build wrote, one with no original known
    is"""

    class Img:
        def __init__(self, data, orig=None):
            self.data, self.orig = data, orig

        def solution(self):
            return (".rt", 0x00791000, 0x0081ed24, 0xE0000060)

        def read(self, va, n):
            return self.data.get(va, b"\0" * n)

    def test_where_it_holds(self):
        ok = equiv_rules.own_range
        orig = self.Img({0x0046C432: b"\xe9\x67\x79\x00"})
        img = self.Img({0x0046C432: b"\xe9\x67\x79\x00", 0x00401000: b"\xe9\xe9\x67\x79"}, orig)
        self.assertTrue(ok(img, 0x007967E9, 0x0046C432))   # the original's JMP: no reference
        self.assertFalse(ok(img, 0x007967E9, 0x00401000))  # bytes the build wrote (an entry's jump): checked
        self.assertFalse(ok(img, 0x007967E9, 0x00795000))  # inside the solution's section: its own reference
        self.assertFalse(ok(img, 0x00561000, 0x0046C432))  # an address of the original's: not this rule's
        self.assertFalse(ok(self.Img(img.data), 0x007967E9, 0x0046C432))  # no original known (with_code)

    def test_its_selector(self):
        s = equiv_rules.RULESET["own_range"].selects
        self.assertTrue(s({"verdict": "out of scope", "why": "a jump table not read at 0x007959b2 (JMP ...)"}))
        self.assertFalse(s({"verdict": "not proven", "why": "EDX, which a caller may read"}))


class FloatAssoc(unittest.TestCase):
    """float_assoc: FLOAT_MODE's sums and products of the same terms in any grouping are one term; a difference of
    the terms or of the operation stays one"""

    def test_grouping_and_order(self):
        E = equiv_static
        a, b, c = (E.ffloat(E.freal(E.sym(32, n)), 32) for n in "abc")
        add = lambda x, y: E.fop_real("add", 32, (x, y), commutative=True)
        mul = lambda x, y: E.fop_real("mult", 32, (x, y), commutative=True)
        self.assertIs(add(add(a, b), c), add(a, add(c, b)))
        self.assertIs(mul(mul(a, b), c), mul(c, mul(b, a)))
        self.assertIsNot(add(add(a, b), c), add(add(a, b), b))  # other terms
        self.assertIsNot(add(mul(a, b), c), mul(add(a, b), c))  # other operations
        self.assertIsNot(add(add(a, b), c), add(a, add(b, b)))
        with equiv_rules.disabled("float_assoc"):
            self.assertIsNot(add(add(a, b), c), add(a, add(b, c)))


class Monotone(unittest.TestCase):
    """C2: a closed_world fact is an obligation - a proof made with more readers holds with fewer - so a rule that
    takes readers away leaves the proofs that read it as they were"""

    def sha(self, now, made):
        with mock.patch.object(equiv_static, "fact_value", lambda p, b, k: now[k[1]]):
            return equiv_static.facts_sha256(None, None, [["closed_world", "EDX"], ["proto", 1]], made)

    def test_a_smaller_value_counts_as_the_one_made_with(self):
        made_with = {"EDX": [[0, 1, 2, 3]], 1: ["int f()"]}
        values = {'["closed_world", "EDX"]': [[0, 1, 2, 3]]}
        recorded = self.sha(made_with, None)
        self.assertEqual(self.sha(made_with, values), recorded)
        self.assertEqual(self.sha(dict(made_with, EDX=[[]]), values), recorded)  # fewer readers: held
        self.assertEqual(self.sha(dict(made_with, EDX=[[0]]), values), recorded)
        self.assertNotEqual(self.sha(dict(made_with, EDX=[[]]), None), recorded)  # no values recorded: as it is
        self.assertNotEqual(self.sha({**made_with, 1: ["void f()"]}, values), recorded)  # others: as ever
        small = {'["closed_world", "EDX"]': [[]]}
        self.assertNotEqual(self.sha(made_with, small), self.sha(dict(made_with, EDX=[[]]), small))  # more: changed
        self.assertNotEqual(self.sha(dict(made_with, EDX=None), values), recorded)  # not readable now: changed

    def test_closed_world_is_no_premise(self):
        """pointer_reads - the value of closed_world - is asked only by _readers (what a contract compares), and read
        by fact_value: a use of it as an assumption would make MONOTONE wrong"""
        import ast
        root = Path(__file__).resolve().parent.parent
        uses = {}
        for f in ("equiv_contract.py", "equiv_static.py", "equiv_model.py", "equiv_rules.py"):
            tree = ast.parse((root / f).read_text(encoding="utf-8"))
            for fn in ast.walk(tree):
                if isinstance(fn, ast.FunctionDef):
                    for n in ast.walk(fn):
                        if isinstance(n, ast.Call) and getattr(n.func, "attr", None) == "pointer_reads":
                            uses.setdefault(f, set()).add(fn.name)
        # (warm: the scan worked out for the processes after it, its answer not looked at)
        self.assertEqual(uses, {"equiv_contract.py": {"_readers", "warm"}, "equiv_static.py": {"fact_value"}})
        self.assertEqual(equiv_static.MONOTONE, {"closed_world": "subset"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
