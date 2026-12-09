"""Tests of decomp_diff's normaliser and comparison on hand-built decompiler output (no Ghidra needed)."""
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import decomp_diff as D


class Fn:
    """a function as RtDecompare.java exports it: high pcode ops, high variables, C lines of tokens"""
    def __init__(self, params=2):
        self.ops, self.highs, self.lines = [], [], [{"i": 0, "t": [["{", "ClangSyntaxToken", -1, -1, ""]]}]
        self.args = [self.high("HighParam", slot=k) for k in range(params)]

    def high(self, kind, **kw):
        self.highs.append(dict(k=kind, name="x", s=4, **kw))
        return len(self.highs) - 1

    def arg(self, k):
        return {"s": 4, "h": self.args[k]}

    @staticmethod
    def c(v, s=4):
        return {"s": s, "c": v & ((1 << 8*s) - 1)}

    def op(self, m, *ins, s=4, var=False):
        """an op; var: its output is a named local (printed), else an expression inlined into its user"""
        k = len(self.ops)
        out = {"s": s, "def": k}
        if var:
            out["h"] = self.high("HighLocal")
        self.ops.append({"m": m, "at": 0, "out": out, "in": list(ins)})
        return out

    def stmt(self, m, *ins, words=(), indent=2):
        """a statement line: its root op, with its output (when named) and inputs as variable tokens"""
        k = len(self.ops)
        self.ops.append({"m": m, "at": 0, "in": list(ins)})
        toks = [[w, "ClangSyntaxToken", -1, -1, ""] for w in words] + [["op", "ClangOpToken", k, -1, "ClangStatement"]]
        self.lines.append({"i": indent, "t": toks})
        return k

    def assign(self, out, indent=2):
        """a statement assigning a named local (the op defining out)"""
        k = out["def"]
        self.lines.append({"i": indent, "t": [["v", "ClangVariableToken", k, out["h"], "ClangStatement"],
                                              ["=", "ClangOpToken", k, -1, "ClangStatement"]]})

    def json(self):
        lines = self.lines + [{"i": 0, "t": [["}", "ClangSyntaxToken", -1, -1, ""]]}]
        return {"addr": 0, "name": "f", "c": "", "ops": self.ops, "highs": self.highs, "lines": lines}


def field_read(off, size=4):
    f = Fn()
    a = f.op("PTRSUB", f.arg(0), Fn.c(off))
    v = f.op("LOAD", Fn.c(0x1a1), a, s=size)
    f.stmt("RETURN", Fn.c(0), v, words=["return"])
    return f.json()


def compare(a, b, ctx_b=None):
    pair = {"orig_addr": 0x401000, "orig": a, "repl": b}
    return D.compare_pair(pair, D.Context(), ctx_b or D.Context())


class Normaliser(unittest.TestCase):
    def test_field_offset_is_flagged(self):
        r = compare(field_read(0x140), field_read(0x144))
        self.assertEqual(r["status"], "different")
        self.assertEqual(r["counts"], {"field": 1})
        self.assertEqual(compare(field_read(0x140), field_read(0x140))["status"], "equal")

    def test_polynomial_index(self):
        # ((i*5 + 0x1a41)*4 + j)*4 + g  ==  (i*20 + j)*4 + g + 0x1a410
        def side(alt, row=0x1a41):
            f = Fn()
            i, j = f.arg(0), f.arg(1)
            if alt:
                t = f.op("INT_ADD", f.op("INT_MULT", i, Fn.c(5)), Fn.c(row))
                t = f.op("INT_ADD", f.op("INT_MULT", t, Fn.c(4)), j)
                t = f.op("INT_ADD", f.op("INT_MULT", t, Fn.c(4)), Fn.c(0x608500))
            else:
                t = f.op("INT_ADD", f.op("INT_MULT", i, Fn.c(20)), j)
                t = f.op("PTRADD", Fn.c(0x608500 + 0x1a410), t, Fn.c(4))
            f.stmt("RETURN", Fn.c(0), f.op("LOAD", Fn.c(0x1a1), t, s=2), words=["return"])
            return f.json()
        self.assertEqual(compare(side(False), side(True))["status"], "equal")
        r = compare(side(False), side(True, 0x1a42))
        self.assertEqual((r["status"], r["counts"]), ("different", {"field": 1}))

    def test_sub_and_negative_add(self):
        def side(sub):
            f = Fn()
            t = f.op("INT_SUB", f.arg(0), f.arg(1)) if sub else \
                f.op("INT_ADD", f.op("INT_MULT", f.arg(1), Fn.c(-1)), f.arg(0))
            f.stmt("RETURN", Fn.c(0), t, words=["return"])
            return f.json()
        self.assertEqual(compare(side(True), side(False))["status"], "equal")

    def test_swapped_operands_are_flagged(self):
        def side(swap):
            f = Fn()
            t = f.op("INT_SUB", *([f.arg(1), f.arg(0)] if swap else [f.arg(0), f.arg(1)]))
            f.stmt("RETURN", Fn.c(0), t, words=["return"])
            return f.json()
        self.assertEqual(compare(side(False), side(True))["status"], "different")

    def test_condition_polarity_and_sign_bit(self):
        # if (x < 0) ... and if (-1 < x) on the other branch, and x >> 31: the same top-bit test
        def side(form):
            f = Fn()
            x = f.op("LOAD", Fn.c(0x1a1), f.op("PTRSUB", f.arg(0), Fn.c(0x12c)))
            if form == 0:
                cond = f.op("INT_SLESS", x, Fn.c(0), s=1)
            elif form == 1:
                cond = f.op("INT_SLESS", Fn.c(-1), x, s=1)
            else:
                cond = f.op("INT_NOTEQUAL", f.op("INT_AND", x, Fn.c(0x80000000)), Fn.c(0), s=1)
            f.stmt("CBRANCH", Fn.c(0), cond, words=["if"])
            return f.json()
        self.assertEqual(compare(side(0), side(1))["status"], "shape")    # facts agree, the line differs
        self.assertNotEqual(compare(side(0), side(2))["status"], "different")

    def test_split_and_joined_mask_tests(self):
        # (f & 0x2000) == 0 && (f & 0x8000) == 0  vs  (f & 0xa000) == 0
        def test(f, mask):
            x = f.op("LOAD", Fn.c(0x1a1), f.op("PTRSUB", f.arg(0), Fn.c(0x1f4)))
            f.stmt("CBRANCH", Fn.c(0), f.op("INT_EQUAL", f.op("INT_AND", x, Fn.c(mask)), Fn.c(0), s=1), words=["if"])
        a, b = Fn(), Fn()
        test(a, 0x2000)
        test(a, 0x8000)
        test(b, 0xa000)
        self.assertNotEqual(compare(a.json(), b.json())["status"], "different")
        c = Fn()
        test(c, 0x4000)
        self.assertEqual(compare(b.json(), c.json())["status"], "different")

    def test_narrow_load_of_a_masked_byte(self):
        # TEST byte ptr [p+0x12f], 0x80  vs  TEST dword ptr [p+0x12c], 0x80000000
        def side(byte):
            f = Fn()
            off, size, mask = (0x12f, 1, 0x80) if byte else (0x12c, 4, 0x80000000)
            x = f.op("LOAD", Fn.c(0x1a1), f.op("PTRSUB", f.arg(0), Fn.c(off)), s=size)
            f.stmt("CBRANCH", Fn.c(0), f.op("INT_EQUAL", f.op("INT_AND", x, Fn.c(mask, size), s=size), Fn.c(0, size),
                                            s=1), words=["if"])
            return f.json()
        self.assertEqual(compare(side(True), side(False))["status"], "equal")

    def test_temporary_local_is_seen_through(self):
        def side(temp):
            f = Fn()
            x = f.op("LOAD", Fn.c(0x1a1), f.op("PTRSUB", f.arg(0), Fn.c(8)), var=temp)
            if temp:
                f.assign(x)
            f.stmt("CALL", {"s": 4, "a": 0x401234}, x, Fn.c(3))
            return f.json()
        self.assertEqual(compare(side(False), side(True))["status"], "equal")

    def test_adapter_maps_to_original_callee(self):
        def side(target):
            f = Fn()
            f.stmt("CALL", {"s": 4, "a": target}, f.arg(0), Fn.c(3))
            return f.json()
        ctx = D.Context(adapters={0x800010: 0x401234})
        self.assertEqual(compare(side(0x401234), side(0x800010), ctx)["status"], "equal")
        r = compare(side(0x401234), side(0x401238))
        self.assertEqual((r["status"], r["counts"]), ("different", {"callee": 1}))

    def test_inlined_wrapper_is_explained(self):
        # the original calls a wrapper F; the replacement calls what F calls
        def side(target):
            f = Fn()
            f.stmt("CALL", {"s": 4, "a": target}, f.arg(0))
            return f.json()
        ctx = D.Context(callees={str(0x401234): {"name": "Util::Wrapper", "calls": [0x50f76b]}})
        r = compare(side(0x401234), side(0x50f76b), ctx)
        self.assertEqual(r["status"], "explained")
        self.assertIn("Util::Wrapper", r["facts"][0]["explained"])

    def test_missing_call_is_flagged(self):
        a, b = Fn(), Fn()
        for f in (a, b):
            f.stmt("CALL", {"s": 4, "a": 0x401234}, f.arg(0))
        a.stmt("CALL", {"s": 4, "a": 0x401300}, a.arg(1))
        r = compare(a.json(), b.json())
        self.assertEqual((r["status"], r["counts"]), ("different", {"missing": 1}))


class Image(unittest.TestCase):
    def pe(self, sections, patch=None):
        """a PE32 with the given (name, rva, data) sections; patch: {rva: bytes}"""
        hdr = bytearray(0x400)
        hdr[:2] = b"MZ"
        struct.pack_into("<I", hdr, 0x3c, 0x80)
        hdr[0x80:0x84] = b"PE\0\0"
        struct.pack_into("<HH", hdr, 0x84 + 2, len(sections), 0)
        struct.pack_into("<H", hdr, 0x84 + 16, 0xe0)
        opt = 0x98
        struct.pack_into("<H", hdr, opt, 0x10b)
        struct.pack_into("<I", hdr, opt + 28, 0x400000)
        body, raw = bytearray(), 0x400
        for k, (name, rva, data) in enumerate(sections):
            data = bytearray(data)
            for at, b in (patch or {}).items():
                if rva <= at < rva + len(data):
                    data[at - rva:at - rva + len(b)] = b
            off = opt + 0xe0 + 40*k
            hdr[off:off+8] = name.encode().ljust(8, b"\0")
            struct.pack_into("<IIII12xI", hdr, off + 8, len(data), rva, len(data), raw + len(body), 0x60000020)
            body += data
        return bytes(hdr + body)

    def test_new_blocks_and_entry_jump(self):
        with tempfile.TemporaryDirectory() as tmp:
            orig, built = Path(tmp) / "o.exe", Path(tmp) / "b.exe"
            text = bytes(0x200)
            orig.write_bytes(self.pe([(".text", 0x1000, text)]))
            sec = bytearray(0x200)
            struct.pack_into("<I", sec, 0x100, 0x402040)                 # rt_r_ slot -> replacement
            built.write_bytes(self.pe([(".text", 0x1000, text), (".rt", 0x2000, sec)],
                                      {0x1010: b"\xff\x25" + struct.pack("<I", 0x402100)}))
            data, secs, blocks = D.new_blocks(built, orig)
            self.assertEqual([(b["name"], b["va"]) for b in blocks], [(".rt", 0x402000)])
            self.assertEqual(D.entry_target(data, secs, 0x401010), 0x402040)
            self.assertIsNone(D.entry_target(data, secs, 0x401000))
            with self.assertRaises(D.DiffError):
                D.new_blocks(orig, orig)


class Reuse(unittest.TestCase):
    def test_reuse_only_from_the_same_inputs(self):
        """an earlier run's output stands for another exe, database or address list never (return1 vs return9)"""
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (t / "db").mkdir()
            (t / "db" / "x.gpr").write_bytes(b"db")
            for n in ("orig.exe", "return1.exe", "return9.exe"):
                (t / n).write_bytes(n.encode())
            cfg = {"binary": str(t / "orig.exe"), "ghidra_dir": str(t / "db")}
            runs = []

            def fake(cfg, exe, addrs, work, cache=None, log=None):
                runs.append(Path(exe).name)
                (Path(work) / "decomp.json").write_text(json.dumps({"pairs": [], "exe": Path(exe).name}))
                return {"pairs": [], "errors": [], "exe": Path(exe).name}
            real, D.run_ghidra = D.run_ghidra, fake
            try:
                work = t / "work"
                work.mkdir()
                res, ctx = D.decompile(cfg, t / "return1.exe", {0x401000}, work, reuse=True)
                self.assertFalse(ctx["reused"])
                res, ctx = D.decompile(cfg, t / "return1.exe", {0x401000}, work, reuse=True)
                self.assertTrue(ctx["reused"])
                res, ctx = D.decompile(cfg, t / "return9.exe", {0x401000}, work, reuse=True)
                self.assertEqual((res["exe"], ctx["reused"]), ("return9.exe", False))
                self.assertEqual(ctx["replacement_sha256"], D.sha256_file(t / "return9.exe"))
                D.decompile(cfg, t / "return9.exe", {0x401000, 0x401010}, work, reuse=True)
                (t / "db" / "x.gpr").write_bytes(b"db2")
                D.decompile(cfg, t / "return9.exe", {0x401000, 0x401010}, work, reuse=True)
                (work / "context.json").unlink()
                D.decompile(cfg, t / "return9.exe", {0x401000, 0x401010}, work, reuse=True)
                self.assertEqual(runs, ["return1.exe", "return9.exe", "return9.exe", "return9.exe", "return9.exe"])
            finally:
                D.run_ghidra = real


if __name__ == "__main__":
    unittest.main()
