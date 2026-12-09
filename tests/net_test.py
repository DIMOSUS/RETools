"""Regression tests for rt net / rt xnb (rt_net.py + netkit): overloads, generics, stale and partial patches,
build identity, merge conflicts, non-Latin text, malformed XNB.

    .venv\\Scripts\\python.exe tests\\net_test.py        (needs the dotnet SDK and `rt net setup` done)

Builds its own fixture assembly in a temporary folder; touches no game and no project.
"""
import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RT = [sys.executable, str(ROOT / "rt.py")]

FIXTURE = r'''
namespace Fixture {
public static class Labels {
    public static string Pick(int x) { return "Open"; }
    public static string Pick(string x) { return "Open"; }
    public static string Gen(int x) { return "Same"; }
    public static string Gen<T>(int x) { return "Same"; }
    public static string Greet() { return "Привет мир"; }
    public static string Cancel() { return "Отмена"; }
}
public class Door {
    public string Name;
    public Door() { Name = "Door"; }
    public Door(int x) { Name = "Door"; }
}
}
'''
CSPROJ = '''<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><TargetFramework>net8.0</TargetFramework><DebugType>portable</DebugType></PropertyGroup>
</Project>'''


def rt(*args):
    p = subprocess.run(RT + [str(a) for a in args], capture_output=True, text=True, encoding="utf-8", errors="replace")
    return p.returncode, p.stdout + p.stderr


def read_jsonl(path):
    return [json.loads(l) for l in Path(path).read_text(encoding="utf-8").splitlines() if l.strip()]


def write_jsonl(path, rows):
    Path(path).write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")


class NetTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="rt-net-test-"))
        src = cls.tmp / "src"
        src.mkdir()
        (src / "Fixture.cs").write_text(FIXTURE, encoding="utf-8")
        (src / "Fixture.csproj").write_text(CSPROJ, encoding="utf-8")
        out = cls.tmp / "bin"
        p = subprocess.run(["dotnet", "build", str(src), "-c", "Release", "-o", str(out), "--nologo", "-v", "q"],
                           capture_output=True, text=True, errors="replace")
        if p.returncode:
            raise RuntimeError("fixture build failed:\n" + p.stdout + p.stderr)
        cls.asm = out / "Fixture.dll"
        code, text = rt("net", "strings", cls.asm, cls.tmp / "s.jsonl")
        if code:
            raise RuntimeError(text)
        cls.rows = read_jsonl(cls.tmp / "s.jsonl")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def strings_of(self, asm):
        out = self.tmp / (asm.stem + "_check.jsonl")
        code, text = rt("net", "strings", asm, out)
        self.assertEqual(code, 0, text)
        return {r["key"]: r["text"] for r in read_jsonl(out) if "_meta" not in r}

    def key(self, text, needle):
        keys = [r["key"] for r in self.rows if r.get("text") == text and needle in r["key"]]
        self.assertEqual(len(keys), 1, (text, needle, keys))
        return keys[0]

    def entries(self):
        return [r for r in self.rows if "_meta" not in r]

    def test_meta_first(self):
        self.assertIn("_meta", self.rows[0])
        self.assertTrue(self.rows[0]["_meta"]["mvid"])

    def test_token_and_ordinal(self):
        door = [r for r in self.entries() if "Door::.ctor(System.Int32)" in r["key"]]
        self.assertEqual([r["n"] for r in door], [0])
        self.assertTrue(door[0]["token"].startswith("0x06"))  # MethodDef
        tokens = {r["key"].rsplit("@", 1)[0]: r["token"] for r in self.entries()}
        self.assertEqual(len(set(tokens.values())), len(tokens))

    def test_keys_unique_overloads_ctors_generics(self):
        keys = [r["key"] for r in self.entries()]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertEqual(sum(r["text"] == "Open" for r in self.entries()), 2)
        self.assertEqual(sum(r["text"] == "Same" for r in self.entries()), 2)
        self.assertEqual(sum(r["text"] == "Door" for r in self.entries()), 2)
        self.key("Same", "Gen`1(")

    def test_ui_guess_sql_by_shape(self):
        sys.path.insert(0, str(ROOT))
        import rt_net
        self.assertTrue(rt_net.looks_like_text("Select Ship"))
        self.assertTrue(rt_net.looks_like_text("Delete"))
        self.assertTrue(rt_net.looks_like_text("Update available"))
        self.assertFalse(rt_net.looks_like_text("select top, width from shipresearch where name = @name"))
        self.assertFalse(rt_net.looks_like_text("insert or replace into art (hash, data) values (@hash, @data)"))
        self.assertFalse(rt_net.looks_like_text("SELECT * FROM "))  # glued to a table name
        self.assertFalse(rt_net.looks_like_text("create table IF NOT EXISTS puppets (version INT PRIMARY KEY)"))

    def test_non_latin_ui(self):
        ui = {r["text"]: r["ui"] for r in self.entries()}
        self.assertTrue(ui["Привет мир"])
        self.assertTrue(ui["Отмена"])

    def test_patch_one_overload_only(self):
        k = self.key("Open", "Pick(System.Int32)")
        write_jsonl(self.tmp / "one.jsonl", [self.rows[0], {"key": k, "text": "Open", "tr": "Открыть дверь"}])
        out = self.tmp / "one" / "Fixture.dll"
        out.parent.mkdir()
        code, text = rt("net", "patch-strings", self.asm, self.tmp / "one.jsonl", out)
        self.assertEqual(code, 0, text)
        self.assertIn("replace 1,", text)
        after = self.strings_of(out)
        self.assertEqual(after[k], "Открыть дверь")
        self.assertEqual(after[self.key("Open", "Pick(System.String)")], "Open")
        self.assertTrue(out.with_suffix(".pdb").exists())
        self.assertEqual([p.name for p in out.parent.iterdir() if p.name.startswith(".netkit-")], [])

    def test_stale_writes_nothing_unless_partial(self):
        good = self.key("Привет мир", "Greet")
        bad = self.key("Отмена", "Cancel")
        write_jsonl(self.tmp / "stale.jsonl", [{"key": good, "text": "Привет мир", "tr": "Hello world"},
                                               {"key": bad, "text": "Cancel", "tr": "Отменить"},
                                               {"key": "Nope::Nope()@IL_0000", "text": "x", "tr": "y"}])
        out = self.tmp / "stale" / "Fixture.dll"
        out.parent.mkdir()
        code, text = rt("net", "patch-strings", self.asm, self.tmp / "stale.jsonl", out)
        self.assertEqual(code, 3, text)
        self.assertIn("stale 1", text)
        self.assertIn("missing 1", text)
        self.assertFalse(out.exists())
        code, text = rt("net", "patch-strings", self.asm, self.tmp / "stale.jsonl", out, "--partial")
        self.assertEqual(code, 3, text)
        self.assertTrue(out.exists())
        self.assertEqual(self.strings_of(out)[good], "Hello world")

    def test_locked_pdb_changes_nothing(self):
        """The PDB of an existing output is held open (no delete/rename sharing): neither file may change."""
        out = self.tmp / "locked" / "Fixture.dll"
        out.parent.mkdir()
        shutil.copy2(self.asm, out)
        shutil.copy2(self.asm.with_suffix(".pdb"), out.with_suffix(".pdb"))
        before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (out, out.with_suffix(".pdb"))}
        k = self.key("Привет мир", "Greet")
        write_jsonl(self.tmp / "locked.jsonl", [{"key": k, "text": "Привет мир", "tr": "Hi"}])
        with open(out.with_suffix(".pdb"), "rb"):  # CPython opens without FILE_SHARE_DELETE: rename is refused
            code, text = rt("net", "patch-strings", self.asm, self.tmp / "locked.jsonl", out)
        self.assertEqual(code, 1, text)
        self.assertIn("nothing changed", text)
        after = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (out, out.with_suffix(".pdb"))}
        self.assertEqual(before, after)
        self.assertEqual(sorted(p.name for p in out.parent.iterdir()), ["Fixture.dll", "Fixture.pdb"])
        code, text = rt("net", "patch-strings", self.asm, self.tmp / "locked.jsonl", out)  # unlocked: goes through
        self.assertEqual(code, 0, text)
        self.assertEqual(self.strings_of(out)[k], "Hi")

    def test_other_build_refused(self):
        meta = json.loads(json.dumps(self.rows[0]))
        meta["_meta"]["mvid"] = "00000000-0000-0000-0000-000000000000"
        k = self.key("Привет мир", "Greet")
        write_jsonl(self.tmp / "other.jsonl", [meta, {"key": k, "text": "Привет мир", "tr": "Hi"}])
        out = self.tmp / "other" / "Fixture.dll"
        out.parent.mkdir()
        code, text = rt("net", "patch-strings", self.asm, self.tmp / "other.jsonl", out)
        self.assertNotEqual(code, 0, text)
        self.assertIn("another build", text)
        self.assertFalse(out.exists())
        code, text = rt("net", "patch-strings", self.asm, self.tmp / "other.jsonl", out, "--force")
        self.assertEqual(code, 0, text)

    def test_duplicate_key_in_input_refused(self):
        k = self.key("Привет мир", "Greet")
        write_jsonl(self.tmp / "dup.jsonl", [{"key": k, "text": "Привет мир", "tr": "a"},
                                             {"key": k, "text": "Привет мир", "tr": "b"}])
        code, text = rt("net", "patch-strings", self.asm, self.tmp / "dup.jsonl", self.tmp / "dup.dll")
        self.assertNotEqual(code, 0, text)
        self.assertIn("twice", text)

    def test_merge_conflict_not_guessed(self):
        old = [{"key": "old-a", "text": "Open", "tr": "Открыть дверь"},
               {"key": "old-b", "text": "Open", "tr": "Открыто"},
               {"key": "old-c", "text": "Close", "tr": "Закрыть"},
               {"key": "same", "text": "Exit", "tr": "Выход"}]
        new = [{"_meta": {"mvid": "new"}},
               {"key": "new-b", "text": "Open"}, {"key": "new-c", "text": "Close"},
               {"key": "same", "text": "Exit"}, {"key": "new-d", "text": "Fresh"}]
        write_jsonl(self.tmp / "old.jsonl", old)
        write_jsonl(self.tmp / "new.jsonl", new)
        out = self.tmp / "merged.jsonl"
        code, text = rt("net", "strings-merge", self.tmp / "old.jsonl", self.tmp / "new.jsonl", out)
        self.assertEqual(code, 3, text)
        rows = {r.get("key"): r for r in read_jsonl(out)}
        self.assertNotIn("tr", rows["new-b"])
        self.assertEqual(rows["new-c"]["tr"], "Закрыть")
        self.assertEqual(rows["same"]["tr"], "Выход")
        self.assertIn(None, rows)  # _meta kept
        conflicts = read_jsonl(str(out) + ".conflicts.jsonl")
        self.assertEqual(len(conflicts), 1)
        self.assertEqual({v["tr"] for v in conflicts[0]["variants"]}, {"Открыть дверь", "Открыто"})


def _7(n):
    out = b""
    while True:
        if n < 0x80:
            return out + bytes([n])
        out += bytes([(n & 0x7F) | 0x80]); n >>= 7


def synthetic_font():
    reader = b"Microsoft.Xna.Framework.Content.SpriteFontReader, MonoGame.Framework"
    body = _7(4) + b"".join(_7(len(x)) + x + struct.pack("<i", 0) for x in
                            (reader, b"Texture2DReader", b"ListReader`1[Rectangle]", b"ListReader`1[Char]"))
    body += _7(0) + _7(1)  # shared resources, object = SpriteFontReader
    body += _7(2) + struct.pack("<4i", 0, 2, 2, 1) + struct.pack("<i", 16) + bytes(16)  # texture 2x2, one mip
    for _ in range(2):
        body += _7(3) + struct.pack("<i", 2) + bytes(32)
    body += _7(4) + struct.pack("<i", 2) + "AЯ".encode("utf-8")
    body += struct.pack("<if", 12, 0.0)
    body += _7(3) + struct.pack("<i", 2) + bytes(24)
    body += b"\x01" + b"?"
    return b"XNBw\x05\x00" + struct.pack("<i", 10 + len(body)) + body


class XnbTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rt-xnb-test-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_font(self):
        (self.tmp / "f.xnb").write_bytes(synthetic_font())
        code, text = rt("xnb", "info", self.tmp / "f.xnb")
        self.assertEqual(code, 0, text)
        r = json.loads(text)
        self.assertEqual(r["glyphs"], 2)
        self.assertEqual(r["cyrillic"], 1)
        self.assertEqual(r["default_char"], "?")

    def test_broken_files_do_not_stop_the_scan(self):
        (self.tmp / "a_short.xnb").write_bytes(b"XNB")
        (self.tmp / "b_cut.xnb").write_bytes(synthetic_font()[:60])
        (self.tmp / "c_font.xnb").write_bytes(synthetic_font())
        code, text = rt("xnb", "info", self.tmp, "--type", "font")
        self.assertEqual(code, 3, text)
        self.assertNotIn("Traceback", text)
        lines = [json.loads(l) for l in text.splitlines()]
        self.assertEqual(lines[-1]["errors"], 2)
        self.assertEqual(lines[-1]["files"], 3)
        self.assertTrue(any(l.get("file") == "c_font.xnb" and l.get("glyphs") == 2 for l in lines))


FX_ONE = '''
Texture2D Tex : register(t1);
SamplerState Samp : register(s0);
float4 Main(float4 pos : SV_Position, float4 col : COLOR0, float2 uv : TEXCOORD0) : SV_Target
{ return Tex.Sample(Samp, uv) * col; }
'''
FX_TWO = '''
Texture2D A : register(t0);
Texture2D B : register(t1);
SamplerState SA : register(s0);
SamplerState SB : register(s1);
float4 Main(float4 pos : SV_Position, float4 col : COLOR0, float2 uv : TEXCOORD0) : SV_Target
{ return A.Sample(SA, uv) + B.Sample(SB, uv); }
'''
FX_SHARED = '''
Texture2D A : register(t0);
Texture2D B : register(t1);
SamplerState S : register(s0);
float4 Main(float4 pos : SV_Position, float4 col : COLOR0, float2 uv : TEXCOORD0) : SV_Target
{ return A.Sample(S, uv) + B.Sample(S, uv); }
'''
FX_SWAPPED = '''
Texture2D A : register(t0);
Texture2D B : register(t1);
SamplerState SA : register(s0);
SamplerState SB : register(s1);
float4 Main(float4 pos : SV_Position, float4 col : COLOR0, float2 uv : TEXCOORD0) : SV_Target
{ return A.Sample(SB, uv) + B.Sample(SA, uv); }
'''
FX_TWO_SAMPLERS = '''
Texture2D A : register(t0);
SamplerState S0 : register(s0);
SamplerState S1 : register(s1);
float4 Main(float4 pos : SV_Position, float4 col : COLOR0, float2 uv : TEXCOORD0) : SV_Target
{ return A.Sample(S0, uv) + A.Sample(S1, uv * 2); }
'''


class FxTest(unittest.TestCase):
    """rt fx build: which sampler register each texture is bound with (d3dcompiler_47 from Windows)"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rt-fx-test-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def build(self, src):
        (self.tmp / "e.hlsl").write_text(src, encoding="utf-8")
        code, text = rt("fx", "build", self.tmp / "e.hlsl", "-o", self.tmp / "e.mgfx", "--pass", "T/P:ps=Main")
        if code:
            return code, text
        code, text = rt("fx", "dump", self.tmp / "e.mgfx")
        self.assertEqual(code, 0, text)
        return 0, sorted((s["name"], s["texture_slot"], s["sampler_slot"])
                         for sh in json.loads(text)["shaders"] for s in sh["samplers"])

    def test_lone_texture_takes_the_lone_sampler(self):
        self.assertEqual(self.build(FX_ONE), (0, [("Tex", 1, 0)]))

    def test_each_texture_its_own_sampler(self):
        self.assertEqual(self.build(FX_TWO), (0, [("A", 0, 0), ("B", 1, 1)]))

    def test_one_sampler_for_two_textures(self):
        self.assertEqual(self.build(FX_SHARED), (0, [("A", 0, 0), ("B", 1, 0)]))

    def test_pairs_come_from_the_instructions_not_the_registers(self):
        self.assertEqual(self.build(FX_SWAPPED), (0, [("A", 0, 1), ("B", 1, 0)]))

    def test_texture_sampled_two_ways_refused(self):
        code, text = self.build(FX_TWO_SAMPLERS)
        self.assertNotEqual(code, 0)
        self.assertIn("sampled with s0, s1", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
