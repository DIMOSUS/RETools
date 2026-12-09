r"""rd_mcp.py / rd_layouts.py: struct layouts from a header, the diff's normalisation, the output's shape; and with
RenderDoc installed and RD_TEST_CAPTURE naming a .rdc (D3D12), the server over stdio on that capture.

    .venv\Scripts\python.exe tests\rd_test.py
    set RD_TEST_CAPTURE=D:\captures\frame.rdc & .venv\Scripts\python.exe tests\rd_test.py
"""
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import rd_layouts  # noqa: E402
import rd_mcp  # noqa: E402

HEADER = """
#pragma once
namespace demo::shader::layout
{
struct Push { uint32_t a; float b; };   // the root constants
static_assert(offsetof(Push, b) == 4, "Push.b");
static_assert(sizeof(Push) == 8, "Push");
struct Rec { float m[2][2]; Push p; uint16_t h; };
struct Ptr { const char *s; uint32_t n; };
constexpr uint32_t C_X[] = {{1, 2}, {3}};
namespace bloom
{
struct Material { Push hdr; int32_t v[3]; };
} // namespace bloom
namespace engine
{
struct Material { double d; };
struct Packed { uint32_t a; uint32_t b; };
static_assert(offsetof(Packed, b) == 8, "not natural");
struct UsesPacked { Packed p; std::uint32_t n; };
struct Std { std::uint32_t n; };
static_assert(sizeof(Std) == 0x4, "a hex value: not read, so no false mismatch");
}
}
"""


class LayoutTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.path = Path(cls.dir.name) / "l.hpp"
        cls.path.write_text(HEADER, encoding="utf-8")
        cls.lay = rd_layouts.Layouts(cls.path)

    @classmethod
    def tearDownClass(cls):
        cls.dir.cleanup()

    def test_offsets_and_nesting(self):
        rec = self.lay.find("Rec")
        self.assertEqual([(f.name, f.offset) for f in rec.fields], [("m", 0), ("p", 16), ("h", 24)])
        self.assertEqual(rec.size, 28)  # 26 rounded to the 4-byte alignment
        self.assertEqual(self.lay.find("bloom::Material").fields[1].offset, 8)
        self.assertEqual(self.lay.size("engine::Material"), 8)

    def test_decode(self):
        data = struct.pack("<4f", 1, 2, 3, 4) + struct.pack("<If", 7, 0.5) + struct.pack("<H", 9)
        v = self.lay.decode("Rec", data)
        self.assertEqual(v, {"m": [[1.0, 2.0], [3.0, 4.0]], "p": {"a": 7, "b": 0.5}, "h": 9})
        self.assertIsNone(self.lay.decode("Rec", data[:20])["p"]["b"])  # past the end: None, not an error
        self.assertEqual(rd_layouts.flatten(v)["m[1][0]"], 3.0)

    def test_refusals(self):
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            self.lay.find("Material")
        with self.assertRaisesRegex(ValueError, "unparsed member"):
            self.lay.find("Ptr")
        with self.assertRaisesRegex(ValueError, "by the header, 4 by natural"):
            self.lay.find("Packed")
        with self.assertRaisesRegex(ValueError, "uses demo::shader::layout::engine::Packed, which is refused"):
            self.lay.find("UsesPacked")
        with self.assertRaisesRegex(ValueError, "no layout Nope"):
            self.lay.find("Nope")
        self.assertEqual(self.lay.size("Std"), 4)

    def test_float_precision(self):
        v = self.lay.decode("Push", struct.pack("<If", 1, 3e-8))
        self.assertEqual(v["b"], 3e-08)  # not rounded away to 0


class OutputTest(unittest.TestCase):
    def test_norm_and_keys(self):
        self.assertEqual(rd_mcp.norm({"r": ["scene@724", "@12"]}), {"r": ["scene@", "@"]})
        heap = {"slot": "heap[7]", "type": "Image", "resource": "dds\\x@", "stages": ["Pixel"]}
        self.assertEqual(rd_mcp.descriptor_key(heap), "heap Image dds\\x@")
        unnamed = [{"slot": f"heap[{i}]", "type": "Image", "resource": "@", "stages": ["Pixel"]} for i in (3, 4)]
        self.assertEqual(len(rd_mcp.by_key(unnamed)), 2)  # made-up names: by slot, none hides another
        twice = [dict(heap, slot="heap[1]"), dict(heap, slot="heap[2]")]
        self.assertEqual([len(v) for v in rd_mcp.by_key(twice).values()], [2])
        out = []
        rd_mcp.diff_flat({"x": float("nan")}, {"x": float("nan")}, "", out)
        self.assertEqual(out, [])
        bound = {"slot": "demoPush", "type": "ConstantBuffer", "resource": "p@", "stages": ["Task", "Mesh"]}
        self.assertEqual(rd_mcp.descriptor_key(bound), "Task/Mesh demoPush")

    def test_dumps(self):
        v = {"short": [1, 2], "long": [{"k": "x" * 60}, {"k": "y" * 60}]}
        text = rd_mcp.dumps(v)
        self.assertEqual(json.loads(text), v)
        self.assertIn('"short": [1, 2]', text)
        self.assertIn('{"k": "' + "x" * 60 + '"}', text)

    def test_hexdump(self):
        line = rd_mcp.hexdump(struct.pack("<If", 12, 1.5), 0x10)
        self.assertTrue(line.startswith("00000010  0c 00 00 00 00 00 c0 3f"))
        self.assertIn("0000000c 3fc00000  | 1.68156e-44 1.5", line)


CAPTURE = os.environ.get("RD_TEST_CAPTURE")


@unittest.skipUnless(CAPTURE and Path(CAPTURE).is_file() and (Path(os.environ.get("RENDERDOC_DIR") or
                     r"C:\Program Files\RenderDoc") / "qrenderdoc.exe").is_file(),
                     "needs RenderDoc and RD_TEST_CAPTURE (a D3D12 .rdc)")
class ServerTest(unittest.TestCase):
    """The server over stdio on a real capture: open, the actions, the state, a cbuffer, a PNG, a diff, close -
    and no replay process left behind."""

    def setUp(self):
        self.p = subprocess.Popen([sys.executable, "-X", "utf8", str(ROOT / "rd_mcp.py")], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, encoding="utf-8")
        self.n = 0

    def tearDown(self):
        self.p.stdin.close()
        self.p.wait(60)
        self.p.stdout.close()

    def rpc(self, method, params=None):
        self.n += 1
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.n, "method": method, "params": params or {}}) + "\n")
        self.p.stdin.flush()
        return json.loads(self.p.stdout.readline())

    def tool(self, _tool, **args):
        r = self.rpc("tools/call", {"name": _tool, "arguments": args})["result"]
        text = r["content"][0]["text"]
        if r.get("isError"):
            raise AssertionError(f"{_tool}: {text}")
        try:
            return json.loads(text)
        except ValueError:
            return text

    def test_capture(self):
        self.assertEqual(self.rpc("initialize")["result"]["serverInfo"]["name"], "renderdoc")
        names = {t["name"] for t in self.rpc("tools/list")["result"]["tools"]}
        self.assertTrue({"rd_open", "rd_draws", "rd_state", "rd_buffer", "rd_texture", "rd_diff"} <= names)
        self.assertEqual(self.rpc("tools/call", {"name": "rd_draws", "arguments": {"kind": "x"}})["error"]["code"], -32602)
        o = self.tool("rd_open", path=CAPTURE, name="A")
        self.assertGreater(o["draws"], 0)
        pid = o["pid"]
        self.tool("rd_open", path=CAPTURE, name="B")  # the same file twice: two replays side by side
        lines = self.tool("rd_draws", capture="A", kind="draws", limit=3).splitlines()
        eid = int(lines[0].split()[0])
        st = self.tool("rd_state", capture="A", event=eid)
        self.assertTrue(st["shaders"])
        stage, sh = next((s, x) for s, x in st["shaders"].items() if x["cbuffers"])
        buf = self.tool("rd_buffer", capture="A", event=eid, stage=stage, cbuffer=0)
        self.assertIn('"bytes": %d' % sh["cbuffers"][0]["size"], buf.splitlines()[0])
        with tempfile.TemporaryDirectory() as d:
            png = Path(d) / "rt.png"
            self.tool("rd_texture", capture="A", event=eid, out=str(png))
            self.assertEqual(png.read_bytes()[:8], b"\x89PNG\r\n\x1a\n")
        vp = st["viewport"]
        x, y = int(vp["x"] + vp["width"] / 2), int(vp["y"] + vp["height"] / 2)
        hist = self.tool("rd_pixel_history", capture="A", event=eid, x=x, y=y)
        self.assertTrue(all(m["eid"] <= eid for m in hist["modifications"]))
        drawn = [m for m in hist["modifications"] if not m["failed"] and m["eid"] == eid]
        if drawn:  # the draw covers the centre: its pixel shader, debugged
            dbg = self.tool("rd_debug_pixel", capture="A", event=eid, x=x, y=y, steps=2)
            self.assertEqual(dbg["stage"], "Pixel")
            self.assertGreater(dbg["steps"], 0)
            self.assertEqual(len(dbg["trace"]), 2)
        calls = self.tool("rd_calls", capture="A", from_eid=max(eid - 3, 0), to_eid=eid)["calls"]
        self.assertEqual(calls[-1]["eid"], eid)
        self.assertTrue(calls[-1]["call"].startswith("ID3D12"))
        one = self.tool("rd_calls", capture="A", from_eid=max(eid - 3, 0), to_eid=eid, limit=1)
        self.assertTrue(one["truncated"])
        self.assertEqual(one["next_eid"], calls[1]["eid"])
        diff = self.tool("rd_diff", a="A", event_a=eid, b="B", event_b=eid, targets=True)
        self.assertEqual(diff["differences"], 0, diff["items"])
        self.assertTrue(all(t["same"] for t in diff["targets"]))
        bad = self.rpc("tools/call", {"name": "rd_state", "arguments": {"capture": "A", "event": 10 ** 9}})["result"]
        self.assertTrue(bad["isError"])
        self.assertEqual(self.tool("rd_close", all=True)["open"], [])
        gone = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True).stdout
        self.assertNotIn(str(pid), gone)


if __name__ == "__main__":
    unittest.main()
