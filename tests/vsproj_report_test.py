"""rt vsproj leaves nothing out unseen: each function a step does not take is listed with its address and why (a real
handoff: "424 of 427 equivalent" hid 34 sources that no longer compiled; src/proven's stale records were
one count per reason). The admission is not what is tested here - only that its refusals are said.

    .venv\\Scripts\\python.exe tests\\vsproj_report_test.py
"""
import contextlib
import io
import json
import shutil
import sys
import tempfile
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import rt_proven  # noqa: E402
import rt_vs  # noqa: E402


class ProvenStep(unittest.TestCase):
    def test_every_record_left_out_is_listed_by_address(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            proj, out = tmp / "proj", tmp / "out"
            (proj / "match" / "round1").mkdir(parents=True)
            (out / "src").mkdir(parents=True)
            recs = [{"addr": f"0x{ea:08x}", "name": n, "round": str(proj / "match" / "round1"), "verdict": "proven",
                     "source": str(tmp / "gone" / f"{ea:08x}.cpp"), "source_sha256": "s", "tool_sha256": "t"}
                    for ea, n in ((0x00401000, "A::F"), (0x00402000, "B::G"))]
            (proj / "match" / rt_proven.RECORDS).write_text("".join(json.dumps(r) + "\n" for r in recs),
                                                            encoding="utf-8")
            stub = types.SimpleNamespace(project_dir=lambda n: proj, vcvars_bat=lambda: "none.bat")
            said = io.StringIO()
            with contextlib.redirect_stdout(said):
                p, u = rt_proven.vsproj_proven(out, stub, {"name": "p"}, {0x00401000}, "BIN", (), rt_vs.matched_path)
            self.assertEqual((p, u), (set(), set()))
            text = said.getvalue()
            self.assertIn("0x00401000: the source changed since proven", text)
            self.assertIn("0x00402000: its entry cannot take the jump", text)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
