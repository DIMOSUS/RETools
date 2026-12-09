"""Importing a RETools module does nothing: no file written (in the folder it runs in, the temporary folder or
RETools' own), nothing printed, no process started. A module that ran its work on import (a script imported from
another one) would redo it - and overwrite its output - each time another module imports
it. Every module is imported in one process of its own, one after the other; a module whose optional package is
not installed is a skip with its reason.

    .venv\\Scripts\\python.exe tests\\imports_test.py
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODULES = sorted([p.stem for p in ROOT.glob("*.py")] + [f"scripts.{p.stem}" for p in (ROOT / "scripts").glob("*.py")])

CHILD = r"""
import contextlib, io, json, os, sys, threading
root, names = sys.argv[1], sys.argv[2:]
sys.path.insert(0, root)
def look():
    seen = {}
    for d in (root, os.path.join(root, "projects"), os.getcwd(), os.environ["TMP"]):
        if os.path.isdir(d):
            for e in os.scandir(d):
                if e.name != "__pycache__":  # a folder by being there (NTFS updates its time lazily), a file by time
                    seen[e.path] = "dir" if e.is_dir() else e.stat().st_mtime_ns
    return seen
before, threads = look(), threading.active_count()
for n in names:
    out = io.StringIO()
    r = {"module": n}
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            __import__(n)
    except ImportError as e:
        r["missing"] = e.name or str(e)
    except BaseException as e:
        r["error"] = f"{type(e).__name__}: {e}"
    now = look()
    r["files"] = sorted(p for p in set(now) | set(before) if now.get(p) != before.get(p))
    r["output"] = out.getvalue()[:500]
    r["threads"] = threading.active_count() - threads
    before, threads = now, threading.active_count()
    print(json.dumps(r), flush=True)
"""


class Imports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cwd, tmp = tempfile.mkdtemp(), tempfile.mkdtemp()
        env = {**os.environ, "TMP": tmp, "TEMP": tmp, "PYTHONDONTWRITEBYTECODE": "1"}
        p = subprocess.run([sys.executable, "-c", CHILD, str(ROOT), *MODULES], cwd=cwd, env=env, capture_output=True,
                           text=True, timeout=120)
        cls.results = {r["module"]: r for r in map(json.loads, p.stdout.splitlines())}
        cls.stderr = p.stderr
        cls.children = os.listdir(cwd) + os.listdir(tmp)
        os.rmdir(cwd) if not os.listdir(cwd) else None
        os.rmdir(tmp) if not os.listdir(tmp) else None

    def test_every_module_imports_and_does_nothing(self):
        self.assertEqual(set(self.results), set(MODULES), self.stderr[-2000:])
        for n in MODULES:
            r = self.results[n]
            with self.subTest(n):
                third_party = r.get("missing") and r["missing"].split(".")[0] not in {m.split(".")[0] for m in MODULES}
                if third_party:
                    self.skipTest(f"{r['missing']} not installed")
                self.assertNotIn("missing", r)
                self.assertNotIn("error", r)
                self.assertEqual(r["files"], [], "files written on import")
                self.assertEqual(r["output"], "", "printed on import")
                self.assertEqual(r["threads"], 0, "threads started on import")


class TheCheckSees(unittest.TestCase):
    def test_a_module_that_works_on_import_is_seen(self):
        """the look itself: a module writing its CSV and printing on import is caught"""
        with tempfile.TemporaryDirectory() as root:
            Path(root, "noisy.py").write_text('open("out.csv", "w").write("x")\nprint("done")\n', encoding="utf-8")
            with tempfile.TemporaryDirectory() as tmp:
                p = subprocess.run([sys.executable, "-c", CHILD, root, "noisy"], cwd=root, capture_output=True,
                                   text=True, env={**os.environ, "TMP": tmp, "PYTHONDONTWRITEBYTECODE": "1"})
            r = json.loads(p.stdout.splitlines()[0])
            self.assertEqual([Path(f).name for f in r["files"]], ["out.csv"])
            self.assertEqual(r["output"], "done\n")


if __name__ == "__main__":
    unittest.main(verbosity=2)
