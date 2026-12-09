"""rt_proven.TOOL_FILES - the files a proof's tool_sha256 is made of - holds every RETools module the checker's code
imports: equiv_static and equiv_contract and, transitively, each module of this repository an import statement of
theirs names (at the top or in a function). A module the checker reads its answers through (retools.core.abi, the
ABI model) changes what a proof says; one missing from the list would leave old proofs looking fresh after it
changed. The edges that are no part of a check are named here with why.

    .venv\\Scripts\\python.exe tests\\tool_files_test.py
"""
import ast
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import rt_proven  # noqa: E402

CHECKER = ("equiv_static", "equiv_contract")
NOT_THE_CHECK = {  # (importer, imported): why the imported module does not take part in a check
    ("equiv_static.py", "rt_proven"): "the stamp itself: tool_sha256, put on the verdict after the check",
    ("equiv_static.py", "rt_equiv"): "equiv_static.run, the CLI: the default exe's path",
    ("equiv_contract.py", "rt_proven"): "warm_key: the stamps a state kept on disk is found by, tool_sha256 itself",
}


def path_of(name):
    p = ROOT.joinpath(*name.split("."))
    for c in (p.with_suffix(".py"), p / "__init__.py"):
        if c.exists():
            return c
    return None


def own_imports(path):
    out = set()
    for n in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(n, ast.Import):
            out |= {a.name for a in n.names}
        elif isinstance(n, ast.ImportFrom) and n.module and not n.level:
            out |= {n.module} | {f"{n.module}.{a.name}" for a in n.names}
    return {m for m in out if path_of(m)}


def checker_modules():
    """{repository path: the module importing it} of the checker's modules"""
    seen, todo = {}, [(m, None) for m in CHECKER]
    while todo:
        m, by = todo.pop()
        key = path_of(m).relative_to(ROOT).as_posix()
        if key in seen:
            continue
        seen[key] = by
        todo += [(x, key) for x in own_imports(path_of(m)) if (key, x) not in NOT_THE_CHECK]
        todo += [(".".join(m.split(".")[:k]), key) for k in range(1, m.count(".") + 1)]  # its packages run too
    return seen


class ToolFiles(unittest.TestCase):
    def test_every_module_of_the_checker_is_in_tool_files(self):
        missing = {k: by for k, by in checker_modules().items() if k not in rt_proven.TOOL_FILES}
        self.assertEqual(missing, {}, "add them to rt_proven.TOOL_FILES (importer shown)")

    def test_tool_files_exist_and_are_the_checkers(self):
        mods = checker_modules()
        for n in rt_proven.TOOL_FILES:
            self.assertTrue((ROOT / n).is_file(), n)
            self.assertIn(n, mods, f"{n} in TOOL_FILES but no module of the checker imports it")

    def test_the_named_edges_are_still_there(self):
        for (importer, imported), why in NOT_THE_CHECK.items():
            self.assertIn(imported, own_imports(ROOT / importer), f"{importer} no longer imports {imported}: {why}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
