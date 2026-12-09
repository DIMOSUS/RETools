"""retools.core.resources through the consumers that need the equivalence sandbox (rt_equiv: Unicorn): a folder and
its ProjectResources give them the same journal; a journal outside the project folder is read, not the decoys of the
default names left in it. The fixtures are resources_test's (the core part, standard library only).

    .venv\\Scripts\\python.exe tests\\resources_consumers_test.py
"""
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE)]
import rt_equiv  # noqa: E402
from resources_test import DefaultLayout, Elsewhere  # noqa: E402
from retools.core import resources as R  # noqa: E402


class ConcreteDefaultLayout(DefaultLayout):
    def test_a_folder_and_its_resources_are_the_same_to_rt_equiv(self):
        self.assertEqual(rt_equiv.read_specs(R.ProjectResources(self.d)).keys(), rt_equiv.read_specs(self.d).keys())


class ConcreteJournalElsewhere(Elsewhere):
    def test_rt_equiv_reads_the_journal_not_the_decoys(self):
        self.assertEqual(set(rt_equiv.read_specs(self.res)), {0x00401000})


def load_tests(loader, tests, pattern):
    """this file's tests only: the fixtures' own (inherited) run in resources_test (core), not here a second time"""
    suite = unittest.TestSuite()
    for cls in (ConcreteDefaultLayout, ConcreteJournalElsewhere):
        suite.addTests(cls(n) for n in loader.getTestCaseNames(cls) if n in cls.__dict__)
    return suite

if __name__ == "__main__":
    unittest.main(verbosity=2)
