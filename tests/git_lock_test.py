"""Tests of git_lock.py on a throwaway repository: the lock between two owners, a commit of only the named paths, a
repository given relative to the directory the script runs in.

    .venv\\Scripts\\python.exe tests\\git_lock_test.py
"""
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "git_lock.py"


def git(repo, *a):
    return subprocess.run(["git", "-C", str(repo), *a], capture_output=True, check=True).stdout.decode().strip()


class GitLockTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.repo = self.tmp / "work" / "repo"
        self.repo.mkdir(parents=True)
        git(self.repo, "init", "-q")
        git(self.repo, "config", "user.email", "t@t")
        git(self.repo, "config", "user.name", "t")
        for n in ("a", "b"):
            (self.repo / n).write_text(n + "\n")
        git(self.repo, "add", "a", "b")
        git(self.repo, "commit", "-qm", "init")
        self.msg = self.tmp / "msg.txt"
        self.msg.write_text("only a\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_lock(self, *a, cwd=None):
        return subprocess.run([sys.executable, str(SCRIPT), *a], capture_output=True, text=True, cwd=cwd or self.tmp)

    def test_lock_between_owners(self):
        self.assertEqual(self.run_lock("acquire", str(self.repo), "--owner", "s1").returncode, 0)
        self.assertEqual(self.run_lock("acquire", str(self.repo), "--owner", "s2", "--wait", "1").returncode, 2)
        self.assertNotEqual(self.run_lock("release", str(self.repo), "--owner", "s2").returncode, 0)
        self.assertEqual(self.run_lock("acquire", str(self.repo), "--owner", "s1").returncode, 0)  # its own again
        self.assertEqual(self.run_lock("release", str(self.repo), "--owner", "s1").returncode, 0)
        self.assertIn("not locked", self.run_lock("status", str(self.repo)).stdout)

    def test_commit_only_the_paths_from_a_relative_repository(self):
        (self.repo / "a").write_text("a2\n")
        (self.repo / "b").write_text("b2\n")
        git(self.repo, "add", "b")  # another session's, staged in the shared index
        r = self.run_lock("commit", "work/repo", "--owner", "s1", "-F", str(self.msg), "a")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(git(self.repo, "show", "--name-only", "--format=%s", "HEAD").split(), ["only", "a", "a"])
        self.assertEqual(git(self.repo, "status", "--short"), "M  b")  # still staged, not committed
        self.assertIn("not locked", self.run_lock("status", "work/repo").stdout)  # taken and released by commit


class GitLockRemoveTest(GitLockTest):
    def test_commit_a_removed_folder(self):
        (self.repo / "d").mkdir()
        (self.repo / "d" / "x").write_text("x\n")
        git(self.repo, "add", "d")
        git(self.repo, "commit", "-qm", "d")
        import shutil
        shutil.rmtree(self.repo / "d")
        r = self.run_lock("commit", str(self.repo), "--owner", "s1", "-F", str(self.msg), "d")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(git(self.repo, "ls-files", "d"), "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
