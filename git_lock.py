"""A commit lock for sessions sharing one checkout, and a commit of only the named paths.

Several agent sessions edit one working tree and share its index: a plain `git add` + `git commit` of one of them takes
what another has staged. The rules (docs/architecture.md, "Sessions sharing a checkout"): a session commits under the repository's
lock, commits only its own paths and hunks through this script's temporary index, never stages into the shared index,
and releases the lock when it is done with git.

    python git_lock.py acquire <repo> --owner <name> [--wait 600]
    python git_lock.py status  <repo>
    python git_lock.py commit  <repo> --owner <name> -F <message file> <path>...
    python git_lock.py release <repo> --owner <name>

The lock is <the repository's common git dir>/agent-commit.lock (worktrees of one repository share it): JSON with the
owner, the time and what for. `acquire` waits for another owner's lock (exit 2 when it is still held after --wait
seconds); the same owner's lock is taken again. `commit` builds the commit from HEAD plus the working tree's content of
the paths (a path gone from the working tree is removed), in a temporary index, moves the branch only if HEAD is still
what it started from, and sets the shared index's entries of those paths to the new HEAD - nothing else of the shared
index changes. It takes the lock itself when the owner does not hold it, and releases what it took.
"""
import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

LOCK = "agent-commit.lock"
STALE = 30 * 60  # seconds: a lock older than this is shown as stale (broken only with --break, after asking its owner)


def git(repo, *a, env=None, inp=None, check=True):
    r = subprocess.run(["git", "-C", str(repo), *a], capture_output=True, env=env, input=inp)
    if check and r.returncode:
        sys.exit(f"git {' '.join(a)}: {r.stderr.decode(errors='replace').strip()}")
    return r.stdout.decode("utf-8", errors="replace").strip()


def lock_path(repo):
    d = Path(git(repo, "rev-parse", "--git-common-dir"))
    return ((d if d.is_absolute() else Path(repo) / d) / LOCK).resolve()


def holder(p):
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def describe(h):
    age = time.time() - h.get("since", 0)
    return (f"held by {h.get('owner')} for {int(age // 60)} min ({h.get('what') or 'no reason given'})"
            + (" - STALE: ask its owner before --break" if age > STALE else ""))


def acquire(repo, owner, what="", wait=600, brk=False):
    """True if this call took the lock, False if the owner held it already; exits 2 if another holds it"""
    p = lock_path(repo)
    deadline = time.time() + wait
    shown = None
    while True:
        try:
            fd = os.open(p, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            h = holder(p) or {}
            if h.get("owner") == owner:
                return False
            if brk:
                print(f"breaking the lock {describe(h)}")
                p.unlink(missing_ok=True)
                continue
            if h != shown:
                print(f"waiting: {p} {describe(h)}", flush=True)
                shown = h
            if time.time() >= deadline:
                sys.exit(2)
            time.sleep(2)
            continue
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"owner": owner, "since": time.time(), "what": what, "pid": os.getpid()}, f)
        print(f"locked {p} for {owner}")
        return True


def release(repo, owner):
    p = lock_path(repo)
    h = holder(p)
    if h is None:
        print("not locked")
        return
    if h.get("owner") != owner:
        sys.exit(f"{p} {describe(h)}: not {owner}'s to release")
    p.unlink()
    print(f"released {p}")


def commit(repo, owner, message, paths):
    took = acquire(repo, owner, what="commit " + " ".join(paths), wait=600)
    try:
        h = holder(lock_path(repo)) or {}
        if h.get("owner") != owner:
            sys.exit("the lock is not held by " + owner)
        top = Path(git(repo, "rev-parse", "--show-toplevel"))
        rel = [Path(os.path.relpath(Path(repo, x).resolve(), top)).as_posix() for x in paths]
        head = git(repo, "rev-parse", "HEAD")
        tmp = lock_path(repo).with_name(f"index.agent-{os.getpid()}")
        env = dict(os.environ, GIT_INDEX_FILE=str(tmp))
        try:
            git(top, "read-tree", head, env=env)
            for r in rel:
                if (top / r).exists():
                    git(top, "add", "--", r, env=env)
                else:
                    git(top, "rm", "-r", "-q", "--cached", "--ignore-unmatch", "--", r, env=env)  # a file or a folder
            tree = git(top, "write-tree", env=env)
        finally:
            tmp.unlink(missing_ok=True)
        if tree == git(top, "rev-parse", head + "^{tree}"):
            sys.exit("nothing to commit in " + " ".join(rel))
        c = git(top, "commit-tree", tree, "-p", head, "-F", str(Path(message).resolve()))
        branch = git(top, "symbolic-ref", "-q", "HEAD", check=False) or "HEAD"
        git(top, "update-ref", "-m", "git_lock commit", branch, c, head)  # refused if HEAD moved meanwhile
        git(top, "reset", "-q", "HEAD", "--", *rel)  # the shared index's entries of these paths: the new HEAD
        print(git(top, "show", "--stat", "--format=%h %s", c))
    finally:
        if took:
            release(repo, owner)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=["acquire", "release", "status", "commit"])
    ap.add_argument("repo")
    ap.add_argument("paths", nargs="*")
    ap.add_argument("--owner")
    ap.add_argument("--what", default="")
    ap.add_argument("--wait", type=int, default=600)
    ap.add_argument("--break", dest="brk", action="store_true")
    ap.add_argument("-F", dest="message")
    a = ap.parse_args()
    # git runs with -C <the top>: a relative repository (its lock, its temporary index) would be read from there
    a.repo = str(Path(a.repo).resolve())
    if a.action != "status" and not a.owner:
        ap.error("--owner is required")
    if a.action == "status":
        h = holder(lock_path(a.repo))
        print(describe(h) if h else "not locked")
    elif a.action == "acquire":
        acquire(a.repo, a.owner, a.what, a.wait, a.brk)
    elif a.action == "release":
        release(a.repo, a.owner)
    else:
        if not a.message or not a.paths:
            ap.error("commit needs -F <message file> and the paths")
        commit(a.repo, a.owner, a.message, a.paths)


if __name__ == "__main__":
    main()
