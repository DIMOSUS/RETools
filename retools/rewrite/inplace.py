"""rt vsproj's solution updated in place: the run makes the new solution in a stage - a copy of the solution's own
files next to it (<solution>.rt-stage), every write and delete of the run there - and at its end the solution is
brought to it: a file written only where its bytes differ (an unchanged one keeps its time: MSBuild rebuilds only
what changed), a file deleted only where the run no longer makes it, a file the run moved (the same bytes, another
path: a hand-edited one to src/user_kept) moved. A run that fails leaves the solution as it was; a file of the solution
changed by another hand while the run went (its size or time) stops the swap before it writes anything, the stage
kept for a look. A swap an OS error stops half way (a file another process holds open without sharing its delete) is
undone: every file it replaced, deleted or moved was put aside first (<solution>.rt-backup-<pid>) and goes back -
SwapFailed, the stage kept; an undo that fails too says so and keeps the files put aside (review 09f60da #5). One run at a time on a solution (an OS lock on <solution>.rt-stage.lock, held from the copy to the
swap, gone with its process): another refuses at once (Busy); each run has a stage of its own
(<solution>.rt-stage-<pid>), and one a dead run left is removed by the next.

Not copied, not touched: the build's outputs and the editors' state (OUTSIDE: build/, .vs/, .git/, *.log, *.user).

Standard library only."""
import fnmatch
import hashlib
import os
import shutil
from pathlib import Path

OUTSIDE = ("build", ".vs", ".git", "*.log", "*.user")  # top-level names the run neither reads nor owns


class Changed(Exception):
    """the solution changed during the run: nothing was written"""


class Busy(Changed):
    """another run updates the solution: this one did not start"""


class SwapFailed(Changed):
    """the swap stopped on an OS error: what it did was undone (or, said so, could not be - the files put aside kept)"""


def _lock(f):
    """an OS lock on the first byte of the open file f, not waited for; False when another process holds it"""
    try:
        import msvcrt
        f.seek(0)
        msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
    except ImportError:
        import fcntl
        try:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return False
    except OSError:
        return False
    return True


def _unlock(f):
    try:
        import msvcrt
        f.seek(0)
        msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
    except ImportError:
        import fcntl
        fcntl.flock(f.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass


def _outside(rel):
    top = rel.split("/", 1)[0]
    return any(fnmatch.fnmatch(top, p) for p in OUTSIDE)


def files(root, folders=None):
    """{posix path under root: Path} of root's files but OUTSIDE; folders (a set): their folders' paths added"""
    root = Path(root)
    out = {}
    for dirpath, dirs, names in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        if rel_dir != "." and _outside(rel_dir):
            dirs[:] = []
            continue
        dirs[:] = [d for d in dirs if not (rel_dir == "." and _outside(d))]
        if folders is not None and rel_dir != ".":
            folders.add(rel_dir)
        for n in names:
            rel = n if rel_dir == "." else f"{rel_dir}/{n}"
            if not _outside(rel):
                out[rel] = Path(dirpath) / n
    return out


def _stamp(p):
    st = p.stat()
    return st.st_size, st.st_mtime_ns


def _sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


class Staged:
    """with Staged(out) as stage: the run writes in stage.dir; stage.commit() brings out to it (Changed: nothing
    written). Leaving without commit - an exception - removes the stage, out as it was"""

    def __init__(self, out, said=print):
        self.out = Path(out)
        self.dir = self.out.with_name(f"{self.out.name}.rt-stage-{os.getpid()}")
        self.lock = self.out.with_name(self.out.name + ".rt-stage.lock")
        self.said = said
        self.keep = False
        self.f = None

    def __enter__(self):
        self.lock.parent.mkdir(parents=True, exist_ok=True)
        self.f = open(self.lock, "a+b")
        if not _lock(self.f):
            self.f.close()
            self.f = None
            raise Busy(f"another rt vsproj updates {self.out} (it holds {self.lock}) - this one did not start")
        try:
            for old in self.out.parent.glob(f"{self.out.name}.rt-stage-*"):  # of runs that are gone (the lock)
                shutil.rmtree(old, ignore_errors=True)
            self.dir.mkdir(parents=True)
            self._copy()
        except BaseException:
            self.__exit__(None, None, None)
            raise
        return self

    def _copy(self):
        self.before = {}  # what the stage was copied from: {rel: (size, mtime_ns)}
        folders = set()
        for rel, p in files(self.out, folders).items():
            to = self.dir / rel
            to.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, to)
            self.before[rel] = _stamp(p)
        for rel in folders:  # empty folders too: the run may look at them
            (self.dir / rel).mkdir(parents=True, exist_ok=True)

    def __exit__(self, kind, value, tb):
        if not self.keep and self.dir.exists():
            shutil.rmtree(self.dir, ignore_errors=True)
        if self.f is not None:
            _unlock(self.f)
            self.f.close()
            self.f = None
        return False

    def plan(self):
        """(write [rel], delete [rel], move [(from rel, to rel)]) that bring out to the stage"""
        new, now = files(self.dir), files(self.out)
        write, gone = [], [rel for rel in now if rel not in new]
        added = []
        for rel, p in sorted(new.items()):
            if rel not in now:
                added.append(rel)
            elif p.stat().st_size != now[rel].stat().st_size or p.read_bytes() != now[rel].read_bytes():
                write.append(rel)
        by_sha = {}  # the old bytes a new file may be: of a file gone, or of one written anew (moved, then written)
        for rel in gone + write:
            by_sha.setdefault(_sha(now[rel]), []).append(rel)
        move = []
        for rel in added:
            olds = by_sha.get(_sha(new[rel]))
            if olds:
                move.append((olds.pop(0), rel))
            else:
                write.append(rel)
        moved_from = {a for a, _ in move}
        return sorted(write), sorted(r for r in gone if r not in moved_from), move

    def commit(self):
        """out brought to the stage; Changed (nothing written, the stage kept) when a file of out it would touch, or
        any file of out, is not what the stage was copied from. Returns (written, deleted, moved) counts"""
        now = files(self.out)
        changed = sorted(rel for rel in set(now) | set(self.before)
                         if rel not in now or rel not in self.before or _stamp(now[rel]) != self.before[rel])
        if changed:
            self.keep = True
            raise Changed(f"the solution changed while rt vsproj ran ({len(changed)} files: "
                          + ", ".join(changed[:5]) + ("..." if len(changed) > 5 else "")
                          + f") - nothing written; the run's solution is in {self.dir}")
        write, delete, move = self.plan()
        aside = self.out.with_name(f"{self.out.name}.rt-backup-{os.getpid()}")  # the old files until the swap is done
        undo = []  # (where a file is now, where it goes back), in the order done

        def put(a, b):
            Path(b).parent.mkdir(parents=True, exist_ok=True)
            os.replace(a, b)
            undo.append((b, a))
        try:
            for a, b in move:
                put(self.out / a, self.out / b)
            for rel in write:
                to = self.out / rel
                to.parent.mkdir(parents=True, exist_ok=True)
                tmp = to.with_name(to.name + ".rt-tmp")
                shutil.copyfile(self.dir / rel, tmp)
                try:
                    if to.exists():
                        put(to, aside / rel)
                    put(tmp, to)
                finally:
                    tmp.unlink(missing_ok=True)
            for rel in delete:
                put(self.out / rel, aside / rel)
        except BaseException as e:  # an OS error, or anything else half way (Ctrl+C): undone all the same
            self.keep = True
            left = []
            for now, back in reversed(undo):  # (a file written goes back to its .rt-tmp, its old one in its place)
                try:
                    os.replace(now, back)
                except OSError as e2:
                    left.append(f"{now} -> {back}: {e2}")
                    continue
                if Path(back).name.endswith(".rt-tmp"):
                    Path(back).unlink(missing_ok=True)  # (put back already: a failure here is no file left out)
            if left:
                raise SwapFailed(f"the swap stopped ({e!r}) and could not all be undone - the solution is PARTLY the "
                                 f"run's: {len(left)} files not put back (first: {left[0]}); the old files are in "
                                 f"{aside}, the run's solution in {self.dir}") from e
            shutil.rmtree(aside, ignore_errors=True)
            if not isinstance(e, OSError):
                raise
            raise SwapFailed(f"the swap stopped ({e}) - undone, the solution as it was; the run's solution is in "
                             f"{self.dir}") from e
        shutil.rmtree(aside, ignore_errors=True)
        kept_dirs, now_dirs = set(), set()
        files(self.dir, kept_dirs)
        files(self.out, now_dirs)
        for rel in sorted(now_dirs - kept_dirs, key=lambda r: -r.count("/")):  # the run's folders gone, when empty
            d = self.out / rel
            if not any(d.iterdir()):
                d.rmdir()
        self.said(f"rt vsproj: the solution updated in place - {len(write)} files written, {len(delete)} deleted, "
                  f"{len(move)} moved, the rest as they were")
        return len(write), len(delete), len(move)
