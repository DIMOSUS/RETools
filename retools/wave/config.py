"""What a wave works on (WaveConfig): the solution folder and its names (gen/solution.json), the RETools project (its
rt.json, the original program) and the project's own settings - rt.json "wave":

    solution      the solution folder, for rt wave run from elsewhere (else the current folder; --solution wins)
    title         what the guides call the program ("Game 1.2"; default: the program's file name)
    guide         the project's own notes for writers and reviewers, put at the end of both guides: a file of the
                  solution, "docs/page.md" or one section of it, "docs/page.md#Heading"
    strings       {"encoding": "cp1251", "letters": "А-Яа-яЁё"}: the program's 8-bit strings (default: ASCII only)
    call_trace    the function a catch handler calls to add a line to a call trace: a handler that only does that and
                  throws again is left out of a source (default: every handler is taken to change the outcome)
    throw         the function that throws (default: the database's _CxxThrowException)
    score_global  a global whose readers are counted per class (rt wave classes: "score"; a device, a renderer)
    com           {"sdk": folder of the DirectX 8 headers, "wrappers": {the solution's class: the SDK's interface}}
    build         a command (below) instead of the solution's own driver, tools/<driver>.py build <solution>
    release_check the checks of a built Release; smoke: a run of the program. land leaves out what is not set.
                  A check that prints JSON objects, each with its "verdict" (one document or one per line; other
                  lines around them are diagnostics), passes only when every verdict, those of its "checks" too, is
                  "passed" and the exit code is 0. "report": "json" requires such a report (none or a broken one
                  fails); "report": "exit" lets the exit code alone decide; without "report" a line that begins
                  with "{" makes the output a report, else the exit code decides

    registry_ref  a git ref (a tag) the evidence registry is closed at: validate checks the records' sources and headers
                  as that ref has them, while the solution's files go on changing (default: the files as they are)

A command is a list of words, or {"args": [...], "timeout": seconds}; {python} is RETools' interpreter, {solution},
{original} and {wave} the paths and the wave's name. Addresses are hexadecimal strings. A setting left out turns its
feature off, and the command that would use it says so; an unknown one is refused."""
import json
import os
import re
import sys
from pathlib import Path

from retools.core.naming import FILE as NAMING_FILE, Naming
from retools.rewrite.ownership import sha as sha256  # noqa: F401 (config.sha256: the wave's file hash)

ROOT = Path(__file__).resolve().parents[2]  # RETools
KEYS = {"solution", "title", "guide", "strings", "call_trace", "throw", "score_global", "com", "build",
        "release_check", "smoke", "registry_ref"}
COM_KEYS = {"sdk", "wrappers"}
STRING_KEYS = {"encoding", "letters"}


class WaveError(Exception):
    """a step that cannot go on: its message is the command's last line"""


def rows(path):
    """the objects of a .jsonl file ([] without it)"""
    p = Path(path)
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()] if p.exists() else []


def write_whole(path, text):
    """the file's text replaced at once (a file beside it, then renamed): a write that stops half-way leaves the old
    text"""
    p = Path(path)
    tmp = p.with_name(f".{p.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8", newline="\n")
        os.replace(tmp, p)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def write_rows(path, items):
    write_whole(path, "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in items))


def hex_address(v, what):
    if v is None:
        return None
    if not isinstance(v, str) or not re.fullmatch(r"0[xX][0-9a-fA-F]{1,8}", v):
        raise WaveError(f"rt.json wave.{what}: {v!r} is not a hexadecimal address")
    return int(v, 16)


def _known(d, keys, where):
    if not isinstance(d, dict):
        raise WaveError(f"rt.json {where}: an object is expected")
    extra = set(d) - keys
    if extra:
        raise WaveError(f"rt.json {where}: unknown {', '.join(sorted(extra))} (known: {', '.join(sorted(keys))})")
    return d


class WaveConfig:
    """cfg: the project's rt.json with its "name"; sol: the solution folder; rt: the rt module (None in tests: then
    nothing here talks to the database)"""

    def __init__(self, cfg, sol, rt=None):
        self.cfg, self.project, self.rt = cfg, cfg.get("name"), rt
        self.sol = Path(sol).resolve()
        self.naming = Naming.of_solution(self.sol)
        want = cfg.get("program") and Naming.of_config(cfg).namespace
        if want and self.naming.namespace != want:
            raise WaveError(f"{self.sol} is the solution of {self.naming.namespace!r}, not of this project's {want!r}")
        s = self.settings = _known(cfg.get("wave") or {}, KEYS, '"wave"')
        self.call_trace = hex_address(s.get("call_trace"), "call_trace")
        self.throw = hex_address(s.get("throw"), "throw")
        self.score_global = hex_address(s.get("score_global"), "score_global")
        self.strings = _known(s.get("strings") or {}, STRING_KEYS, "wave.strings")
        self.com = _known(s.get("com") or {}, COM_KEYS, "wave.com")
        self.title = s.get("title") or cfg.get("program") or self.project
        self.gen, self.include, self.src = self.sol / "gen", self.sol / "include", self.sol / "src"
        self.waves = self.sol / "build" / "waves"
        self.evidence = self.sol / "evidence"
        self._sha = None

    @classmethod
    def of(cls, cfg, sol=None, rt=None, cwd=None):
        """the solution: --solution, else the current folder when it is one, else rt.json wave.solution"""
        here = Path(cwd or Path.cwd())
        own = (cfg.get("wave") or {}).get("solution")
        pick = sol or (here if (here / "gen" / NAMING_FILE).exists() else own)
        if not pick:
            raise WaveError(f"{here} is not a solution of rt vsproj (no gen/{NAMING_FILE}): run from the solution folder, "
                            f"give --solution, or set \"wave\": {{\"solution\": ...}} in the project's rt.json")
        try:
            return cls(cfg, pick, rt)
        except FileNotFoundError as e:
            raise WaveError(str(e)) from None

    # ---- paths
    def wave(self, name):
        if not re.fullmatch(r"[A-Za-z0-9][\w.-]*", name or ""):
            raise WaveError(f"{name!r} is not a wave's name")
        return self.waves / name

    def have_wave(self, name):
        w = self.wave(name)
        if not w.is_dir():
            raise WaveError(f"no wave {name} in {self.waves}")
        return w

    def rel(self, p):
        return Path(p).resolve().relative_to(self.sol).as_posix()

    def wave_sources(self):
        """the src/ folders of every wave"""
        return [w / "src" for w in sorted(self.waves.iterdir()) if (w / "src").is_dir()] if self.waves.is_dir() else []

    # ---- the program
    @property
    def binary(self):
        b = self.cfg.get("binary")
        if not b:
            raise WaveError("rt.json names no binary: the original program's path")
        return Path(b)

    @property
    def original_sha256(self):
        if self._sha is None:
            self._sha = sha256(self.binary)
        return self._sha

    def bridge(self):
        return self.rt.start_bridge(self.cfg, quiet=True)

    @property
    def project_dir(self):
        return self.rt.project_dir(self.project)

    # ---- names
    @property
    def ns(self):
        """the solution's C++ namespace with its ::"""
        return self.naming.namespace + "::"

    def bare(self, name):
        """a qualified name without the solution's namespace"""
        return name.removeprefix("::").removeprefix(self.ns)

    def full(self, name):
        return name if name.startswith(self.ns) else self.ns + name

    @property
    def command(self):
        """rt wave as an agent types it, from the solution folder"""
        return f"{(ROOT / 'rt.cmd').as_posix()} -p {self.project}"

    def template(self, name, **tokens):
        """a guide or prompt of templates/ with this project's values and the given ones"""
        text = (Path(__file__).parent / "templates" / name).read_text(encoding="utf-8")
        values = {"TITLE": self.title, "SOLUTION": self.sol.as_posix(), "RT": self.command,
                  "PYTHON": Path(sys.executable).as_posix(), "BUILD_ERROR": self.naming.code,
                  "NOTES": self.guide_section(), **{k: str(v) for k, v in tokens.items()}}
        for k, v in values.items():
            text = text.replace(f"@{k}@", v)
        return self.naming.render(text).rstrip("\n") + "\n"

    def guide_section(self):
        """the project's own notes (wave.guide), with a heading of their own; "" without the setting"""
        g = self.settings.get("guide")
        if not g:
            return ""
        path, _, head = g.partition("#")
        p = self.sol / path
        if not p.is_file():
            raise WaveError(f"rt.json wave.guide: no {p}")
        text = p.read_text(encoding="utf-8")
        if head:
            m = re.search(r"^(#+)\s+" + re.escape(head) + r"\s*$\n(.*?)(?=^#{1,6}\s|\Z)", text, re.M | re.S)
            if m is None:
                raise WaveError(f"rt.json wave.guide: {path} has no section {head!r}")
            text = m.group(2)
        return f"\n## This project\n\n{text.strip()}\n"

    def argv(self, key, wave=""):
        """(words, timeout) of a command setting; None when it is not set"""
        c = self.settings.get(key)
        if not c:
            return None
        c = c if isinstance(c, dict) else {"args": c}
        _known(c, {"args", "timeout"} | ({"report"} if key == "release_check" else set()), f"wave.{key}")
        if c.get("report") not in (None, "json", "exit"):
            raise WaveError(f"rt.json wave.{key}: report {c['report']!r} (known: json, exit)")
        if not isinstance(c.get("args"), list) or not c["args"] or not all(isinstance(x, str) for x in c["args"]):
            raise WaveError(f"rt.json wave.{key}: a list of words is expected")
        values = {"python": sys.executable, "solution": str(self.sol), "wave": wave,
                  "original": str(self.cfg.get("binary") or "")}
        return [re.sub(r"\{(\w+)\}", lambda m: values.get(m.group(1), m.group(0)), x) for x in c["args"]], \
            c.get("timeout") or 1200
