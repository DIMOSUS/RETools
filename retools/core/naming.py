"""The names a generated solution uses (rt vsproj, its build driver, the checkers that read its sources), one place.

Every name is derived from one prefix and the program header's name, so that one project's solution does not carry
another's names. A project sets them in rt.json ("solution" there is the solution folder's path):

    "naming": {"prefix": "GAME", "header": "game.h", "namespace": "game"}

and rt vsproj writes them to the solution's gen/solution.json, which the tools that only see the solution folder
read (Naming.of_solution; a solution folder without that file is refused, not guessed). Without the setting the prefix
is RT and the header and namespace are the program's name.
Any derived name can be set explicitly too (the keys below), for a solution whose files were named otherwise.

    prefix          RT              the macros: RT_REPLACE(addr, impl), RT_SELF_<addr>, RT_MEMBER(Class::Name);
                                    the build's error codes (RTR1, RTC4 ...) and the MSBuild properties (RTImageBase)
    header          <project>.h     gen/: the program's types, functions and globals with their addresses (C++17)
    namespace       <program>       the program header's namespace: the bridge names it after the program (only
                                    restated here; another value is refused)
    types_header    rttypes.h       gen/: the same, C++03, for rt match
    types_namespace <namespace>     the C++03 header's namespace
    asm_header      rtasm.h         gen/: the project's pinned inline-assembly helpers (rt.json match_asm_header)
    replace_header  rt_replace.h    include/: the REPLACE and MEMBER macros
    support_source  rt_support.cpp  src/: the CRT helpers the program does not have
    driver          rtbuild         tools/<driver>.py, gen/<driver>.json, gen/<driver>.props
    section         .rt             the section the C++ is merged into (at most 8 characters: .<prefix> cut to them)
"""
import json
import re
from dataclasses import dataclass, fields, replace
from pathlib import Path

DEFAULT_PREFIX = "RT"
FILE = "solution.json"  # gen/<FILE>: the naming of a solution


def program_namespace(program):
    """the program header's namespace as the bridge names it (RtBridge cIdent of the program's name without its
    extension, lower case)"""
    r = re.sub(r"[^A-Za-z0-9_]", "_", re.sub(r"\.[^.]*$", "", Path(program).name).replace("::", "__"))
    return ("_" + r if not r or r[0].isdigit() else r).lower()


@dataclass(frozen=True)
class Naming:
    prefix: str = DEFAULT_PREFIX
    header: str = "program.h"
    namespace: str = "program"
    types_header: str = ""
    types_namespace: str = ""
    asm_header: str = ""
    replace_header: str = ""
    support_source: str = ""
    driver: str = ""
    section: str = ""

    def __post_init__(self):
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", self.prefix):
            raise ValueError(f"solution prefix {self.prefix!r}: letters and digits, a letter first")
        low = self.prefix.lower()
        for k, v in (("types_header", f"{low}types.h"), ("types_namespace", self.namespace),
                     ("asm_header", f"{low}asm.h"), ("replace_header", f"{low}_replace.h"),
                     ("support_source", f"{low}_support.cpp"), ("driver", f"{low}build"), ("section", f".{low[:7]}")):
            if not getattr(self, k):
                object.__setattr__(self, k, v)
        if len(self.section) > 8:
            raise ValueError(f"section name {self.section!r} is longer than 8 characters")

    # ---- macros and their patterns
    @property
    def replace(self):
        return f"{self.prefix}_REPLACE"

    @property
    def member(self):
        return f"{self.prefix}_MEMBER"

    def self_define(self, ea):
        """the define a source that defines the function at ea gets (the header then leaves its declaration out)"""
        return f"{self.prefix}_SELF_{ea:08x}"

    @property
    def self_prefix(self):
        return f"{self.prefix}_SELF_"

    def replace_re(self):
        """REPLACE lines: group 1 the address (hex digits)"""
        return re.compile(r"^\s*" + self.replace + r"\s*\(\s*0x([0-9A-Fa-f]{1,8})\s*,", re.M)

    def replace_line(self, ea, impl):
        return f"{self.replace}({ea:#010x}, {impl});"

    @property
    def code(self):
        """the build's error code prefix: <code>R1, <code>C4 ..."""
        return self.prefix

    @property
    def driver_script(self):
        return f"tools/{self.driver}.py"

    @property
    def driver_json(self):
        return f"{self.driver}.json"

    @property
    def driver_props(self):
        return f"{self.driver}.props"

    # ---- persistence
    def as_dict(self):
        return {f.name: getattr(self, f.name) for f in fields(self)}

    def render(self, text):
        """a template's @TOKENS@ replaced by this naming"""
        tokens = {"@PREFIX@": self.prefix, "@prefix@": self.prefix.lower(), "@HEADER@": self.header,
                  "@NAMESPACE@": self.namespace, "@TYPES_HEADER@": self.types_header,
                  "@TYPES_NAMESPACE@": self.types_namespace, "@ASM_HEADER@": self.asm_header,
                  "@REPLACE_HEADER@": self.replace_header, "@SUPPORT_SOURCE@": self.support_source,
                  "@DRIVER@": self.driver, "@SECTION@": self.section}
        for k, v in tokens.items():
            text = text.replace(k, v)
        return text

    def write(self, sol):
        p = Path(sol) / "gen" / FILE
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.as_dict(), indent=1) + "\n", encoding="utf-8")

    @classmethod
    def of_dict(cls, d, project=None):
        d = dict(d or {})
        name = project or "program"
        d.setdefault("namespace", re.sub(r"\W", "_", name))
        d.setdefault("header", f"{d['namespace']}.h")
        known = {f.name for f in fields(cls)}
        unknown = set(d) - known
        if unknown:
            raise ValueError(f"unknown solution naming keys: {', '.join(sorted(unknown))}")
        return cls(**d)

    @classmethod
    def of_config(cls, cfg):
        """a project's naming: rt.json "naming"; the header and namespace default to the program's name (as the
        bridge's header export names its namespace), else the project's"""
        program = cfg.get("program")
        name = program_namespace(program) if program else cfg.get("name")
        nm = cls.of_dict(cfg.get("naming"), name)
        if program and nm.namespace != name:
            raise ValueError(f"naming namespace {nm.namespace!r}: the program header's namespace is {name!r} "
                             f"(the bridge names it after the program)")
        return nm

    @classmethod
    def of_solution(cls, sol, cfg=None, default=False):
        """a solution's naming: its gen/solution.json, else the project's (cfg); else (default) the defaults for a
        folder that has no gen/ yet (no solution: nothing in it was named otherwise). FileNotFoundError otherwise -
        a solution's gen/ without the file (one made before it was written) gets no guessed names: run rt vsproj"""
        p = Path(sol) / "gen" / FILE
        if p.exists():
            return cls.of_dict(json.loads(p.read_text(encoding="utf-8")))
        if cfg is not None:
            return cls.of_config(cfg)
        if default and not p.parent.is_dir():
            return cls()
        raise FileNotFoundError(f"no {p}: not a solution of rt vsproj, or made before its naming was written "
                                f"(run rt vsproj once to write it)")

    def with_(self, **kw):
        return replace(self, **kw)
