# Tests

One command runs everything RETools can test on this machine:

```
.venv\Scripts\python.exe tests\run.py                  # the core profile: nothing to install, seconds
.venv\Scripts\python.exe tests\run.py analysis msvc dotnet debugger ghidra   # or: all
.venv\Scripts\python.exe tests\run.py static symex -k scale    # suites by name, tests by a part of the name
.venv\Scripts\python.exe tests\run.py --doctor         # what is here and which suites can run
.venv\Scripts\python.exe tests\run.py --list           # the suites selected and what they need; nothing runs
```

Profiles: `core`, `analysis`, `ghidra`, `msvc`, `dotnet`, `debugger` (and `all`). `--doctor` reports the capabilities Ghidra, MSVC,
dotnet, unicorn, pypcode, z3, netkit and the selftest project, and which suites can run. See `run.py --help` for `-j`, `-v`,
`--keep`.

Each suite runs in its own process with its own temporary folder; the run prints tests and scenarios run, skips with their
reasons, and known failures.

**Exit codes**: 0 all passed; 1 a failure (also a known failure that now passes: its mark goes with the fix); 2 nothing selected, an
unknown name, or a capability a selected suite needs is missing (nothing runs then: a run that skipped what it could not do is not
a green run). Known failures are listed in `KNOWN` in `tests\run.py` or marked `@unittest.expectedFailure`; they run every time.

## What needs what

- **Core**: no installation. Unit tests of the journal, naming, admission, build plan, in-place update, formats, ABI model, resources,
  bridge cache, the wave pipeline, the RenderDoc layouts and most checker pieces on made-up programs (`tests\pe_fixture.py` makes
  its own PE32 image).
- **Ghidra** (`setup.cmd` is enough): `tests\integration.py` runs only by name (`run.py integration`) on a copy of the `selftest`
  database (`setup.cmd --selftest`; any project made by `rt new` from an x86 program works with `--project <name>`). It covers writes
  of every kind and `--dry`, bridge restart, undo and its refusals, rebuilding a database from the journal on a fresh import,
  refusing a journal of another program or image base, register prototypes, `merge`/`gaps`, `abi`, `cases`, `deps`, the header's
  adapters, the MCP server over stdio, coverage import and progress tags. Also `tests\callsites.py` (indirect calls) and
  `tests\collector_exceptions.py` (the collector with `DebugBreak()` in `__try/__except`).
- **MSVC**: header compile (`tests\compile_header.py`), compile and link tests, the solution generator, equivalence sandbox tests.
- **dotnet**: `tests\net_test.py`. **debugger**: the coverage collector and snapshot capture against programs the tests build.
- Optional packages: unicorn (`setup.cmd --equiv`), `pypcode`, `z3-solver`, `capstone`, `pefile` for the checkers.

## What is not here

Checks that need a real program (its binary, a project, a solution built from it) are not part of RETools: they live with that
program's project as its own local tests (`--doctor` lists what it finds).

Ghidra refuses project folders under a path with a `.`-element: a worktree in `.claude\worktrees\` cannot import, so the Ghidra
profile needs a checkout outside such folders (`--doctor` says so).
