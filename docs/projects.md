# Projects, `rt.json` and the journal

A **project** is one program (an exe or a DLL) with its Ghidra database, its journals of edits and its derived files. All
live in `projects\<name>\` (not in git, except what you choose to commit: the journals).

## Creating a project

```
rt new demo C:\Demo\game.exe          # import + Ghidra auto-analysis (minutes for a big exe)
rt use demo                           # the default project: written to .current
```

The project is chosen by `-p <name>`, else the `RT_PROJECT` environment variable, else `rt use`. `.current` is shared by
every chat and shell: another session's `rt use` changes it for you too, so agents working in parallel should pass `-p` or
set `RT_PROJECT`.

- **DLLs**: one project each (`rt new demo_common ...\common.dll`).
- **A packed exe** (PECompact, UPX ...) is beyond Ghidra: take a dump at the entry point first, then
  `rt new <name> <dump.bin> --lang x86:LE:32:default --cspec windows`. For RTTI give `msvc_rtti.py <dump> --base 0x400000
  --code <lo>-<hi>`: the packer's section covers the whole image, so the code bounds are yours to give.
- **An existing Ghidra database** is attached without an import:
  `rt attach demo --dir C:/re/ghidra --gpr Demo --program game.exe --journal C:/re/names/demo_names.csv`.
  An existing project name is refused; `--force` replaces it: the old bridge is stopped (its clients lose the connection)
  and, when the database differs, the old history (`undo.jsonl`, `notes.jsonl`, `progress.json`, `coverage\`, a journal kept
  in the project folder) moves to `projects\<name>\replaced-<time>\`.
- **Names from RTTI** (MSVC x86): `.venv\Scripts\python.exe scripts\msvc_rtti.py game.exe -o projects\demo`, then
  `rt apply projects\demo\game_rtti.csv`: thousands of class, vftable and virtual-function names in seconds.

## Files of a project

| Path | What |
|---|---|
| `projects\<name>\rt.json` | the project: Ghidra directory, project and program, binary path, journal path, settings (below) |
| `projects\<name>\ghidra\` | the database (projects made by `rt new`) |
| `names.csv`, `names_*.csv`, `names_types.h` | the default journal ([format](formats.md#the-journal)) |
| `undo.jsonl`, `notes.jsonl`, `progress.json`, `coverage\` | undo history, notes, rewrite tracking, coverage runs |
| `bridge.log`, `bridge.state.json`, `bridge.start.lock` | Ghidra's log, the live bridge's port/token, the start lock |
| `bridge_cache\` | the bridge's answers kept for the checkers (`rt doctor --prune-cache` removes unused files; `RT_BRIDGE_CACHE=0` turns it off) |
| `golden\`, `rebuild_check.md` | the kept fresh import and the report of `rt rebuild-check` |
| `equiv\`, `match\` | snapshots, boundary table and verdict records; matched sources and proof records ([verification](verification.md), [reconstruction](reconstruction.md)) |

Paths in `rt.json` are absolute. When a project folder moves to another machine, fix them.

## `rt.json` settings

Written by `rt new`/`rt attach`; the rest are added by hand. A key that is missing turns its feature off or uses the default.

| Key | Meaning |
|---|---|
| `journal` | the names journal; the other journal files are named after its stem. May be anywhere and have any name |
| `binary`, `program`, `ghidra_dir`, `ghidra_project` | the program and where its database is |
| `solution` | the solution folder of `rt vsproj` (default for `rt equiv run --src`) |
| `naming` | `{"prefix", "header", "namespace", ...}`: names in a generated solution ([reconstruction](reconstruction.md#names-in-a-solution)) |
| `match_cl`, `match_link`, `match_flags` | the program's own compiler, linker and flags for `rt match` |
| `match_asm_header`, `match_runtime` | pinned inline-assembly header and CRT helper addresses for `rt match` |
| `crt_aliases`, `crt_names`, `format_functions` | CRT functions the database names otherwise; the program's own printf-like functions |
| `equiv_partial` | `true`: `rt vsproj` also takes equivalences that did not run every block (default: refused) |
| `wave` | settings of `rt wave` ([retools/wave/README.md](../retools/wave/README.md)) |

## The journal

Every edit through the bridge is appended to the project's journal after the database was saved. The journal is the text
source of truth (keep it in git); the database is a working copy. If the journal cannot be written, the answer carries
`journal_error` and the CLI warns.

**Rebuild a database from the journal:**

```
rt new <name2> <exe>
rt -p <name2> apply <rtti.csv> projects\<name>\names*.csv projects\<name>\names_types.h
```

`rt apply` recognises each file's kind by itself (the `.h` extension, the CSV header) and replays in the order types, names,
data, signatures, call sites, comments whatever order the files were given in, in batches of 500, each edit in its own
transaction. It does not write to the journal unless `--journal` is given, so a replay does not duplicate lines.

**Binding to the program.** A new journal file starts with `# program <name> sha256 <hash> base <base>` (`// ...` in
`_types.h`). `rt apply` refuses a journal whose hash is another build (the same address in another build is another
function) or whose image base differs: `--rebase` moves the addresses by the difference, `--force` applies as they are.
Journals without the line are applied unchecked.

**Another build of the program** (another version, compiler or port) is a project of its own; `rt pair` says which of its
functions and globals are which of the first one's:

```
rt -p new pair match old             # pairs.tsv, globals.tsv, inconsistent.tsv, stats.txt in projects\new\pair\old\
rt -p new pair diff old --source-export D:\exp\old --export D:\exp\new   # classes.tsv + diff\<address>.diff
```

`match` takes both function lists from the bridges (or from files: `--source-funcs`, `--funcs`, as `rt functions -l N`
prints them or RtExportDecomp's `functions.tsv`) and pairs them by what a compiler does not change: strings, imports, float
constants, distinctive immediates, then the call graph, the globals the pairs agree on and the object files' order
(`retools\pair\match.py` has the passes). A pair is a likeness, not a proof: `inconsistent.tsv` lists those whose paired
callees disagree. `diff` compares each pair's decompilations (`rt script ghidra_scripts\RtExportDecomp.java <dir>` per
project, bridge stopped) with Ghidra's own names numbered and the other build's addresses named after the pairs, and
classes it `same`, `layout` (only struct offsets differ), `library`, `consts` or `structure`. `--library Crt,Stl` keeps
the library's namespaces out of all three.

`rt -p new pair port old` carries `old`'s journals over by the pairs into `projects\new\pair\old\port\`: `names.csv`
(each paired function's name with its plate's description and a tag of where it came from and how sure the pair is -
`medium` for an anchor or a pair with a neighbour in address order, `low` for the rest; mapped globals' labels),
`signatures.csv` (the old placement: `rt abi --conflicts` then shows where the new code puts the parameters),
`callsites.csv` (indirect calls, the i-th to the i-th, when both functions have as many), `data.csv` and `types.h`, each
with the new program's identity line. A function named in `new` already, a name two pairs give, library and unnamed
functions are left out; `--strict` keeps only `medium`. Review them, then `rt -p new apply projects\new\pair\old\port\*`.

Two more look further:
- `rt -p new pair gaps old` - for each function of `new` left unpaired, the unpaired functions of `old` between the
  partners of its paired neighbours (`gaps.tsv`; `single` - one candidate, alone in its gap): the linker keeps the order
  inside an object file. A candidate is a place to look - read both, then add the pair to `pairs.tsv`.
- `rt -p new pair shifts old` - where struct layouts moved: for the pairs whose `old` prototype takes `T *` first, the
  `[reg+disp]` offsets only one side uses vote for a shift of `T`'s field (`shifts.txt`: `Ship (9 pairs): 0x58+0x8x6`
  - the field at +0x58 is at +0x60, six pairs agree). Hints to check in the code, not a layout.

**`rt rebuild-check`** proves the journals are the source of truth: it imports the project's binary afresh (kept in
`<project>\golden` while the binary's SHA-256 matches, so a check takes minutes; `--fresh` imports again), replays every
journal, dumps both databases through their bridges and compares functions (bounds, signature, storage, purge), symbols,
comments, data, types (Ghidra's own arrays and `/rt_auto` placeholders aside), code outside functions and data references.
The report is `<project>\rebuild_check.md`; exit 3 when different.

## Tracking a rewrite

`projects\<name>\progress.json` keeps per function `todo` / `rewritten` / `verified` / `skip`, where the new code lives and
which runs verified it.

- By hand: `rt mark <addr> verified --where src\sound.cpp:120 --by night,water`.
- From code: `rt progress --scan <folder>` reads tags in any sources: `RT: rewritten 0x4DD510`,
  `RT: verified 0x4DD510 by night,water`. A tag with an address outside functions goes to the error list with file and line.
- `rt progress` prints counts by status, the share rewritten (thunks excluded) and **doubts**: "verified by run X", but by
  coverage X never entered the function, so that run did not check it.

## Coverage

`rt coverage collect <run> --launch "<command>" [--cwd D] [--seconds S] [--kill]` (or `--pid N`) runs an own collector
(`cov_collect.py`, Windows Debug API, no code inside the program): a one-shot breakpoint at every function entry of the
module, the byte restored and the address recorded on the first hit. Results go to `coverage\<run>.json` (a run name is a
file name: letters, digits, `_ . -`).

- The module is found by the program's name (`--module` for another, e.g. a DLL); ASLR is handled; 32-bit (WOW64) and
  64-bit processes work. The program's own exceptions (`int3`, `DebugBreak()`) go to its handlers.
- On `--seconds` or Ctrl+C the bytes are restored and the debugger detaches (the process lives on; `--kill` ends it).
- `rt coverage import <run> <file>` takes a text list of addresses (`0x401000`, `module+0x1000`) or a DynamoRIO drcov log:
  for a game with its own replay system it is easier to collect from inside with your own mod.
- `rt coverage of <addr>`, `rt coverage stats`; `rt summary` shows coverage of a function.
- If a breakpoint cannot be taken out (byte not written back, thread not rewound), collecting stops with `error` and exit 1
  rather than let the program run from inside an instruction. Functions on unreadable pages are counted in `unreadable`.
- Limits: a packed module has no code at its start, so nothing is observed (attach later with `--pid`, or analyse the
  unpacked image); a program that checks for a debugger may behave differently; if the collector dies while attached, the
  remaining `int3`s end the program. `rt coverage collect` launches programs: CLI only, not over MCP.

## Setting up on another machine

1. Clone, run `setup.cmd` ([installation](../README.md#install)).
2. Other Ghidra or JDK versions: change `DOWNLOADS` in `setup.py` and `GHIDRA`/`JDK` at the top of `rt.py`; the folder names
   must match.
3. Copy the `projects\<name>` folder (or just the journals and `rt.json`) and fix the absolute paths.
