<div align="center">

**English** · [Русский](README.ru.md)

</div>

# RETools: Ghidra for the command line and AI agents

A kit for taking old Windows games and programs apart for modding, translation and fixes. Ghidra keeps **your project's
database** open in the background; a small Java bridge answers requests (pseudocode, assembly, references, strings, bytes) and
takes edits (names, comments, signatures, types), which are saved to the database at once and appended to a text journal you
keep in git. Use it from the command line (`rt`) or from Claude Code, Codex and other agents over MCP.

On top of that: a C++ header from the database, a Visual Studio solution that rebuilds the program byte for byte and lets you
replace functions with your own C++ one at a time, and a set of checkers that decide whether a replacement may go in
(byte-for-byte match, static and symbolic equivalence, emulated runs). Also .NET/XNA/MonoGame tooling (decompile, translate
strings, effects) and a RenderDoc capture server.

Windows only (Ghidra is started through `analyzeHeadless.bat`). The tool is for programs you own; the repository contains no code
or data of other people's programs. If you need more than Windows games, or reading is enough, a broader kit such as
[REA](https://github.com/morluto/rea) may fit better: RETools is built for a long study of one program with thousands of edits
that must survive in git.

## Requirements

| | |
|---|---|
| Required | Windows, Python 3.10+ (3.12 preferred), internet access for the first install (about 750 MB). No Python packages for the core. |
| Installed by `setup.cmd` | `.venv`, Ghidra 12.1.4 and Temurin JDK 21 into `tools\` (checked against pinned SHA-256), `.mcp.json` |
| Optional: rewriting | Visual Studio with the MSVC x86 tools (found through `vswhere`); the program's own compiler for byte-for-byte matching |
| Optional: checkers | `setup.cmd --equiv` (unicorn); `pypcode`, `z3-solver`, `capstone`, `pefile` in `.venv` for static and symbolic equivalence |
| Optional: .NET | `setup.cmd --net` (needs the dotnet SDK 8+): `ilspycmd`, `netkit` |
| Optional: graphics | RenderDoc 1.47 for the capture server |

## Install

From the repository folder:

```
setup.cmd                 # .venv, Ghidra, JDK into tools\, .mcp.json
setup.cmd --net           # + ilspycmd and netkit for .NET games
setup.cmd --selftest      # + a selftest project for tests\integration.py
setup.cmd --equiv         # + unicorn for the equivalence sandbox
setup.cmd --check         # what is installed, what is missing
```

`setup.py` downloads from the projects' own GitHub releases, checks the SHA-256 pinned in it and only then unpacks. It leaves what
is installed alone, so a second run finishes whatever is missing. Without `setup.cmd`: `py -3.12 setup.py ...`. Third-party
programs keep their own licenses (Ghidra Apache 2.0, Temurin GPLv2 with Classpath Exception, ilspycmd and Mono.Cecil MIT);
RETools is MIT (`LICENSE`). Run `setup.cmd --check`, then `.venv\Scripts\python.exe tests\run.py` (seconds) to see it works.

## First run: a new program

```
rt new demo C:\Demo\game.exe          # import + Ghidra auto-analysis (minutes for a big exe)
rt use demo                           # the default project
.venv\Scripts\python.exe scripts\msvc_rtti.py C:\Demo\game.exe -o projects\demo
rt apply projects\demo\game_rtti.csv  # thousands of class and virtual-function names in seconds (MSVC x86 RTTI)
rt strings "savegame" -l 10
rt summary 0x4012a0                   # signature, callers, callees, strings, globals: cheap on context
rt decomp 0x4012a0
rt rename 0x4012a0 "Save::WriteHeader" -c "writes the save header"
rt note 0x4012a0 hypothesis "from the string 'savegame v%d'"
```

`rt` is `rt.cmd` in cmd/PowerShell and `./rt` in Git Bash. The project is chosen by `-p <name>`, else `RT_PROJECT`, else `rt use`.
The bridge starts by itself on the first request. Addresses can be `0x401000`, `401000`, `FUN_00401000`, a symbol or
`Class::method`. Every command is described by `rt -h` and `rt <command> --help`; they are the reference for options.

Every write is saved at once and journaled in `projects\demo\names*.csv` and `names_types.h`. To rebuild the database on a fresh
import: `rt new demo2 C:\Demo\game.exe`, then `rt -p demo2 apply projects\demo\game_rtti.csv projects\demo\names*.csv projects\demo\names_types.h`.

## What the commands cover

| Task | Commands |
|---|---|
| Read | `info decomp dis resolve data xrefs callers callees functions names strings bytes search insn find summary vtable read type deps gaps cases` |
| Edit | `rename comment sig settype declare field typeimport mkfunc vtbltype merge code dataref callref keepregs fixup apply export` |
| Calling conventions, indirect calls, pointer tables | `abi icalls callsig ptrtables` |
| Undo, notes, safety | `undo note notes rebuild-check health doctor` |
| Another build of the program | `pair match`, `pair diff`, `pair port`, `pair gaps`, `pair shifts` |
| Rewrite a program | `header asm vsproj compile-check match libmatch wave reach` |
| Verify a rewrite | `equiv capture/run/static/...`, `static_check.py`, `equiv_symex.py`, `decomp_diff.py`, `progress mark coverage` |
| .NET games | `net xnb fx` |
| Resources of an exe or DLL (strings for translation, icons, version) | `rsrc list/strings/put-strings/extract` |
| A packed program, byte patches, code of yours inside a running one, watching it ([runtime.md](docs/runtime.md)) | `unpack run/iat/build`, `bytepatch`, `proxy`, `watch`, `runtime/` (C++ hooks, crash log) |

## Rewriting a program: the shortest path

```
rt header game.h                      # a C++ header from the database, with layout static_asserts
rt asm out\game_asm --build           # the program as MASM; the rebuilt sections are compared with the binary byte for byte
rt vsproj C:\work\game_vs             # a Visual Studio solution: the program from the export + your C++ in src\
rt match 0x401230 C:\work\vec_length.cpp   # does this C++ compile to the function byte for byte?
rt equiv static 0x401230              # or: is it proven equivalent on every path?
```

The solution's `Asm` configuration is identical to the original past the PE headers. A function replaced by C++ is one line,
`RT_REPLACE(0x00401230, impl)`; everything else keeps its address. `Release` takes only what the tools accepted on evidence;
`Unproven` adds the rest for testing in the game. See [docs/reconstruction.md](docs/reconstruction.md).

## How it works, briefly

`rt` runs Ghidra's `analyzeHeadless` in the background with `ghidra_scripts\RtBridge.java`, a script that never ends: it opens the
decompiler and listens on a random port of 127.0.0.1 (the port and a 192-bit token go to `projects\<name>\bridge.state.json`).
The CLI, the MCP server and other tools send it one JSON line per request. Each client has its own thread, but operations run one
at a time under a lock, so an MCP session, the CLI and a second agent can share one database. Each write is its own transaction,
then a save, then the journal line. Details: [docs/ghidra.md](docs/ghidra.md#how-the-bridge-works).

Files of a project live in `projects\<name>\`: `rt.json` (where the database is, which program, where the journal goes), the
Ghidra database, the journals, `undo.jsonl`, `notes.jsonl`, logs and caches ([docs/projects.md](docs/projects.md)).

## A good working loop for an agent

1. `rt summary <addr>` first (signature, callers, callees, strings, globals with R/W marks, notes), `rt decomp` when you need the
   logic, `rt dis` to check the decompiler on x87 code, indirect calls and odd conventions.
2. Name what you understand: `rt rename`, `rt sig`, `rt field` + `rt sig ... (Struct *this)` so the decompiler writes
   `this->name`. Use `--dry` to see before and after. Record why with `rt note ... hypothesis|verified|question`.
3. Let the code answer conventions: `rt abi <addr>` shows the registers and stack the code really uses; `rt icalls` and
   `rt callsig` fix indirect calls; `rt keepregs` and `rt fixup` fix helpers the decompiler mangles.
4. Find what is left: `rt functions --named`, `rt gaps --code` (code outside functions), `rt deps` (which subsystem to take next),
   `rt progress`.
5. Commit the journals (`projects\<name>\names*.csv`, `names_types.h`) to git. They, not the database, are the source of truth;
   `rt rebuild-check` proves they rebuild the same database from a fresh import.

## When something goes wrong

| Symptom | Cause and fix |
|---|---|
| The bridge does not start (Ghidra cannot open the project) | another process holds the database (the Ghidra GUI, `rt script`): `rt stop`, close it, retry. A database open in the GUI keeps the bridge from starting |
| The bridge refuses to talk, naming another database | `rt.json` was edited while the bridge ran: `rt -p <name> stop`, then go on |
| An MCP call timed out | the request is finished and saved by the bridge. Check with `re_resolve` or `re_undo list=true` before repeating a **write** |
| `rt new` fails | `rt.json` appears only after a successful import. Read the output, delete `projects\<name>`, retry. Ghidra also refuses a path with a `.`-element |
| After upgrading the source, odd answers | restart the bridge (`rt stop`) and the MCP server; `rt doctor --prune-cache` removes caches of older schemes |
| A journal is refused on apply | it names another program's SHA-256 or another image base: `--rebase` moves addresses (same RVA), `--force` applies as is |
| `rt health` shows `journals_changed_outside` | journals were edited by hand or copied: run `rt rebuild-check` to see whether the database still equals what they rebuild |
| A regex with `\|` is mangled in cmd | `rt.cmd` goes through cmd; use `./rt` in Git Bash or quote it |
| Edits that `rt undo` cannot take back | copy `projects\<name>\ghidra` (after `rt stop`) before risky series of signature, type or `merge` edits |

## Environment variables

`RT_PROJECT` (default project), `RT_TIMEOUT` (a request's wait, 600 s), `RT_BRIDGE_CACHE=0` and `RT_CONTRACT_CACHE=0` (switch off the
checkers' caches), `RT_DUMPBIN` (path of `dumpbin.exe`), `RT_MATCH` (the `match` folder for the diagnostics scripts), `RD_LAYOUTS`,
`RD_TIMEOUT` and `RENDERDOC_DIR` for the RenderDoc server.

## MCP

In the folder of the project you work on (next to its CLAUDE.md), `.mcp.json`:

```json
{"mcpServers": {"retools": {
  "command": "<RETools>/.venv/Scripts/python.exe",
  "args": ["-X", "utf8", "<RETools>/mcp_server.py"],
  "env": {"RT_PROJECT": "game"}}}}
```

`<RETools>` is the RETools folder with forward slashes; `setup.py` writes a `.mcp.json` into it that you can copy. Restart the
session and the `re_*` tools appear (reads, edits, undo, notes, header, progress). Pass `project` in calls or set `RT_PROJECT`
when several chats share RETools: the default project is shared. Timeouts, retries after a timeout, the tool list and Codex
settings: [docs/mcp.md](docs/mcp.md). `rt coverage collect`, `rt equiv`, `rt vsproj`, `rt net` are CLI only.

## Guarantees and limits

**What you can rely on**

- Edits are saved to the database before the journal line is written; a failure is reported (`journal_error`), never silent.
  The journal is bound to the program's SHA-256 and image base and replays onto a fresh import of the same build.
- `rt undo` takes back names and comments all or nothing. Signatures, types, `merge`, `callsig` are not undone: copy the database
  folder before a risky series.
- The solution's `Asm` configuration is verified byte for byte; replaced entries are the only differences, and the build
  checks it. A replacement reaches `Release` only on a byte-for-byte match or a proof; weaker evidence goes to `Unproven`.
- Checkers err on the safe side: a false "proven" is the one bad result. Whatever a model does not know exactly is out of scope
  or uninterpreted. Their assumptions are listed in [docs/verification.md](docs/verification.md).

**What you cannot**

- **x86 32-bit** is the target of the rewrite and verification tools. MSVC-built programs; RTTI naming is x86 only.
- A packed exe is beyond Ghidra: unpack it first. A database is held by one process: stop the bridge (`rt stop`) before the Ghidra
  GUI or `rt script`.
- Ghidra refuses project folders under a path with a `.`-element (for example `.claude\worktrees\`).
- A snapshot equivalence proves only the paths its snapshots ran; static proofs cover all paths but not exceptions, other threads
  or time; `decomp_diff` and `static_check` are hints, a clean result of either is no proof.
- Ghidra's decompiler inverts x87 comparisons: check `rt decomp` of float code against `rt dis` (the output warns).
- Coverage and snapshot capture need a debugger attach: a program that checks for a debugger may behave differently.
- `rt.cmd` mangles regexes containing `|`; use `./rt` from Git Bash or quote them.

## Documentation

| Page | What is there |
|---|---|
| [docs/projects.md](docs/projects.md) | creating and attaching projects, `rt.json`, the journal and replay, rebuild-check, progress, coverage |
| [docs/ghidra.md](docs/ghidra.md) | the bridge, reading and writing commands that need explaining, `abi`/`keepregs`/`fixup`, indirect calls, undo, pitfalls |
| [docs/reconstruction.md](docs/reconstruction.md) | C++ header, MASM export, the Visual Studio solution, admission rules, matching decompilation, LTCG |
| [docs/verification.md](docs/verification.md) | equivalence checkers (static, symbolic, snapshot), audits, guarantees, limits, proof records |
| [retools/wave/README.md](retools/wave/README.md) | `rt wave`: rebuilding functions by waves of agents |
| [docs/mcp.md](docs/mcp.md) | MCP registration for Claude Code and Codex, timeouts |
| [docs/renderdoc.md](docs/renderdoc.md) | RenderDoc capture MCP server |
| [docs/dotnet.md](docs/dotnet.md) | .NET / XNA / MonoGame: decompile, translate strings, XNB, effects |
| [docs/formats.md](docs/formats.md) | journal and record file formats, compatibility |
| [docs/testing.md](docs/testing.md) | `tests\run.py`, profiles, what each suite needs |
| [docs/architecture.md](docs/architecture.md) | modules and dependencies, several agent sessions in one checkout (`git_lock.py`) |
