# Architecture

A short map of the code. Python uses the standard library only for the core; the checkers use `pypcode`, `z3-solver`, `unicorn`,
`capstone` when installed. One Java script runs inside Ghidra.

## Layers

```
rt.py (CLI) ----\
mcp_server.py ---+--> bridge client --> ghidra_scripts/RtBridge.java (listens on 127.0.0.1 inside headless Ghidra)
checkers --------/        |
                          +--> projects/<name>/ (rt.json, journals, undo, notes, caches)
```

| Module | Role |
|---|---|
| `rt.py`, `rt.cmd`, `rt` | the CLI and the bridge client (`rt.cmd` for cmd/PowerShell, `./rt` for Git Bash) |
| `mcp_server.py` | MCP over stdio on the same calls ([mcp.md](mcp.md)) |
| `ghidra_scripts\RtBridge.java` | the bridge: a GhidraScript that never ends; `RtExportDecomp.java` dumps all pseudocode; `RtDecompare.java` serves `decomp_diff.py` |
| `retools\core\` | `abi.py` (a function's calling contract as one model: `FunctionAbi`, `ObservedContract`, `check_edge`), `resources.py` (a project's files by role), `snapshot.py` (`DbRevision`, `AnalysisContext`: what an answer or verdict is made of), `naming.py`, `crt.py` |
| `retools\formats\` | PE, COFF and archive readers ([formats.md](formats.md)) |
| `retools\platform\msvc.py` | MSVC toolchains (the current Visual Studio through vcvarsall, or a compiler folder of its own) and a compile's result with the files it read |
| `retools\rewrite\` | solution generation: `buildplan.py` (what a solution builds, as one value), admission and evidence records, in-place update, ownership, hand linking (`link.py`) |
| `retools\build\` | the build driver copied into each solution (standard library, runs without RETools) and the solution's file templates |
| `retools\wave\` | `rt wave` ([retools/wave/README.md](../retools/wave/README.md)) |
| `rt_vs.py`, `rt_header03.py`, `rt_match.py`, `rt_ltcg.py`, `rt_proven.py`, `libmatch.py` | solution generator, C++03 header, matching decompilation, LTCG glue, proven-source import, static-library matching ([reconstruction.md](reconstruction.md)) |
| `runtime\`, `rt_proxy.py`, `rt_watch.py` | code of yours inside a running program: C++ hooks and a crash log (`runtime\hook`, `runtime\crashlog`), a proxy DLL to load it (`rt proxy`), a debugger that watches from outside (`rt watch`) ([runtime.md](runtime.md)) |
| `rt_reach.py` | `rt reach`: which of the original's code a solution's build can still run - replaced, live (and why), dead ([reconstruction.md](reconstruction.md)) |
| `rt_bytes.py` | `rt ptrtables` (code pointer tables by shape) and `rt bytepatch` (byte patches checked against the old bytes) |
| `rt_unpack.py` | `rt unpack`: a packed 32-bit program run to its original entry point under a debugger (`cov_collect.py`'s Debug API), dumped, its import table rebuilt from the loaded DLLs' exports, made an exe again ([runtime.md](runtime.md)) |
| `rt_rsrc.py` | `rt rsrc`: a PE file's resources - string tables out and back in, icons and the version block as files; reading `retools\formats\rsrc.py`, writing `retools\platform\winres.py` (Windows' updater) ([formats.md](formats.md)) |
| `rt_pair.py`, `retools\pair\` | `rt pair`: two builds of one program, functions and globals paired, the pairs compared by decompilation, the journals carried over by the pairs ([projects.md](projects.md)); what is read from code (capstone) in `rt_pair.py`, the rest standard library |
| `rt_equiv.py`, `equiv_*.py`, `symex_*.py`, `static_check.py`, `decomp_diff.py`, `mutate_static.py` | emulator sandbox, static and symbolic checkers, diagnostics ([verification.md](verification.md)) |
| `cov_collect.py` | coverage collector (a debugger) for `rt coverage collect` |
| `bridge_cache.py` | on-disk cache of the bridge's read-only answers, keyed by the database revision |
| `rt_net.py`, `rt_fx.py`, `netkit\` | .NET / XNA / MonoGame ([dotnet.md](dotnet.md)) |
| `rd_mcp.py`, `rd_worker.py`, `rd_layouts.py` | RenderDoc MCP server, its worker inside `qrenderdoc.exe`, struct layouts ([renderdoc.md](renderdoc.md)) |
| `scripts\msvc_rtti.py` | MSVC x86 RTTI to class, vftable and virtual-function names |
| `setup.py`, `setup.cmd` | installation |

## Dependencies between the pieces

- Everything that reads the database goes through the bridge (one operation at a time under a lock); checkers also keep the
  answers on disk keyed by the database's modification number, so a write of any kind invalidates them.
- Verdicts and proofs are values bound to what they were made from (`AnalysisContext`, `DbRevision`): the journals' stamp and
  SHA-256, the bridge's start `instance` and `rev`. A change between the start of an analysis and the publication of its result
  means no record is written.
- `rt vsproj` reads the records the checkers write; it never trusts a record whose context differs from the solution's.
- `retools` holds the shared libraries the top-level tools are built on; the wave pipeline and a few helpers also call the
  equivalence checkers (`equiv_static`, `equiv_source`, `rt_equiv`). `build_refcheck.py` lives outside the package because it
  needs capstone.
- The static and symbolic checkers read the program through one model, `equiv_model` (the PE image, the prototypes and their
  conventions); the symbolic engine (`symex_*`) does not import the static checker. The files of `rt_proven.TOOL_FILES` are the
  checker's identity (`tool_sha256` on every verdict); `tests/tool_files_test.py` keeps that list equal to what the checker
  imports, and `tests/rules_test.py` pins the source of every proof rule and of the core places the rules rest on.
- Ghidra and the JDK live in `tools\` (not in git); `tools\netkit` and `tools\ilspycmd` are built by `setup.cmd --net`.

## Sessions sharing a checkout (`git_lock.py`)

Several agent sessions may edit one working tree at once and share its index: a `git add` of one session and a `git commit` of
another puts the first one's changes under the second one's message. The rules, for every repository such sessions work in:

1. **Commit under the lock.** `python git_lock.py acquire <repo> --owner <session> --what "<what for>"` before the first git
   command that changes anything; `python git_lock.py release <repo> --owner <session>` as soon as the session is done with git.
   `status` shows who holds it. The lock is `<common git dir>/agent-commit.lock`: worktrees of a repository share it. A lock held
   by another session is waited for (`--wait` seconds, then exit 2), never removed; a stale one (over 30 minutes) only with
   `--break`, after its owner said so or is gone.
2. **Commit only your own paths through `git_lock.py commit <repo> --owner <session> -F <message file> <path>...`**: it builds the
   commit from HEAD plus those paths in a temporary index and moves the branch only if HEAD is where it was. Never `git add`,
   `git commit -a`, `git stash`, `git reset`, `git checkout -- <path>` on the shared checkout: they take or drop another
   session's work.
3. **Agree on shared files.** Before committing, `git diff HEAD -- <paths>`: a hunk that is not yours (the READMEs are the usual
   ones) means another session edits the file. Agree who commits it and when; commit another's hunks only with its owner's word.
4. **Release the lock** when git work is done, also when the commit failed or was given up.

## Extending

A new bridge operation: a `case` in `RtBridge.dispatch`, a subcommand in `rt.py`, a `tool(...)` in `mcp_server.py` (details in
[ghidra.md](ghidra.md#how-the-bridge-works)). A change to a checker: keep `tests\tool_files_test.py` and `tests\rules_test.py`
green and name the change's kind in the commit ([verification.md](verification.md#proof-records)).
