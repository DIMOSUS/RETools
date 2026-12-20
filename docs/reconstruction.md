# Rebuilding a program: header, MASM export, solution, matching

For whoever moves a program's code into their own, replacing functions one by one (hybrid mods). Four pieces, from the
bottom up: a C++ header from the database, the program as a MASM project, a Visual Studio solution that builds the program
from that export with C++ in place of chosen functions, and tools that decide which C++ may go in
([verification.md](verification.md)). x86 32-bit, MSVC (found through `vswhere`).

## C++ header: `rt header out.h`

Everything sits in `namespace <program> { ... }`, so names do not clash with `<windows.h>`.

- The database's types as Ghidra's C generator writes them, dependencies first; Ghidra's built-in names (`undefined4`, `uint`,
  `GUID` ...) are declared by the header itself. Service categories (PE loader, `winnt.h`) are skipped (`--archives` keeps them).
- **Layout as in the database.** A structure without packing is written under `#pragma pack(push, 1)` with gaps filled, so
  every field sits at its offset. Types of a size C lacks (`undefined3`, `float10`) become byte arrays. The end of the
  header has `static_assert` on `sizeof` and every field's `offsetof`: a header the compiler would lay out differently
  does not compile.
- Names that are not C++ identifiers (`CStringT<wchar_t,ATL::...>`) are replaced by valid ones, the same everywhere.
- Functions named by people or agents: `constexpr uintptr_t Name_addr = 0x...;` and `using Name_fn = ret (__thiscall *)(args);`.
- Named globals (`--globals REGEX`, `""` none): `inline auto &Name = *reinterpret_cast<T *>(0x...);`; an array becomes a
  pointer to its first element; an untyped one or one with no C++ declarator becomes `Name_addr`.
- **Register conventions** (`rt sig ... __usercall`) have no C++ calling convention. Under `#if defined(_M_IX86)` the header gives
  `Name_call(args...)`, a `__cdecl` adapter calling the original (inline assembly: callee-saved registers kept, each argument
  in its register or on the stack, the result from its register), and `RT_HOOK_Name(impl)`, a macro defining `Name_hook`, a
  naked thunk to put where the game calls the function (every register but the result's saved, arguments passed to a `__cdecl`
  `impl`, `ret N` with the function's own purge). A variadic function gets `Name_call(args..., ...)` (up to 32 words of the
  caller's stack) and `Name_call0`..`Name_call8` with an exact count. A function with an argument in XMM, two registers or out
  of order, or a result elsewhere, gets no adapter; its address line says why. `--no-adapters` omits all.
- `rt header out.h --cxx03` writes the types, functions and globals as C++03 for VS 2005's `cl` (what `rt match` and
  `rt vsproj` share): each function and global named with its address (`Vec_Length_00401230`), a `__thiscall` one a member
  of `<Namespace>Obj`, COM vtable slots `__stdcall`, every function under `#ifndef RT_SELF_<addr>` so the source defining it
  declares it itself.

Compile check with real MSVC: `.venv\Scripts\python.exe tests\compile_header.py out.h`. Headers of a real program with
11,758 functions compile without errors (one warning, C4200: a variable-length array at the end of a structure).

## The program as a MASM project: `rt asm <dir>`

`program.asm` plus `part_NNN.inc`: every byte as `db`, except the fields the database knows as references, which go through
labels (`dd L+off`, `dd imagerel`, rel32/rel8 as `L - ($+n)`). A label `L<address>` stands at every referred code unit and
every database name; a name inside a data unit splits the `db` there; one inside an instruction or a reference field gets none
(`names_without_label_at` in `export.json`).

- `--build` assembles and links at the image base with nothing added by the linker, then compares every section and the section
  table with the binary byte for byte (`compare.json`, exit 3 when different), also the file past the headers except what the
  linker owns (DOS stub, Rich record, time stamp). A zero tail a file does not hold is emitted as uninitialised data merged back
  at the end of the section (`/MERGE`).
- `export.json` lists what an image built at another base would break on: references not found in the bytes, address-like values
  with no reference, `loose_unaligned_values` (mostly floats and text that read as addresses; a packed table of code pointers
  is the find), `text_like_pointers` (text typed as a pointer, such as "CUT"), `inside_unit_refs` (a reference into the middle
  of a code unit: a biased table base is usual, an element of a misplaced table is not).
- `--base 0x...` builds at another base (refused unless every section sits at the original's RVA); every absolute address must be
  a reference, or the image will not run. `--shift N` puts 16 bytes of INT3 before N functions spread over the code and checks
  that data differs only in code addresses moved by their exact shift (`shift_check.json`): a test that every reference to code
  follows. Both can be combined.

## Visual Studio solution: `rt vsproj <dir>`

The program built from the database exactly as `rt asm --build` builds it, plus C++ that takes over functions one at a time;
MSBuild, x86. `--only proven` makes just `src/proven`, `src/unproven/static` and the project's source list again (seconds,
reusing `gen/` of the last full run; refused when a journal or the program changed since). `--fresh`: no cached snapshot verdicts
(before a release). `--force` writes the project files again (`src/` never).

### Layout

- `<dir>\gen\` is written on every run (keep it out of version control): the MASM export with each function's entry under a guard,
  the headers (`gen/<program>.h`, `gen/rttypes.h`), `functions.tsv` (every entry, whether it can be replaced and why not),
  `rtbuild.props`, `rtbuild.json`, `solution.json`, `admission.jsonl`, `owned.json`.
- Written when missing: the solution (`.sln`, `.vcxproj`, props, filters), `tools/rtbuild.py`, `include/rt_replace.h`,
  `src/rt_support.cpp`, `.editorconfig`, `.clang-format`, a README. Code style of `src/`: tabs (4 columns), a brace on its own
  line. `RT_REPLACE(...)` and `RT_HOOK_Name(impl)` take a semicolon so clang-format keeps each on its line.
- COM method types in `gen/<program>.h` are made `__stdcall` (the C export gives none, and a `__cdecl` call through one pops
  arguments twice); a vtable slot naming its function by address takes that function's convention from the database.

### Names in a solution

No name is fixed: all come from rt.json `"naming"` (`retools/core/naming.py`), e.g.
`"naming": {"prefix": "GAME", "header": "game.h", "namespace": "game"}`. Without it the prefix is `RT` and header and namespace
come from the program's file name. `rt vsproj` writes the result to `gen/solution.json`; tools that see only the solution
folder (build driver, `rt equiv run --src`, `rt compile-check`, checkers) read it there.

The prefix gives the macros `RT_REPLACE(addr, impl)`, `RT_SELF_<addr>`, `RT_MEMBER(Class::Name)`, the build's error codes
(`RTR1`, `RTC4`, `RTL9` ...) and the MSBuild properties (`RTImageBase`, `RTGameDir` ...). Others derive from it and can be
set by key: `header`, `namespace` (the bridge names it after the program: only restating it is accepted), `types_header`,
`types_namespace`, `asm_header`, `replace_header`, `support_source`, `driver`, `section` (`.rt`, at most 8 characters).
An unknown key is refused. The driver is one copy of `retools/build/driver.py`; it works without RETools
(`rtbuild.py prebuild | coffren | postlink | build`); `RTBUILD_KEEP_GOING=1` (the driver's name upper-cased + `_KEEP_GOING`)
lets one round report all of a check's errors.

### Configurations

- **Asm**: the export alone, identical to the original past the PE headers (the post-build step checks).
- **Release**: plus `src/**/*.cpp` except `src/unproven`.
- **Unproven**: Release plus `src/unproven`: replacements the tools could not admit on evidence (equivalences that left blocks
  unrun with no other proof; records lacking their context). Built and checked by the compiler and post-build step, copied as
  `<original>_unproven.exe`, never in Release. For testing in the game.

### How a replacement works

- `RT_REPLACE(0x00401230, impl)` defines the pointer `rt_r_0x00401230`; the build step before MASM turns these lines into the
  configuration's `replace.inc`, and the entry's guard assembles `JMP dword ptr [rt_r_...]` over its first 6+ bytes (INT3 after).
  The rest of the image does not move: bodies, jump tables, funclets, data and every other function keep their addresses.
- `impl` is a C++ function with the original's convention, or `Name_hook` from the header's `RT_HOOK_Name(impl)` for a register
  one. A non-static member: `RT_REPLACE(0x..., RT_MEMBER(Class::Name))` (a `__fastcall` thunk takes `__thiscall`'s arguments).
- An entry that another function jumps into within its first 6 bytes, or a function shorter than that, cannot take the jump
  (`functions.tsv` and the build say so; 38 of 3,848 in one program). A target only the function's own code jumps to is defined
  into the dead jump.
- The original's first bytes are gone: it cannot be called any more.
- One entry replaced by two files in one configuration is refused with the list of files (build error RTR3).
- The C++ goes into a section of its own (`.rt`) after the program's: object sections are renamed to data sections for
  the linker (`coffren`) and renamed back after linking; the image keeps the original's loader fields (imports, resources, TLS,
  entry) and has no base relocations (so no DYNAMIC_BASE: an ASLR original loads at its base). The post-build step checks the
  original's sections differ only at replaced entries and copies the exe next to the original (`game_vs.exe`, `game_asm.exe`;
  property `RTGameDir`).

### No runtime of its own

Compiled C++ calls the program's own CRT (`memset`, `memcpy`, `_ftol2`, `__allmul`, `malloc`/`free`, global `operator new/delete`)
through `/ALTERNATENAME` to its labels. Windows API goes through the program's import slots, not a `.lib` (that would add an
import table and move `.rdata`). What the program lacks (64-bit shifts) is in `rt_support.cpp`.

- rt.json: `"crt_aliases": {"??2@YAPAXI@Z": ["App::Alloc"]}` for a CRT function the database names otherwise (link symbol ->
  database names), `"crt_names"` for names the checkers know (`_ftol` family, the invalid-parameter handler),
  `"format_functions": ["Str::Format"]` for the program's own printf-like functions. These change what the checker and link
  take, so they are part of a proof's `journal_sha256`.
- x87 floating point (`/arch:IA32`), no exceptions, RTTI, security cookie, stack probes or thread-safe statics. A static object
  with a constructor/destructor or `thread_local` stops the build, as does one function name defined as COMDATs of different code
  by two objects (RTC3).

### Build-time checks

The driver checks the sources before compiling and each replacement after linking; a failure has a code.

- **RTC4-RTC7**: the sources' local copies of the game's types against `gen/rttypes.h` (a field not at the game type's offset,
  a missing member, a miscounted pad, a `Rec` without `pack(1)`), against their own offset comments (`// +0x1c4`, `// 0x3c bytes`),
  and a struct under another name against the game type found by shared (field, offset) pairs.
- **RTC8**: each `printf`/`scanf`-family call whose format is named against its argument types (`%d` into a `short`, `%f` into a
  `double`, too few arguments). An argument the check cannot type is left alone.
- **RTL4-RTL8** after linking (`build_refcheck.py`, needs capstone; without it the check is skipped with warning RTL0): an
  indirect call through the original's code (a `dllimport` declaration of a thunk); game data neither the original nor its
  callees touch; a game function whose address the original takes and the replacement never names; a result read as a word or
  a byte from a callee that leaves EAX's upper bits as they were, read as a whole `int`; an instruction class of the original
  the replacement lacks (`FXSAVE`, `CPUID`, `FSIN` ...: an empty stand-in for inline assembly). A case found right goes into the
  project's `refcheck_reviewed.tsv` with a reason.

### Where each replacement comes from (admission)

`rt vsproj` collects functions by kind of evidence and writes one line per decision to `gen/admission.jsonl` (`addr`, `kind`,
`decision` release / unproven / refuse / skip, machine-readable `reasons` codes, the record's `file:line`, `artifact_sha256`,
`admission_policy`).

| Folder | Source | Goes to |
|---|---|---|
| `src/matched` | `rt match` sources that compile byte for byte (latest round's verified copy; copies you edit are kept) | Release |
| `src/ltcg` | `rt match --ltcg` records with their glue | Release |
| `src/proven` | sources proven on every path by `equiv_static` (`proven_static.jsonl`), including `proven-float` ones that a reviewer cleared in `proven_float_reviewed.tsv` | Release |
| `src/equiv` | equivalences on snapshots that ran every block of the original and whose callers' contract is compared | Release |
| `src/unproven/...` | not proven, partial coverage, missing context, a frame the Release build would lose | Unproven only |

Rules that decide it:

- **A verdict holds for the context it was made in**: the header (`rttypes.h`: any database edit regenerates it), the binary,
  the compiler, the checker's rules, the object code the source compiles to now. Policy 2: a record lacking a field of that
  context is never taken as made with the solution's; it is checked again when possible, else goes to Unproven with a line
  `to Unproven: no <field> in the record`. A mismatch leaves the function out.
- **An equivalence proves only the paths its snapshots ran**: `rt vsproj` takes it only when the verdict ran every block
  (`blocks K/M`, K = M); others are left out, with a count, unless rt.json has `"equiv_partial": true`. (One function accepted
  on 2 of 22 blocks once read the field next to the right one, and a menu of the program drew nothing.) A static proof of the
  very same text lifts that limit.
- A verdict is not taken when callers may read what the equivalence did not compare (`contract-wider`, the callers' contract by the
  program's code); it goes to the proven step (Release when `proven_static.jsonl` proves it, else Unproven). On one project of
  390 equivalences this left 34 in Release and sent 32 to Unproven. A verdict not made by the current judgement (`unaudited`)
  is left the same way.
- **LTCG matches** are taken with glue (`rt_ltcg.py` links the match again with probes that check where each parameter goes
  against the database's prototype). Left out with a reason: a parameter no adapter passes (structure by value, varargs), a member
  or non-`extern "C"` function with a body in the context, a different register or return than the database's, a match
  verified on another binary, an SEH frame. A function the database keeps a register of that it returns in is entered through
  a naked wrapper that saves and restores the kept EAX/ECX/EDX.
- A function with an **SEH frame** (calls `__SEH_prolog4*`, pushes `__except_handler4`) is not built: the current `cl` compiles
  `__try` against another handler. A function with a **C++ EH frame** is built with it (`gen/framed.txt`, `/EHs
  /Zc:implicitNoexcept-`) when the database has `___CxxFrameHandler3`; `rt match` compares the frame itself. A byte-for-byte
  match of VS2005's code does not mean the solution's `cl` builds the same object, so a matched function goes to the proven step
  (Release when its proof holds, Unproven when not; none stays in Release on its match alone).
- **Ownership**: the folders the tool empties on every run (`src/ltcg`, `src/unproven/ltcg`, `src/proven`,
  `src/unproven/static`) are the tool's only while their files are what it left (`gen/owned.json`). A file edited or added there by
  hand is moved to `src/user_kept/<path>` with a line in the output and is not built: an edited text proves nothing, so it may
  not pass for proven code. The folders kept between runs (`src/matched`, `src/equiv`, `src/unproven/matched`, ...) know the
  tool's copies by their text; any other file goes to `user_kept` the same way.
- **In-place update** (`retools/rewrite/inplace.py`): a run builds the whole new solution in a stage `<solution>.rt-stage-<pid>`
  and brings the solution to it: a file is written only where bytes differ (MSBuild rebuilds only what changed), deleted only
  where the run no longer makes it. Run twice, it touches no file. A failed run leaves the solution as it was; a file changed
  by another hand while the run went stops the swap (the stage is kept and named); a swap stopped half way by an OS error is
  undone from `<solution>.rt-backup-<pid>`. One run at a time per solution (OS lock `<solution>.rt-stage.lock`).

`proven-float` proofs additionally need `match/proven_float_reviewed.tsv` (addr, name, body_sha256, header_sha256,
compiler_version, why): a human or agent states that no integer, branch or call argument the abstracted rounding feeds can
differ. Without the row the function goes to Unproven. Functions an in-game bisection found bad go in
`match/unproven_ingame_bad.tsv`.

### Checking headers cheaply: `rt compile-check <dir>`

Every source of the solution compiled as the solution compiles it (its flags, `gen`, `include`, `src/lib`, `RT_SELF_<addr>`,
an LTCG file's define line) against `gen/` as it is now: a verdict per file with its first errors. No project, no bridge, no
proof; what a header change (honest types of the database) breaks, seen in seconds. Exit 0 every source compiles, 3 not.

### How far the rewrite is: `rt reach <dir>`

`rt -p <project> reach <solution> [--config Release|Unproven] [-o reach.tsv] [--why ADDR]`: which of the original's
code the built configuration can still run. A walk over the original's code from the entry point, the exports and every
address the configuration's C++ objects refer to (their address-named symbols, bound as the driver binds them), through
direct calls and jumps and every absolute reference `gen/asm` knows in an instruction - into code a function pointer,
into data a live data object whose references are followed in turn (vtables, switch tables, exception tables). A
replaced entry stops it. Per function of `gen/functions.tsv`: **replaced**, **live** (with how it is reached first) or
**dead** - nothing live reaches it any more: no need to rewrite it. `--why ADDR` prints the chain from a root. Code
reached only through an address computed at run time or a pointer the database has no reference for counts as dead:
give it with `--root ADDR`. The walk goes on after every call: code right after a call to a function that does not
return (`exit`, a throw helper) counts as live - an error on the safe side, a dead function counted live. Needs
capstone; the build's objects (`build/<config>/obj`) must be there.

## Matching decompilation: `rt match <addr> <file.cpp>`

Does this C++ compile, with the program's own compiler, to the function byte for byte? The verdict is the tool's: the source
is linted first (inline assembly, `__emit`, naked functions, `#` directives, section and `selectany`/`allocate` declarations are
refused, since each could fake a match). The one exception is `#include "rtasm.h"`, a project header of the inline-assembly
helpers the program's own sources had (fixed-point multiply and divide), allowed when rt.json pins its bytes:
`"match_asm_header": {"file": "match/rtasm.h", "sha256": "..."}`. `"match_runtime": {"__ftol2_sse": "0x00402340"}` names CRT
helpers the compiler calls that the database knows under other names.

The source is compiled in a fresh temporary folder (`--cl DIR` the folder of the right `cl.exe`, or `match_cl` in rt.json;
`--cl modern` the current Visual Studio, to try the tool; `--flags` / `match_flags`). The function is found in the object by
the address its name carries (`Cb_00403450`, `X::Fn_00404560`) and compared with the binary's bytes: same length, every byte
outside a relocation field the same, and every relocation standing for what the original has there. Relocation targets are
judged all the way down: another object of the candidate, from its symbol to the next, is compared with the original's bytes
where the original's field points, by these rules; read-only constants are compared whole, and a reference outside its
constant proves nothing. A variable the source defines never matches. A mismatch prints a diff of the two listings.

C++ **EH frames** (`PUSH -1; PUSH handler; MOV EAX,FS:[0]`, compiled `/EHsc`) are compared whole: handler stub, FuncInfo (magic
`0x19930522`, unwind map, try blocks, flags), each unwind entry's funclet and calls. Helpers the compiler calls on its own
(`__CxxFrameHandler3`, EH vector iterators) must be database functions of those names, exactly one each.

Every run goes to `<project>\match\runs.jsonl`.

**LTCG**: `rt match ... --ltcg [--defs F.cpp]... [--stubs F.cpp]... [--link DIR]`. A function of an LTCG object (the PE's Rich
header lists them) comes out byte for byte only from `cl /GL` + `link /LTCG`, because the code generator sees callees' bodies
(registers they keep, custom conventions) and keeps globals in registers across calls. The source and `--defs` (callees' bodies,
globals' definitions) are compiled `/GL`, `--stubs` without; the link is `/LTCG /DLL /NOENTRY /NODEFAULTLIB` with every unresolved
symbol given a stand-in, so a source without context still links. A context exporting a caller with `__declspec(dllexport)` makes
the function reachable from callers alone, so the compiler may give it a convention of its own (`__usercall`). The linker is
`--link` or `match_link` in rt.json (`link.exe` loads `c2.dll` from its folder: it must be the program's compiler too). The
verdict records the mode, the context files' SHA-256 and the linker version.

## Waves of agents: `rt wave`

Run from a solution folder. Many functions are rebuilt at a time as readable C++: each writer agent takes a module, a checker
compares every function with the original, reviewers read what the checker cannot prove, and the dispatcher lands the result in
`src/`, the registry and the database. Commands, settings (`"wave"` in rt.json), packets and measurements:
[retools/wave/README.md](../retools/wave/README.md). Needs `capstone` and what `rt equiv static` needs.
