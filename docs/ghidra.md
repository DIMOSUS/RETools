# The Ghidra database, the bridge and the commands

RETools keeps a Ghidra project open in a background process (the **bridge**) and answers requests from the CLI (`rt`),
from the MCP server and from other tools. This page: what the bridge is, how to read and edit the database, the
commands whose behaviour is not obvious from `--help`, and the pitfalls of Ghidra itself.

For the full list of commands and options use `rt -h` and `rt <command> --help`; they are always current. Only what
`--help` cannot tell is here.

## How the bridge works

1. `rt` starts `analyzeHeadless.bat <dir> <gpr> -process <program> -noanalysis -postScript RtBridge.java ...` in the
   background, without a window; `JAVA_HOME` points to `tools\jdk...`. The first request starts it by itself (4-10 s,
   up to 180 s allowed); later requests take 0.1-0.3 s.
2. `ghidra_scripts\RtBridge.java` closes the transaction headless opens for a script, opens the decompiler and listens on
   a random port of 127.0.0.1. Port, a 192-bit token and the pid go to `projects\<name>\bridge.state.json`; Ghidra's log
   to `bridge.log` (look there for `ERROR` after editing the Java file: Ghidra compiles it on each `rt start`).
3. Protocol: one JSON line per request and answer, `{"token","op","args"}` -> `{"ok":true,"result":...,"rev":n}` or
   `{"ok":false,"error":...}`. `rev` is the database's modification number (any change moves it); `instance` is another
   number at every bridge start. `health` and `info` report both.
4. Each client has its own thread; operations run strictly one at a time under a shared lock. The MCP server, the CLI and
   a second agent can work with one database together. A client waits at most `RT_TIMEOUT` (600 s) and drops the
   connection on timeout (a late answer would otherwise go to the next request); the request still finishes in the bridge.
5. Every write is its own transaction, then `DomainFile.save`, then the journal lines. `batch` (`rt apply` uses it) gives
   each item its own transaction: a failing item is rolled back with its journal lines and undo records, the rest go on;
   one save per batch; one undo id for the whole group.
6. The cold start runs under `projects\<name>\bridge.start.lock` (an OS lock, gone with its process). Several clients
   starting the bridge at once get one Ghidra; the others wait and connect to it. A bridge that does not answer a ping
   while its process lives (a long operation, a GC pause) is waited for, never taken for dead.
7. `rt stop` waits for the current operation, closes the sockets, and headless saves and closes the project.

A **new operation** is added in three places: a `case` in `RtBridge.dispatch` (writes through `write(...)`, the journal
through `log(...)`), a subcommand in `rt.py`, a `tool(...)` in `mcp_server.py`.

## Reading

An **address** is `0x401000`, `401000`, `FUN_00401000`, a symbol or `Class::method`. An ambiguous name makes the bridge
answer with candidates. Lists come as `{items, truncated}`; the CLI says `... more: raise --limit` on stderr.

- Start a function with `rt summary <addr>`: signature, plate comment, callers, callees, strings, globals marked R/W/RW,
  notes; cheap on context. Then `rt decomp` for the logic and `rt dis` where the decompiler is doubtful.
- `rt decomp` of a function with x87 code starts with a `WARNING`: Ghidra often inverts x87 comparisons (`FCOMP` +
  `FNSTSW` + `TEST AH`); check them in `dis`.
- `rt insn <regex> [--at <function>]` searches instruction text (`CMP EAX,0x20`) in a function or the whole program
  (about a million instructions: seconds). `rt search "8B 4C 24 ?? E8"` is a masked byte search.
- `rt find <regex>` searches conclusions already made: comments, non-default signatures, structure fields.
- `rt vtable`, `rt read`, `rt type`, `rt data`, `rt xrefs`, `rt strings` (up to 20 users per string, more in
  `refs_truncated`).
- `rt deps [ns]` shows how namespaces depend on each other (functions, bytes, calls in and out, shared globals): the way
  to choose what a hybrid mod rewrites first - a group with few entries and few shared globals.
- `rt gaps [--code]` lists executable ranges outside every function (callbacks reached through tables, dialog
  procedures, EH stubs) with the first non-padding address, where `rt mkfunc` would go.
- `rt cases <func|jmp>` lists a switch's cases (the decompiler's where it recovered them, else the jump's own table: bound
  from `CMP reg,N`/`JA`, a byte index table from `MOVZX`; without a bound check the count is guessed and the answer says
  so). `--names T --base N` names cases from a table of string pointers (a script dispatcher). `--apply` labels the
  targets and joins targets outside the function with a jump reference (journaled; a target that is another function's
  entry is refused: `rt merge` it first).
- `rt health`: versions, program fingerprint, journal, undo history; `journals_changed_outside` and a `warning` when the
  journals are not what the bridge last left (edited by hand, copied): the database may not be what they rebuild, see
  `rt rebuild-check`. Nothing is refused for it.

## Writing

Every write is saved at once and journaled (see [projects.md](projects.md#the-journal)). `--dry` on `rename` and
`comment` prints before/after and writes nothing.

- `rt rename <addr> Ns::name [--func|--label] [-c text]`: `Ns::` creates namespaces and classes; `--func` creates the
  function when there is none; a function's comment goes to plate, a label's to pre.
- `rt sig <addr> "int __thiscall f(Foo *this, float dt)"`: the name stays, the convention comes from the text, unknown
  types are pulled from the Windows archives. **Register arguments** in IDA's notation:
  `"int __usercall f@<eax>(int a@<ecx>, char b@<dl>, Foo *p)"` (`__userpurge` the same): an annotated argument sits in its
  register (narrowed to its size), the others on the stack in order; two arguments in one register are refused; the purge
  stays what the analysis found from `RET N`. A pointer to an unknown type gets an empty placeholder structure in
  `/rt_auto` (listed in `placeholders`, `rt field` fills it later); `A::B::C` becomes `A_B_C`.
- `rt field <Struct> <offset> "<type>" <name>` grows or creates a structure one field at a time; then
  `rt sig ... (Struct *this ...)` makes the decompiler write `this->name`.
- `rt declare "struct Foo { ... };"` or `-f file.h`: C declarations into the program's types. A `/rt_auto` placeholder is
  replaced everywhere it is used. Unused types go with the bridge op `purge_types` (not journaled).
- `rt vtbltype <vtable> <Class>`: `<Class>Vtbl` from the slot functions, each slot with its own convention, set as the first
  field `vtbl`; then `rt icalls` proves calls through a `<Class> *` like COM methods.
- `rt merge <addr> <parent>` / `--data`: a function that is really a piece of another (a split tail, a switch case) is
  removed and the parent recomputed; `--data` clears bytes that got disassembled. Not undoable: copy the database first.
  `rt apply` skips signatures of a function that the names journal merges away.
- `rt mkfunc`, `rt code <addr>` (disassemble without a function: cleanup after a call that does not return, helpers nothing
  calls), `rt dataref <at> <to>` (an operand that is really an address; `--clear` for a value that only looks like one).
- `rt callref <call> <function>`: a call through a pointer whose only value the code shows (a callback stored once).
- `rt libmatch <lib|obj>`: functions of the program that are a static library's, found by bytes with relocations masked
  and accepted only where all relocations agree; `--apply` names them (`--create` makes missing functions).
- `rt ptrtables [--min 2] [-o tables.tsv]`: tables of code pointers found by their shape - runs of function entries in
  the data sections: the vtables of classes without RTTI (`scripts\msvc_rtti.py` finds those with it), callback and
  dispatch tables. Each table with its slots and their names; a slot named `FUN_` is a method nobody has read yet.
- `rt script ghidra_scripts\RtPcodeAt.java <from> <to> [firstpass|normalize|decompile]` (bridge stopped): the p-code
  of the instructions in a range, as the decompiler simplifies it at that style - why it writes what it writes.

### Calling conventions the decompiler does not know

- `rt abi <addr>` / `rt abi --all`: the convention the **code** shows, not the one in the database: input registers by
  liveness (through chains of calls, tail calls, recursion), stack slots read, `RET N`, whether callers read EAX after the
  call. Out of that a prototype (`__cdecl`/`__stdcall`/`__thiscall`/`__fastcall` or `__usercall@<reg>`) with a confidence.
  `--csv` writes suggestions as a signature journal: review it, then `rt apply`. `--conflicts` lists functions whose set
  signature the code contradicts (those in `<project>\abi_reviewed.csv` are skipped). Narrowed or doubtful registers are
  reported in `narrowed_registers` / `doubtful_registers` and keep the answer from `high`.
- `rt keepregs <func> "ECX EDX"` (`--clear`): the function keeps these registers, so its callers stop getting
  `extraout_ECX`. Ghidra's x86 models treat ECX and EDX as killed by every call, and MSVC's LTCG often leaves them alone.
  Installed as a convention extension named `<convention>_rt_keep_ECX_EDX`; refused for a plain `__thiscall`. Run it
  after `rt sig` (which restores the standard convention). The bridge op `kills` lists which registers a function keeps.
- `rt fixup <func> <name> [--body FILE]`: the decompiler replaces each call of the function by p-code (Ghidra's call
  fixup): a built-in one by name (`EH_prolog3`, `alloca_probe`) or a new one from SLEIGH text for a helper no prototype
  describes. The body runs in place of the CALL and must pop the return address itself (`ESP = ESP + 4;`), or every frame
  offset after it is 4 off. Typical use: `_ftol2` (ST0 truncated to EDX:EAX, x87 stack popped).

### Indirect calls: Override Signature

`rt icalls` inspects one indirect CALL, one function or all functions; `rt callsig` writes a per-call override like
Ghidra's Override Signature. The function's own prototype and shared pointer types do not change. x86 32-bit only; fixed
`__stdcall`/`__cdecl`/`__thiscall` prototypes. Use the CALL's exact address.

Statuses: `resolved` (the single target is known: its prototype holds, nothing to override), `overridden`, `ready`,
`ambiguous`.

- The object of a `*(*(obj)+slot)(obj, ...)` call is traced through the instructions and the decompiler's data flow
  (global, typed field, parameter). Typing that place as an interface pointer (`IDirect3DDevice9 *`, `IDirectSound8 *`, any
  class with an `rt vtbltype` type) is what proves the method. Known interface tables: D3D9 device and resources, D3DX
  mesh/effect/font, DirectInput8, DirectSound8, DirectShow graph and media streams.
- **A matching vtable shape alone is not COM proof**: ordinary C++ virtual methods may use another convention. Automatic
  `__stdcall` needs a recognised COM type or an explicit `--iface` (use it only for a reviewed object; `--iface IUnknown`
  settles slots 0-2 of any COM object and nothing more). Conflicting known types stay ambiguous.
- Without interface evidence the push count is accepted only when every explored incoming path has the same number of
  PUSHed words and the caller pops exactly that many after the call; unequal counts, loops, unknown saves or reserved
  stack areas stay ambiguous. `--convention` and `--argc N` (words including `this`) state a manual call without a full
  prototype; neither proves parameter types. An epilogue `ADD ESP,N` may free locals, not arguments.
- `--apply` changes only `ready` entries. With `--verify` each override is installed in a transaction, the function is
  decompiled before and after, and `unaff_*`, `in_*`, warnings and stack warnings are compared; an increase rolls the
  change back (`rolled_back`). This is a regression check, **not proof**. `--apply --verify` applies a function's ready calls
  together (`callsig_group`), which can clear an `unaff_` that one call alone leaves.
- `callsig <call> ["<prototype>"]` inspects or writes one override (`--replace`, `--clear`, `--verify`). Overrides are not
  covered by `rt undo`; the journal is `<stem>_callsites.csv`, replayed by `rt apply` after names, types and signatures.
- Examples:

```
rt -p demo icalls --all -r "^(Render|Audio|Video)::" --summary
rt -p demo icalls 0x0040126c --iface IDirect3DDevice9 --apply --verify
rt -p demo icalls 0x401234 --convention __cdecl --argc 3 --apply --verify
rt -p demo callsig 0x401234 "long __stdcall callsite(void *self, int a)" --verify
```

Exit 1 means a verification rejection or write failure. `python tests\callsites.py` runs a synthetic scenario (needs
Ghidra and the JDK, no game).

## Undo, dry runs, notes

`rt undo` takes back the last `rename`/`comment` request (or `--id`; `--list`). It checks the request's records against a
modelled state and refuses when someone changed the place afterwards or when the journal no longer holds the lines the
request wrote (`--force` then undoes the database and leaves the journal). The database change is one transaction; the
journal and `undo.jsonl` are swapped in as a pair with the originals kept as `*.undo-bak`, so it is all or nothing. A whole
`rt apply` is one undo id (names and comments only; its signatures and types stay).

**Signatures, data types, `declare`, `field`, `merge`, `callsig` are not undone.** Before a risky series copy the database
(`rt stop`, then `projects\<name>\ghidra`, or the `.rep` folder of an attached database).

`rt note <addr> hypothesis|verified|question <text> [--evidence a,b]` records why a name was chosen
(`projects\<name>\notes.jsonl`, outside the Ghidra database); `rt summary` shows the notes, so the next session sees the
basis, not just the name.

## Pitfalls

- **A database is held by one process.** While the bridge has a project, the Ghidra GUI, `rt script` and other headless
  scripts cannot open it (`rt stop` first), and a database open in the GUI keeps the bridge from starting.
- **A bridge belongs to a database.** If `rt.json` names another one than the state file (edited while it ran), `rt` refuses
  to talk to it: `rt -p <name> stop`, then go on.
- **`analyzeHeadless.bat` goes through cmd**: `; & | ^` in paths and arguments break (so `rt script` takes one script
  folder). For the same reason `rt.cmd` mangles a regex with `|`: use `./rt` from Git Bash or quote it.
- **Types.** Ghidra's headless parser does not choose between types of one name: the bridge takes the root category, else
  the first by path. A type missing from the program is looked up in `windows_vs12_32/64.gdt` and `generic_clib*.gdt`.
- **RTTI** (`scripts\msvc_rtti.py`): x86 and x64 (its tables hold offsets from the image base; a locator of signature 1
  names itself, which rules out chance matches). A flat memory dump without a PE header of its own needs `--x64`.
  `operator delete` is found by voting over destructors; if it says `operator delete: not found`, destructors stay
  `vfNN`. In an x64 program built with incremental linking the vftable slots are the linker's jump thunks, not the
  functions.
- `rt new` with auto-analysis of 10-20 MB of code takes minutes; `rt.json` appears only after a successful import. After a
  failed import read the output and delete `projects\<name>`.
- Ghidra refuses project folders under a path with a `.`-element (a worktree in `.claude\worktrees\` cannot import).
- The journal is written as UTF-8 with LF.
