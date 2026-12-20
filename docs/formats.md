# File formats and compatibility

Every file RETools writes is plain text (CSV, JSON lines, C headers) except snapshots, which are zlib-compressed.

## The journal

Next to the names journal `<stem>.csv` (default `projects\<name>\names.csv`), the bridge keeps:

| File | Written by | Format |
|---|---|---|
| `<stem>.csv` | `rename`, pre `comment`, `mkfunc`, `merge`, `code`, `dataref`, `fixup`, `keepregs`, `callref`, `vtbltype` ... | `address,kind,name,comment`; kind `func` / `label` / `comment`, or an edit kind (`address,merge,<parent\|data>,`, `address,ref,<to>,<op>`, `address,noref`, `address,flow,<target>,`, `address,fixup,<name>,<p-code>`, `address,keepregs,<regs>`, `address,callref,<function>`, `address,vtbltype,Class`, `address,code`); `func` with no name is a function without one |
| `<stem>_types.h` | `declare`, `field` | C text as given; after `field` the whole structure (gaps are `char _pad_XX[n]`; the last definition wins). A pointer to an array (`int (*p)[3]`) also gets `type: <Ghidra type>` in its comment, because Ghidra's C parser drops it |
| `<stem>_data.csv` | `settype` | `address,type` |
| `<stem>_signatures.csv` | `sig` | `address,function,prototype` (register prototypes kept as typed) |
| `<stem>_callsites.csv` | `callsig` | `address,prototype`; an empty prototype clears the override |
| `<stem>_comments.csv` | eol / post / plate / repeatable comments; a function's `rename -c` plate too | `address,type,text`; the newest plate wins on replay |

An external journal (`rt attach ... --journal C:\x\game_names.csv`) names the others `game_names_*.csv` /
`game_names_types.h`. The first line of a new file binds it to the program (`# program <name> sha256 <hash> base <base>`);
see [projects.md](projects.md#the-journal). Multi-line comments, including blank and `#` lines, survive a replay.

## Other project files

- `undo.jsonl`: one record per request (id, what was there, what became, journal lines written), marked when undone.
- `notes.jsonl`: `rt note` entries (address, status, text, evidence).
- `progress.json`: per function status. `coverage\<run>.json`: addresses a run entered.
- `<project>\equiv\snapshots\<addr>\<sha256[:16]>.snap`: a machine state at a function's entry (zlib: registers, FS base, FXSAVE,
  pages); `capture.json` per function; `equiv\inputs\`, `equiv\derived\`, `equiv\boundary.json`, `equiv\runs.jsonl`,
  `equiv\mutations.jsonl`, `equiv\verdict_cache.sqlite`.
- `<project>\match\runs.jsonl`: every `rt match` run with the source's, tool's and binary's SHA-256, the compiler version and
  flags. `match\<round>\verified.jsonl` and the `proven_static.jsonl` / `static_proofs.jsonl` records are described in
  [verification.md](verification.md#proof-records).
- Solution files: `gen/` (written on every run, keep out of version control), `gen/admission.jsonl`, `gen/solution.json`,
  `gen/rtbuild.json`, `gen/owned.json` - see [reconstruction.md](reconstruction.md).

## PE and COFF readers

`retools\formats\pe.py` reads a PE image's layout once for every reader (headers, data directories, section table, base
relocation fields; PE32 and PE32+), `coff.py` COFF objects, `archive.py` COFF archives (`.lib`). Each consumer keeps its own view (the
file's bytes, the loader's, the IAT bound to the emulator's stubs). `pe.imports()` lists the import directory by IAT
slot.

## Resources

`retools\formats\rsrc.py` reads `.rsrc`: the tree (type, name, language), string tables, icon groups (into `.ico`
files), the version block (into a `VERSIONINFO` statement). Writing goes through Windows' resource updater
(`retools\platform\winres.py`) on a copy, which rebuilds the section and the headers. `rt rsrc` (default: the project's
binary):

```
rt rsrc list game.exe                                   type, name, language, size
rt rsrc strings texts.dll -o strings.tsv                id, language, text
rt rsrc put-strings texts.dll ru.tsv -o out\texts.dll [--lang 0419]
rt rsrc extract game.exe --out res                      icons, manifests, the rest as .bin, strings.tsv, resources.rc
```

The strings TSV is UTF-8 with a header line; `\t`, `\r`, `\n` and `\\` are escaped, so a text stays on its line. For
put-strings a row's language may be empty: the language its block has in the file (a block in two languages needs it
given; a block the file does not have yet takes `--lang`, else the file's most common one). A string the TSV leaves out
keeps its text. The new file is read back and checked; a file with data past its sections (an overlay, which the updater
drops) is refused without `--force`. `resources.rc` is ASCII with `\x` escapes of a code page - the version block's
translation when it is an ANSI one, else the ANSI code page of the resources' language (1251 for Russian) - for rc.exe.

## Compatibility

- **Journals** are bound to a program by SHA-256 and image base; see above. Old journals without the line replay unchecked.
- **Bridge and Python must be the same checkout**: after upgrading the source restart a running bridge (`rt stop`) and the
  MCP server. Caches of an older bridge scheme are listed and removed with `rt doctor --prune-cache`.
- **Records** (`proven_static.jsonl`, `static_proofs.jsonl`, `verified*.jsonl`, `gen/admission.jsonl`) carry the context they
  were made in. A record that lacks a field of that context is never taken as made with the solution's; it is checked again
  where possible, else the function goes to the Unproven configuration. Hence records written by an old RETools stay
  readable but may promote less.
- **Solutions**: a `gen/` without `gen/solution.json` (made before it existed) is refused, not guessed; `rt vsproj` writes it.
  A solution made by an earlier `rt vsproj` gets new configurations on the next run.
- **MGFX** is read and written in version 8 (MonoGame 3.6); see [dotnet.md](dotnet.md).
- **Platform**: Windows only. 32-bit x86 is the supported target of the rewrite and verification tools; reading, naming and
  coverage work on x64 programs too, and so do `rt rsrc`, `rt bytepatch`, `rt ptrtables` (8-byte pointers), `rt watch`,
  `scripts\msvc_rtti.py`, `runtime/` (hooks, crash log) and `rt proxy --x64`. x86 only: `rt header`/`asm`/`vsproj`/
  `match`, the equivalence checkers, `rt abi`, `libmatch`, `rt pair`, `rt reach` and `rt unpack`.
