# .NET games (C#, XNA, MonoGame, FNA)

Signs: next to the exe lie `*.dll` named `MonoGame.Framework`, `FNA`, `Microsoft.Xna.*`, there is an `*.exe.config`, resources
`Content\*.xnb`. Ghidra is not needed: IL decompiles almost to source, and with a `*.pdb` even with local variable names. There is
no database or `rt` project; the commands work on files directly.

Setup: `setup.cmd --net` (needs the dotnet SDK 8+) or `rt net setup [--ilspy-version V]`: installs `ilspycmd` (the tested version)
into `tools\ilspycmd` and builds `netkit` (C#, Mono.Cecil: assembly facts, dumping and replacing `ldstr`) into `tools\netkit`.

| Command | What |
|---|---|
| `rt net info <asm>` | runtime, target framework, references, strong name, PDB, counts of types/methods/`ldstr` |
| `rt net decompile <asm> <folder>` | a compilable C# project (names from the PDB); then search with `rg` |
| `rt net decompile <asm> -t <Type> \| -m <member> [--il]` | one type or member to stdout (UTF-8) |
| `rt net strings <asm> <out.jsonl> [--text-only]` | every `ldstr` as `{key, token, n, text, ui}` after a `_meta` line |
| `rt net patch-strings <asm> <in.jsonl> <out-asm> [--partial] [--force]` | replace strings by `{key, text, tr}` |
| `rt net strings-merge <old.jsonl> <new.jsonl> <out>` | carry `tr` over to a new build |
| `rt xnb info <file\|folder> [--type REGEX]` | XNB: platform, compression, reader; for a SpriteFont: texture, glyph ranges, Cyrillic, DefaultCharacter |
| `rt fx dump <file.xnb\|.mgfx> [--asm]` | a MonoGame effect (MGFX 8, DirectX) as JSON; `--asm` disassembles every shader |
| `rt fx build <src.hlsl> -o <out.mgfx> --pass TECH/PASS:ps=E[,vs=E] ...` | an effect built from HLSL (`d3dcompiler_47`, ps/vs_4_0) as MGFX 8 that `new Effect(GraphicsDevice, bytes)` loads |

Options and full help: `rt net -h`, `rt xnb -h`, `rt fx -h`. Exit codes: 0 success, 1 error, 3 done or refused with the problems
listed.

## Translating strings

- The `key` of a string is the method's full name (return type, parameters, generic arity) + `@IL_xxxx`, unique in the module (else
  the dump fails). `token` and `n` (the method's metadata token, and the index of the `ldstr` in it from 0) let a Harmony mod find
  the place without Cecil. `ui` is a guess that the text is for the player (letters of any alphabet).
- `patch-strings` checks the whole plan first: a key with no place (`missing`), with several (`ambiguous`), with another source text
  (`stale`), a key twice in the input. **Nothing is written** (exit 3) unless `--partial`. A file from another build (`_meta.mvid`)
  is refused without `--force`. The exe and PDB are written to temporary files and published as a pair: the old files move aside
  first (a locked file stops everything before any change), on failure everything is put back (`nothing changed`, exit 1). If the
  rollback itself fails the message says where the originals are and the `.netkit-*` folder is kept.
- `strings-merge` carries `tr` by key (same text), else by text when the old file has one translation of it. Different
  translations of one text are a conflict: the line stays without `tr`, the variants go to `<out>.conflicts.jsonl`, exit 3.
- Fonts: without the needed glyphs and without `DefaultCharacter`, MonoGame throws on the first character it lacks; check with
  `rt xnb info Content --type font`.

## Taking a new game apart

1. `rt net info Game.exe`: is it signed (a strong name gets in the way of editing the exe, not of Harmony), is there a PDB.
2. `rt net decompile Game.exe src\Game`; search `src` with `rg`.
3. Translation: `strings` -> a table for translators -> `patch-strings` into a copy of the exe.
4. Fixes: a Harmony mod (many MonoGame games have a DLL loader) or IL edits with Cecil.

## Effects (MGFX)

The format is taken from MonoGame 3.6 (`MGFXVersion = 8`); 3.7 and 3.8 read versions 9 and 10 with a different layout. Check the
game's version with `rt net decompile MonoGame.Framework.dll -t Microsoft.Xna.Framework.Graphics.Effect`. `rt fx dump` exits 3 if
anything but zeros follows the effect (not read to the end). `rt fx build`: textures in DX10 style `Texture2D T : register(tN)`;
without its own VS a pass takes SpriteBatch's vertex shader (PS input `SV_Position, COLOR0, TEXCOORD0`); each texture is bound to the
sampler its `sample` instructions use (from the disassembly, not register numbers); a texture sampled with two samplers is
refused (MonoGame binds a texture to one); a parameter declared differently in two shaders is refused. The result is parsed back
at once.

## Pitfalls

- `ilspycmd` writes redirected stdout in the console code page, so `rt` passes its output through a temporary file.
- `xnb info` does not parse LZX-compressed XNB (`compressed: lzx`). A broken file gives a line with `error`; the walk goes on and
  the exit is 3.
- `strings` keys bind to the IL offsets of one build: after a game update run `strings` again and `strings-merge`. It sees only
  `ldstr`: texts in resources (`.resources`/resx), external files and databases are searched separately.
- No MCP tools for `net`/`xnb`/`fx`: an agent calls the CLI.
- Tests: `.venv\Scripts\python.exe tests\net_test.py` builds its own assembly, synthetic XNB files and small HLSL effects; no game
  is touched.
