# The program at run time

## A packed program: `rt unpack`

A packer (PECompact, UPX, a publisher's own) keeps the program's code compressed in the file; a stub at the entry point
puts it back in memory, loads the imports itself and jumps to the original entry point (OEP). Ghidra on the file sees
the stub only. `rt unpack` runs the program to its OEP and makes an exe of what it finds there:

```
rt unpack run C:\Game\game.exe --oep 0x45A2C0 --out C:\work\unpack [--args "-window"]
rt unpack iat C:\work\unpack
rt unpack build C:\work\unpack -o C:\work\game_unpacked.exe [--slot 0x4B6088=GetProcAddress]
rt new game C:\work\game_unpacked.exe
```

- **run** starts the program under a debugger (nothing of ours inside it; an elevation the game's manifest asks for is
  dropped: it runs as you). Once the loader is done it puts an `int3` on the packer's entry point; there it sets the
  hardware breakpoint DR0 = OEP on every thread (debug registers set at the loader's breakpoint do not survive it).
  The packer's own exceptions go to its handlers. At the OEP it writes `dump.bin` (the image from its base, as large as
  the header in memory says), `state.json` (base, OEP, the registers, the modules loaded and their files) and
  `exports.json` (each module's exports read in memory: the very DLLs the program got), then ends the process - none of
  the program's own code has run. `--wait-bytes 558BEC` arms the breakpoint only once these bytes are at the OEP (a
  packer that runs a stub of its own there first).
- **iat** finds the import table: the largest run of dwords that are addresses of the loaded DLLs' exports, a zero
  between DLLs, a single unknown value between two known ones kept inside (a slot the packer hooked). Each slot is named
  by the exports, forwarders followed through chains (kernel32 → an API set → kernelbase → ntdll), the DLL a program
  imports by name preferred over the system's internal ones (`kernelbase`, `ntdll`). Exit 3 while a slot is unresolved;
  `--range START-END` when the largest run is not the table.
- **build** writes the exe: the sections as the header in memory has them (read, write, execute; code where the OEP
  is), trailing zeros left to the loader, a new section `.idata2` with import descriptors whose IATs are the original
  slots - every `call [slot]` keeps working -, the entry point at the OEP, no relocations (ASLR off), only the resource
  directory kept (`--keep-dir N` keeps another). `--add-import hook.dll!Init` makes the loader map a DLL of yours before
  the program's own (its `DllMain` runs before the OEP); `--laa` sets large address aware.

Where the OEP is: in Ghidra on the packed file, the stub's last jump (`jmp eax`, `popad; jmp`, a `push; ret`); or the
first address in the original's code section a debugger sees executed. For the import table to come out right, `iat`
works from `exports.json`; on a dump made elsewhere it falls back to the DLL files on disk, right only on the system the
dump was made on.

Limits: 32-bit programs (WOW64). A packer that checks for a debugger, clears the debug registers or checksums its stub
(the `int3` on its entry point) needs another way. A program whose own DLLs check for a debugger may hang or crash
before its entry point when the rebuilt exe is run under one - outside a debugger it runs. `--wait-bytes` is checked
at the debug events (a DLL loaded, a thread, an exception): a stub that writes the OEP's code and jumps there with no
event in between is not caught that way - use it only for a stub that runs code at the OEP before the real code is
there; without it the breakpoint is set on the stub's entry already. The
import table's DLLs are told apart by the zero after each group: a packer that leaves no zero between two DLLs makes
one group of them, named after the DLL most of its slots belong to - read `iat.json` before `build`.

## Byte patches: `rt bytepatch`

```
rt bytepatch game.exe game_fixed.exe fixes.tsv [ID ...]
```

`fixes.tsv`: a header line, then `id`, `address`, `old`, `new` (hex bytes, `old` and `new` of one length) and any notes.
Each patch checks the old bytes at its address first; one that finds others (the function replaced, another build)
refuses the whole run and nothing is written. Without IDs every row.

## Your code inside the program: `runtime/`, `rt proxy`

`runtime\` holds C++ sources for a DLL of yours that runs inside a program, x86 or x64 (build them into it with the
program's patches). On x64 a jump into your DLL - usually further than the 2 GB a rel32 reaches - goes through a relay
allocated next to the patched code, so a patch stays 5 bytes; the trampolines lie there too. A prologue given to
`Hook` on x64 must not hold a RIP-relative operand (`[rip+disp]`): copied to the trampoline it would point elsewhere.

- `runtime\hook\rt_hook.hpp` - patches that check the original bytes first: `Match`, `Write`, `Jmp`/`Call`, `Detour`
  (a function replaced), `Hook` (a function wrapped, its original kept callable through a trampoline: give its first
  whole instructions, at least 5 bytes, nothing position-dependent), `HookImport` (an imported function redirected by
  its IAT slot - found by value in every IAT the import directory names, so a packer's tables do not matter;
  `FindImportSlotIn` takes a range, for a packed program whose stub fills an IAT no directory names - `rt unpack iat`
  finds it). `SetPatchGuard` lets a tool that put bytes of its own into the code (int3s) put them back first.
- `runtime\crashlog\rt_crashlog.hpp` - `rtcrash::Install()`: a vectored handler logs the first serious exceptions (code,
  module+offset, what an access violation touched, registers, the return addresses on the stack) to
  `<exe>.crashlog.txt`, and `exit`/`_exit`/`abort` of the program's CRT DLL and `TerminateProcess` log who called them.

How the DLL gets in without changing the program: `rt proxy` writes a proxy for a system DLL the program loads by name
from its folder - every export passed on to the system's DLL (names and ordinals as it has them), your DLL loaded from
the proxy's folder, only into the program named:

```
rt proxy winmm.dll --payload mymod.dll --exe game.exe --out C:\work\proxy --build [--x64]
```

`--x64` for a 64-bit program: the exports of System32's DLL, the stubs in `<name>_stubs.asm` (MSVC has no inline
assembly on x64) assembled with ml64, an amd64 build.

An export of the system DLL that is data, not code, gets a jump stub like the rest (none of the usual proxy DLLs has
one). A KnownDLL (kernel32, user32, ...) is refused: Windows loads those from the system folder whatever lies next to the
program. Or, for an exe you rebuild anyway, `rt unpack build --add-import mymod.dll!Init`.

## Watching from outside: `rt watch`

```
rt watch --launch "C:\Game\game.exe -window" --log watch.log
rt watch --name game.exe --delay 8          attach once it runs (after its own start checks)
```

A debugger that only looks: every exception (first or second chance, module+offset, what an access violation
touched), debug output strings, the DLLs loaded (`--modules`) and the exit code. It sees deaths a log inside the program
cannot: fail-fast, heap corruption, stack overflow, a crash in the program's own crash handler. Ctrl+C or `--seconds`
detaches and the program runs on; exit 4 when its exit code was not 0.
