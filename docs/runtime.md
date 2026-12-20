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
before its entry point when the rebuilt exe is run under one - outside a debugger it runs.
