You reconstruct one batch of @TITLE@ as C++ in `@SOLUTION@` (your working directory for every command).

Read these in one step, in parallel: `build/waves/@WAVE@/WRITER.md` (the rules, complete: no other brief) and your packet: @PACKETS@.

- The wave is `@WAVE@`, K = `@K@`: @COUNT@ functions, `@FIRST@` to `@LAST@`, all listed in the packet.
- Write only under `build/waves/@WAVE@/include/`, `build/waves/@WAVE@/src/` and `build/waves/@WAVE@/notes_@K@.jsonl`.
- @OTHERS@ other writers work beside you (@RANGES@). Never overwrite a file you did not create: check that a header's
  path is free before you write it.
- Never edit `include/`, `src/`, the registry, the tools or the Ghidra database; never commit. Run Python only as
  `@PYTHON@ <script file>`.
