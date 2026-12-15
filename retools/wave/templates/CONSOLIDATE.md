# Consolidate the headers of wave @WAVE@ of @TITLE@

Several writers worked side by side, each with headers of its own under `build/waves/@WAVE@/include/`. The same class,
global or function may appear twice: under two names, with two partial layouts, or with two readings of what it is.
Before review and admission each thing has **one** name, **one** definition and **one** binding. You make that so,
without changing what any source does.

From `@SOLUTION@`, `@RT@ wave conflicts @WAVE@` lists the classes defined in two headers and the addresses bound under
two names. The writers' `report_*.jsonl` say which merges they asked for. Copy `verdicts.jsonl`, when there is one, to
`verdicts_base.jsonl` first. Work in few, large steps: your whole context is re-read at each one.

- **A class defined twice:** one definition, in the header of the module most of its methods belong to. Merge the
  layouts: every field either side names, at its offset, with `static_assert`s. Where the two disagree at an offset, read
  the listings (`@RT@ dis <addr>`) and decide. The other header includes the owner and drops its copy.
- **An address bound under two names:** one binding, in the owning header, under the program's own name (from its
  strings or the database), else the one the code supports more precisely.
- **Update every source and header of the wave** to the kept names and includes. Change names, types, includes and
  comments only, never the logic of a function.
- A header under `include/` is never edited: its extended copy at the same path under the wave's `include/` is the one
  you work on. Nothing in `src/` is renamed; a name that disagrees with a source there is listed and left.

Check with `@RT@ wave verify @WAVE@`. Every source must compile and no entry may get worse than in the base; if one
does, fix the header or the name, not the function.

Write `build/waves/@WAVE@/consolidate_report.md`: per merge what was kept and where, the evidence for each disagreement
settled, every changed verdict, what is left. Write only there and under the wave's `include/` and `src/`; never the
database, `include/`, `src/`, the tools or the registry; never commit. Run Python only as `@PYTHON@ <script file>`.
@NOTES@