# Reconstruction waves (`rt wave`)

Rebuilding a program's functions as C++ a maintainer would want to read, many at a time, with agents: each **writer**
reconstructs one module of neighbouring functions, a checker compares every function with the original, **reviewers**
read what the checker cannot prove, and a **dispatcher** (you, or a main session) checks every claim again and lands the
result in the solution. It works on a solution of `rt vsproj` and the project's Ghidra database.

## A wave in four commands

From the solution folder (`rt` is `rt.cmd -p <project>`):

    rt wave classes                              # the program's classes and what is left of them
    rt wave prepare W --start A,B,...            # a vtable for each writer; with --kind cohort an address, or spans
                                                 # of addresses: 0x401000..0x402000+0x405000..0x405800
        one agent per build/waves/W/prompts/<k>.md; a writer checks its batch with: rt wave try W K
    rt wave check W --groups N                   # every source from scratch, the solution under the wave's headers, conflicts, review packets
        one agent per build/waves/W/prompts/review_<k>.md
        after a fix: rt wave verify W --only ADDR, then rt wave packets W --review 1 --only ADDR (a second pass)
    rt wave land W                               # into src/, the registry and the database; built, checked and run

| Step of `prepare`, `check`, `land` | By itself | What it does |
|---|---|---|
| batches | `rt wave batches` | the next functions without a source, that take the entry jump and are no library code |
| prototypes | `rt wave prototypes W --apply` | `rt abi`'s suggestion corrected by the code, where the database has the default |
| packets | `rt wave packets W` | what a writer reads, and its prompt; `WRITER.md` with the project's values |
| call sites | `rt wave callsigs --wave W --apply`, `rt wave com outs --apply` | prototypes of the indirect calls the wave's types reach, `[out]` parameters |
| every source again | `rt wave verify W` | `verdicts.jsonl`: only a `proven` of this run counts, not the writer's claim |
| names | `rt wave conflicts W` | a class defined twice, an address under two names; many of them: `CONSOLIDATE.md`, for one agent |
| review packets | `rt wave packets W --review N` | for each function not proven: where the checker stopped, the code after each call, the source, the listing |
| admission | `rt wave admit W` | proven and accepted sources with their headers into `src/`, `include/`, the project, the registry |
| proofs bound again | `rt wave rebind --apply` | the proofs whose headers the wave changed: only those whose compiled code or database facts moved are checked again |
| build | `rt wave build` | Release and Unproven, with the two repairs a landing usually needs (`pending`, `deep-refs`) |
| registry | `rt wave registry validate` | the records' structure, references and hashes |
| names | `rt wave names W --apply` | the functions' C++ names into the database |

Beside a wave: `prove ADDR SOURCE` (one check), `class NAME` (a class from the headers), `review-packet SOURCE` (a review
packet of any source), `reprove` (the proofs whose code or facts moved; `--every`: all), `promote` (reviewed sources the checker proves now), `crt-aliases`,
`com interfaces`, `cost`. Agents never write the database, `src/`, `include/` or the registry; the dispatcher does.

A folder `build/waves/W` holds the batches, packets, prompts, both guides, the writers' `include/`, `src/`, `notes_<k>.jsonl`
and `report_<k>.jsonl`, the `verdicts.jsonl` and the reviewers' `review_<k>.jsonl`. The registry is
`evidence/functions.jsonl` (`registry.py`); its levels are *proven*, *reviewed*, *follow_up*, *tested*, *partial*.

`include_base.json` there says what `include/` was when the writers started: a header changed by the wave is taken only
while `include/` still has that version, so a late `land` of an old wave cannot undo newer headers (merge, then `admit W
--take-headers --force-headers`). A function of `gen/framed.txt` is not admitted: the project would build it without
the C++ EH frame it was checked with.

## A project's settings

`"wave"` in the project's `rt.json`; without a setting its feature is off and the command says so. `config.py` documents
each key.

```json
"wave": {
  "solution": "C:/work/game_vs",
  "title": "Game 1.2",
  "guide": "docs/waves.md#For writers and reviewers",
  "strings": {"encoding": "cp1251", "letters": "А-Яа-яЁё"},
  "call_trace": "0x00401500",
  "throw": "0x00402600",
  "score_global": "0x00507000",
  "com": {"sdk": "C:/sdk/dx8/include"},
  "release_check": {"args": ["{python}", "tools/verify_release.py"], "timeout": 120},
  "smoke": {"args": ["{python}", "tools/smoke.py", "--exe", "build/Release/game.exe"], "timeout": 120}
}
```

The names in the sources (`<P>_REPLACE`, the namespace, the driver) come from the solution's `gen/solution.json`.
`release_check` passes on exit code 0, and when it prints JSON objects (each with a `"verdict"`, one document or one
per line, other lines around them being diagnostics) only if every verdict, those of its `"checks"` too, is `"passed"`;
a report that is empty, cut off or malformed fails. `"report": "json"` requires such a report, `"report": "exit"` lets
the exit code alone decide. `guide` is the project's own page for the agents: helpers it has, house rules. `pending` writes
`gen/<p>_pending.props`, which the project file must import (the command says how).

## What was learned

Measured on two waves of one program of about 4,000 functions: ten writers and 124 functions before the packets, three
writers and 36 functions with them. Costs are input-token equivalents by the published price ratios (cache read 0.1, cache write 1.25,
output 5) per byte of original code.

- **An agent costs its steps times its context.** Re-reading the context at every step was two thirds of the cost; half
  of the steps were look-ups of one small thing. Packets that answer them in one read, a check of the whole batch in one
  command and guides that ask for few large steps took writers from 727 to 356 per byte, and everything with review from
  1095 to 526, at the same rate of proofs. The dispatcher's own session is an agent too: run each wave from a new one.
- **A larger batch alone is not cheaper**: it grows the context every step re-reads. 2-4 KB of code a writer.
- **A draft made from the pseudocode is no substitute for a writer.** A deterministic C++ draft proved 12 of 20
  functions under 64 bytes and none of 60 over 256.
- **The first check after the database changed is slow**: the checker prepares the program's closed world within the
  budget of the first checks, and some may end `out of scope` ("the check's time budget is spent"). Run `try` again.
- **Set the prototypes first, then prove again.** The checker does not compare the arguments of a callee without a
  prototype. After setting many at once 290 of 293 earlier proofs held; two of the others had been proven by other
  tools, and one went back to review. Run `reprove` after prototypes changed in bulk, `reprove --every` after the
  checker's core changed.
- **Bind a proof to what it proves.** Bound to the text of its headers, a proof was made again whenever a shared class
  got a new member: 186 of 310 in one landing, more with every wave. `evidence/proof_inputs.jsonl` keeps the linked code
  a proof was made of and the facts of the database it read; while both are the same it stands, after a compile.
- **Use every processor.** Checks run in `--jobs` processes (three quarters of the processors) that take the next source
  from one queue, the longest first.
- **Indirect calls need types.** A call without a prototype puts its function out of scope. Typed fields and method
  tables in the headers let `callsigs` set them.
- **The checker proves only the paths without an exception.** A handler that only adds to a call trace and throws again
  is left out; one that changes the outcome is restored as `__try`/`__except` and reviewed against the EH tables, which
  the packets decode.
- **Test a cheaper review by planting defects.** Four known defects put into the sources of the review packets - all
  four were found - say more than comparing the reviewers' wording. Plant them in a copy, never in the wave.
- **Review is the ordinary route**: most functions with calls do not prove (rotated loops, inlined string loops, stack
  objects laid out differently). Do not chase a proof through a function that reads right.

`rt wave cost W <folder of transcripts>` prints these numbers for a wave (Claude Code's `.jsonl` transcripts: a
session's `subagents` folder).
