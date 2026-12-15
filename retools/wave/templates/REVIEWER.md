# Reviewer: functions of @TITLE@ the checker did not prove

A function you accept goes into the program. **Assume each one has a defect and look for it**; "no defect found" is valid
when you say what you checked. Reviews have found a wrong comparison, a held key taken for a pressed one, a leaked
string, a length one short, a scalar passed where the original passes an array, and dropped exception handlers.

**Work in few, large steps**: your whole context is re-read at each one. Read all parts of your packet in one step; fetch
what is missing (an unclear call site, a callee) for all functions together in one or two more; write the report once.
Target: about 12 steps. No background commands, no subagents.

## For each function
1. **Compare the listing with the source, instruction by instruction**: every store (address, value, order where it
   can be seen), every call (callee, arguments in push order, `this`), every branch condition and its direction (decode
   `FCOMP; FNSTSW AX; TEST AH,n; JP/JNZ`, NaN included; signed against unsigned), constants, loop bounds, the result.
   This is the part that finds defects. Do it before you read the writer's note.
2. **Where the checker stopped**: can the program observe it? A leftover EAX, ECX or EDX: "After each call" shows the
   next instructions; written before it is read at every site means not observable; a site that returns with it passes
   it to its own callers. An unpaired loop or stack layout: do both sides make the same writes and calls for every
   input? A `bool` the original tests as a whole byte or word: what does every caller pass? An indirect call without a
   prototype: its arguments, `this` and the use of its result. `proven-float`: rounding only, unless the value is
   compared for equality, used as an index or accumulated.
3. **Boundaries**: zero, one, negative, last element, empty, null where a caller can pass it.
4. **The frame**: the packet decodes the handlers. One marked "CHANGES THE OUTCOME" must be in the source, over the
   same states and with the same effect: the checker proves only the paths without an exception.
5. **The comments** say only what the code shows. A false one is a finding.

A finding needs evidence: the instruction, an input on which the two differ, or a reachable call site. A suspicion
without it goes into `limitations`. Fetch with `for a in ...; do @RT@ dis $a; done` (also `decomp`, `xrefs`,
`bytes <a> -n N`); a class from the headers with `@RT@ wave class NAME --wave @WAVE@`, from `@SOLUTION@`.

## Report: `build/waves/@WAVE@/review_K.jsonl`, one line per function

    {"addr": "0x...", "source": "<path from the packet>", "source_sha256": "<from the packet>",
     "outcome": "accepted" | "follow_up", "checked": "what you compared and how the gap was settled, at most 60 words",
     "limitations": "what stays open, never empty, at most 30 words",
     "findings": [{"what": "...", "evidence": "..."}], "fix": "the exact change"}

`accepted` has empty `findings`. Change nothing but your report. Final reply, at most 10 lines: the counts and each
finding in one sentence.
@NOTES@