# Verifying a replacement: equivalence checkers and proof records

A replacement function is worth shipping only if it does what the original does. RETools has several checkers of different
strength. The one rule across all of them: **a false "proven" is the only bad result.** Whatever a model does not know exactly
is uninterpreted (equal only when built the same way on both sides) or out of scope, never silently assumed away.

| Check | Command | Strength | Needs |
|---|---|---|---|
| Byte-for-byte match | `rt match` | the strongest: the same machine code | the program's own `cl.exe` |
| Static equivalence | `rt equiv static` | all paths, nothing run (translation validation) | `pypcode`, `z3-solver` |
| Symbolic equivalence | `equiv_symex.py` | all paths up to a bound, with counterexamples | `pypcode`, `z3-solver`, `unicorn` |
| Equivalence on snapshots | `rt equiv run` | only the paths the snapshots ran | `unicorn`, the game to capture |
| Whole-function audit | `static_check.py` | footprints only; a review aid | MSVC `dumpbin` |
| Decompilation comparison | `decomp_diff.py` | a hint: expressions, not a proof | Ghidra |

`rt vsproj` admits a function to Release only on `rt match` or on a proof; snapshot equivalences count only when they ran every
block ([reconstruction.md](reconstruction.md#where-each-replacement-comes-from-admission)). Install the optional packages with
`setup.cmd --equiv` (unicorn) and `pip install pypcode z3-solver pefile capstone` in `.venv`.

## Equivalence sandbox (`rt_equiv.py`)

For functions that cannot match byte for byte (LTCG code, register conventions): the original and the new code run in an emulator
(Unicorn, x86-32) from the same state, taken at the function's entry in the running game, and what each leaves behind is compared.
32-bit (WOW64) programs only.

**Snapshots.** `rt equiv capture <addr...> --launch "<cmd>" [--cwd D] | --pid N [--max 20] [--patience 500] [--seconds S] [--kill]`
(`equiv_capture.py`, the coverage collector's debugger with permanent breakpoints). At a hit every thread stands still, the
thread's registers, FS base and FXSAVE image are taken, and the function runs at once in the emulator on the live memory; the pages
that run touched are the snapshot. It is kept when the run executed an instruction of the function no kept snapshot had, or gave a
new outcome (result registers, ST0, where it wrote): an equal-case of a comparison runs the same instructions and is what tells
`<` from `<=`. A function stops being watched after `--max` snapshots or `--patience` hits with nothing new. `rt equiv list`
shows the snapshots.

**The machine.** `PeImage` maps the PE at its base with imports bound to stubs above `0xFFFF0000`; a call through one stops the run
as `boundary`. Pages come from the snapshot, the image file, or a live process; a page no source has stops the run as `unmapped`.
Other ends: `interrupt`, `fault`, `limit`.

**The boundary** (`equiv_boundary.py`, `rt equiv boundary`): a call out of the image is named (an import by its IAT slot, an indirect
call by its site's prototype in the database) and a model answers it: heap functions with an allocator of the emulator's own,
the TEB's fields, critical sections, `Interlocked*`, `Sleep`, clocks (the capture's reading, 1 ms on at every call), and no disk
(`CreateFile*` finds nothing; paths recorded), a registry with only the values the run set, dialog-control messages that keep
what the run put in them, and COM methods: value methods answer `S_OK`; ones given data through pointers also have those bytes
recorded, so both runs must pass the same data (floats within 2 ULP); a few answer a fixed result. Any method without a model stops
the run; so does any import without one unless the code is there (zlib, libxml run as code). Strings and data given to a model are
recorded, so two runs must pass the same text.

**Run B and the comparison.** `rt equiv run <addr> [--exe NEW | --src F [--sol D]] [--json]` runs every snapshot twice: A on the
original image, B on the same image with only this function's code new (from the solution's exe, `<binary>_vs.exe` by default, or
a source compiled the way the solution compiles it, linked by hand and entered through its `JMP`). The comparison follows the
journal's prototype: result (`char` AL, `float`/`double` ST0, `__int64` EDX:EAX, a `__usercall` register), kept registers and
ESP, every byte written outside the function's frame, the return address and argument words, the calls out in order with their
words and results; plus x87 TOP and DF, and, with the callers' contract (`equiv_contract`: what a caller may read after the
function returns), the EAX/ECX/EDX bytes, flags and ST0 the result leaves out. A heap block of B is read as A's block of the same
order and size; an address inside B's own string literal and the same offset in the original's identical read-only literal count
as one word. Float results within 2 ULP of A's are noted, not a difference; any other bytes are compared exactly.

Per snapshot: `equivalent`, `differs` with the first difference (`eax 0x9, the new code 0x4`), or `inconclusive` (the original did
not return, B read a page the snapshot does not hold, ...). **Garbage**: where they differ, A runs twice more with the stack below
the entry filled with `0xA5` and `0x5A`; bits that change with the fill are garbage A leaves and are not compared. For the
function: `EQUIVALENT on N of N snapshots, blocks K/M` (exit 0, else 3). Each result goes to `<project>\equiv\runs.jsonl` with the
snapshots' SHA-256 and `journal_sha256`; a journal change, database write or bridge restart during the run leaves no record.
`evaluate_many` runs functions on every core.

**Checking the check.**

- `rt equiv mutate <addr> [--src F] [--limit N]` puts one fault at a time into the verified source (a comparison turned,
  `+`/`-`, `&&`/`||`, a constant off by one, an assignment dropped), compiles each, links by hand, runs as B on every snapshot:
  killed (some snapshot differs), survived, same code, not compiled. Strength = killed / (killed + survived). A survivor is a
  fault the snapshots do not reach, or no fault at all. The source itself must be equivalent first.
- The emulator against the processor: `tests\equiv_cpu.c` runs natively and emulated with the same bits for integer arithmetic,
  string instructions and x87 `+ - * /`, compare, `FSQRT`, `FISTP`, `FRNDINT` under every rounding mode. The transcendentals
  (`FSIN FCOS FPTAN FPATAN FYL2X F2XM1`) are double precision in Unicorn, and which NaN `FPREM`/`FXTRACT` give is its own. A and B
  are both emulated: this measures how far a replay is from the game, not A from B.

**Inputs for branches the game never ran** (`equiv_inputs.py`). `rt equiv fuzz <addr...> | --all`: a snapshot with values
replaced (bytes the original reads before writing, an argument register), never made from nothing. It is admissible when the
original runs on it to its return and reads only what the snapshot holds; interesting values (0, 1, -1, limits, neighbours, a bit)
are tried at reads whose conditional jump leads to an unrun block, and an input running a block nothing ran is kept in
`equiv\inputs\<addr>`. `rt equiv input <addr> --base SNAP [--set ADDR:SIZE=V | argN=V] [--reg R=V] [--src F]` makes one by hand:
a machine-checked refutation, not words (`--reads` lists what may be replaced).

**Snapshots without the game** (`equiv_derive.py`). `rt equiv derive <addr...> | --all`: while a function with snapshots runs
in the emulator, a state is saved at each direct callee's entry (up to `--max` 20 different ones per callee): a state the game's
own code brings the callee to, not one made up. `equiv run` and the fuzzer take them with the game's.

## Whole-function audit (`static_check.py`)

Snapshots check only executed paths. This compares the original's complete Ghidra listing with the replacement's machine-code
closure (entry jump, hook, impl, helpers, adapters), including conditional paths and bounded x86 switch tables:

```
.venv\Scripts\python.exe static_check.py -p demo --exe C:\audit\game.exe --partial --out C:\audit\static.json
.venv\Scripts\python.exe static_check.py -p demo --exe C:\audit\game.exe 00401000 --out C:\audit\fn.json
```

Needs the MSVC x86 tools (`RT_DUMPBIN` or `--dumpbin` names `dumpbin.exe`). `--targets FILE` takes hex addresses with `#` comments;
`--partial` uses the solution's partial equivalences and skips entries `gen/functions.tsv` says cannot be patched.

The JSON and adjacent Markdown report original-only and replacement-only field offsets, image globals, and known original
callees and IAT slots, each with instruction addresses. ESP and frame aliases are excluded; original callees are boundaries,
only new code is followed. Exit 0 all clean; 1 differences or incomplete analyses; 2 input or tool errors.

**`clean` means equal extracted footprints, not semantic equivalence.** Object identity, access width and order and arithmetic are
not compared; constant folding, pointer arithmetic, inlining and relocated tables can cause legitimate differences. Unresolved
dynamic calls, unsupported jumps, decoding gaps and resource limits are `incomplete`, never silent passes.

In `verify_equiv.py` rounds (a project's own script) a refused difference needs a reviewer's record in
`<round>/static_reviews.jsonl`: `{"key2": "<static_key2 of the refused record>", "decision": "approve", "reason": "..."}`.
The key binds the function, its source, the original binary, the audit's status and its exact differences, not the headers or
tools, because the audit is rerun on every pass: same differences, same judgement. A subset of the differences is not accepted
(they come in pairs). An incomplete analysis cannot be approved.

## Static equivalence (`rt equiv static`, `equiv_static.py`)

Translation validation on **all** paths, nothing run:
`rt -p <project> equiv static <addr...> [--exe NEW] [--json]` (default exe `<binary>_vs.exe`; exit 0 all proven, 2 out of scope,
3 not proven). Per function: `PROVEN`; `NOT PROVEN` with the first differing subterms (`A: (p2.A.r.EDI + 0x140)` against
`B: (p2.A.r.EDI + 0x144)`); or `OUT OF SCOPE` with why. Requires `pypcode` and `z3-solver`.

A function out of scope only because of a **stack address** (a pointer to a local given to a callee of unknown reach) is compared
a second way: each escaped object's size comes from how the frames are used, both sides take the larger size, and an object that
does not fit the replacement's frame is a difference. **That is an assumption, not a proof**: the verdict stays `NOT PROVEN`
(with the first difference, or `no_difference: true` and the sizes assumed), and such a verdict never admits a function to Release.

### How it works

- **Lifting.** Both sides by Ghidra's SLEIGH (`pypcode`, the database's `x86:LE:32:default`): one semantics, read from the bytes. The
  original from the program's file; the replacement from the built exe, its entry's `JMP [rt_r_<addr>]` followed into hook, impl,
  helpers and `_call` adapters. Code in `.rt` is followed through CALL/RET; anything else is the program's and is a call.
- **Value graph.** Symbolic execution into hash-consed terms in canonical form: constants folded, linear forms, commutative
  operands ordered, loads passing stores to provably other addresses. Registers and stack slots dissolve into terms; memory is
  a chain of stores and calls; a call is a term of its target, arguments (by the callee's database prototype), and memory before
  it, with result and clobbered EAX/ECX/EDX/flags as terms of the same. Branches join as if-then-else of exact path conditions.
  A switch reads its jump table; an index past it must be unreachable.
- **Loops.** Natural loops only (irreducible: out of scope), one cut each. The programs are walked as a product from cut pair to
  cut pair; each pair has an inductive invariant found from its arrivals (a location keeping one term, or classes of locations equal
  on both sides, refined until stable, Houdini-style). A cut pair from which no return is reached is out of scope.
  When no choice of cuts proves a function, two alignments are tried, each a rule: where one side is at a cut and the
  other at its return (a loop the other compiler unrolled or peeled), the side at the cut runs on from its exact state
  for at most 8 regions and must reach its return on every way (`align_steps`); and one loop of one side is paired
  shifted, its arrivals at the cut running on one more region - every arrival (2 rounds against 1: a `strcmp` of 2
  bytes a round against one of 1) or only the first (a peeled first round) (`align_shift`). Both only run more of the
  same exact ways; the invariants are found and checked as ever. `REP MOVS/STOS`
  with a count known at the step runs round by round; `REPE CMPS/SCAS` with a count set just before is no loop.
- **Decision.** For every combination of targets both can reach together (Z3 decides the path condition) both must reach the same
  cut pair or return. At a return these must be equal, by structure else by Z3 (bit-vectors, memory as a byte array, calls and
  floats uninterpreted; 10 s per query, unknown is not proven): ESP (entry + 4 + the purge), the return value, **the function's
  contract by the code** (what the original's callers may read after it returns: bytes of EAX/ECX/EDX, flags, ST0, found by walking
  the code after every call site, not from the prototype: a wrong `void` prototype once let a replacement through that left junk in
  the EAX its caller reads), x87 depth, callee-saved registers, `keepregs`, DF, the FPU control word, MXCSR and final memory.
- **Faults** are kept apart: B may fault only where A may (division by zero or quotient overflow, a NULL-page access, a table index
  outside the image). A dropped check of a divisor, a NULL pointer or an index is `not proven`. Not seen: a fault at another address
  of the same page, one inside a callee. Assumed: a fault ends the process (a caller's `__try`/`catch(...)` that would see B's
  earlier writes is not covered), and x87/SSE exceptions are masked.
- **Self-recursion** (`self_entry`): a replacement's call to its own function equals the original's call of the entry when arguments
  and memory are equal: induction on the recursion depth, which proves nothing about termination.
- **Floating point** has two modes. Exact: an operation equals another only with the same operation, operands (80-bit ST registers,
  32/64-bit memory: a spill to a double is a different term) and control word. **By formula** (`proven-float`): a function not proven
  exactly is checked again with each float as the real number it holds whatever its width; rounding to 80/64/32 bits is the
  identity, operations are functions of those numbers. "The same formulas on the same values, rounding apart". Where rounding
  reaches a decision (compare, branch, index, `IDIV`, `_ftol`, an argument, a store), `equiv_float.py <project> <addr...>` says so;
  a `proven-float` result needs that review before Release (`match/proven_float_reviewed.tsv`).
- **Rules.** Narrow knowledge the checker applies at a recognised pattern lives in named, versioned rules (`equiv_rules.py`); a rule
  that changed a check leaves a fact `("rule", name, version)` in the record. A rule found unsound goes into `equiv_rules.UNSOUND`
  and revokes only the proofs that used it; `tests\rules_test.py` pins each rule's version to its code.

### Modelling assumptions (what "proven" rests on)

- **Callee prototypes from the database** are the contract: arguments, return storage and width, purge, `noreturn`, `keepregs`. A
  callee reads only its arguments and memory, clobbers EAX/ECX/EDX (minus `keepregs`), flags and the x87 status; EBX/ESI/EDI/EBP and
  the x87 stack survive, balanced. A type of unknown size (a struct by value) is out of scope. Calls through a pointer use the
  site's prototype (an import's, or the journal's callsite override on the original and the original's matching call on the
  replacement); an SEH frame storing ESP to `FS:[0]` is out of scope; exceptions are not modelled.
- **Calls are deterministic**: the same callee, arguments and memory give the same result and memory (time, files and other
  threads are part of "memory"). No other thread writes memory during the function; `LOCK` is a no-op.
- **Stack**: the frame below the entry ESP and the argument words are the function's own; no pointer points into them from outside.
  A stack object whose address escapes is memory from then on, and a callee given it reaches no other frame object. A size comes
  from the project's `equiv_buffers.csv` (`address,pointer,bytes,why`, a claim like a prototype, checked against the callee's code
  when written), else from what the callee's code reaches through the pointer; unknown is out of scope. An uninitialised slot is
  garbage per read site and not compared when the original merely copies it.
- **Memory**: bytes, little-endian; any two addresses may alias unless they differ by a constant from one base. A read from a
  non-writable section is its file bytes; a word in the writable `.rt` is constant only when its address appears in the image
  only as the displacement of reading instructions.
- **Flags** as SLEIGH defines them. x87 TOP and tags are not modelled; code testing status bits other than C0-C3 after a compare is
  not modelled faithfully; `FXAM` is out of scope.
- Project claim files (`equiv_buffers.csv`, `equiv_out.csv`, `equiv_cstr.csv`) are facts of the proof: a changed row moves only the
  proofs that read it.

### Results, measured

On 160 equivalent functions whose snapshot verdicts left blocks unrun in one build: **65 proven, 51 not proven, 44 out of scope**
(4.5 min). Out of scope: indirect calls without a prototype (15), recursion or deep inlining (9), stack addresses passed to calls
(7), stack at a variable offset (5), variadic callees (5). Not proven: sides part at loops or branches (30), memory at return (12),
return value (7), among them real differences of order. The checker passed a mutation test (`mutate_static.py`): of 1,785 mutants
of 65 proven sources, the 1,146 that compile and change something were all not proven; the 10 proven changed nothing the machine
code does (a store overwritten later, `x >> 32` compiled as `sar 31`).

### Diagnostics

`equiv_why.py [--no-code] [--brief] addr...` says why a record is not proven (the two sides' conditions that part, the memory
leaves; it decides nothing). `mutate_static.py [--plan] [--per-rule N] [--jobs N] --out FILE` puts one change at a time into
proven sources and counts the mutants still proven (a hole in a rule, or an equivalent mutant to read). Both read the project's
`match` folder (`RT_MATCH`, else `projects/<project>/match`); `RETOOLS_ROOT` points a project's scripts at this checkout.

### Caches

`bridge_cache.py` keeps the bridge's read-only analyses (`abi`, `kills`, `resolve`, `type`, `funclist`, `summary`) on disk in
`projects\<p>\bridge_cache\` so a pass of many processes asks each question once. Each answer is stored under the database's
modification number it came with; any write (journalled or not, undo) or another client's write during the question is seen.
A comment leaves `abi`/`kills` warm. `RT_BRIDGE_CACHE=0` turns it off; `contract-<key>.pickle` holds the closed world of the
contracts (`RT_CONTRACT_CACHE=0`). A verdict cache for snapshot rows (`equiv\verdict_cache.sqlite`) is keyed by every input;
each pass reruns a tenth of the rows it takes and empties the cache if any differs.

## Decompilation comparison (`decomp_diff.py`)

A fast whole-function **hint**, never acceptance. Ghidra decompiles the original and the C++ replacement from a built exe with the
same decompiler, both are reduced to canonical facts and statements, and the differences are listed. It sees code no snapshot ran
and reads expressions: a wrong field, constant, operand order, callee, or a missing branch.

```
.venv\Scripts\python.exe decomp_diff.py -p demo --exe C:\audit\game.exe 00401000 --out C:\audit\dd.json
.venv\Scripts\python.exe decomp_diff.py -p demo --exe C:\audit\game.exe --partial --out C:\audit\dd.json
```

`--targets` takes hex addresses first on each line (a `K/M` column is taken only when K<M); `--partial` the latest partial
equivalences; `--reuse` compares an earlier run's raw output again after a normaliser change, only when `context.json` names the
same inputs. The report (JSON and `.md`) lists per function the status, classified differences (`field`, `constant`, `callee`,
`access-size`, `operand`, `missing`/`extra`, `expression`, `dataflow`), both canonical forms and decompilations.

Status: `equal`; `explained` (every difference has a known benign cause, e.g. the replacement inlined a callee); `shape` (facts
agree, lines differ); `different`. Exit 0 nothing different; 1 a function different or not decompiled; 2 invalid input or tool
failure. The project's database is copied to `cache\dcmp\<project>\db` and opened read-only, so the live bridge is unaffected;
160 pairs take about 10 s. The built exe's new sections are added read-only so the header's pointer slots fold to constants.

**Limits** (a hint, never acceptance):

- The decompiler's errors give false alarms and misses: it merges variables, types locals from the database (a wrong committed
  type garbles the original's side) and structures the same code differently.
- Normalisation hides real differences: locals are anonymous (a wrong local reads alike), comparison polarity is not a fact
  (`==` for `!=` shows only as `shape`), extensions are ignored, stack locals are one `&stack`, the new sections are read-only in
  the copy.
- Codegen it does not know stays `different`: strength-reduced loops, 64-bit division through `__alldiv`, branchless selects,
  an x87 value split into halves.
- Own helpers of the replacement are not decompiled into the caller (`own:helper`).

On the same 160 functions: 26 equal, 37 shape, 97 different, with no real bug found among the different ones. Against
`static_check.py`: it sees machine code so the decompiler cannot fool it, but compares only footprints; `decomp_diff` compares
whole expressions. Run both: a difference either reports is a reason to read the code, a clean result of either is no proof.

## Symbolic equivalence (`equiv_symex.py`)

The original and its replacement run **symbolically, side by side, on one unknown input**, and Z3 is asked for an input on which
they differ; a function whose every path is explored exactly is proven. No game snapshots: branches the recorded game never took are
explored like any other, which is what snapshots cannot give.

```
.venv\Scripts\python.exe equiv_symex.py <addr...> [--exe NEW] [--bound N] [--seconds S] [--json]
.venv\Scripts\python.exe equiv_symex.py --list coverage.tsv --exe NEW --out verdicts.jsonl [--workers N]
```

Per function: `counterexample` (confirmed concretely: registers, bytes read, callee results, what each side did), `proven` (every
path explored, nothing cut or approximated), `bounded` (no difference found; a loop cut at the bound, a budget reached, an
approximation made: why), `unconfirmed` (the solver's difference did not show in the concrete run: a modelling gap, listed, never
reported as a difference), `out of scope` (why).

### How it works

Code: `symex_world.py` (images, lifting, contracts), `symex_state.py` (state and p-code in Z3), `equiv_symex.py` (paths, pairs, replay).

- **Lifting** by SLEIGH as in the static check; integer p-code is exact.
- **One input.** A register read before it is written is the symbol `r<offset>` on both sides; memory outside the frame is one Z3
  byte array `M0` shared at the entry. The frame (around the entry ESP, a constant) is kept by concrete address because A's and B's
  frames differ: a byte read there before written is garbage, a per-side symbol. A read through a symbolic pointer is a read of the
  array at that address: fields, list nodes and buckets come into being as paths read them, with every aliasing the solver can
  choose (lazy initialisation: no structure types are needed for soundness).
- **Calls out are contracts**: the journal's prototype, the import's convention, the site's override from the boundary table, the
  database's signature, the purge of the callee's RET. A callee is uninterpreted: its result is one symbol per ordinal shared by
  both sides; ECX/EDX, flags, x87 and SSE state are fresh unless `keepregs` says otherwise; memory outside the frame after it is a
  fresh array (it may have written anything), and so is the frame past the lowest escaped pointer.
- **Paths.** Every path of A is enumerated; under each, every path of B. A loop's back edge is taken at most `--bound` times (default
  0: one pass through the body; deeper bounds multiply paths, and a bound whose paths pass `--max-paths` is lowered). Loads at a
  symbolic address that can only hit a read-only table become if-then-else over the file's bytes; an indirect jump forks on every
  target (64 at most).
- **Difference** between a pair of paths, asked of Z3 under both conditions: the result, kept registers and ESP, every byte stored
  outside the frame (at the end and before each call), the calls out in order (same target, contract and arguments), and B
  faulting where A does not. A difference that needs a callee to have changed memory or ECX/EDX is marked `through_callee`.
- **A model is a candidate, never a verdict**: it is laid out as a snapshot and run in the sandbox with each callee answering as the
  model says; the counterexample is reported only when `rt_equiv.compare` finds that run different too (the sandbox's 2 ULP float
  tolerance applies).
- **Loops by induction** (`symex_loops.py`, default): a function cut only by loops is rerun in segments between loop-header pairs;
  from a pair of states at a cut, both sides must return or reach headers with equal calls and memory. A pair of headers is proven
  by an inductive relation found Houdini-style from equalities, linear relations, orders and "valid pointer" facts among the slots.
  A difference at a generalised state is not an input: the verdict stays `bounded` and `induction.why` says where. A few seconds
  per loop; an inner loop is proven again in every round of the outer one.

### Modelling assumptions (what `proven` rests on)

- The database's prototypes are the contract of every call out; a callee is a deterministic function of its arguments and the
  memory it was given. The input holds no pointer into the stack around the entry ESP (with a 64 KB margin for A's accesses), none
  below `0x10000`, none into B's own section.
- **Floating point is uninterpreted**: an x87 operation (80 bits) is a function of its operands and the control word, an SSE one of
  its operands and MXCSR, a store to 32/64 bits and the load back a function too, so an intermediate the original keeps in 80 bits
  and the replacement rounds through memory is not equal. `fistp`/`frndint` take the rounding mode; compares are uninterpreted
  predicates with NaN as SLEIGH models it.
- Undefined behaviour on the original's side (division by zero, reads outside the input's domain) is assumed away; on the
  replacement's side it is a difference.
- **Not compared**: the frame below the entry ESP, the function's own return address and argument words, `FS:[x]`, an address of a
  local stored anywhere, contents a callee is given through a pointer into the frame (noted; never proven then), the x87 balance,
  registers the prototype does not keep.
- **Out of scope**: a variadic callee, an x87 argument, a callee without prototype or convention, a return to a symbolic address,
  more than 64 jump targets or table values, a write to a read-only section, `CALLOTHER` other than `LOCK` (cpuid, rdtsc, in/out),
  a symbolic ESP.
- A loop's relation is a conjunction of equalities, linear relations and orders among the slots; a loop needing more (a sum against
  a product, a traversal in another order) stays `bounded`, never wrongly proven. Headers are paired by order of arrival, so loops
  the two compilers rotated differently (test at the top against the bottom) stay `bounded`; a loop that changes EBP is not proven.

## Proof records

Project scripts (`match/proven_static.py`, `match/static_proofs.py`, `verify_pilot.py`, `verify_equiv.py` in a project's `match`
folder) run the checkers over the project's sources and write JSON-lines records that `rt vsproj` reads
([reconstruction.md](reconstruction.md#where-each-replacement-comes-from-admission)).

A record of a proof holds while everything it was made of is what it was: the source text, the original's bytes, the object code
the shipped text compiles to now (`object_sha256`, relocations by symbol names), the database facts the check read (`facts_sha256`:
callee prototypes and ABI, call sites, types) and its rule version not found unsound. A changed header text, compiler or checker
that changes none of these keeps the record; a change of one checks that function again. `tool_sha256`, `header_sha256`,
`journal_sha256` stay in it, informative. Snapshot equivalences keep their snapshots' hashes too. A record without `object_sha256`
is held to the older context fields instead.

Edits of a checker are one of three kinds, named in their commit: a new rule or version (the records its selector picks are checked
again), a tightening (it must revoke through the `UNSOUND_*`/rules versions, or nothing is checked again), or neutral (nothing is
checked; a `--sample N` pass confirms nothing changed). A rule that changed a check leaves a fact in the record; revoking a rule
revokes only the proofs that used it. The checker's own sources must be the committed ones when a record is written.

Proven records feed `rt vsproj` in order: the function's source, its shipped text and include manifest, the program, the compiler
and the checker must be the ones now; `equiv_symex` must not have a counterexample (an unconfirmed candidate that the sandbox ran
faithfully and found equivalent does not count, and the decision says so). Each record file has one writer script; hand fixes go
through a script that records where they came from.
