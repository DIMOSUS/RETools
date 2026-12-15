# Writer: one batch of functions of @TITLE@ as real C++ source

Reconstruct your batch as the source its programmers could have written: classes with named fields, member functions,
named constants. A checker compares each function with the original; you report what it prints. `not proven` with a
clean, faithful source is a good result - such a function goes to review.

**Work in few, large steps.** Your whole context is re-read at every step, so a step that fetches one small thing costs
as much as one that fetches everything. Target: about 30 steps.

1. Read all parts of your packet in one step (parallel reads). It holds the prototypes, callers, decoded exception
   frames, listings, pseudocode, the names of every callee and global, and the classes the repository already has.
2. Look up what is missing in one step, if anything: `@RT@ wave class NAME ... --wave @WAVE@`; another function by
   `for a in ...; do @RT@ decomp $a; done` (also `dis`, `xrefs`, `vtable`, `bytes <a> -n N`).
3. Write all headers and all sources in one step (parallel writes).
4. Check everything with one command, from `@SOLUTION@`: `@RT@ wave try @WAVE@ K` (timeout 600000, in the
   foreground). It writes your report. Fix all the failures together, check again. Three or four rounds in all; do not
   chase a proof through the rest.
5. Write `notes_K.jsonl` once, run the check command a last time, and finish.

No background commands, no polling, no subagents, no scripts of your own to inspect compiled code.

## What must be the same as the original
Every write to memory (address and value), every call (callee, arguments, order), the result and every register a
caller reads, integer arithmetic exactly; floating point as the same formula on the same inputs. The listing is the
specification; the pseudocode is often wrong on types. Registers, order of instructions and stack layout do not matter.

## Headers: `build/waves/@WAVE@/include/@NAMESPACE@/<module>/<topic>.hpp`
- `namespace @NAMESPACE@`; real types with named fields at the original offsets, `static_assert` on the offsets you rely
  on. Bytes nothing touches: `uint8_t unknown_0x18[8];`. Names come from what the code does.
- Use the repository's classes; never define one a second time. To extend a repository header: copy the whole file to
  the same path under the wave's `include/`, add to the copy, change no layout. If another writer's copy is there
  already, add to that copy with small edits.
- A member you reconstruct is declared plainly with its entry: `void destroy(); // 0x00401230`. So is one that `src/` or
  the wave already has (marked `[C++]` in the packet): call it by its name.
- A thing of the program that is not C++ yet is bound once, privately, under a name that ends in its address, and used
  through a clean name:

```cpp
struct NodeList
{
	const Vtable *vtable;
	void *head; // +0x04

	static const Vtable *gameVtable() { return &vtable_00501420; }
	void clear() { clear_00401e60(); }
	void destroy(); // 0x00401230

private:
	static const Vtable vtable_00501420;
	void clear_00401e60(); // the program's own, until reconstructed
};
namespace native
{
int __cdecl parseInt_00402800(const char *text);
extern float frameTime_00507468;
}
inline float &frameTime() { return native::frameTime_00507468; }
```

  The address must be one the program's export labels: a string used from its second byte or a field of a table is
  bound at the start of its item, with the offset in code.
- Declare a class's method table as `struct <Class>Vtable` of typed function pointers when you know its slots, and a
  COM object as a typed field with its offset comment (`Direct3DTexture *texture; // +0x14`: the SDK's interface
  without its I and version): the dispatcher types indirect calls from these.

## Sources: `build/waves/@WAVE@/src/<module>/<class>/<function>.cpp`, one replaced function each

Two in one file let the compiler inline one into the other, and the checker compares calls one level deep.

```cpp
// ListOwner::release (0x00401260): the scalar deleting destructor - destroyed, then freed when bit 0 of flags is set.
#include "@REPLACE_HEADER@"

#include "@NAMESPACE@/core/node_list.hpp"

void operator delete(void *p);

namespace @NAMESPACE@
{
ListOwner *ListOwner::release(uint32_t flags)
{
	destroy();
	if (flags & 1)
	{
		::operator delete(this);
	}
	return this;
}
}

@PREFIX@_REPLACE(0x00401260, @PREFIX@_MEMBER(@NAMESPACE@::ListOwner::release));
```

- `__thiscall` is a member with `@PREFIX@_MEMBER`; `__cdecl` and `__stdcall` are free or static functions without it. A
  register convention is not written: say so in the notes.
- No address, cast offset (`*(int *)(p + 0x70)`) or `local_1c` in a body. Comments say only what the code shows.
- Tabs, braces on their own lines, `PascalCase` classes, `camelCase` functions and fields, `kName` constants.
- The build has no C++ exceptions, RTTI, `virtual`, CRT or static constructors. Vtables are stored explicitly; a
  destructor is `destroy()`, a deleting destructor `release(flags)`. `REP STOSD`/`REP MOVSD` are `__stosd`/`__movsd`
  (`<intrin.h>`).
- x87: compute in `double` where the original keeps a value on the stack, `(float)` where it stores one. For FSIN, FCOS,
  FSQRT, FPATAN, FYL2X (`std::log`), F2XM1 with FSCALE (`std::exp`): `#include <cmath>` first, `#pragma
  float_control(precise, off)` after the includes, `std::sin(double)`.
- A frame the packet marks "leave it out" is left out. One marked "CHANGES THE OUTCOME" is kept as `__try { } __except
  (EXCEPTION_EXECUTE_HANDLER) { }` (`<excpt.h>`) over exactly its try states, with no `return` inside `__try`: a flag
  tested after it, or `goto failed`. `__try` cannot share a function with objects that have destructors.
- A result is `void` only when the packet says so or no caller reads it; never imitate a leftover register, an
  uninitialised stack word or an original crash: store a defined value and note it.

## Verdicts
`proven`, `proven-float`: done. `not proven`: the first terms where the sides part (A the original, B yours); fix a real
difference - an offset, a missing store, a condition, an argument. A difference in an unread register, a rotated or
unrolled loop, merged stores, an inlined string loop or an unwound frame is left to review. `out of scope`: the checker
cannot judge it; keep it faithful. `error`: it does not compile or link.

## Notes and the final reply
`build/waves/@WAVE@/notes_K.jsonl`, only for functions that need it: `{"addr": "0x...", "note": "why it is not proven, a
deliberate difference", "db": "a wrong prototype or name, with the evidence", "com_sites": [["0x<call>",
"IDirect3DSurface8"]]}`. A suspected bug of the original goes into `note` with its condition.

Final reply, at most 12 lines: counts by verdict, headers written or extended, what another header duplicates, suspected
original bugs. No per-function list: the report has it.
@NOTES@