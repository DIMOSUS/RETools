#pragma once
// Patching a program from inside it (a DLL of yours loaded into it: a proxy DLL from rt proxy, an import
// rt unpack build --add-import gave the exe, an injector), x86 and x64: every patch checks the original bytes first,
// writes through VirtualProtect and flushes the instruction cache. A function of the program is replaced by a jump into
// yours, or wrapped with its original still callable through a trampoline; an imported function by its IAT slot.
// A jump is always the 5-byte E9 rel32; on x64 a target further than 2 GB (your DLL, usually) is reached through a
// relay allocated next to the patched code (jmp [rip+0] and the address), and trampolines lie there too. In an x64
// prologue given to Hook, mind RIP-relative operands ([rip+disp]): copied elsewhere they would point elsewhere.
#include <windows.h>
#include <cstddef>
#include <cstdint>
#include <initializer_list>

namespace rthook {
using addr_t = uintptr_t;

// a tool that puts bytes of its own into the code (a coverage run's int3s) can have them put back before any Match or
// Write reads or patches a range, so these see the program's own code
void SetPatchGuard(void (*guard)(addr_t addr, size_t size));

// true when the bytes at addr are sig (false, not a crash, on memory that is not readable)
bool Match(addr_t addr, std::initializer_list<uint8_t> sig);
// a raw write (the page made writable for it, the instruction cache flushed)
bool Write(addr_t addr, const void* data, size_t size);
bool WriteU32(addr_t addr, uint32_t value);
// E9 jmp / E8 call at `at` to `to`, padded with `nops` NOPs
bool Jmp(addr_t at, const void* to, int nops = 0);
bool Call(addr_t at, const void* to, int nops = 0);
inline bool Jmp(addr_t at, addr_t to, int nops = 0) { return Jmp(at, reinterpret_cast<const void*>(to), nops); }

// a whole function replaced by yours: `jmp ours` at its entry (its first 5 bytes must hold no jump target)
template <class F> bool Detour(addr_t original, F* ours) { return Jmp(original, reinterpret_cast<const void*>(ours)); }

// a function wrapped with its original kept callable. `prologue` must be exactly the first bytes at `at`: whole
// instructions, at least 5 bytes, nothing position-dependent (no rel8/rel32 jump or call) and no jump target inside.
// They are copied to an executable trampoline followed by `jmp at+len`, and `at` gets `jmp ours`. Returns the
// trampoline (call it to run the original), or nullptr when the bytes differ (then nothing is written).
void* HookWithTrampoline(addr_t at, std::initializer_list<uint8_t> prologue, const void* ours);
template <class F> bool Hook(addr_t at, std::initializer_list<uint8_t> prologue, F ours, F& original) {
  void* t = HookWithTrampoline(at, prologue, reinterpret_cast<const void*>(ours));
  if (t) original = reinterpret_cast<F>(t);
  return t != nullptr;
}

// the IAT slot of a module (default: the exe) that holds `target`: every FirstThunk array its import directory names
// is searched by value - the names are not read, a packer's tables may hold anything there -, then the IAT directory.
// A packed program whose stub fills an IAT of the original's that no directory names: FindImportSlotIn with its range
// (rt unpack iat finds it).
void** FindImportSlot(const void* target, HMODULE module = nullptr);
void** FindImportSlotIn(const void* target, addr_t begin, addr_t end);
// an imported function redirected to yours by its slot; original gets what the slot held
bool PatchSlot(void** slot, const void* ours, void** original);
template <class F> bool HookImport(const char* dll, const char* func, F ours, F& original, HMODULE module = nullptr) {
  HMODULE m = GetModuleHandleA(dll);
  const void* target = m ? reinterpret_cast<const void*>(GetProcAddress(m, func)) : nullptr;
  void** slot = target ? FindImportSlot(target, module) : nullptr;
  return slot && PatchSlot(slot, reinterpret_cast<const void*>(ours), reinterpret_cast<void**>(&original));
}
}  // namespace rthook
