#include "rt_hook.hpp"
#include <cstring>

namespace rthook {
static void (*g_guard)(addr_t, size_t);
void SetPatchGuard(void (*guard)(addr_t, size_t)) { g_guard = guard; }

bool Match(addr_t addr, std::initializer_list<uint8_t> sig) {
  if (g_guard) g_guard(addr, sig.size());
  __try {
    return memcmp(reinterpret_cast<const void*>(addr), sig.begin(), sig.size()) == 0;
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    return false;
  }
}

bool Write(addr_t addr, const void* data, size_t size) {
  if (g_guard) g_guard(addr, size);
  void* p = reinterpret_cast<void*>(addr);
  DWORD old;
  if (!VirtualProtect(p, size, PAGE_EXECUTE_READWRITE, &old)) return false;
  memcpy(p, data, size);
  DWORD dummy;
  VirtualProtect(p, size, old, &dummy);
  FlushInstructionCache(GetCurrentProcess(), p, size);
  return true;
}

bool WriteU32(addr_t addr, uint32_t value) { return Write(addr, &value, 4); }

// executable slots of 32 bytes - trampolines, and on x64 the relays a far jump goes through - in pools of pages
// taken as needed. On x64 a pool must lie within 2 GB of the code that jumps into it (a rel32 reaches no further):
// it is allocated next to it. Hooks are installed once, from DllMain or at the entry point; a full pool fails the
// hook, it does not look like a prologue that differs.
constexpr size_t kSlot = 32, kPool = 16 * 4096;
struct Pool {
  uint8_t* base;
  size_t used;
};
static Pool g_pools[64];
static int g_npools;

// a rel32 at b reaches a: on x86 always (the 32-bit address space wraps), on x64 within +-2 GB
static bool Near(addr_t a, addr_t b) {
#ifdef _WIN64
  const int64_t d = static_cast<int64_t>(a) - static_cast<int64_t>(b);
  return d > -0x7FFF0000LL && d < 0x7FFF0000LL;
#else
  (void)a, (void)b;
  return true;
#endif
}

static uint8_t* AllocNear(addr_t at) {
#ifdef _WIN64
  SYSTEM_INFO si;
  GetSystemInfo(&si);
  const addr_t gran = si.dwAllocationGranularity;
  // free regions up to ~2 GB below and above, nearest first
  for (addr_t d = gran; d < 0x7FF00000; d += gran) {
    for (int sign = -1; sign <= 1; sign += 2) {
      const addr_t p = sign < 0 ? (at > d ? ((at - d) & ~(gran - 1)) : 0) : ((at + d) & ~(gran - 1));
      if (!p || p < reinterpret_cast<addr_t>(si.lpMinimumApplicationAddress) ||
          p > reinterpret_cast<addr_t>(si.lpMaximumApplicationAddress))
        continue;
      MEMORY_BASIC_INFORMATION mbi;
      if (!VirtualQuery(reinterpret_cast<void*>(p), &mbi, sizeof mbi) || mbi.State != MEM_FREE) continue;
      if (void* m = VirtualAlloc(reinterpret_cast<void*>(p), kPool, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE))
        return static_cast<uint8_t*>(m);
    }
  }
  return nullptr;
#else
  (void)at;
  return static_cast<uint8_t*>(VirtualAlloc(nullptr, kPool, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
#endif
}

// a slot of 32 executable bytes within a rel32's reach of `at`
static uint8_t* Slot(addr_t at) {
  for (int i = 0; i < g_npools; i++) {
    Pool& p = g_pools[i];
    const addr_t next = reinterpret_cast<addr_t>(p.base) + p.used;  // the slot itself, both its ends, within reach
    if (p.used + kSlot <= kPool && Near(next, at) && Near(next + kSlot, at)) {
      uint8_t* s = p.base + p.used;
      p.used += kSlot;
      return s;
    }
  }
  if (g_npools == 64) return nullptr;
  uint8_t* m = AllocNear(at);
  if (!m) return nullptr;
  g_pools[g_npools++] = {m, kSlot};
  return m;
}

static bool Rel(uint8_t op, addr_t at, const void* to, int nops) {
  uint8_t buf[32];
  if (nops < 0 || nops > 27) return false;
  addr_t target = reinterpret_cast<addr_t>(to);
  if (!Near(target, at + 5)) {
    // x64, a target further than 2 GB: through a relay next to `at` - jmp qword ptr [rip+0] and the address
    uint8_t* r = Slot(at);
    if (!r) return false;
    const uint8_t abs_jmp[6] = {0xFF, 0x25, 0, 0, 0, 0};
    memcpy(r, abs_jmp, 6);
    memcpy(r + 6, &target, sizeof target);
    FlushInstructionCache(GetCurrentProcess(), r, 6 + sizeof target);
    target = reinterpret_cast<addr_t>(r);
  }
  buf[0] = op;
  const int32_t rel = static_cast<int32_t>(target - (at + 5));
  memcpy(buf + 1, &rel, 4);
  memset(buf + 5, 0x90, nops);
  return Write(at, buf, 5 + nops);
}

bool Jmp(addr_t at, const void* to, int nops) { return Rel(0xE9, at, to, nops); }
bool Call(addr_t at, const void* to, int nops) { return Rel(0xE8, at, to, nops); }

void* HookWithTrampoline(addr_t at, std::initializer_list<uint8_t> prologue, const void* ours) {
  const size_t n = prologue.size();
  if (n < 5 || n + 5 > kSlot || !Match(at, prologue)) return nullptr;
  uint8_t* t = Slot(at);  // near `at`: the jump back is a rel32
  if (!t) return nullptr;
  memcpy(t, prologue.begin(), n);
  t[n] = 0xE9;
  const int32_t back = static_cast<int32_t>((at + n) - (reinterpret_cast<addr_t>(t) + n + 5));
  memcpy(t + n + 1, &back, 4);
  FlushInstructionCache(GetCurrentProcess(), t, n + 5);
  if (!Jmp(at, ours, static_cast<int>(n) - 5)) return nullptr;
  return t;
}

void** FindImportSlotIn(const void* target, addr_t begin, addr_t end) {
  __try {
    for (auto** s = reinterpret_cast<void**>(begin); reinterpret_cast<addr_t>(s) + sizeof(void*) <= end; s++)
      if (*s == target) return s;
  } __except (EXCEPTION_EXECUTE_HANDLER) {
  }
  return nullptr;
}

void** FindImportSlot(const void* target, HMODULE module) {
  const auto base = reinterpret_cast<addr_t>(module ? module : GetModuleHandleW(nullptr));
  __try {
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    const IMAGE_DATA_DIRECTORY& imp = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (imp.VirtualAddress) {
      for (auto* d = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(base + imp.VirtualAddress); d->Name; d++) {
        if (!d->FirstThunk) continue;
        for (auto** s = reinterpret_cast<void**>(base + d->FirstThunk); *s; s++)
          if (*s == target) return s;
      }
    }
    const IMAGE_DATA_DIRECTORY& iat = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT];
    if (iat.VirtualAddress)
      return FindImportSlotIn(target, base + iat.VirtualAddress, base + iat.VirtualAddress + iat.Size);
  } __except (EXCEPTION_EXECUTE_HANDLER) {
  }
  return nullptr;
}

bool PatchSlot(void** slot, const void* ours, void** original) {
  DWORD old;
  if (!VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old)) return false;
  if (original) *original = *slot;
  *slot = const_cast<void*>(ours);
  VirtualProtect(slot, sizeof(void*), old, &old);
  return true;
}
}  // namespace rthook
