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

static bool Rel(uint8_t op, addr_t at, const void* to, int nops) {
  uint8_t buf[32];
  if (nops < 0 || nops > 27) return false;
  buf[0] = op;
  const int32_t rel = static_cast<int32_t>(reinterpret_cast<addr_t>(to) - (at + 5));
  memcpy(buf + 1, &rel, 4);
  memset(buf + 5, 0x90, nops);
  return Write(at, buf, 5 + nops);
}

bool Jmp(addr_t at, const void* to, int nops) { return Rel(0xE9, at, to, nops); }
bool Call(addr_t at, const void* to, int nops) { return Rel(0xE8, at, to, nops); }

// trampolines: 32-byte slots in executable pages taken as needed (hooks are installed once, from DllMain or at the
// entry point; a full pool fails the hook, it does not look like a prologue that differs)
static uint8_t* g_tramp;
static size_t g_trampUsed;
constexpr size_t kTrampSlot = 32, kTrampPool = 16 * 4096;

void* HookWithTrampoline(addr_t at, std::initializer_list<uint8_t> prologue, const void* ours) {
  const size_t n = prologue.size();
  if (n < 5 || n + 5 > kTrampSlot || !Match(at, prologue)) return nullptr;
  if (!g_tramp) {
    g_tramp = static_cast<uint8_t*>(VirtualAlloc(nullptr, kTrampPool, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    if (!g_tramp) return nullptr;
  }
  if (g_trampUsed + kTrampSlot > kTrampPool) return nullptr;
  uint8_t* t = g_tramp + g_trampUsed;
  memcpy(t, prologue.begin(), n);
  t[n] = 0xE9;
  const int32_t back = static_cast<int32_t>((at + n) - (reinterpret_cast<addr_t>(t) + n + 5));
  memcpy(t + n + 1, &back, 4);
  FlushInstructionCache(GetCurrentProcess(), t, n + 5);
  if (!Jmp(at, ours, static_cast<int>(n) - 5)) return nullptr;
  g_trampUsed += kTrampSlot;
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
