#include "rt_crashlog.hpp"
#include "../hook/rt_hook.hpp"
#include <windows.h>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <intrin.h>

namespace rtcrash {
namespace {
volatile LONG g_budget = 12, g_otherBudget = 12;
wchar_t g_path[MAX_PATH];
CRITICAL_SECTION g_lock;

void Line(const char* text) {
  EnterCriticalSection(&g_lock);
  HANDLE f = CreateFileW(g_path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                         FILE_ATTRIBUTE_NORMAL, nullptr);
  if (f != INVALID_HANDLE_VALUE) {
    SYSTEMTIME t;
    GetLocalTime(&t);
    char head[40];
    const int n = snprintf(head, sizeof head, "%02d:%02d:%02d.%03d ", t.wHour, t.wMinute, t.wSecond, t.wMilliseconds);
    DWORD w;
    WriteFile(f, head, n, &w, nullptr);
    WriteFile(f, text, static_cast<DWORD>(strlen(text)), &w, nullptr);
    WriteFile(f, "\r\n", 2, &w, nullptr);
    CloseHandle(f);
  }
  LeaveCriticalSection(&g_lock);
}

void Where(uintptr_t a, char* out, size_t n) {
  HMODULE m = nullptr;
  char path[MAX_PATH] = "";
  if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                         reinterpret_cast<LPCSTR>(a), &m) && GetModuleFileNameA(m, path, MAX_PATH)) {
    const char* name = strrchr(path, '\\');
    snprintf(out, n, "%0*llx (%s+%llx)", static_cast<int>(2 * sizeof(uintptr_t)), static_cast<unsigned long long>(a),
             name ? name + 1 : path, static_cast<unsigned long long>(a - reinterpret_cast<uintptr_t>(m)));
  } else {
    snprintf(out, n, "%0*llx", static_cast<int>(2 * sizeof(uintptr_t)), static_cast<unsigned long long>(a));
  }
}

// the handler's own thread is inside it: an exception it raises itself is not the program's
thread_local bool t_inside;

// return addresses on a stack: the words that point into a module - no further than the thread's stack goes
void Stack(const void* sp, const char* head) {
  char line[900];
  int k = snprintf(line, sizeof line, "%s", head);
  const auto* p = static_cast<const uintptr_t*>(sp);
  ULONG_PTR low = 0, high = 0;
  GetCurrentThreadStackLimits(&low, &high);
  int words = 256;
  if (high > reinterpret_cast<ULONG_PTR>(sp))
    words = static_cast<int>((high - reinterpret_cast<ULONG_PTR>(sp)) / sizeof(uintptr_t)) < words
                ? static_cast<int>((high - reinterpret_cast<ULONG_PTR>(sp)) / sizeof(uintptr_t)) : words;
  int found = 0;
  for (int i = 0; i < words && found < 10 && k < static_cast<int>(sizeof line) - 120; i++) {
    uintptr_t v;
    __try {
      v = p[i];
    } __except (EXCEPTION_EXECUTE_HANDLER) {
      break;
    }
    HMODULE m = nullptr;
    if (v < 0x10000 || !GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                               GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                           reinterpret_cast<LPCSTR>(v), &m))
      continue;
    char w[160];
    Where(v, w, sizeof w);
    k += snprintf(line + k, sizeof line - k, " [+%x] %s", i * static_cast<int>(sizeof(uintptr_t)), w);
    found++;
  }
  Line(line);
}

bool InSystemProbe(const void* at) {
  // IsBadReadPtr & co. probe memory inside kernel32/KernelBase and catch the fault themselves: not worth a line
  HMODULE m = nullptr;
  char path[MAX_PATH];
  if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                          static_cast<LPCSTR>(at), &m) || !GetModuleFileNameA(m, path, MAX_PATH))
    return false;
  const char* name = strrchr(path, '\\');
  name = name ? name + 1 : path;
  return !_stricmp(name, "kernel32.dll") || !_stricmp(name, "KernelBase.dll");
}

LONG CALLBACK Logged(EXCEPTION_POINTERS* e);

LONG CALLBACK Handler(EXCEPTION_POINTERS* e) {
  if (t_inside) return EXCEPTION_CONTINUE_SEARCH;
  t_inside = true;
  const LONG r = Logged(e);
  t_inside = false;
  return r;
}

LONG CALLBACK Logged(EXCEPTION_POINTERS* e) {
  const DWORD code = e->ExceptionRecord->ExceptionCode;
  const void* at = e->ExceptionRecord->ExceptionAddress;
  const bool serious = code == EXCEPTION_ACCESS_VIOLATION || code == EXCEPTION_ILLEGAL_INSTRUCTION ||
                       code == EXCEPTION_PRIV_INSTRUCTION || code == EXCEPTION_INT_DIVIDE_BY_ZERO ||
                       code == EXCEPTION_STACK_OVERFLOW || code == STATUS_HEAP_CORRUPTION ||
                       code == EXCEPTION_ARRAY_BOUNDS_EXCEEDED;
  char where[160];
  if (!serious) {
    // errors and C++ exceptions (not the informational codes: thread names, debug output)
    const bool other = (code & 0xC0000000) == 0xC0000000 || code == 0xE06D7363 || code == EXCEPTION_BREAKPOINT;
    if (other && InterlockedDecrement(&g_otherBudget) >= 0) {
      Where(reinterpret_cast<uintptr_t>(at), where, sizeof where);
      Log("exception %08lx at %s, thread %lu (first chance, may be handled)", code, where, GetCurrentThreadId());
    }
    return EXCEPTION_CONTINUE_SEARCH;
  }
  if (InSystemProbe(at) || InterlockedDecrement(&g_budget) < 0) return EXCEPTION_CONTINUE_SEARCH;
  Where(reinterpret_cast<uintptr_t>(at), where, sizeof where);
  char extra[64] = "";
  if (code == EXCEPTION_ACCESS_VIOLATION && e->ExceptionRecord->NumberParameters >= 2) {
    const ULONG_PTR kind = e->ExceptionRecord->ExceptionInformation[0];
    snprintf(extra, sizeof extra, " (%s %0*llx)", kind == 8 ? "executing" : kind ? "writing" : "reading",
             static_cast<int>(2 * sizeof(uintptr_t)),
             static_cast<unsigned long long>(e->ExceptionRecord->ExceptionInformation[1]));
  }
  const CONTEXT* c = e->ContextRecord;
#ifdef _M_IX86
  Log("EXCEPTION %08lx at %s%s, thread %lu | eax %08lx ebx %08lx ecx %08lx edx %08lx esi %08lx edi %08lx ebp %08lx "
      "esp %08lx", code, where, extra, GetCurrentThreadId(), c->Eax, c->Ebx, c->Ecx, c->Edx, c->Esi, c->Edi, c->Ebp,
      c->Esp);
  Stack(reinterpret_cast<const void*>(c->Esp), "  stack:");
#elif defined(_M_X64)
  Log("EXCEPTION %08lx at %s%s, thread %lu | rax %llx rbx %llx rcx %llx rdx %llx rsi %llx rdi %llx rbp %llx rsp %llx "
      "r8 %llx r9 %llx r10 %llx r11 %llx r12 %llx r13 %llx r14 %llx r15 %llx", code, where, extra, GetCurrentThreadId(),
      c->Rax, c->Rbx, c->Rcx, c->Rdx, c->Rsi, c->Rdi, c->Rbp, c->Rsp, c->R8, c->R9, c->R10, c->R11, c->R12, c->R13,
      c->R14, c->R15);
  Stack(reinterpret_cast<const void*>(c->Rsp), "  stack:");
#else
  (void)c;
  Log("EXCEPTION %08lx at %s%s, thread %lu", code, where, extra, GetCurrentThreadId());
#endif
  return EXCEPTION_CONTINUE_SEARCH;
}

void LogExit(const char* what, unsigned code, const void* frame) {
  char head[120];
  snprintf(head, sizeof head, "%s(%u) called, thread %lu | stack:", what, code, GetCurrentThreadId());
  Stack(frame, head);
}

using ExitFn = void(__cdecl*)(int);
using AbortFn = void(__cdecl*)();
using TerminateFn = BOOL(WINAPI*)(HANDLE, UINT);
ExitFn oExit, o_exit;
AbortFn oAbort;
TerminateFn oTerminate;
void (*g_onExit)();

void __cdecl HkExit(int code) {
  LogExit("exit", static_cast<unsigned>(code), _AddressOfReturnAddress());
  if (void (*fn)() = g_onExit) g_onExit = nullptr, fn();
  oExit(code);
}
void __cdecl Hk_exit(int code) {
  LogExit("_exit", static_cast<unsigned>(code), _AddressOfReturnAddress());
  o_exit(code);
}
void __cdecl HkAbort() {
  LogExit("abort", 0, _AddressOfReturnAddress());
  oAbort();
}
BOOL WINAPI HkTerminate(HANDLE process, UINT code) {
  if (GetProcessId(process) == GetCurrentProcessId()) LogExit("TerminateProcess", code, _AddressOfReturnAddress());
  return oTerminate(process, code);
}

// the CRTs a program of any age may take exit from: the first one loaded whose function the exe imports wins
const char* const kCrts[] = {"msvcrt.dll",   "msvcr70.dll",  "msvcr71.dll",  "msvcr80.dll",  "msvcr90.dll",
                             "msvcr100.dll", "msvcr110.dll", "msvcr120.dll", "ucrtbase.dll", "ucrtbased.dll"};
template <class F> void HookCrt(const char* func, F ours, F& original) {
  for (const char* dll : kCrts)
    if (!original && rthook::HookImport(dll, func, ours, original)) return;
}
}  // namespace

void Log(const char* fmt, ...) {
  char text[1024];
  va_list a;
  va_start(a, fmt);
  vsnprintf(text, sizeof text, fmt, a);
  va_end(a);
  Line(text);
}

void Install(const wchar_t* path) {
  static bool once;
  if (once) return;
  once = true;
  InitializeCriticalSection(&g_lock);
  if (path) {
    wcsncpy(g_path, path, MAX_PATH - 1);
  } else {
    GetModuleFileNameW(nullptr, g_path, MAX_PATH - 20);
    wcscat(g_path, L".crashlog.txt");
  }
  AddVectoredExceptionHandler(1, Handler);
  HookCrt("exit", &HkExit, oExit);
  HookCrt("_exit", &Hk_exit, o_exit);
  HookCrt("abort", &HkAbort, oAbort);
  rthook::HookImport("kernel32.dll", "TerminateProcess", &HkTerminate, oTerminate);
  Log("crash log installed in process %lu", GetCurrentProcessId());
}

void OnExit(void (*fn)()) { g_onExit = fn; }
}  // namespace rtcrash
