"""Run the adapters of a header made by `rt header` (x86, MSVC): the targets of IT::HighByte, IT::X87, IT::Pair and
IT::EbpRet, IT::VarArgs (made by tests/integration.py) are pointed at stubs that take their arguments and return as the prototypes say;
_call is called from C++, and each _hook from assembly the way the game would call the function.

    .venv\\Scripts\\python.exe tests\\run_adapters.py <header.h>
Exit 0 - every result as expected; the failures (or the compiler's messages) otherwise.
"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from compile_header import vcvars  # noqa: E402

IDS = ("IT__HighByte", "IT__X87", "IT__Pair", "IT__EbpRet", "IT__VarArgs")


def purge(text, ident):
    """the stack purge the header gives the function (as its adapters use it: unknown - 0)"""
    m = re.search(r"stack purge (-?\d+)\): [^\n]*\n(?:[^\n]*\n)?constexpr uintptr_t " + ident + r"_addr", text)
    n = int(m.group(1)) if m else 0
    return n if 0 <= n < 0x1000 else 0


def main():
    header = Path(sys.argv[1]).resolve()
    text = header.read_text(encoding="utf-8")
    ns = re.search(r"^namespace (\w+) \{", text, re.M).group(1)
    for ident in IDS:
        if f"{ident}_call(" not in text:
            print(f"no adapters for {ident}")
            return 1
        # the target, a variable here: the stub's address goes in
        text, n = re.subn(rf"static void \*const {ident}_target = reinterpret_cast<void \*>\(0x[0-9a-f]+\);",
                          f"static void *{ident}_target = nullptr;", text)
        assert n == 1, ident
    ph, px, pp, pe, pv = (purge(text, i) for i in IDS)
    src = f"""#include <stdio.h>
#include <windows.h>
#include "adapters.h"
using namespace {ns};
// the game's side: HighByte(x@<ah>, y@<ebx>, z) = x * 1000 + y + z; X87(x@<ecx>) = x as a float; Pair(x@<esi>) = x:7
__declspec(naked) void stub_high() {{ __asm {{
  movzx eax, ah
  imul eax, eax, 1000
  add eax, ebx
  add eax, dword ptr [esp + 4]
  ret {ph}
}} }}
__declspec(naked) void stub_x87() {{ __asm {{
  push ecx
  fild dword ptr [esp]
  pop ecx
  ret {px}
}} }}
__declspec(naked) void stub_pair() {{ __asm {{
  mov edx, esi
  mov eax, 7
  ret {pp}
}} }}
__declspec(naked) void stub_ebp() {{ __asm {{
  lea ebp, [ecx + 1]
  ret {pe}
}} }}
// VarArgs(count@<ecx>, ...) = count * 1000 + the sum of its count variadic words
__declspec(naked) void stub_var() {{ __asm {{
  mov eax, ecx
  imul eax, eax, 1000
  lea edx, [esp + 4]
  test ecx, ecx
  jz done
next:
  add eax, dword ptr [edx]
  add edx, 4
  dec ecx
  jnz next
done:
  ret {pv}
}} }}
// VarArgs_call(0) on a stack whose top (the TEB's StackBase) is 16 bytes above ESP, nothing mapped past it: _call
// must not read variadic words the stack does not hold
static int var_near_the_top() {{
  char *mem = (char *)VirtualAlloc(0, 0x2000, MEM_RESERVE, PAGE_NOACCESS);
  VirtualAlloc(mem, 0x1000, MEM_COMMIT, PAGE_READWRITE);
  char *top = mem + 0x1000;
  int result = -1;
  __asm {{
    push esi
    mov ecx, dword ptr fs:[4]
    mov edx, dword ptr fs:[8]
    push ecx
    push edx
    mov eax, esp
    mov esi, top
    mov dword ptr fs:[4], esi
    lea edx, [esi - 0x1000]
    mov dword ptr fs:[8], edx
    lea esp, [esi - 16]
    push eax
    push 0
    call IT__VarArgs_call
    add esp, 4
    pop esp
    pop edx
    pop ecx
    mov dword ptr fs:[8], edx
    mov dword ptr fs:[4], ecx
    pop esi
    mov result, eax
  }}
  VirtualFree(mem, 0, MEM_RELEASE);
  return result;
}}
// the user's side, put in place of the game's functions
int __cdecl impl_high(char x, int y, int z) {{ return x * 1000 + y + z; }}
float __cdecl impl_x87(int x) {{ return x * 2.0f; }}
long long __cdecl impl_pair(int x) {{ return ((long long)x << 32) | 9; }}
int __cdecl impl_ebp(int x) {{ return x * 10 + 3; }}
RT_HOOK_IT__HighByte(impl_high)
RT_HOOK_IT__X87(impl_x87)
RT_HOOK_IT__Pair(impl_pair)
RT_HOOK_IT__EbpRet(impl_ebp)
static int bad = 0;
static void expect(const char *what, long long got, long long want) {{
  printf("%s: %lld (want %lld)%s\\n", what, got, want, got == want ? "" : "  <-- wrong");
  if (got != want) bad++;
}}
int main() {{
  IT__HighByte_target = (void *)&stub_high;
  IT__X87_target = (void *)&stub_x87;
  IT__Pair_target = (void *)&stub_pair;
  IT__EbpRet_target = (void *)&stub_ebp;
  IT__VarArgs_target = (void *)&stub_var;
  expect("VarArgs_call", IT__VarArgs_call(3, 10, 20, 30), 3060);
  expect("VarArgs_call(0) near the stack's top", var_near_the_top(), 0);
  expect("VarArgs_call3", IT__VarArgs_call3(3, 10, 20, 30), 3060);
  expect("VarArgs_call1", IT__VarArgs_call1(1, 7), 1007);
  expect("VarArgs_call0", IT__VarArgs_call0(0), 0);
  expect("HighByte_call", IT__HighByte_call(7, 100, 5), 7105);
  expect("X87_call", (long long)IT__X87_call(41), 41);
  expect("Pair_call", IT__Pair_call(3), (3LL << 32) | 7);
  expect("EbpRet_call", IT__EbpRet_call(41), 42);
  int r = 0, esi_after = 0, ebx_after = 0, lo = 0, hi = 0, re = 0;
  float f = 0;
  __asm {{
    push ebx
    push esi
    mov esi, 0x55
    mov ebx, 100
    mov eax, 0x1234
    mov ah, 7
    push 5
    call IT__HighByte_hook
    {"add esp, 4" if ph == 0 else ""}
    mov r, eax
    mov esi_after, esi
    mov ebx_after, ebx
    mov ecx, 4
    call IT__X87_hook
    fstp dword ptr [f]
    mov esi, 3
    call IT__Pair_hook
    mov lo, eax
    mov hi, edx
    pop esi
    pop ebx
  }}
  __asm {{
    push ebp
    mov ebp, 0x11223344
    mov ecx, 5
    call IT__EbpRet_hook
    mov eax, ebp
    pop ebp
    mov re, eax
  }}
  expect("EbpRet_hook", re, 53);
  expect("HighByte_hook", r, 7105);
  expect("HighByte_hook keeps ESI", esi_after, 0x55);
  expect("HighByte_hook keeps EBX", ebx_after, 100);
  expect("X87_hook", (long long)f, 8);
  expect("Pair_hook (high)", hi, 3);
  expect("Pair_hook (low)", lo, 9);
  return bad;
}}
"""
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "adapters.h").write_text(text, encoding="utf-8")
        (Path(d) / "run.cpp").write_text(src, encoding="utf-8")
        cmd = (f'call "{vcvars()}" x86 >nul && cl /nologo /TP /std:c++17 /EHsc /Od /Fe"{Path(d) / "run.exe"}" '
               f'"{Path(d) / "run.cpp"}"')
        r = subprocess.run(f'cmd /s /c "{cmd}"', capture_output=True, text=True, cwd=d, errors="replace",
                           env={**os.environ, "VSLANG": "1033"})
        if r.returncode != 0:
            print("does not compile:")
            for ln in (r.stdout + r.stderr).splitlines():
                if ": error" in ln or "fatal error" in ln:
                    print("  " + ln)
            return 1
        run = subprocess.run([str(Path(d) / "run.exe")], capture_output=True, text=True, errors="replace")
    print(run.stdout.strip())
    return 0 if run.returncode == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
