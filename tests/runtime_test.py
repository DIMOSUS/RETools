"""runtime/ (rt_hook, rt_crashlog), rt proxy and rt watch on programs built here with the current Visual Studio (x86):
- a host that hooks itself: a function wrapped through a trampoline (its original still called), another detoured, a
  signature that differs refused, an import redirected by its IAT slot; the crash log takes an access violation
  (handled) and the exit() it ends with, with who called it;
- a version.dll proxy: the host imports version.dll, finds the proxy next to it, gets the system's answer through it
  and the payload loaded - only into the program named;
- rt watch on the host: its debug output, the access violation (first chance), its exit code.

    .venv\\Scripts\\python.exe tests\\runtime_test.py
"""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [str(HERE), str(ROOT)]
import rt  # noqa: E402
import rt_proxy  # noqa: E402

HOST = r"""
#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include "rt_hook.hpp"
#include "rt_crashlog.hpp"

extern "C" __declspec(naked) int __cdecl Target(int a) {
  __asm { push ebp
          mov ebp, esp
          mov eax, [ebp + 8]
          add eax, 1
          pop ebp
          ret }
}
extern "C" __declspec(noinline) int __cdecl Other(int a) { return a * 3 + (int)GetCurrentProcessId() * 0; }

using Fn = int(__cdecl*)(int);
Fn g_orig;
int __cdecl Ours(int a) { return g_orig(a) * 10; }
int __cdecl Replacement(int) { return 99; }
DWORD WINAPI FakeTicks() { return 12345; }

int main(int argc, char** argv) {
  rtcrash::Install(argc > 1 ? (wchar_t*)nullptr : nullptr);
  bool hooked = rthook::Hook((rthook::addr_t)&Target, {0x55, 0x8B, 0xEC, 0x8B, 0x45, 0x08}, &Ours, g_orig);
  printf("hook %d target(4)=%d\n", hooked, Target(4));
  printf("wrong signature refused %d\n", rthook::Match((rthook::addr_t)&Other, {0x90, 0x90, 0x90}) ? 0 : 1);
  {  // x86: a target over 2 GB away is reached by the rel32 itself (no relay: FF 25 would mean jmp [absolute])
    auto* buf = static_cast<unsigned char*>(VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE,
                                                         PAGE_EXECUTE_READWRITE));
    const rthook::addr_t far_to = (rthook::addr_t)buf + 0x90000000u;
    rthook::Jmp((rthook::addr_t)buf, (const void*)far_to);
    int rel;
    memcpy(&rel, buf + 1, 4);
    printf("far jump direct %d\n", buf[0] == 0xE9 && (rthook::addr_t)(buf + 5 + rel) == far_to);
  }
  printf("detour %d other(4)=%d\n", rthook::Detour((rthook::addr_t)&Other, &Replacement), Other(4));
  decltype(&FakeTicks) real = nullptr;
  printf("import %d ticks=%lu\n", rthook::HookImport("kernel32.dll", "GetTickCount", &FakeTicks, real),
         GetTickCount());
  DWORD size = GetFileVersionInfoSizeW(L"C:\\Windows\\System32\\kernel32.dll", nullptr);
  printf("version info %lu\n", size);
  OutputDebugStringA("hello from the host");
  __try {
    *(volatile int*)16 = 1;
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    printf("access violation handled\n");
  }
  fflush(stdout);
  exit(3);
}
"""

PAYLOAD = r"""
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE dll, DWORD reason, LPVOID) {
  if (reason == DLL_PROCESS_ATTACH) {
    wchar_t path[MAX_PATH];
    GetModuleFileNameW(dll, path, MAX_PATH);
    lstrcpyW(wcsrchr(path, L'\\') + 1, L"payload_loaded.txt");
    HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
  }
  return TRUE;
}
"""


def have_msvc():
    try:
        from retools.platform import msvc
        msvc.vcvars_env(msvc.vcvars_bat())
        return True
    except Exception:
        return False


HOST64 = r"""
#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include "rt_hook.hpp"
#include "rt_crashlog.hpp"

// x64 has no naked functions: the targets are machine code in memory taken from the top of the address space - far
// from this exe, so every jump to our functions goes through a relay
using Fn = long long (*)(long long);
Fn g_orig;
long long Ours(long long a) { return g_orig(a) * 10; }
long long Replacement(long long) { return 99; }
DWORD WINAPI FakeTicks() { return 12345; }

int main() {
  rtcrash::Install();
  // mov rax, rcx; add rax, 1; ret  - its first two instructions (7 bytes) the prologue a hook moves
  const unsigned char code[] = {0x48, 0x89, 0xC8, 0x48, 0x83, 0xC0, 0x01, 0xC3, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
                                0xCC, 0xCC, 0x48, 0x8D, 0x04, 0x49, 0xC3};  // +16: lea rax, [rcx + rcx*2]; ret
  auto* mem = static_cast<unsigned char*>(VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE | MEM_TOP_DOWN,
                                                       PAGE_EXECUTE_READWRITE));
  memcpy(mem, code, sizeof code);
  Fn target = reinterpret_cast<Fn>(mem), other = reinterpret_cast<Fn>(mem + 16);
  long long dist = (long long)mem - (long long)&Ours;
  printf("far %d\n", dist > 0x80000000LL || dist < -0x80000000LL);
  bool hooked = rthook::Hook((rthook::addr_t)mem, {0x48, 0x89, 0xC8, 0x48, 0x83, 0xC0, 0x01}, &Ours, g_orig);
  printf("hook %d target(4)=%lld\n", hooked, target(4));
  printf("wrong signature refused %d\n", rthook::Match((rthook::addr_t)(mem + 16), {0x90, 0x90, 0x90}) ? 0 : 1);
  printf("detour %d other(4)=%lld\n", rthook::Detour((rthook::addr_t)(mem + 16), &Replacement), other(4));
  decltype(&FakeTicks) real = nullptr;
  printf("import %d ticks=%lu\n", rthook::HookImport("kernel32.dll", "GetTickCount", &FakeTicks, real),
         GetTickCount());
  DWORD size = GetFileVersionInfoSizeW(L"C:\\Windows\\System32\\kernel32.dll", nullptr);
  printf("version info %lu\n", size);
  OutputDebugStringA("hello from the host");
  __try {
    *(volatile int*)16 = 1;
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    printf("access violation handled\n");
  }
  fflush(stdout);
  exit(3);
}
"""


def cl(work, args, crt="/MT", arch="x86"):
    from retools.platform import msvc
    tc = msvc.vcvars_env(msvc.vcvars_bat(), arch)
    r = subprocess.run([tc["cl"], "/nologo", "/O1", crt, "/EHa", *args], cwd=work, env=tc["env"],
                       capture_output=True, text=True, errors="replace")
    if r.returncode:
        raise AssertionError(r.stdout + r.stderr)


@unittest.skipUnless(sys.platform == "win32" and have_msvc(), "Visual Studio with the C++ tools")
class Runtime(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        w = cls.tmp
        (w / "host.cpp").write_text(HOST, encoding="utf-8")
        (w / "payload.cpp").write_text(PAYLOAD, encoding="utf-8")
        hook, crash = ROOT / "runtime" / "hook", ROOT / "runtime" / "crashlog"
        cl(w, [f"/I{hook}", f"/I{crash}", "host.cpp", str(hook / "rt_hook.cpp"), str(crash / "rt_crashlog.cpp"),
               "/Fe:host.exe", "/link", "/MACHINE:X86", "version.lib", "/DYNAMICBASE:NO"],
           crt="/MD")  # the CRT from a DLL, as a game's msvcrt.dll: its exit() is an import the crash log can take
        cl(w, ["/LD", "payload.cpp", "/Fe:payload.dll", "/link", "/MACHINE:X86"])
        cpp, dfile, _ = rt_proxy.generate("version.dll", "payload.dll", "host.exe")
        (w / "version_proxy.cpp").write_text(cpp, encoding="utf-8")
        (w / "version.def").write_text(dfile, encoding="utf-8")
        rt_proxy.build(w, "version")

    def run_host(self, name="host.exe"):
        (self.tmp / "payload_loaded.txt").unlink(missing_ok=True)
        return subprocess.run([str(self.tmp / name)], cwd=self.tmp, capture_output=True, text=True)

    def test_hooks_crash_log_and_proxy(self):
        r = self.run_host()
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        out = r.stdout
        self.assertIn("hook 1 target(4)=50", out)  # (4 + 1) * 10: ours around the original
        self.assertIn("wrong signature refused 1", out)
        self.assertIn("far jump direct 1", out)
        self.assertIn("detour 1 other(4)=99", out)
        self.assertIn("import 1 ticks=12345", out)
        self.assertNotIn("version info 0", out)  # the system's answer, through the proxy
        self.assertTrue((self.tmp / "payload_loaded.txt").exists())
        log = (self.tmp / "host.exe.crashlog.txt").read_text(encoding="utf-8", errors="replace")
        self.assertRegex(log, r"EXCEPTION c0000005 at \w+ \(host\.exe\+\w+\) \(writing 00000010\)")
        self.assertEqual(log.count("EXCEPTION "), 1)
        self.assertIn("exit(3) called", log)
        self.assertRegex(log, r"exit\(3\) called.*host\.exe\+")  # who called it

    def test_proxy_names_outside_ascii(self):
        w = self.tmp / "utf"
        w.mkdir(exist_ok=True)
        cpp, dfile, _ = rt_proxy.generate("version.dll", "мод.dll", "игра.exe")
        (w / "version_proxy.cpp").write_text(cpp, encoding="utf-8")
        (w / "version.def").write_text(dfile, encoding="utf-8")
        dll = rt_proxy.build(w, "version").read_bytes()
        self.assertIn("мод.dll".encode("utf-16-le"), dll)  # as written, not mojibake
        self.assertIn("игра.exe".encode("utf-16-le"), dll)

    def test_payload_only_into_the_program_named(self):
        (self.tmp / "other.exe").write_bytes((self.tmp / "host.exe").read_bytes())
        r = self.run_host("other.exe")
        self.assertEqual(r.returncode, 3)
        self.assertNotIn("version info 0", r.stdout)  # the proxy still passes the calls on
        self.assertFalse((self.tmp / "payload_loaded.txt").exists())

    def test_watch(self):
        log = self.tmp / "watch.log"
        code = rt.main(["watch", "--launch", f'"{self.tmp / "host.exe"}"', "--cwd", str(self.tmp), "--log", str(log),
                        "--seconds", "30"])
        self.assertEqual(code, 4)  # the program's exit code was not 0
        text = log.read_text(encoding="utf-8")
        self.assertIn("debug output", text)
        self.assertIn("hello from the host", text)
        self.assertRegex(text, r"exception 0xc0000005 access violation at 0x\w+ \(host\.exe\+0x\w+\), writing "
                               r"0x00000010, thread \d+, first chance")
        self.assertIn("exited with code 3", text)


@unittest.skipUnless(sys.platform == "win32" and have_msvc(), "Visual Studio with the C++ tools")
class Runtime64(unittest.TestCase):
    """the same on x64: hooks over 2 GB through relays, the crash log's 64-bit registers, an x64 version.dll proxy"""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        w = cls.tmp
        (w / "host.cpp").write_text(HOST64, encoding="utf-8")
        (w / "payload.cpp").write_text(PAYLOAD, encoding="utf-8")
        hook, crash = ROOT / "runtime" / "hook", ROOT / "runtime" / "crashlog"
        cl(w, [f"/I{hook}", f"/I{crash}", "host.cpp", str(hook / "rt_hook.cpp"), str(crash / "rt_crashlog.cpp"),
               "/Fe:host.exe", "/link", "/MACHINE:X64", "version.lib"], crt="/MD", arch="amd64")
        cl(w, ["/LD", "payload.cpp", "/Fe:payload.dll", "/link", "/MACHINE:X64"], arch="amd64")
        cpp, dfile, asm = rt_proxy.generate("version.dll", "payload.dll", "host.exe", x64=True)
        (w / "version_proxy.cpp").write_text(cpp, encoding="utf-8")
        (w / "version.def").write_text(dfile, encoding="utf-8")
        (w / "version_stubs.asm").write_text(asm, encoding="utf-8")
        rt_proxy.build(w, "version", x64=True)

    def test_hooks_crash_log_and_proxy(self):
        (self.tmp / "payload_loaded.txt").unlink(missing_ok=True)
        r = subprocess.run([str(self.tmp / "host.exe")], cwd=self.tmp, capture_output=True, text=True)
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        out = r.stdout
        self.assertIn("far 1", out)  # the targets lie further than 2 GB: the relays are exercised
        self.assertIn("hook 1 target(4)=50", out)
        self.assertIn("wrong signature refused 1", out)
        self.assertIn("detour 1 other(4)=99", out)
        self.assertIn("import 1 ticks=12345", out)
        self.assertNotIn("version info 0", out)
        self.assertTrue((self.tmp / "payload_loaded.txt").exists())
        log = (self.tmp / "host.exe.crashlog.txt").read_text(encoding="utf-8", errors="replace")
        self.assertRegex(log, r"EXCEPTION c0000005 at [0-9a-f]{16} \(host\.exe\+\w+\) \(writing 0000000000000010\), "
                              r"thread \d+ \| rax \w+ .* rsp \w+ .* r15 \w+\n[^\n]*  stack:")
        self.assertEqual(log.count("EXCEPTION "), 1)  # reading the stack raises nothing of its own
        self.assertRegex(log, r"exit\(3\) called.*host\.exe\+")


if __name__ == "__main__":
    unittest.main()
