#pragma once
// An exception log from inside a program (x86 or x64): a vectored handler (it runs before the program's own SEH and crash
// handlers) writes the first exceptions of the serious kinds - code, the address as module+offset, what an access
// violation touched, the registers, the return addresses on the stack - and lets the normal handling go on. Other
// error codes (C++ exceptions, breakpoints, the CRT's) get a short line of their own budget. The program's ways out -
// exit, _exit, abort of its CRT and TerminateProcess, through its import table - log who called them. A program that
// ends without a word leaves a trace. Uses rt_hook (runtime/hook).
namespace rtcrash {
// path: the log file (appended to; default: <the exe's path>.crashlog.txt). Call once, early (DllMain of your DLL).
void Install(const wchar_t* path = nullptr);
// a line of your own into the same log (printf format)
void Log(const char* fmt, ...);
// called once, before the program's exit() runs (to flush a log of yours)
void OnExit(void (*fn)());
}  // namespace rtcrash
