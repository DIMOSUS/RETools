#pragma once
// @PREFIX@_REPLACE(0x00401230, impl): the program's function at that address jumps to impl instead. impl is any function
// with the original's calling convention - a C++ one for __cdecl/__stdcall/__thiscall, Name_hook (from the header's
// RT_HOOK_Name(impl)) for a register convention. The address is the function's entry, as in the header (Name_addr);
// tools/@DRIVER@.py prebuild reads these lines before each build (one per line, the address as 0x + 8 hex digits).
// Write it, and RT_HOOK_Name(impl), with a semicolon after: an empty declaration to C++, and clang-format then
// keeps each on a line of its own.
// The original's first bytes become the jump: it cannot be called any more (its _call adapter would loop).
#define @PREFIX@_REPLACE(addr, impl) extern "C" void *const rt_r_##addr = (void *)&impl;

// @PREFIX@_REPLACE(0x00401450, @PREFIX@_MEMBER(Class::Name)): a non-static member function (__thiscall), whose address no
// pointer can hold - the entry jumps to a __fastcall thunk that calls it: ECX the object, EDX unused, the stack
// arguments and their cleaning those of __thiscall. A member returning a class by value takes the hidden result
// pointer first on the stack (as __thiscall passes it) and returns it in EAX; the result is built there (C++17: the
// member's prvalue initialises it, no copy).
// (a placement new of its own: the sources declare std:: types themselves, <new> is not included)
struct rt_place
{
};
inline void *operator new(decltype(sizeof 0), void *p, rt_place) noexcept { return p; }
inline void operator delete(void *, void *, rt_place) noexcept {}
template <bool byValue, class C, class R, class F, F f, class... A> struct rt_member_thunk
{
	static R __fastcall call(C *self, int, A... a) { return (self->*f)(a...); }
};
template <class C, class R, class F, F f, class... A> struct rt_member_thunk<true, C, R, F, f, A...>
{
	static R *__fastcall call(C *self, int, R *result, A... a) { return ::new (static_cast<void *>(result), rt_place()) R((self->*f)(a...)); }
};
template <class F, F f> struct rt_member_entry;
template <class C, class R, class... A, R (__thiscall C::*f)(A...)>
struct rt_member_entry<R (__thiscall C::*)(A...), f>
	: rt_member_thunk<__is_class(R) || __is_union(R), C, R, R (__thiscall C::*)(A...), f, A...>
{
};
template <class C, class R, class... A, R (__thiscall C::*f)(A...) const>
struct rt_member_entry<R (__thiscall C::*)(A...) const, f>
	: rt_member_thunk<__is_class(R) || __is_union(R), const C, R, R (__thiscall C::*)(A...) const, f, A...>
{
};
#define @PREFIX@_MEMBER(impl) (rt_member_entry<decltype(&impl), &impl>::call)
