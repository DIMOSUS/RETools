// What compiled C++ needs from a runtime that the program's own CRT does not give (rt vsproj).
// memset, memcpy, _ftol2, __allmul, __alldiv ... are the program's: /ALTERNATENAME in gen/@DRIVER@.props.
// clang-format off: MSVC inline assembly, which clang-format does not lay out
extern "C"
{
	int _fltused = 0x9875; // any floating point in an object refers to it

	void _aulldvrm(); // the program's: quotient EDX:EAX, remainder EBX:ECX, pops 16

	// 64-bit shifts (EDX:EAX by CL) and the unsigned remainder, as MSVC's runtime defines them
	__declspec(naked) void _allshl()
	{
		__asm
		{
			cmp cl, 64
			jae none
			cmp cl, 32
			jae big
			shld edx, eax, cl
			shl eax, cl
			ret
		big:
			mov edx, eax
			xor eax, eax
			and cl, 31
			shl edx, cl
			ret
		none:
			xor eax, eax
			xor edx, edx
			ret
		}
	}

	__declspec(naked) void _allshr()
	{
		__asm
		{
			cmp cl, 64
			jae fill
			cmp cl, 32
			jae big
			shrd eax, edx, cl
			sar edx, cl
			ret
		big:
			mov eax, edx
			sar edx, 31
			and cl, 31
			sar eax, cl
			ret
		fill:
			sar edx, 31
			mov eax, edx
			ret
		}
	}

	__declspec(naked) void _aullrem()
	{
		__asm
		{
			push ebx
			push dword ptr [esp + 20] // divisor high
			push dword ptr [esp + 20] // divisor low
			push dword ptr [esp + 20] // dividend high
			push dword ptr [esp + 20] // dividend low
			call _aulldvrm
			mov eax, ecx
			mov edx, ebx
			pop ebx
			ret 16
		}
	}
}
// clang-format on
