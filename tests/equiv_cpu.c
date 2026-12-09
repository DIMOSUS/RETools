/* The processor against rt_equiv's emulator (tests/equiv_test.py, Cpu): cases of instructions in inline assembly,
   each taking 8 input words and writing its results to 16 output words. Run natively, the program prints every case
   on every input as a line of hex words; the test runs the same functions in the emulator and compares. x86, no CRT.
   Flags are masked to the ones the instructions define. */
#include <windows.h>

#define ARITH 0x8D5 /* CF PF AF ZF SF OF */
#define CF_OF 0x801

/* ADD, ADC (CF set), SUB, SBB (CF set), NEG, INC, DEC: results and flags */
__declspec(noinline) void __cdecl c_addsub(const unsigned *in, unsigned *out)
{
	__asm {
		mov esi, in
		mov edi, out
		mov eax, [esi]
		add eax, [esi + 4]
		pushfd
		pop edx
		and edx, ARITH
		mov [edi], eax
		mov [edi + 4], edx
		stc
		mov eax, [esi]
		adc eax, [esi + 4]
		pushfd
		pop edx
		and edx, ARITH
		mov [edi + 8], eax
		mov [edi + 12], edx
		mov eax, [esi]
		sub eax, [esi + 4]
		pushfd
		pop edx
		and edx, ARITH
		mov [edi + 16], eax
		mov [edi + 20], edx
		stc
		mov eax, [esi]
		sbb eax, [esi + 4]
		pushfd
		pop edx
		and edx, ARITH
		mov [edi + 24], eax
		mov [edi + 28], edx
		mov eax, [esi]
		neg eax
		pushfd
		pop edx
		and edx, ARITH
		mov [edi + 32], eax
		mov [edi + 36], edx
		mov eax, [esi + 4]
		inc eax
		pushfd
		pop edx
		and edx, 0x8D4
		mov [edi + 40], eax
		mov [edi + 44], edx
		mov ax, [esi]
		sub ax, [esi + 4]
		pushfd
		pop edx
		and edx, ARITH
		movzx eax, ax
		mov [edi + 48], eax
		mov [edi + 52], edx
	}
}

/* MUL, IMUL (one, two, three operands), DIV, IDIV: results, CF/OF */
__declspec(noinline) void __cdecl c_muldiv(const unsigned *in, unsigned *out)
{
	__asm {
		mov esi, in
		mov edi, out
		mov eax, [esi]
		mul dword ptr [esi + 4]
		pushfd
		pop ecx
		and ecx, CF_OF
		mov [edi], eax
		mov [edi + 4], edx
		mov [edi + 8], ecx
		mov eax, [esi]
		imul dword ptr [esi + 4]
		pushfd
		pop ecx
		and ecx, CF_OF
		mov [edi + 12], eax
		mov [edi + 16], edx
		mov [edi + 20], ecx
		mov eax, [esi]
		imul eax, [esi + 4]
		pushfd
		pop ecx
		and ecx, CF_OF
		mov [edi + 24], eax
		mov [edi + 28], ecx
		imul eax, [esi], -7
		mov [edi + 32], eax
		mov eax, [esi]
		xor edx, edx
		mov ecx, [esi + 8]
		div ecx
		mov [edi + 36], eax
		mov [edi + 40], edx
		mov eax, [esi]
		cdq
		idiv dword ptr [esi + 12]
		mov [edi + 44], eax
		mov [edi + 48], edx
		mov al, [esi]
		mov cl, [esi + 4]
		imul cl
		movzx eax, ax
		mov [edi + 52], eax
	}
}

/* SHL SHR SAR ROL ROR RCL RCR by CL (1..31), SHLD/SHRD: results, CF (OF only by 1: the count is in[2] & 31) */
__declspec(noinline) void __cdecl c_shift(const unsigned *in, unsigned *out)
{
	__asm {
		mov esi, in
		mov edi, out
		mov ecx, [esi + 8]
		and ecx, 31
		or ecx, 1
		mov eax, [esi]
		shl eax, cl
		setc dl
		movzx edx, dl
		mov [edi], eax
		mov [edi + 4], edx
		mov eax, [esi]
		shr eax, cl
		setc dl
		movzx edx, dl
		mov [edi + 8], eax
		mov [edi + 12], edx
		mov eax, [esi]
		sar eax, cl
		setc dl
		movzx edx, dl
		mov [edi + 16], eax
		mov [edi + 20], edx
		mov eax, [esi]
		rol eax, cl
		mov [edi + 24], eax
		mov eax, [esi]
		ror eax, cl
		mov [edi + 28], eax
		clc
		mov eax, [esi]
		rcl eax, cl
		setc dl
		movzx edx, dl
		mov [edi + 32], eax
		mov [edi + 36], edx
		stc
		mov eax, [esi]
		rcr eax, cl
		setc dl
		movzx edx, dl
		mov [edi + 40], eax
		mov [edi + 44], edx
		mov eax, [esi]
		mov edx, [esi + 4]
		shld eax, edx, cl
		mov [edi + 48], eax
		mov eax, [esi]
		shrd eax, edx, cl
		mov [edi + 52], eax
		mov eax, [esi]
		shl eax, 1
		pushfd
		pop edx
		and edx, CF_OF
		mov [edi + 56], edx
	}
}

/* BSF BSR (of a non-zero word), BT, BSWAP, SETcc, CMOV-free compares: results */
__declspec(noinline) void __cdecl c_bits(const unsigned *in, unsigned *out)
{
	__asm {
		mov esi, in
		mov edi, out
		mov eax, [esi]
		or eax, 0x10
		bsf edx, eax
		mov [edi], edx
		bsr edx, eax
		mov [edi + 4], edx
		mov ecx, [esi + 8]
		bt eax, ecx
		setc dl
		movzx edx, dl
		mov [edi + 8], edx
		mov eax, [esi]
		bswap eax
		mov [edi + 12], eax
		mov eax, [esi]
		cmp eax, [esi + 4]
		setl dl
		setb dh
		movzx edx, dx
		mov [edi + 16], edx
		movsx eax, byte ptr [esi]
		mov [edi + 20], eax
		movsx eax, word ptr [esi]
		mov [edi + 24], eax
		mov eax, [esi]
		xor eax, [esi + 4]
		pushfd
		pop edx
		and edx, 0xC4
		mov [edi + 28], edx
	}
}

/* REP MOVSB overlapping forward, STD REP MOVSB backward, REP STOSD, REPE CMPSB, REPNE SCASB on a buffer of the
   output: out[0..7] filled from the input first */
__declspec(noinline) void __cdecl c_string(const unsigned *in, unsigned *out)
{
	__asm {
		mov esi, in
		mov edi, out
		mov ecx, 8
		cld
		rep movsd
		mov edi, out
		lea esi, [edi]
		lea edi, [edi + 3]
		mov ecx, 13
		rep movsb
		mov edi, out
		lea esi, [edi + 31]
		lea edi, [edi + 35]
		mov ecx, 9
		std
		rep movsb
		cld
		mov edi, out
		lea edi, [edi + 40]
		mov eax, 0xA5A5A5A5
		mov ecx, 3
		rep stosd
		mov edx, out
		mov esi, in
		lea edi, [edx]
		mov ecx, 32
		repe cmpsb
		mov [edx + 52], ecx
		mov edi, in
		mov al, [edi + 5]
		mov ecx, 32
		repne scasb
		mov [edx + 56], ecx
		mov [edx + 60], esi
		sub [edx + 60], edi
	}
}

/* x87 with the control word in[4]: a + b, a - b, a * b, a / b as 80-bit values, the status word's C0-C3 of a compare,
   sqrt(|a|), FISTP of a under the rounding mode, FRNDINT, FPREM (a, b), FSCALE, FXTRACT */
__declspec(noinline) void __cdecl c_x87(const unsigned *in, unsigned *out)
{
	unsigned short cw0, cw;
	__asm {
		mov esi, in
		mov edi, out
		fnstcw cw0
		mov eax, [esi + 16]
		mov cw, ax
		fldcw cw
		fld qword ptr [esi]
		fld qword ptr [esi + 8]
		fld st(1)
		fadd st, st(1)
		fstp tbyte ptr [edi]
		fld st(1)
		fsub st, st(1)
		fstp tbyte ptr [edi + 10]
		fld st(1)
		fmul st, st(1)
		fstp tbyte ptr [edi + 20]
		fld st(1)
		fdiv st, st(1)
		fstp tbyte ptr [edi + 30]
		fcom st(1)
		fnstsw ax
		and eax, 0x4500
		mov [edi + 40], eax
		fstp st(0)
		fld st(0)
		fabs
		fsqrt
		fstp qword ptr [edi + 44]
		fld st(0)
		fistp dword ptr [edi + 52]
		fld st(0)
		frndint
		fstp dword ptr [edi + 56]
		fstp st(0)
		fldcw cw0
	}
}

/* FPREM, FSCALE, FXTRACT, FILD/FIST of a 64-bit integer, FLD of float constants */
__declspec(noinline) void __cdecl c_x87b(const unsigned *in, unsigned *out)
{
	__asm {
		mov esi, in
		mov edi, out
		fld qword ptr [esi + 8]
		fabs
		fld1
		fadd
		fld qword ptr [esi]
		fprem
		fstp tbyte ptr [edi]
		fstp st(0)
		fild dword ptr [esi + 16]
		fld qword ptr [esi]
		fscale
		fstp tbyte ptr [edi + 10]
		fstp st(0)
		fld qword ptr [esi]
		fxtract
		fstp tbyte ptr [edi + 20]
		fstp tbyte ptr [edi + 30]
		fild qword ptr [esi]
		fistp qword ptr [edi + 40]
		fldpi
		fldl2e
		fmul
		fstp tbyte ptr [edi + 48]
	}
}

/* the transcendental ones: FSIN FCOS FPTAN FPATAN FYL2X F2XM1 of a (|a| <= 1 for F2XM1, a > 0 for FYL2X) */
__declspec(noinline) void __cdecl c_x87t(const unsigned *in, unsigned *out)
{
	__asm {
		mov esi, in
		mov edi, out
		fld qword ptr [esi]
		fsin
		fstp tbyte ptr [edi]
		fld qword ptr [esi]
		fcos
		fstp tbyte ptr [edi + 10]
		fld qword ptr [esi]
		fptan
		fstp st(0)
		fstp tbyte ptr [edi + 20]
		fld qword ptr [esi]
		fld qword ptr [esi + 8]
		fpatan
		fstp tbyte ptr [edi + 30]
		fld1
		fld qword ptr [esi]
		fabs
		fld1
		fadd
		fyl2x
		fstp tbyte ptr [edi + 40]
		fld qword ptr [esi]
		fld1
		fxch
		fprem
		fstp st(1)
		f2xm1
		fstp qword ptr [edi + 50]
	}
}

typedef void(__cdecl *case_fn)(const unsigned *, unsigned *);
static const case_fn g_cases[] = {c_addsub, c_muldiv, c_shift, c_bits, c_string, c_x87, c_x87b, c_x87t};
/* inputs: words; the float cases read a, b as doubles in words 0-1 and 2-3 and the control word in word 4 */
static const unsigned g_inputs[][8] = {
	{0x7FFFFFFF, 0x00000001, 5, 3, 0x027F, 0, 0, 0},
	{0x80000000, 0xFFFFFFFF, 31, 0xFFFFFFF9, 0x007F, 0, 0, 0},
	{0x12345678, 0x9ABCDEF0, 13, 7, 0x0E7F, 0, 0, 0},
	{0x00000000, 0x3FF00000, 1, 0x40490FDB, 0x037F, 0, 0, 0}, /* a = 2^-... small, b = 1.0 */
	{0x54442D18, 0x400921FB, 7, 0x3FE00000, 0x067F, 0, 0, 0}, /* pi */
	{0x9999999A, 0x3FB99999, 17, 0xBFF80000, 0x0A7F, 0, 0, 0}, /* 0.1 */
	{0xFFFFFFFF, 0xC0590000, 2, 0x41200000, 0x027F, 0, 0, 0}, /* about -100 */
};

static char g_line[16 * 9 + 16];

void __cdecl start(void)
{
	HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
	unsigned out[16];
	int c, i, k, n;
	DWORD w;
	for (c = 0; c < sizeof(g_cases) / sizeof(g_cases[0]); c++)
		for (i = 0; i < sizeof(g_inputs) / sizeof(g_inputs[0]); i++)
		{
			for (k = 0; k < 16; k++)
				out[k] = 0;
			g_cases[c](g_inputs[i], out);
			n = 0;
			g_line[n++] = (char)('0' + c);
			g_line[n++] = ' ';
			g_line[n++] = (char)('0' + i);
			for (k = 0; k < 16; k++)
			{
				int d;
				g_line[n++] = ' ';
				for (d = 7; d >= 0; d--)
					g_line[n++] = "0123456789abcdef"[(out[k] >> (4 * d)) & 15];
			}
			g_line[n++] = '\n';
			WriteFile(h, g_line, n, &w, 0);
		}
	ExitProcess(0);
}
