/* A 32-bit program for tests/equiv_test.py: two functions called in a loop, for rt equiv capture to take snapshots
   at their entries. No CRT: the entry is start, kernel32 only. */
#include <windows.h>

int _fltused;
char g_text[32];
volatile int g_calls;
volatile double g_acc;

/* upper case and '/' -> '\': three paths, one per word */
__declspec(noinline) int __cdecl Upcase(char *s)
{
	int n = 0;
	for (; *s; s++, n++)
		if (*s >= 'a' && *s <= 'z')
			*s -= 32;
		else if (*s == '/')
			*s = '\\';
	g_calls++;
	return n;
}

/* x87: the result in ST0 */
__declspec(noinline) double __cdecl Scale(double a, int k)
{
	return a * k + 0.5;
}

void __cdecl start(void)
{
	static const char *words[3] = {"abc", "x/y", "Q"};
	int i;
	for (i = 0; i < 400; i++)
	{
		lstrcpyA(g_text, words[i % 3]);
		Upcase(g_text);
		g_acc += Scale(i, 3);
	}
	ExitProcess(0);
}
