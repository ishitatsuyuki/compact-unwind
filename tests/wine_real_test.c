// SPDX-License-Identifier: GPL-2.0-only
/*
 * Real Windows x64 PE executable compiled with x86_64-w64-mingw32-gcc
 * (-O2 -fomit-frame-pointer) to test real Wine 9.0 PE<->Unix stack switching,
 * Wine loader hooking (NtMapViewOfSection), and PE .pdata/.xdata -> CUW4 unwinding.
 */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>

static volatile uint64_t sink;

__attribute__((noinline)) static uint64_t pe_burn_and_syscall(int depth, uint64_t x)
{
	if (depth > 0) {
		uint64_t a = x * 1103515245ULL + (uint64_t)depth;
		uint64_t b = pe_burn_and_syscall(depth - 1, a);
		return b ^ (a >> 3);
	}
	/* Repeatedly cross PE -> Wine Unix ntdll.so (__wine_syscall_dispatcher)
	 * while staying CPU-active so perf_event samples capture both Unix->PE
	 * stack-switch frames and pure PE64 frames.
	 */
	for (int i = 0; i < 64; i++) {
		DWORD pid = GetCurrentProcessId();
		HANDLE h = GetCurrentProcess();
		FILETIME ct, et, kt, ut;
		GetProcessTimes(h, &ct, &et, &kt, &ut);
		sink ^= (uint64_t)pid ^ (uint64_t)ut.dwLowDateTime ^ x;
	}
	return sink;
}

__attribute__((noinline)) static void pe_worker(void)
{
	for (unsigned int iter = 0; ; iter++) {
		/* Periodically load/unload a DLL after attach to exercise NtMapViewOfSection hook */
		if (iter == 0 || (iter % 200) == 0) {
			HMODULE h = LoadLibraryA("version.dll");
			if (iter == 0 && h) {
				printf("wine_real_test: loaded version.dll at %p\n", (void *)h);
				fflush(stdout);
			}
			if (h && iter > 0)
				FreeLibrary(h);
		}
		sink += pe_burn_and_syscall(5, sink + 1);
	}
}

int main(void)
{
	printf("wine_real_test: pid=%lu pe_worker=%p pe_burn=%p\n",
	       (unsigned long)GetCurrentProcessId(),
	       (void *)pe_worker, (void *)pe_burn_and_syscall);
	fflush(stdout);
	pe_worker();
	return 0;
}
