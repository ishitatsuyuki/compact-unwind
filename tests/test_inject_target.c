// SPDX-License-Identifier: GPL-2.0-only
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static volatile unsigned long sink;

/* Deliberately independent of cuw_agent and compiled with -fomit-frame-pointer. */
__attribute__((noinline)) static unsigned long burn_leaf(unsigned long x)
{
	unsigned long i;

	for (i = 0; i < 200000; i++)
		x = x * 1103515245UL + 12345UL;
	sink ^= x;
	return x;
}

__attribute__((noinline)) static unsigned long burn_mid(unsigned long x)
{
	return burn_leaf(x + 1) ^ 0x55aaUL;
}

__attribute__((noinline)) static void wait_for_sample(unsigned int seconds, int spin)
{
	if (spin) {
		unsigned long x = 1;
		for (;;)
			x = burn_mid(x);
	}
	while (seconds)
		seconds = sleep(seconds);
}

int main(int argc, char **argv)
{
	int spin = argc > 1 && !strcmp(argv[1], "--spin");

	printf("pid=%d wait_for_sample=%p\n", getpid(), (void *)wait_for_sample);
	fflush(stdout);
	wait_for_sample(30, spin);
	return 0;
}
