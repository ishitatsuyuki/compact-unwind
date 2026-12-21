// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <signal.h>
#include "test_common.h"

static unsigned char alt[128 * 1024];
static struct cuw_unwind_self_req q = { .max_entries = CUW_MAX_TRACE_ENTRIES, .flags = 1 };
static volatile sig_atomic_t captured;
static uintptr_t expected[2];

static void handler(int sig)
{
	uintptr_t sp = (uintptr_t)&sig;

	if (sp >= (uintptr_t)alt && sp < (uintptr_t)alt + sizeof(alt))
		captured = cuw_capture(&q) == 0;
}

__attribute__((noinline)) static int trigger(void)
{
	expected[0] = (uintptr_t)__builtin_return_address(0);
	return raise(SIGUSR1);
}

__attribute__((noinline)) static int outer(void)
{
	expected[1] = (uintptr_t)__builtin_return_address(0);
	return trigger();
}

int main(void)
{
	struct sigaction sa = { .sa_handler = handler, .sa_flags = SA_ONSTACK };
	stack_t stack = { .ss_sp = alt, .ss_size = sizeof(alt) };
	int rc = prepare();

	if (rc)
		return rc;
	sigemptyset(&sa.sa_mask);
	if (sigaltstack(&stack, NULL) || sigaction(SIGUSR1, &sa, NULL) ||
	    outer() || !captured ||
	    check_trace(&q, CUW_USED_TABLE | CUW_USED_STACK_SWITCH, expected, 2))
		return 1;
	puts("PASS signal stack to main");
	return 0;
}
