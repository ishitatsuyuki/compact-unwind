// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <ucontext.h>
#include <unistd.h>
#include "test_common.h"

enum { DEPTH = 8, STACK_SIZE = 256 * 1024 };
static ucontext_t scheduler, coroutine;
static uintptr_t expected[DEPTH + 3];
static struct cuw_unwind_self_req q = { .max_entries = CUW_MAX_TRACE_ENTRIES, .flags = 1 };
static int result = 1;

__attribute__((noinline))
static void descend(int n)
{
	expected[n] = (uintptr_t)__builtin_return_address(0);
	if (n)
		descend(n - 1);
	else {
		uintptr_t sp = (uintptr_t)&n;
		if (sp - (uintptr_t)coroutine.uc_stack.ss_sp >= STACK_SIZE) {
			fprintf(stderr, "capture is outside the coroutine stack\n");
			return;
		}
		expected[DEPTH + 1] = scheduler.uc_mcontext.gregs[REG_RIP];
		result = cuw_capture(&q);
	}
}

__attribute__((noinline, aligned(256)))
static void trampoline(void)
{
	descend(DEPTH);
}

/* The saved RIP points just after swapcontext in schedule(). Its caller's
 * return address independently identifies main on the original stack. */
__attribute__((noinline))
static int schedule(void)
{
	expected[DEPTH + 2] = (uintptr_t)__builtin_return_address(0);
	return swapcontext(&scheduler, &coroutine);
}

int main(void)
{
	struct cuw_interp_desc d = {
		.ip_start = (uintptr_t)trampoline, .ip_end = (uintptr_t)trampoline + 64,
		.root_addr = (uintptr_t)&scheduler, .flags = CUW_INTERP_F_SWITCH, .nr_insns = 4,
		.insns = {
			{ CUW_BC_LOAD_U64, 0, 5, 0, offsetof(ucontext_t, uc_mcontext.gregs[REG_RIP]) },
			{ CUW_BC_LOAD_U64, 1, 5, 0, offsetof(ucontext_t, uc_mcontext.gregs[REG_RSP]) },
			{ CUW_BC_LOAD_U64, 2, 5, 0, offsetof(ucontext_t, uc_mcontext.gregs[REG_RBP]) },
			{ CUW_BC_SWITCH, 0, 1, 2, 0 },
		},
	};
	int fd, rc = prepare();

	if (rc)
		return rc;
	if (getcontext(&coroutine))
		return 1;
	coroutine.uc_link = &scheduler;
	coroutine.uc_stack.ss_size = STACK_SIZE;
	coroutine.uc_stack.ss_sp = malloc(STACK_SIZE);
	if (!coroutine.uc_stack.ss_sp)
		return 1;
	makecontext(&coroutine, trampoline, 0);
	fd = open(CUW_DEVICE_PATH, O_RDWR | O_CLOEXEC);
	if (fd < 0 || ioctl(fd, CUW_IOC_REG_INTERP, &d) < 0) {
		perror("CUW_IOC_REG_INTERP");
		return 1;
	}
	rc = schedule() || result ||
	     check_trace(&q, CUW_USED_TABLE | CUW_USED_STACK_SWITCH, expected, DEPTH + 3);
	struct cuw_unreg_req u = { .id = d.id };
	if (ioctl(fd, CUW_IOC_UNREG_INTERP, &u) < 0) {
		perror("CUW_IOC_UNREG_INTERP");
		rc = 1;
	}
	close(fd);
	free(coroutine.uc_stack.ss_sp);
	if (rc)
		return rc;
	puts("PASS coroutine -> scheduler -> main without FP fallback");
	return 0;
}
