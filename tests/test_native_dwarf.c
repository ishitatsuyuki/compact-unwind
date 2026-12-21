// SPDX-License-Identifier: GPL-2.0-only
#include "test_common.h"

#define DEPTH 31
static uintptr_t expected[DEPTH + 1];
static struct cuw_unwind_self_req q;

__attribute__((noinline))
static int descend(unsigned int n)
{
	volatile unsigned char *scratch = __builtin_alloca(17 + 3 * n);
	int rc;

	expected[n] = (uintptr_t)__builtin_return_address(0);
	scratch[n] = n;
	__asm__ volatile("" ::: "rbx", "r12", "r13", "r14", "r15", "memory");
	rc = n ? descend(n - 1) : cuw_capture(&q);
	return rc || scratch[n] != n;
}

int main(void)
{
	int rc = prepare();
	unsigned int flags;

	if (rc)
		return rc;
	for (flags = 0; flags <= 1; flags++) {
		q = (struct cuw_unwind_self_req){
			.max_entries = CUW_MAX_TRACE_ENTRIES, .flags = flags
		};
		if (descend(DEPTH) || check_trace(&q, CUW_USED_TABLE, expected, DEPTH + 1))
			return 1;
	}
	puts("PASS native default and FP fallback disabled");
	return 0;
}
