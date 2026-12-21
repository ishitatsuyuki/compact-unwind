/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef CUW_TEST_COMMON_H
#define CUW_TEST_COMMON_H
#include <stdio.h>
#include "cuw_agent.h"

static inline int prepare(void)
{
	int n = cuw_refresh();

	if (n == -2 || n == -19 || n == -13) {
		fprintf(stderr, "SKIP %s unavailable (%d)\n", CUW_DEVICE_PATH, n);
		return 77;
	}
	if (n <= 0) {
		fprintf(stderr, "table registration failed (%d)\n", n);
		return 1;
	}
	return 0;
}

static inline int check_trace(struct cuw_unwind_self_req *q, unsigned int mask,
			      const uintptr_t *expected, unsigned int depth)
{
	unsigned int i, j;

	if ((q->status & mask) != mask || (q->flags && (q->status & CUW_USED_FP_FALLBACK)))
		goto fail;
	for (i = 0; i + depth <= q->nr_entries; i++) {
		for (j = 0; j < depth; j++)
			if (q->entries[i + j] != expected[j])
				break;
		if (j == depth)
			return 0;
	}
fail:
	fprintf(stderr, "unexpected trace status=%#x depth=%u\n", q->status, q->nr_entries);
	for (i = 0; i < q->nr_entries; i++)
		fprintf(stderr, "  %#llx\n", (unsigned long long)q->entries[i]);
	return 1;
}
#endif
