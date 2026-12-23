/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef CUW_INTERNAL_H
#define CUW_INTERNAL_H
#include "cuw_convert.h"

static inline int fits(size_t len, uint64_t off, uint64_t size)
{
	return off <= len && size <= len - off;
}

static inline void copy_bytes(void *dst, const void *src, size_t n)
{
	uint8_t *d = dst;
	const uint8_t *s = src;

	while (n--)
		*d++ = *s++;
}

static inline int equal(const void *a, const void *b, size_t n)
{
	const uint8_t *p = a, *q = b;

	while (n--)
		if (*p++ != *q++)
			return 0;
	return 1;
}

static inline uint64_t little(const uint8_t *p, unsigned int n)
{
	uint64_t v = 0;

	while (n)
		v = (v << 8) | p[--n];
	return v;
}

struct cuw_region;
__attribute__((visibility("hidden")))
void cuw_sync_jit(struct cuw_region *live, const struct cuw_region *next);

/* Internal cuw_row.reg marker, never written to an FRE. */
#define CUW_ROW_STOP 2U

static inline int same_rule(const struct cuw_row *a, const struct cuw_row *b)
{
	return a->reg == b->reg && a->ra == b->ra && a->cfa == b->cfa &&
	       a->has_fp == b->has_fp && (!a->has_fp || a->fp == b->fp);
}

struct builder {
	struct cuw_conversion *out;
	struct cuw_row *rows;
	struct run *runs;
	uint32_t nr_rows, row_cap, nr_runs, run_cap, max_run;
	struct span *spans;
	struct descriptor *dict;
	uint32_t *hash;
	uint8_t *data;
	uint32_t count, capacity;
	uint32_t unique, slots, used, bytes, buckets;
	uint8_t block_shift;
};

int cuw_function(struct builder *b, struct cuw_row *r, unsigned int n,
		 uint32_t end, uint8_t flags);
int cuw_finish(struct builder *b);
int cuw_encode(uint8_t *dest, const struct cuw_row *rows, unsigned int nr,
	       uint8_t type);
#endif
