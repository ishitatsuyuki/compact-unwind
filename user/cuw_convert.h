/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef CUW_CONVERT_H
#define CUW_CONVERT_H

#include <stddef.h>
#include <stdint.h>
#include "compact_unwind.h"

/* Input is a file image, not a loaded image. All output and scratch
 * allocations live until the caller resets its arena. Zero-initialize
 * the context before each conversion and supply alloc and opaque.
 */
struct cuw_conversion {
	void *(*alloc)(void *opaque, size_t size);
	void *opaque;
	struct cuw_table_hdr *table;
	uint64_t image_base; /* preferred address of code offset zero */
	size_t source_bytes;
	uint32_t functions, skipped;
	uint32_t chunks; /* CDE references, excluding gaps and stops */
	uint32_t entries; /* stream entries, including gaps and stops */
};

int cuw_dwarf(struct cuw_conversion *out, const void *image, size_t size);
int cuw_pe(struct cuw_conversion *out, const void *image, size_t size);

struct cuw_row {
	uint32_t pc;
	int32_t cfa, ra, fp;
	uint8_t reg, has_fp;
};

/* Native x64 UNWIND_INFO without an image (no chain). */
int cuw_x64_info(const void *data, size_t len, struct cuw_row *rows,
		 unsigned int capacity);

#endif
