/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef CUW_AGENT_H
#define CUW_AGENT_H
#include "cuw_convert.h"

/* The host supplies a single writer for a region. Keep its memory alive
 * until successful unregistration. fd < 0 builds a local test region.
 */
struct cuw_region {
	struct cuw_jit_region_desc desc;
	size_t used;
	int fd;
};

int cuw_region_init(struct cuw_region *region, int fd, uint64_t base, size_t size);
int cuw_region_close(struct cuw_region *region);
int cuw_publish(struct cuw_region *region, uint64_t start, uint32_t size,
		const struct cuw_row *rows, unsigned int count);
int cuw_forget(struct cuw_region *region, uint64_t start);
int cuw_hotspot(struct cuw_region *region, uint64_t start, uint32_t size,
		unsigned int frame_words, unsigned int frame_complete);
int cuw_ryujit(struct cuw_region *region, uint64_t start, uint32_t size,
	       const void *info, size_t len);
int cuw_prologue(struct cuw_region *region, uint64_t start, uint32_t size,
		 const uint8_t *code, size_t available, int hotspot);

/* Cooperative host API. Refresh on a loader/JIT event or on a timer.
 * Returns the number of registered tables or a negative errno.
 */
int cuw_refresh(void);
int cuw_agent_once(void);
/* Dedicated thread only. Keep stop_flag alive until the thread exits. */
void cuw_agent_loop(volatile uint32_t *stop_flag) __attribute__((noreturn));
int cuw_capture(struct cuw_unwind_self_req *trace);
void cuw_shutdown(void);
#endif
