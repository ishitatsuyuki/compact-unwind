/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef CUW_SAMPLE_H
#define CUW_SAMPLE_H

/* Include vmlinux.h or stdint.h first. Only nr entries are sent. */
#define CUW_SAMPLE_DEPTH 128

struct cuw_sample {
	uint64_t pid_tgid;
	uint64_t timestamp_ns;
	uint32_t nr;
	uint32_t cpu;
	uint64_t entries[CUW_SAMPLE_DEPTH];
};
#endif
