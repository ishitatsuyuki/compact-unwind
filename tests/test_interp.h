/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef TEST_INTERP_H
#define TEST_INTERP_H

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include "test_common.h"

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define BC(op, dst, src, imm) { CUW_BC_##op, dst, src, 0, imm }
#define EMIT(src, tag) { CUW_BC_EMIT, 0, src, CUW_FRAME_TAG_##tag, 0 }

static inline uintptr_t pointer_at(const void *p, size_t off)
{
	uintptr_t value;

	memcpy(&value, (const char *)p + off, sizeof(value));
	return value;
}

/* Compare the complete output, including order and tags. Leave room for
 * extra frames so a broken termination condition cannot pass the test. */
static int run_interp(const void *root, const struct cuw_bc_insn *program,
		      size_t count, unsigned int tag, const uintptr_t *expected,
		      unsigned int depth)
{
	struct cuw_interp_desc d = {
		.root_addr = (uintptr_t)root, .nr_insns = count,
		.flags = CUW_INTERP_F_RUN_AT_ENTRY | CUW_INTERP_F_STOP_NATIVE,
	};
	struct cuw_unwind_self_req q = { .max_entries = CUW_MAX_TRACE_ENTRIES, .flags = 1 };
	struct cuw_unreg_req u = { 0 };
	uintptr_t tagged[CUW_MAX_TRACE_ENTRIES];
	int fd, rc = 1;

	if (!depth || depth >= CUW_MAX_TRACE_ENTRIES || count > CUW_INTERP_MAX_INSNS)
		return 1;
	for (unsigned int i = 0; i < depth; i++)
		tagged[i] = expected[i] | ((uint64_t)tag << CUW_FRAME_TAG_SHIFT);
	memcpy(d.insns, program, count * sizeof(*program));
	fd = open(CUW_DEVICE_PATH, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		int skip = errno == ENOENT || errno == EACCES || errno == ENODEV;
		perror(CUW_DEVICE_PATH);
		return skip ? 77 : 1;
	}
	if (ioctl(fd, CUW_IOC_REG_INTERP, &d) < 0) {
		perror("CUW_IOC_REG_INTERP");
		goto out;
	}
	u.id = d.id;
	if (ioctl(fd, CUW_IOC_UNWIND_SELF, &q) < 0)
		perror("CUW_IOC_UNWIND_SELF");
	else if (!check_trace(&q, CUW_USED_INTERP, tagged, depth)) {
		if (q.nr_entries == depth)
			rc = 0;
		else
			fprintf(stderr, "expected %u frames, got %u\n", depth, q.nr_entries);
	}
	if (ioctl(fd, CUW_IOC_UNREG_INTERP, &u) < 0) {
		perror("CUW_IOC_UNREG_INTERP");
		rc = 1;
	}
out:
	close(fd);
	return rc;
}
#endif
