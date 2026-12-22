// SPDX-License-Identifier: GPL-2.0-only
#include "test_common.h"
#include "cuw_agent_syscall.h"

/* The simulated PE code addresses only identify positions in the PE
 * fixture. CUW unwinds its separate stack without executing PE bytes.
 */
static uint8_t pe_image[0x4000] __attribute__((aligned(4096)));
static uint64_t pe_stack[256] __attribute__((aligned(16)));
static struct {
	uint8_t reserved[0x70];
	uint64_t rip, cs, flags, rsp, ss, rbp;
} frame;

static struct cuw_unwind_self_req q = { .max_entries = CUW_MAX_TRACE_ENTRIES, .flags = 1 };

__attribute__((noinline, aligned(256))) static int unix_dispatch(void)
{
	int n = cuw_capture(&q);

	__asm__ volatile("" ::: "memory");
	return n;
}

int main(void)
{
	struct arena arena = { .size = 1 << 20 };
	struct cuw_conversion c = { .alloc = bump, .opaque = &arena };
	struct cuw_reg_table_req table = {
		.code_base = (uintptr_t)pe_image, .code_size = sizeof(pe_image)
	};
	struct cuw_interp_desc d = {
		.ip_start = (uintptr_t)unix_dispatch, .ip_end = (uintptr_t)unix_dispatch + 64,
		.root_addr = (uintptr_t)&frame, .flags = CUW_INTERP_F_SWITCH, .nr_insns = 4,
		.insns = {
			{ CUW_BC_LOAD_U64, 0, 5, 0, 0x70 },
			{ CUW_BC_LOAD_U64, 1, 5, 0, 0x88 },
			{ CUW_BC_LOAD_U64, 2, 5, 0, 0x98 },
			{ CUW_BC_SWITCH, 0, 1, 2, CUW_BC_SWITCH_EXACT_IP },
		},
	};
	uintptr_t expected[] = { table.code_base + 0x1010, table.code_base + 0x1050,
				 table.code_base + 0x1090 };
	size_t size;
	uint8_t *file = file_bytes("tests/fixture.exe", &size);
	int fd, rc;

	arena.data = pages(arena.size);
	if (!file || cuw_pe(&c, file, size) || c.functions != 3)
		return 1;
	rc = prepare();
	if (rc)
		return rc;
	table.table_addr = (uintptr_t)c.table;
	table.table_size = c.table->total_size;
	frame.rip = expected[0];
	frame.rsp = (uintptr_t)pe_stack;
	pe_stack[4] = expected[1]; /* CFA = SP + 40 */
	pe_stack[5 + 8] = expected[2]; /* CFA = SP + 72 */
	fd = raw_open(CUW_DEVICE_PATH, 2);
	if (fd < 0 || request(fd, CUW_IOC_REG_TABLE, &table) < 0 ||
	    request(fd, CUW_IOC_REG_INTERP, &d) < 0 || unix_dispatch() ||
	    check_trace(&q, CUW_USED_TABLE | CUW_USED_STACK_SWITCH, expected, 3))
		return 1;
	puts("PASS Wine stack switch and PE frames");
	return 0;
}
