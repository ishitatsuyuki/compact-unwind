// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>
#include "test_common.h"
#include "cuw_agent_syscall.h"

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "failed line %d: %s\n", __LINE__, #x); return 1; } } while (0)

static struct cuw_unwind_self_req q = { .max_entries = CUW_MAX_TRACE_ENTRIES, .flags = 1 };
static uintptr_t stack[64];
static struct { uintptr_t pc, sp, fp; } saved = { .sp = (uintptr_t)stack };
static int fd;

__attribute__((noinline, aligned(256))) static int trigger(void)
{
	int rc = cuw_capture(&q);

	__asm__ volatile("" ::: "memory");
	return rc;
}

static int install(int exact)
{
	static struct cuw_unreg_req old;
	struct cuw_interp_desc d = {
		.ip_start = (uintptr_t)trigger, .ip_end = (uintptr_t)trigger + 64,
		.root_addr = (uintptr_t)&saved, .flags = CUW_INTERP_F_SWITCH,
		.nr_insns = 4, .insns = {
			{ CUW_BC_LOAD_U64, 0, 5, 0, 0 },
			{ CUW_BC_LOAD_U64, 1, 5, 0, sizeof(uintptr_t) },
			{ CUW_BC_LOAD_U64, 7, 5, 0, 2 * sizeof(uintptr_t) },
			{ CUW_BC_SWITCH, 0, 1, 7, exact },
		},
	};

	if (old.id)
		CHECK(!ioctl(fd, CUW_IOC_UNREG_INTERP, &old));
	CHECK(!ioctl(fd, CUW_IOC_REG_INTERP, &d));
	old.id = d.id;
	return 0;
}

/* No fixture bytes are executed. Different CFA rules pick different markers. */
static int expect(uintptr_t pc, uintptr_t caller, unsigned int mask)
{
	saved.pc = pc;
	for (int round = 0; round < 2; round++) {
		CHECK(!trigger());
		CHECK((q.status & (mask | CUW_USED_STACK_SWITCH)) == (mask | CUW_USED_STACK_SWITCH));
		CHECK(!(q.status & CUW_USED_INTERP));
		CHECK(q.nr_entries >= 2);
		CHECK((q.status & CUW_USED_FP_FALLBACK) == (mask & CUW_USED_FP_FALLBACK));
		CHECK(q.entries[q.nr_entries - 1] == (caller ? caller : pc));
	}
	return 0;
}

static int boundaries(void)
{
	enum { BASE = 0x10000000, IP = BASE + 16 * CUW_PAGE_SIZE, SECOND = 263 };
	struct cuw_region regions[17], *r = &regions[16];
	struct cuw_row row = { .cfa = 16, .ra = -8 };
	struct fixture {
		struct cuw_table_hdr h;
		uint32_t dir[3];
		uint8_t stream[SECOND + 8];
		struct cuw_cde cdes[4];
		uint8_t data[12 + 48 * 3];
	} table = {
		.h = { .magic = CUW_TABLE_MAGIC, .version = CUW_TABLE_VERSION,
		       .arch = CUW_ARCH_X86_64, .block_shift = CUW_PAGE_SHIFT,
		       .total_size = sizeof(table),
		       .code_end = CUW_PAGE_SIZE + 96, .nr_pages = 2,
		       .page_dir_off = offsetof(struct fixture, dir),
		       .chunk_stream_size = sizeof(table.stream),
		       .chunk_stream_off = offsetof(struct fixture, stream),
		       .nr_cdes = 4, .cdes_off = offsetof(struct fixture, cdes),
		       .fre_data_size = sizeof(table.data),
		       .fre_data_off = offsetof(struct fixture, data) },
		.dir = { 0, SECOND, sizeof(table.stream) },
		.stream = {
			/* 170 one-byte entries, a 3638-byte escape crossing the
			 * refill, then a 256-byte entry and a 32-byte entry.
			 */
			[255] = 0xee, 0x53, 0x00, 0x20, 0xf8, 0x0f, 0x12, 0x0f,
			/* Hot (16), hot (48), gap (16), STOP (16). */
			[SECOND] = 0xf0, 0x21, 0x3f, 0xfc, 0x0e, 0xf0, 0xff, 0xef,
		},
		.cdes = {
			{ .in = { .cfa = 8, .ra = -8,
				  .flags = CUW_CDE_F_SIGNAL_FRAME | CUW_CDE_F_INLINE } },
			{ .fre_off = 3, .nr_fres = 2, .flags = CUW_CDE_F_SIGNAL_FRAME },
			{ .fre_off = 9, .nr_fres = 1 },
			{ .fre_off = 12, .nr_fres = 48 },
		},
		.data = { 0, 0, 1, 0, 0, 1, 1, 0, 3, 0, 0, 4 },
	};
	struct cuw_reg_table_req t = {
		.code_base = IP - CUW_PAGE_SIZE, .code_size = CUW_PAGE_SIZE + 128,
		.table_addr = (uintptr_t)&table, .table_size = sizeof(table),
	};
	struct cuw_interp_desc bad = {
		.flags = CUW_INTERP_F_RUN_AT_ENTRY, .nr_insns = 1,
		.insns = { { CUW_BC_SWITCH, 0, 1, 2, 0 } },
	};

	/* The second chunk spans the initial 32-byte fill and a refill. */
	for (int i = 0; i < 48; i++) {
		table.data[12 + 3 * i] = i;
		table.data[14 + 3 * i] = i == 47 ? 3 : 4;
	}
	CHECK(ioctl(fd, CUW_IOC_REG_INTERP, &bad) < 0 && errno == EINVAL);
	bad.insns[0].op = CUW_BC_STOP;
	CHECK(!ioctl(fd, CUW_IOC_REG_INTERP, &bad));
	table.h.chunk_stream_size = UINT32_MAX;
	CHECK(ioctl(fd, CUW_IOC_REG_TABLE, &t) < 0 && errno == EINVAL);
	table.h.chunk_stream_size = sizeof(table.stream);
	table.h.nr_pages = 1;
	CHECK(ioctl(fd, CUW_IOC_REG_TABLE, &t) < 0 && errno == EINVAL);
	table.h.nr_pages = 2;
	table.h.code_end = t.code_size + 1;
	CHECK(ioctl(fd, CUW_IOC_REG_TABLE, &t) < 0 && errno == EINVAL);
	table.h.code_end = CUW_PAGE_SIZE + 96;
	CHECK(!ioctl(fd, CUW_IOC_REG_TABLE, &t));
	CHECK(!install(CUW_BC_SWITCH_EXACT_IP));
	stack[0] = 0x1111;
	stack[1] = 0x2222;
	stack[2] = 0x3333;
	stack[3] = 0x4444;
	/* Mutate user memory after registration. Use uncached PCs. */
	table.dir[0] = sizeof(table.stream) + 1;
	CHECK(!expect(IP - 1, 0, 0));
	table.dir[0] = 0;
	table.dir[1] = sizeof(table.stream) + 1;
	CHECK(!expect(IP, 0, 0));
	table.dir[1] = SECOND;
	table.stream[SECOND] = 0xff; /* pad in the low nibble */
	CHECK(!expect(IP, 0, 0));
	table.stream[SECOND] = 0xfd; /* length exceeds remaining code */
	CHECK(!expect(IP, 0, 0));
	table.stream[SECOND] = 0xf0;
	CHECK(!expect(IP - 289, stack[3], CUW_USED_TABLE));
	CHECK(!expect(IP - 288, stack[3], CUW_USED_TABLE));
	CHECK(!expect(IP - 33, stack[3], CUW_USED_TABLE));
	CHECK(!expect(IP - 1, stack[0], CUW_USED_TABLE));
	/* Page two repeats the active rule and rebases the next FRE to +1. */
	CHECK(!expect(IP, stack[0], CUW_USED_TABLE));
	CHECK(!expect(IP + 1, stack[2], CUW_USED_TABLE));
	CHECK(!expect(IP + 16, stack[3], CUW_USED_TABLE));
	CHECK(!expect(IP + 31, stack[3], CUW_USED_TABLE));
	CHECK(!expect(IP + 62, stack[3], CUW_USED_TABLE));
	CHECK(!expect(IP + 63, stack[2], CUW_USED_TABLE));
	/* Use a real fallback chain for both the gap and the adjacent STOP. */
	saved.fp = (uintptr_t)&stack[4];
	stack[5] = 0x5555;
	q.flags = 0;
	CHECK(!expect(IP + 79, stack[5], CUW_USED_FP_FALLBACK));
	q.flags = 1;
	CHECK(!expect(IP + 79, 0, 0));
	q.flags = 0;
	table.stream[SECOND + 4] = 0xff; /* malformed escape must allow fallback */
	CHECK(!expect(IP + 80, stack[5], CUW_USED_FP_FALLBACK));
	table.stream[SECOND + 4] = 0x0e;
	CHECK(!expect(IP + 80, 0, 0));
	CHECK(!expect(IP + 95, 0, 0));
	CHECK(!expect(IP + 96, stack[5], CUW_USED_FP_FALLBACK));
	q.flags = 1;
	saved.fp = 0;
	for (int i = 0; i < 17; i++)
		CHECK(!cuw_region_init(regions + i, fd, BASE + 4096 * i, i == 16 ? 4096 : 32));
	CHECK(!cuw_publish(r, IP, 32, &row, 1));
	CHECK(!cuw_publish(r, IP + 36, 32, &row, 1));
	CHECK(!cuw_publish(r, IP + 72, 24, &row, 1));
	CHECK(!expect(IP + 79, stack[1], CUW_USED_JIT_NIBBLEMAP));
	CHECK(!expect(IP + 80, stack[1], CUW_USED_JIT_NIBBLEMAP));
	CHECK(!expect(IP + 31, stack[1], CUW_USED_JIT_NIBBLEMAP));
	CHECK(!expect(IP + 32, 0, 0));
	CHECK(!expect(IP + 35, 0, 0));
	CHECK(!expect(IP + 36, stack[1], CUW_USED_JIT_NIBBLEMAP));
	row.cfa = 24;
	CHECK(!cuw_publish(r, IP, 32, &row, 1));
	CHECK(!expect(IP + 31, stack[2], CUW_USED_JIT_NIBBLEMAP));
	CHECK(!install(0));
	CHECK(!expect(IP + 32, stack[2], CUW_USED_JIT_NIBBLEMAP));
	CHECK(!install(CUW_BC_SWITCH_EXACT_IP));
	/* A cached table overlaps the JIT. The signal row supplies an exact PC. */
	stack[0] = IP;
	CHECK(!expect(IP - 32, stack[3], CUW_USED_TABLE | CUW_USED_JIT_NIBBLEMAP));
	CHECK(!expect(IP, stack[2], CUW_USED_JIT_NIBBLEMAP));
	CHECK(!cuw_forget(r, IP));
	CHECK(!expect(IP, 0, 0));
	for (int i = 0; i < 17; i++)
		CHECK(!cuw_region_close(regions + i));
	stack[0] = 0x1111;
	CHECK(!expect(IP + 31, stack[3], CUW_USED_TABLE));
	saved.fp = (uintptr_t)&stack[4];
	q.flags = 0;
	CHECK(!expect(IP + 80, 0, 0));
	CHECK(!ioctl(fd, CUW_IOC_UNREG_TABLE, &(struct cuw_unreg_req){ .id = t.id }));
	CHECK(!expect(IP + 80, stack[5], CUW_USED_FP_FALLBACK));
	q.flags = 1;
	saved.fp = 0;
	CHECK(!expect(IP + 31, 0, 0));
	return 0;
}

/* Prefix the same stream with 170 one-byte chunks to force buffered reads.
 * The first entry in the suffix then straddles the 256-byte refill.
 */
static int table_tiers(int buffered)
{
	enum { BASE = 0x20000000, PREFIX = 255, LAST = 0x1ab };
	static const uint8_t suffix[] = {
		/* 64@0, 64@16, 1024@16, 16 NONE, 256@0x1ab, 1025@0, 1@0, pad */
		0xf3, 0x70, 0x1f, 0xb0, 0xff, 0x01, 0xfc, 0xfd,
		0x1f, 0xba, 0x4e, 0x00, 0x00, 0x00, 0x00, 0xf0,
	};
	static const struct {
		unsigned int bytes, pc;
	} cuts[] = {
		{ 1, 0 }, { 3, 64 }, { 5, 128 }, { 6, 1152 },
		{ 9, 1168 }, { 13, 1424 }, { 15, 2449 },
	};
	unsigned int prefix = buffered ? PREFIX : 0, stream_size = prefix + sizeof(suffix);
	uintptr_t pc = BASE + (buffered ? 170 : 0);
	struct fixture {
		struct cuw_table_hdr h;
		uint32_t dir[2];
		uint8_t stream[PREFIX + sizeof(suffix)];
		struct cuw_cde cdes[LAST + 1];
	} table = {
		.h = { .magic = CUW_TABLE_MAGIC, .version = CUW_TABLE_VERSION,
		       .arch = CUW_ARCH_X86_64, .block_shift = CUW_PAGE_SHIFT,
		       .total_size = sizeof(table),
		       .code_end = pc - BASE + 2450, .nr_pages = 1,
		       .page_dir_off = offsetof(struct fixture, dir),
		       .chunk_stream_size = stream_size,
		       .chunk_stream_off = offsetof(struct fixture, stream),
		       .nr_cdes = LAST + 1, .cdes_off = offsetof(struct fixture, cdes),
		       .fre_data_off = sizeof(table) },
		.dir = { 0, stream_size },
	};
	struct cuw_reg_table_req t = {
		.code_base = BASE, .code_size = CUW_PAGE_SIZE,
		.table_addr = (uintptr_t)&table, .table_size = sizeof(table),
	};
	struct cuw_cde *c = table.cdes;

	memcpy(table.stream + prefix, suffix, sizeof(suffix));
	for (int i = 0; i <= LAST; i++)
		c[i].flags = CUW_CDE_F_INLINE;
	c[0].in.cfa = 8;
	c[0].in.ra = -8;
	c[16].in.cfa = 24;
	c[16].in.ra = -16;
	c[16].in.rule_bits = CUW_RULE_HAS_RA_OFF;
	c[LAST].in.cfa = -8;
	c[LAST].in.ra = -8;
	c[LAST].in.fp = -16;
	c[LAST].in.rule_bits = CUW_CFA_REG_FP | CUW_RULE_HAS_FP_OFF;
	table.h.magic = 0x33575543;
	CHECK(ioctl(fd, CUW_IOC_REG_TABLE, &t) < 0 && errno == EINVAL);
	table.h.magic = CUW_TABLE_MAGIC;
	table.h.version = 3;
	CHECK(ioctl(fd, CUW_IOC_REG_TABLE, &t) < 0 && errno == EINVAL);
	table.h.version = CUW_TABLE_VERSION;
	table.h.block_shift = CUW_BLOCK_SHIFT_MIN - 1;
	CHECK(ioctl(fd, CUW_IOC_REG_TABLE, &t) < 0 && errno == EINVAL);
	table.h.block_shift = CUW_BLOCK_SHIFT_MAX + 1;
	CHECK(ioctl(fd, CUW_IOC_REG_TABLE, &t) < 0 && errno == EINVAL);
	table.h.block_shift = CUW_PAGE_SHIFT;
	CHECK(!ioctl(fd, CUW_IOC_REG_TABLE, &t));
	for (unsigned int i = 0; i < ARRAY_SIZE(cuts); i++) {
		struct cuw_table_hdr saved_hdr = table.h;

		table.h.chunk_stream_size = prefix + cuts[i].bytes;
		CHECK(!ioctl(fd, CUW_IOC_UNREG_TABLE, &(struct cuw_unreg_req){ .id = t.id }));
		CHECK(!ioctl(fd, CUW_IOC_REG_TABLE, &t));
		CHECK(!expect(pc + cuts[i].pc, 0, 0));
		table.h = saved_hdr;
	}
	CHECK(!ioctl(fd, CUW_IOC_UNREG_TABLE, &(struct cuw_unreg_req){ .id = t.id }));
	CHECK(!ioctl(fd, CUW_IOC_REG_TABLE, &t));
	/* Also exercise CUW_PAGE_UNIFORM direct page_dir lookup. */
	table.dir[0] = CUW_PAGE_UNIFORM | 0;
	CHECK(!expect(pc, stack[0], CUW_USED_TABLE));
	table.dir[0] = 0;
	CHECK(!ioctl(fd, CUW_IOC_UNREG_TABLE, &(struct cuw_unreg_req){ .id = t.id }));
	CHECK(!ioctl(fd, CUW_IOC_REG_TABLE, &t));
	c[0].in.rule_bits = 2;
	CHECK(!expect(pc, 0, 0));
	c[0].in.rule_bits = 0x80;
	CHECK(!expect(pc, 0, 0));
	c[0].in.rule_bits = 0;
	c[0].in.reserved = 1;
	CHECK(!expect(pc, 0, 0));
	c[0].in.reserved = 0;
	CHECK(!expect(pc, stack[0], CUW_USED_TABLE));
	CHECK(!expect(pc + 63, stack[0], CUW_USED_TABLE));
	CHECK(!expect(pc + 64, stack[1], CUW_USED_TABLE));
	CHECK(!expect(pc + 128, stack[1], CUW_USED_TABLE));
	CHECK(!expect(pc + 1151, stack[1], CUW_USED_TABLE));
	CHECK(!expect(pc + 1152, 0, 0));
	saved.fp = (uintptr_t)&stack[5];
	CHECK(!expect(pc + 1168, stack[3], CUW_USED_TABLE));
	CHECK(!expect(pc + 1423, stack[3], CUW_USED_TABLE));
	saved.fp = 0;
	CHECK(!expect(pc + 1424, stack[0], CUW_USED_TABLE));
	CHECK(!expect(pc + 2449, stack[0], CUW_USED_TABLE));
	CHECK(!ioctl(fd, CUW_IOC_UNREG_TABLE, &(struct cuw_unreg_req){ .id = t.id }));
	return 0;
}

static int jit_lookback(void)
{
	enum { BASE = 0x30000000, START = BASE + 36, SIZE = 512 * 1024,
	       END = START + SIZE, WORD = 200, PC = BASE + WORD * 512 };
	struct cuw_row rows[] = {
		{ .cfa = 8, .ra = -8 },
		{ .pc = 65536, .cfa = 16, .ra = -8 },
	};
	struct cuw_region r;
	struct cuw_jit_region_desc desc;
	uint32_t *heads;
	uint8_t *map;

	CHECK(!cuw_region_init(&r, -1, BASE, SIZE + 544));
	desc = r.desc;
	desc.block_head_size--;
	CHECK(ioctl(fd, CUW_IOC_REG_JIT, &desc) < 0 && errno == EINVAL);
	desc = r.desc;
	desc.block_head_addr++;
	CHECK(ioctl(fd, CUW_IOC_REG_JIT, &desc) < 0 && errno == EINVAL);
	desc.block_head_addr = UINT64_MAX - 3;
	CHECK(ioctl(fd, CUW_IOC_REG_JIT, &desc) < 0 && errno == EINVAL);
	/* Register only the bytes used by the last, single-bucket word. */
	desc = r.desc;
	desc.nibble_map_size = SIZE / 64 + 9;
	CHECK(!ioctl(fd, CUW_IOC_REG_JIT, &desc));
	r.desc.id = desc.id;
	r.fd = fd;
	CHECK(!cuw_publish(&r, START, SIZE, rows, 2));
	/* The tail and the next method's start share a bucket. */
	CHECK(!cuw_publish(&r, END + 4, 16, rows, 1));
	heads = (void *)r.desc.block_head_addr;
	map = (void *)r.desc.nibble_map_addr;
	/* The intervening map page must never be touched during lookback. */
	CHECK(!mprotect(map + 4096, 4096, PROT_NONE));
	CHECK(!expect(START, stack[0], CUW_USED_JIT_NIBBLEMAP));
	CHECK(!expect(START + 65535, stack[0], CUW_USED_JIT_NIBBLEMAP));
	CHECK(!expect(START + 65536, stack[1], CUW_USED_JIT_NIBBLEMAP));
	CHECK(!expect(END - 1, stack[1], CUW_USED_JIT_NIBBLEMAP));
	CHECK(!expect(END, 0, 0));
	CHECK(!expect(END + 3, 0, 0));
	CHECK(!expect(END + 4, stack[0], CUW_USED_JIT_NIBBLEMAP));
	CHECK(!expect(BASE + SIZE + 512, 0, 0));
	CHECK(!mprotect(map + 4096, 4096, PROT_READ | PROT_WRITE));

	/* Use uncached PCs in the same word for each malformed head. */
	CHECK(heads[WORD] == 2);
	heads[WORD] = 0;
	CHECK(!expect(PC, 0, 0));
	heads[WORD] = WORD * 16 + 1;
	CHECK(!expect(PC + 1, 0, 0));
	heads[WORD] = (WORD + 1) * 16 + 1;
	CHECK(!expect(PC + 2, 0, 0));
	heads[WORD] = UINT32_MAX;
	CHECK(!expect(PC + 3, 0, 0));
	heads[WORD] = 1; /* Bucket zero has an empty low nibble. */
	CHECK(!expect(PC + 4, 0, 0));
	heads[WORD] = 2;
	CHECK(!expect(PC, stack[1], CUW_USED_JIT_NIBBLEMAP));
	CHECK(!cuw_region_close(&r));
	return 0;
}

static int jit_cache(void)
{
	enum { BASE = 0x20000000, SIZE = 1 << 18, COUNT = 65 };
	struct cuw_region regions[COUNT], *r = regions;
	struct cuw_row rows[64] = {};
	uint64_t *gen;
	void *map;

	for (int i = 0; i < COUNT; i++)
		CHECK(!cuw_region_init(&regions[i], fd, BASE + SIZE * i, SIZE));
	for (int i = 0; i < 64; i++)
		rows[i] = (struct cuw_row){ .pc = i, .cfa = 8, .ra = -8 };
	rows[63].cfa = 16;
	CHECK(!cuw_publish(r, BASE, 64, rows, 64));
	/* A temporary nibble-map fault must not cache a negative result. */
	map = (void *)r->desc.nibble_map_addr;
	CHECK(!mprotect(map, 4096, PROT_NONE));
	CHECK(!expect(BASE + 63, 0, 0));
	CHECK(!mprotect(map, 4096, PROT_READ | PROT_WRITE));
	CHECK(!expect(BASE + 63, stack[1], CUW_USED_JIT_NIBBLEMAP));

	/* Simulate 2^32 publications between samples of the same PC. */
	gen = (uint64_t *)r->desc.meta_arena_addr;
	__atomic_fetch_add(gen, (1ULL << 32) - 1, __ATOMIC_RELEASE);
	rows[63].cfa = 24;
	CHECK(!cuw_publish(r, BASE, 64, rows, 64));
	CHECK(!expect(BASE + 63, stack[2], CUW_USED_JIT_NIBBLEMAP));
	__atomic_fetch_or(gen, CUW_JIT_UPDATING, __ATOMIC_ACQ_REL);
	CHECK(!expect(BASE + 63, 0, 0));
	__atomic_fetch_and(gen, ~CUW_JIT_UPDATING, __ATOMIC_RELEASE);

	/* Slot exhaustion, then reuse the first slot with a new registration. */
	CHECK(!cuw_publish(&regions[64], BASE + 64 * SIZE, 32, rows, 1));
	CHECK(!expect(BASE + 64 * SIZE, stack[0], CUW_USED_JIT_NIBBLEMAP));
	CHECK(!cuw_region_close(r));
	CHECK(!cuw_region_init(r, fd, BASE, SIZE));
	CHECK(!cuw_publish(r, BASE, 64, rows, 1));
	CHECK(!expect(BASE + 63, stack[0], CUW_USED_JIT_NIBBLEMAP));
	for (int i = 0; i < COUNT; i++)
		CHECK(!cuw_region_close(&regions[i]));
	return 0;
}

static int runtime(void)
{
	enum { SIZE = 128 * 1024 + 4096 };
	char path[64];
	uint8_t *code = mmap(NULL, SIZE, PROT_READ | PROT_WRITE | PROT_EXEC,
			     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uintptr_t ip = (uintptr_t)code;
	FILE *map;

	CHECK(code != MAP_FAILED);
	snprintf(path, sizeof(path), "/tmp/perf-%d.map", getpid());
	map = fopen(path, "wx");
	CHECK(map);
	memcpy(code, "\x48\x83\xec\x10", 4);
	memcpy(code + 64, "\x48\x83\xec\x08", 4);
	fprintf(map, "%lx 20 first\n%lx 20 second\n", ip, ip + 64);
	CHECK(!fflush(map) && cuw_refresh() > 0);
	CHECK(!expect(ip + 4, stack[2], CUW_USED_JIT_NIBBLEMAP));
	CHECK(!expect(ip + 68, stack[1], CUW_USED_JIT_NIBBLEMAP));
	code[3] = 24;
	memcpy(code + 4096, code, 4);
	CHECK(!ftruncate(fileno(map), 0));
	rewind(map);
	fprintf(map, "%lx 20 replaced\n%lx 20000 large\n", ip, ip + 4096);
	CHECK(!fflush(map) && cuw_refresh() > 0);
	CHECK(!expect(ip + 4, stack[3], CUW_USED_JIT_NIBBLEMAP));
	CHECK(!expect(ip + 68, 0, 0));
	CHECK(!expect(ip + SIZE - 1, stack[3], CUW_USED_JIT_NIBBLEMAP));
	/* A LuaJIT spill moves the first representable byte from +28 to +32. */
	const uint8_t lua[] = { 0x41, 0xc7, 0x86, 0x38, 0xf1, 0xff, 0xff, 1, 0, 0, 0 };
	memcpy(code + 28, lua, sizeof(lua));
	stack[11] = 0x5555;
	stack[13] = 0x6666;
	CHECK(!ftruncate(fileno(map), 0));
	rewind(map);
	fprintf(map, "%lx 40 trace\n", ip + 28);
	CHECK(!fflush(map) && cuw_refresh() > 0);
	CHECK(!expect(ip + 28, stack[11], CUW_USED_JIT_NIBBLEMAP));
	CHECK(!expect(ip + SIZE - 1, 0, 0));
	memcpy(code + 28, "\x48\x83\xc4\xf0", 4);
	memcpy(code + 32, lua, sizeof(lua));
	CHECK(cuw_refresh() > 0);
	CHECK(!expect(ip + 28, 0, 0));
	CHECK(!expect(ip + 32, stack[13], CUW_USED_JIT_NIBBLEMAP));
	/* Two distinct starts in one bucket cannot both be published. */
	memcpy(code + 48, "\x48\x83\xec\x10", 4);
	fprintf(map, "%lx 10 conflict\n", ip + 48);
	CHECK(!fflush(map) && cuw_refresh() == -EEXIST);
	CHECK(!fclose(map) && !unlink(path));
	CHECK(cuw_refresh() > 0);
	CHECK(!expect(ip + 32, 0, 0));
	CHECK(!munmap(code, SIZE));
	return 0;
}

/* Replace the same mapped address with another PE of identical size and
 * timestamp. The first refresh must remove the previous table immediately.
 */
static int modules(void)
{
	char path[] = "tests/replace-XXXXXX.exe";
	uint8_t bytes[2048];
	int src = open("tests/fixture.exe", O_RDONLY), dst = mkstemps(path, 4);
	void *base;
	uintptr_t pc;
	int count;
	struct arena arena = { .size = 1 << 20 };
	struct cuw_conversion c = { .alloc = bump, .opaque = &arena };
	struct cuw_reg_table_req blocker = { .code_size = 16384 };

	CHECK(src >= 0 && dst >= 0 && read(src, bytes, sizeof(bytes)) == sizeof(bytes));
	base = mmap(NULL, 16384, PROT_READ, MAP_PRIVATE, src, 0);
	CHECK(base != MAP_FAILED);
	pc = (uintptr_t)base + 0x1010;
	stack[4] = 0x7777;
	stack[8] = 0x8888;
	/* Hold an overlapping registration for one scan, then release it. */
	arena.data = pages(arena.size);
	CHECK(arena.data && !cuw_pe(&c, bytes, sizeof(bytes)));
	blocker.code_base = (uintptr_t)base;
	blocker.table_addr = (uintptr_t)c.table;
	blocker.table_size = c.table->total_size;
	CHECK(!ioctl(fd, CUW_IOC_REG_TABLE, &blocker));
	count = cuw_refresh() + 1;
	CHECK(!ioctl(fd, CUW_IOC_UNREG_TABLE, &(struct cuw_unreg_req){ .id = blocker.id }));
	release(arena.data, arena.size);
	CHECK(!expect(pc, 0, 0));
	CHECK(cuw_refresh() == count);
	CHECK(count > 0 && !expect(pc, stack[4], CUW_USED_TABLE));
	bytes[515] = 64;
	bytes[1541] = 0x72;
	CHECK(write(dst, bytes, sizeof(bytes)) == sizeof(bytes));
	CHECK(mmap(base, 16384, PROT_READ, MAP_PRIVATE | MAP_FIXED, dst, 0) == base);
	CHECK(cuw_refresh() == count && !expect(pc, stack[8], CUW_USED_TABLE));
	CHECK(!munmap(base, 16384) && !unlink(path));
	close(src);
	close(dst);
	return 0;
}

int main(void)
{
	int rc = prepare();

	if (rc)
		return rc;
	fd = open(CUW_DEVICE_PATH, O_RDWR | O_CLOEXEC);
	CHECK(fd >= 0);
	CHECK(!boundaries());
	CHECK(!table_tiers(0));
	CHECK(!table_tiers(1));
	CHECK(!jit_lookback());
	CHECK(!jit_cache());
	CHECK(!runtime());
	CHECK(!modules());
	close(fd);
	puts("PASS CUW4 page boundaries, STOP vs FP fallback, VM, JIT overlap and refresh");
	return 0;
}
