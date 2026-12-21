// SPDX-License-Identifier: GPL-2.0-only
#include <stdio.h>
#include "cuw_agent.h"
#include "records.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "failed line %d: %s\n", __LINE__, #x); return 1; } } while (0)

static void found(void *arg, const struct symbol *s)
{
	int *n = arg;

	if (s->addr == 0x1000 && s->size == 4 && s->length == 3 &&
	    equal(s->name, "foo", 3) && (!s->code || *s->code == 0x55))
		(*n)++;
}

int main(void)
{
	struct cuw_region r;
	struct cuw_jit_method_meta *m;
	uint8_t *map, *fre;
	uint32_t *index;
	const uint8_t info[] = { 1, 5, 2, 0, 5, 0x32, 1, 0x50 };
	const uint8_t code[] = { 0x55, 0x48, 0x83, 0xec, 32 };
	const uint8_t perf[] = "1000 4 foo\n";
	uint8_t dump[104] = { 'D', 'T', 'i', 'J', [4] = 1, [8] = 40, [12] = 62,
		[44] = 64, [73] = 0x10, [80] = 4, [96] = 'f', 'o', 'o', 0, 0x55 };
	int n = 0;

	CHECK(!cuw_region_init(&r, -1, 0x1000, 4096));
	map = (void *)r.desc.nibble_map_addr;
	index = (void *)r.desc.meta_index_addr;
	CHECK(!cuw_hotspot(&r, 0x1000, 32, 8, 5));
	CHECK(map[0] == 1 && index[0] == cuw_jit_make_inline(0, 1, 8, 2, 5));
	CHECK(cuw_hotspot(&r, 0x1002, 16, 8, 5) < 0);
	CHECK(cuw_hotspot(&r, 0x103e, 16, 8, 5) < 0);
	CHECK(cuw_hotspot(&r, 0x1ff0, 64, 8, 5) < 0);
	CHECK(!cuw_ryujit(&r, 0x1024, 64, info, sizeof(info)));
	CHECK(map[0] == 0x31 && index[1] == 8);
	m = (void *)(r.desc.meta_arena_addr + index[1]);
	CHECK(m->code_size == 64 && m->nr_fres == 3 && !m->fre_type);
	fre = (void *)(m + 1);
	CHECK(equal(fre, "\0\0\1\1\10\2\xfe\5\10\6\xfe", 11));
	CHECK(*(uint64_t *)r.desc.meta_arena_addr == 0);
	CHECK(!cuw_forget(&r, 0x1000) && map[0] == 0x30 && !index[0]);
	CHECK(*(uint64_t *)r.desc.meta_arena_addr == 1);
	CHECK(cuw_forget(&r, 0x1022) < 0);
	CHECK(!cuw_prologue(&r, 0x1080, 64, code, sizeof(code), 0));
	CHECK(equal((void *)(r.desc.meta_arena_addr + index[4] + sizeof(*m)), fre, 11));
	CHECK(!cuw_region_close(&r));
	jit_symbols(perf, sizeof(perf) - 1, found, &n);
	jit_symbols(dump, sizeof(dump) - 1, found, &n);
	CHECK(n == 1);
	jit_symbols(dump, sizeof(dump), found, &n);
	CHECK(n == 2);
	puts("PASS JIT metadata and event parsing");
	return 0;
}
