// SPDX-License-Identifier: GPL-2.0-only
#include "cuw_agent.h"
#include "cuw_agent_syscall.h"

int cuw_region_init(struct cuw_region *r, int fd, uint64_t base, size_t size)
{
	struct cuw_jit_region_desc *d = &r->desc;
	size_t buckets, map, index, pool;
	uint8_t *p;
	int rc;

	if (!size || size > (512UL << 20) || base + size < base || base % 32)
		return -1;
	buckets = (size + 31) >> 5;
	map = ((buckets + 15) / 16) * 8;
	index = buckets * 4;
	pool = 65536 + buckets * 8;
	p = pages(map + index + pool);
	if (!p)
		return -1;
	*d = (struct cuw_jit_region_desc){
		.code_base = base, .code_size = size, .bucket_shift = 5,
		.sub_shift = 1, .max_scan_words = 128,
		.meta_mode = CUW_JIT_META_SLOT_TABLE,
		.nibble_map_addr = (uintptr_t)p, .nibble_map_size = map,
		.meta_index_addr = (uintptr_t)(p + map), .meta_index_size = index,
		.meta_arena_addr = (uintptr_t)(p + map + index),
		.meta_arena_size = pool,
	};
	r->fd = fd;
	r->used = 8; /* offset 0..7 holds the region's u64 jit_gen counter */
	rc = fd < 0 ? 0 : request(fd, CUW_IOC_REG_JIT, d);
	if (rc < 0) {
		release(p, map + index + pool);
		*r = (struct cuw_region){ 0 };
	}
	return rc;
}

int cuw_region_close(struct cuw_region *r)
{
	struct cuw_jit_region_desc *d = &r->desc;
	struct cuw_unreg_req u = { .id = d->id };

	if (d->code_size && r->fd >= 0 && request(r->fd, CUW_IOC_UNREG_JIT, &u) < 0)
		return -1;
	release((void *)d->nibble_map_addr, d->nibble_map_size +
		d->meta_index_size + d->meta_arena_size);
	*r = (struct cuw_region){ 0 };
	return 0;
}

static int slot(struct cuw_region *r, uint64_t start, uint32_t size, int remove,
		uint8_t **byte, uint32_t **index, unsigned int *shift)
{
	struct cuw_jit_region_desc *d = &r->desc;
	uint64_t off = start - d->code_base, bucket = off >> 5;
	unsigned int nibble = 1 + ((off & 31) >> 1), old;

	if (!fits(d->code_size, off, size) || off % 2 || nibble > 15)
		return -1;
	*shift = (bucket & 1) * 4;
	*byte = (uint8_t *)d->nibble_map_addr + bucket / 2;
	*index = (uint32_t *)d->meta_index_addr + bucket;
	old = (__atomic_load_n(*byte, __ATOMIC_RELAXED) >> *shift) & 15;
	if (remove ? old != nibble : old != 0)
		return -1;
	return nibble;
}

int cuw_forget(struct cuw_region *r, uint64_t start)
{
	uint8_t *byte;
	uint32_t *index;
	unsigned int shift;

	if (slot(r, start, 1, 1, &byte, &index, &shift) < 0)
		return -1;
	__atomic_fetch_and(byte, ~(15U << shift), __ATOMIC_RELEASE);
	__atomic_store_n(index, 0, __ATOMIC_RELEASE);
	__atomic_fetch_add((uint64_t *)(uintptr_t)r->desc.meta_arena_addr, 1, __ATOMIC_RELEASE);
	return 0;
}

int cuw_publish(struct cuw_region *r, uint64_t start, uint32_t size,
		const struct cuw_row *rows, unsigned int count)
{
	struct cuw_jit_region_desc *d = &r->desc;
	const struct cuw_row *last;
	unsigned int i, shift;
	uint8_t *byte;
	uint32_t value, *index;
	int nibble;

	if (!size || size > 65024 || !count || count > UINT16_MAX || rows->pc)
		return -1;
	for (i = 0; i < count; i++)
		if (rows[i].reg > 1 || rows[i].pc >= size ||
		    (i && rows[i].pc <= rows[i - 1].pc))
			return -1;
	nibble = slot(r, start, size, 0, &byte, &index, &shift);
	if (nibble < 0)
		return -1;
	last = rows + count - 1;
	/* Inline has no code_size. Use it only for a full bucket so that
	 * gaps after short methods can be checked with out-of-line metadata.
	 */
	if (!(start & 31) && size == 32 && count <= 2 &&
	    (count == 1 || (!rows->reg && rows->cfa == 8 && rows->ra == -8 && !rows->has_fp)) &&
	    last->ra == -8 && last->cfa >= 0 && last->cfa <= 32760 &&
	    !(last->cfa % 8) && last->fp >= -2040 && last->fp <= 0 && !(last->fp % 8)) {
		value = cuw_jit_make_inline(last->reg, last->has_fp, last->cfa / 8,
					    -last->fp / 8, last->pc);
	} else {
		struct cuw_jit_method_meta *m;
		uint8_t type = last->pc > 255;
		unsigned int n;

		if (!fits(d->meta_arena_size, r->used, sizeof(*m) + count * 17))
			return -1;
		value = r->used;
		m = (void *)(d->meta_arena_addr + value);
		*m = (struct cuw_jit_method_meta){ size, count, type, 0 };
		n = cuw_encode((void *)(m + 1), rows, count, type, 0);
		r->used += (sizeof(*m) + n + 3) & ~3U;
	}
	__atomic_store_n(index, value, __ATOMIC_RELEASE);
	__atomic_fetch_or(byte, nibble << shift, __ATOMIC_RELEASE);
	return 0;
}

int cuw_hotspot(struct cuw_region *r, uint64_t start, uint32_t size,
		unsigned int words, unsigned int complete)
{
	struct cuw_row rows[] = {
		{ .cfa = 8, .ra = -8 },
		{ .pc = complete, .cfa = words * 8, .ra = -8, .fp = -16, .has_fp = 1 }
	};

	if (words < 2 || words > INT32_MAX / 8)
		return -1;
	return cuw_publish(r, start, size, rows + !complete, complete ? 2 : 1);
}

int cuw_ryujit(struct cuw_region *r, uint64_t start, uint32_t size,
	       const void *info, size_t len)
{
	struct cuw_row rows[256];
	int n = cuw_x64_info(info, len, rows, 256);

	return n > 0 ? cuw_publish(r, start, size, rows, n) : -1;
}

/* Nibbles encode even offsets 0..28 within each 32-byte bucket. For a
 * byte-aligned trace or builtin, describe only the representable body. */
static int publish_body(struct cuw_region *r, uint64_t start, uint32_t size,
			struct cuw_row row)
{
	unsigned int off = row.pc;

	while (((start + off) & 1) || ((start + off) & 31) == 30)
		off++;
	if (off >= size)
		return -1;
	row.pc = 0;
	return cuw_publish(r, start + off, size - off, &row, 1);
}

/* Conservative prefix recognizer for perf-map and JIT_CODE_LOAD events.
 * Keep following SP when RBP is used as an ordinary saved register.
 */
int cuw_prologue(struct cuw_region *r, uint64_t start, uint32_t size,
		 const uint8_t *code, size_t available, int hotspot)
{
	struct cuw_row rows[32] = { { .cfa = 8, .ra = -8 } };
	unsigned int i = 0, count = 1;

	if (available > size)
		available = size;
	if (available > 96)
		available = 96;
	/* LuaJIT 2.1 x64 root traces inherit the VM's native frame (see
	 * lj_vm_pcall CFI, 80 bytes) plus 16 bytes for r12/r13 saved by
	 * BC_JLOOP. A spill allocation may precede the trace number
	 * store to DISPATCH->vmstate. RBP is scratch within the trace. */
	if (!hotspot) {
		unsigned int spill = 0, off = 0;

		if (available >= 4 && equal(code, "\x48\x83\xc4", 3) && code[3] >= 128) {
			spill = 256 - code[3];
			off = 4;
		}
		if (available >= off + 11 && equal(code + off, "\x41\xc7\x86\x38\xf1\xff\xff", 7)) {
			uint32_t trace = little(code + off + 7, 4);
			struct cuw_row vm = { .pc = off, .cfa = 96 + spill, .ra = -8,
					      .fp = -16, .has_fp = 1 };

			if (trace && trace <= UINT16_MAX)
				return publish_body(r, start, size, vm);
		}
	}
	/*
	 * HotSpot nmethods in perf-map start at the unverified entry (inline
	 * cache check) or stack-bang prefix before the actual prologue
	 * (push %rbp / sub $imm, %rsp). Skip straight to the prologue while
	 * keeping row 0 (CFA = SP + 8) for the entry prefix.
	 */
	if (hotspot) {
		unsigned int k;

		for (k = 0; k + 4 <= available && k < 64; k++) {
			const uint8_t *q = code + k;

			if (k + 7 <= available && equal(q, "\x89\x84\x24", 3)) {
				i = k + 7;
				break;
			}
			if (q[0] == 0x55 &&
			    ((k + 4 <= available && (equal(q + 1, "\x48\x8b\xec", 3) ||
						     equal(q + 1, "\x48\x89\xe5", 3) ||
						     equal(q + 1, "\x48\x83\xec", 3))) ||
			     (k + 7 <= available && equal(q + 1, "\x48\x81\xec", 3)))) {
				i = k;
				break;
			}
		}
	}
	while (i < available && count < 32) {
		const uint8_t *p = code + i;
		struct cuw_row row = rows[count - 1];
		size_t left = available - i;
		unsigned int add = 0;

		if (left >= 4 && equal(p, "\xf3\x0f\x1e\xfa", 4)) {
			i += 4;
			continue;
		}
		if (*p == 0x90) {
			i += 1;
			continue;
		}
		if (left >= 2 && equal(p, "\x66\x90", 2)) {
			i += 2;
			continue;
		}
		if (left >= 3 && equal(p, "\x0f\x1f", 2)) {
			/* 3..8 byte x86_64 multi-byte NOP */
			if (p[2] == 0x00) { i += 3; continue; }
			if (p[2] == 0x40 && left >= 4) { i += 4; continue; }
			if (p[2] == 0x44 && left >= 5) { i += 5; continue; }
			if (p[2] == 0x80 && left >= 7) { i += 7; continue; }
			if (p[2] == 0x84 && left >= 8) { i += 8; continue; }
		}
		if (hotspot && left >= 7 && equal(p, "\x89\x84\x24", 3)) {
			i += 7; /* stack bang */
			continue;
		}
		if (hotspot && left >= 5 && equal(p, "\x48\x89\x6c\x24", 4)) {
			/* mov %rbp, disp8(%rsp) */
			row.has_fp = 1;
			row.fp = (int8_t)p[4] - row.cfa;
			i += 5;
			row.pc = i;
			rows[count++] = row;
			continue;
		}
		if (hotspot && left >= 8 && equal(p, "\x48\x89\xac\x24", 4)) {
			/* mov %rbp, disp32(%rsp) */
			row.has_fp = 1;
			row.fp = (int32_t)little(p + 4, 4) - row.cfa;
			i += 8;
			row.pc = i;
			rows[count++] = row;
			continue;
		}
		if (*p >= 0x50 && *p <= 0x57) {
			if (*p == 0x55) {
				row.has_fp = 1;
				row.fp = -row.cfa - 8;
			}
			add = 8;
			i++;
		} else if (left >= 2 && *p == 0x41 && (p[1] & 0xf8) == 0x50) {
			add = 8;
			i += 2;
		} else if (left >= 4 && equal(p, "\x48\x83\xec", 3) && p[3] < 128) {
			add = p[3];
			i += 4;
		} else if (left >= 7 && equal(p, "\x48\x81\xec", 3)) {
			add = little(p + 3, 4);
			i += 7;
		} else if (left >= 3 && (equal(p, "\x48\x8b\xec", 3) ||
					 equal(p, "\x48\x89\xe5", 3))) {
			/* TurboFan and standard native frames can adjust RSP
			 * dynamically after establishing the frame pointer. */
			if (!row.has_fp)
				return -1;
			row.reg = CUW_CFA_REG_FP;
			row.pc = i + 3;
			if ((start & 1) || (start & 31) == 30)
				return publish_body(r, start, size, row);
			rows[count++] = row;
			break;
		} else {
			break;
		}
		if (!add || add > (1U << 20))
			return -1;
		row.cfa += add;
		row.pc = i;
		rows[count++] = row;
	}
	return count > 1 ? cuw_publish(r, start, size, rows, count) : -1;
}
