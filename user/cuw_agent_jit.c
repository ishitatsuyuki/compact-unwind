// SPDX-License-Identifier: GPL-2.0-only
#include <errno.h>
#include "cuw_agent.h"
#include "cuw_agent_syscall.h"

int cuw_region_init(struct cuw_region *r, int fd, uint64_t base, size_t size)
{
	struct cuw_jit_region_desc *d = &r->desc;
	size_t buckets, nr_words, map, heads, index, pool;
	uint8_t *p;
	int rc;

	if (!size || size > (512UL << 20) || base + size < base || base % 32)
		return -EINVAL;
	buckets = (size + 31) >> 5;
	nr_words = (buckets + 15) / 16;
	map = nr_words * 8;
	heads = (nr_words * sizeof(uint32_t) + 7) & ~7UL;
	index = ((buckets + 1) & ~1UL) * 4;
	pool = 65536 + buckets * 8;
	p = pages(map + heads + index + pool);
	if (!p)
		return -ENOMEM;
	*d = (struct cuw_jit_region_desc){
		.code_base = base, .code_size = size, .bucket_shift = 5,
		.sub_shift = 1,
		.nibble_map_addr = (uintptr_t)p, .nibble_map_size = map,
		.block_head_addr = (uintptr_t)(p + map), .block_head_size = heads,
		.meta_index_addr = (uintptr_t)(p + map + heads), .meta_index_size = index,
		.meta_arena_addr = (uintptr_t)(p + map + heads + index),
		.meta_arena_size = pool,
	};
	r->fd = fd;
	r->used = 8; /* offset 0..7 holds the region's u64 jit_gen counter */
	rc = fd < 0 ? 0 : request(fd, CUW_IOC_REG_JIT, d);
	if (rc < 0) {
		release(p, map + heads + index + pool);
		*r = (struct cuw_region){ 0 };
	}
	return rc;
}

int cuw_region_close(struct cuw_region *r)
{
	struct cuw_jit_region_desc *d = &r->desc;
	struct cuw_unreg_req u = { .id = d->id };

	if (d->code_size && r->fd >= 0) {
		int rc = request(r->fd, CUW_IOC_UNREG_JIT, &u);

		if (rc < 0 && rc != -ENOENT)
			return rc;
	}
	release((void *)d->nibble_map_addr, d->nibble_map_size + d->block_head_size +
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
		return -EINVAL;
	*shift = (bucket & 1) * 4;
	*byte = (uint8_t *)d->nibble_map_addr + bucket / 2;
	*index = (uint32_t *)d->meta_index_addr + bucket;
	old = (__atomic_load_n(*byte, __ATOMIC_RELAXED) >> *shift) & 15;
	if (old != nibble && (old || remove))
		return remove ? -ENOENT : -EEXIST;
	return nibble;
}

/* Single writer. Readers reject a generation spanning any part of an update. */
static uint64_t begin_update(struct cuw_region *r)
{
	return __atomic_fetch_or((uint64_t *)r->desc.meta_arena_addr,
				 CUW_JIT_UPDATING, __ATOMIC_ACQ_REL);
}

static void end_update(struct cuw_region *r, uint64_t gen)
{
	__atomic_store_n((uint64_t *)r->desc.meta_arena_addr,
			 (gen + 1) & ~CUW_JIT_UPDATING, __ATOMIC_RELEASE);
}

/* Rebuild off-line, then reconcile the complete set of encoded starts.
 * This also retires methods whose representable body moved to another bucket.
 * Skip untouched index pages even in very large, sparse code ranges.
 */
void cuw_sync_jit(struct cuw_region *live, const struct cuw_region *next)
{
	uint8_t *map = (void *)live->desc.nibble_map_addr;
	const uint8_t *new_map = (void *)next->desc.nibble_map_addr;
	uint32_t *heads = (void *)live->desc.block_head_addr;
	const uint32_t *new_heads = (void *)next->desc.block_head_addr;
	uint32_t *index = (void *)live->desc.meta_index_addr;
	const uint32_t *new_index = (void *)next->desc.meta_index_addr;
	uint8_t *pool = (void *)live->desc.meta_arena_addr;
	const uint8_t *new_pool = (void *)next->desc.meta_arena_addr;
	size_t bytes = live->desc.nibble_map_size;
	uint64_t gen;
	size_t i;

	if (live->used == next->used && equal(pool + 8, new_pool + 8, next->used - 8)) {
		for (i = 0; i < bytes; i++)
			if (map[i] != new_map[i] ||
			    (map[i] && !equal(index + 2 * i, new_index + 2 * i, 8)))
				break;
		if (i == bytes && equal(heads, new_heads, live->desc.block_head_size))
			return;
	}
	gen = begin_update(live);
	copy_bytes(pool + 8, new_pool + 8, next->used - 8);
	live->used = next->used;
	for (i = 0; i < bytes; i++) {
		if (!map[i] && !new_map[i])
			continue;
		index[2 * i] = new_index[2 * i];
		index[2 * i + 1] = new_index[2 * i + 1];
		map[i] = new_map[i];
	}
	copy_bytes(heads, new_heads, live->desc.block_head_size);
	end_update(live, gen);
}

static void update_heads(const struct cuw_jit_region_desc *d, uint64_t start, uint32_t size)
{
	uint32_t *heads = (void *)d->block_head_addr;
	uint64_t off = start - d->code_base;
	uint64_t bucket = off >> d->bucket_shift;
	uint64_t last_bucket = size ? (off + size - 1) >> d->bucket_shift : bucket;
	uint64_t w0 = bucket >> 4, w1 = last_bucket >> 4;
	uint64_t nr_words = d->nibble_map_size / 8;
	uint32_t head = bucket + 1;
	uint64_t w;

	for (w = w0 + 1; w <= w1; w++)
		heads[w] = head;
	/* Retire the old tail on shrink or removal. */
	while (w < nr_words && heads[w] == head)
		heads[w++] = 0;
}

int cuw_forget(struct cuw_region *r, uint64_t start)
{
	uint8_t *byte;
	uint32_t *index;
	unsigned int shift;
	uint64_t gen;
	int rc = slot(r, start, 1, 1, &byte, &index, &shift);

	if (rc < 0)
		return rc;
	gen = begin_update(r);
	__atomic_fetch_and(byte, ~(15U << shift), __ATOMIC_RELEASE);
	__atomic_store_n(index, 0, __ATOMIC_RELEASE);
	update_heads(&r->desc, start, 0);
	end_update(r, gen);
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
	uint64_t gen;

	if (!size || !count || count > CUW_MAX_FRES || rows->pc)
		return -EINVAL;
	for (i = 0; i < count; i++)
		if (rows[i].reg > 1 || rows[i].pc >= size ||
		    (i && rows[i].pc <= rows[i - 1].pc))
			return -EINVAL;
	nibble = slot(r, start, size, 0, &byte, &index, &shift);
	if (nibble < 0)
		return nibble;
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
		uint8_t type = last->pc > UINT16_MAX ? CUW_FRE_ADDR_U32 :
			       last->pc > UINT8_MAX ? CUW_FRE_ADDR_U16 : CUW_FRE_ADDR_U8;
		unsigned int n;

		if (!fits(d->meta_arena_size, r->used, sizeof(*m) + count * 17))
			return -ENOSPC;
		value = r->used;
		m = (void *)(d->meta_arena_addr + value);
		*m = (struct cuw_jit_method_meta){ size, count, type, 0 };
		n = cuw_encode((void *)(m + 1), rows, count, type);
		if (*index && !(*index & CUW_JIT_META_INLINE_BIT) &&
		    equal((void *)(d->meta_arena_addr + *index), m, sizeof(*m) + n))
			return 0;
		r->used += (sizeof(*m) + n + 3) & ~3U;
	}
	if (*index == value)
		return 0;
	gen = begin_update(r);
	__atomic_store_n(index, value, __ATOMIC_RELEASE);
	__atomic_fetch_or(byte, nibble << shift, __ATOMIC_RELEASE);
	__atomic_thread_fence(__ATOMIC_RELEASE);
	update_heads(d, start, size);
	end_update(r, gen);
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
		return -EINVAL;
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
		return -EOPNOTSUPP;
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
				return -EOPNOTSUPP;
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
			return -EOPNOTSUPP;
		row.cfa += add;
		row.pc = i;
		rows[count++] = row;
	}
	if (count == 1)
		return -EOPNOTSUPP; /* No recognized frame. */
	if ((start & 1) || (start & 31) == 30)
		return publish_body(r, start, size, rows[count - 1]);
	return cuw_publish(r, start, size, rows, count);
}
