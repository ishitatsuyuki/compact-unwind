// SPDX-License-Identifier: GPL-2.0
#include <linux/nospec.h>
#include <linux/percpu.h>
#include <linux/preempt.h>
#include <linux/ptrace.h>
#include <linux/sched/task_stack.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/unaligned.h>
#ifdef CONFIG_ARM64
#include <asm/pointer_auth.h>
#endif

#include "cuw_internal.h"

/* Track only the minimal register set needed for stack walking. */
struct cuw_frame {
	u64 ip, sp, fp;
	bool is_ret;
#ifdef CONFIG_ARM64
	u64 lr;
#endif
};

struct cuw_rule {
	s64 cfa, ra, fp;
	bool use_fp, has_fp, signal;
#ifdef CONFIG_ARM64
	bool ra_in_reg;
#endif
};

/* Buffered user-space stream (file-backed CUW4 table or native user JIT metadata). */
struct cuw_stream {
	const u8 __user *user;
	u64 left;
	u32 pos, len;
	u8 buf[128];
};

static bool cuw_stream_fill(struct cuw_stream *s, u32 chunk)
{
	u32 n = min_t(u64, s->left, chunk);

	/* Read-ahead must not fault on an unrelated, inaccessible next page. */
	n = min_t(u32, n, PAGE_SIZE - offset_in_page(s->user));
	if (!n || copy_from_user(s->buf, s->user, n))
		return false;
	s->user += n;
	s->left -= n;
	s->pos = 0;
	s->len = n;
	return true;
}

static bool cuw_read(struct cuw_stream *s, unsigned int width, u32 *val)
{
	u8 tmp[4];

	if (likely(s->len - s->pos >= width)) {
		const u8 *p = s->buf + s->pos;

		s->pos += width;
		*val = width == 1 ? p[0] :
		       width == 2 ? get_unaligned_le16(p) : get_unaligned_le32(p);
		return true;
	}
	if ((u64)(s->len - s->pos) + s->left < width)
		return false;
	for (unsigned int i = 0; i < width; i++) {
		if (s->pos == s->len && !cuw_stream_fill(s, s->len ? sizeof(s->buf) : 32))
			return false;
		tmp[i] = s->buf[s->pos++];
	}
	*val = width == 1 ? tmp[0] :
	       width == 2 ? get_unaligned_le16(tmp) : get_unaligned_le32(tmp);
	return true;
}

static bool cuw_offset(struct cuw_stream *s, u32 type, s64 *off)
{
	u32 v;

	if (type > CUW_OFF_S32_RAW || !cuw_read(s, 1U << type, &v))
		return false;
	if (type == CUW_OFF_S8_X8)
		*off = (s8)v * 8;
	else if (type == CUW_OFF_S16_X8)
		*off = (s16)v * 8;
	else
		*off = (s32)v;
	return true;
}

static void cuw_init_rule(struct cuw_rule *rule, u8 bits, u8 flags)
{
	u8 reg = bits & CUW_RULE_CFA_REG_MASK;

	*rule = (struct cuw_rule) {
		.ra = -8,
		.use_fp = reg == CUW_CFA_REG_FP,
		.has_fp = bits & CUW_RULE_HAS_FP_OFF,
		.signal = flags & CUW_CDE_F_SIGNAL_FRAME,
#ifdef CONFIG_ARM64
		.ra_in_reg = (bits & CUW_RULE_RA_IN_REG) ||
			     (flags & CUW_CDE_F_LEAF_RA_REG),
#endif
	};
}

static bool cuw_fres(struct cuw_stream *s, u16 nr, u8 type, u8 flags,
		     u64 pc, struct cuw_rule *rule)
{
	u32 i, prev = 0;

	if (type > CUW_FRE_ADDR_U32 || nr > CUW_MAX_FRES)
		return false;
	for (i = 0; i < nr; i++) {
		u32 at, bits, reg, size;

		if (!cuw_read(s, 1U << type, &at) || (i && at <= prev))
			return false;
		if (at > pc)
			break;
		prev = at;
		if (!cuw_read(s, 1, &bits) || (bits & BIT(7)))
			return false;
		reg = bits & CUW_RULE_CFA_REG_MASK;
		size = (bits & CUW_RULE_OFF_SIZE_MASK) >> CUW_RULE_OFF_SIZE_SHIFT;
		cuw_init_rule(rule, bits, flags);
		if (reg > CUW_CFA_REG_FP || !cuw_offset(s, size, &rule->cfa) ||
		    ((bits & CUW_RULE_HAS_RA_OFF) && !cuw_offset(s, size, &rule->ra)) ||
		    (rule->has_fp && !cuw_offset(s, size, &rule->fp)))
			return false;
	}
	return i > 0;
}

struct cuw_page_stream {
	const u8 __user *user;
	u32 left;
	u32 pos, nibbles;
	u8 buf[256];
};

static __always_inline int cuw_nibble(struct cuw_page_stream *s)
{
	u32 pos;

	if (unlikely(s->pos == s->nibbles)) {
		u32 bytes = min_t(u32, s->left, sizeof(s->buf));

		bytes = min_t(u32, bytes, PAGE_SIZE - offset_in_page(s->user));
		if (!bytes || copy_from_user(s->buf, s->user, bytes))
			return -1;
		s->user += bytes;
		s->left -= bytes;
		s->pos = 0;
		s->nibbles = bytes * 2;
	}
	pos = s->pos++;
	return (s->buf[pos >> 1] >> ((pos & 1) << 2)) & 15;
}

/* Total nibbles including the tag. A pad cannot cover a target PC. */
static const u8 cuw_chunk_size[16] = {
	3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 2, 6, 8, 0
};

static __always_inline void cuw_decode_chunk(u32 tag, u32 value, u32 *len, u16 *idx)
{
	if (tag < 4) {
		*len = (value >> 4) + 1;
		*idx = value & 15;
	} else if (tag < 8) {
		*len = ((value >> 8) & 0x3f) + 1;
		*idx = value & 0xff;
	} else if (tag < 0xc) {
		*len = ((value >> 8) & 0x3ff) + 1;
		*idx = value & 0xff;
	} else if (tag == 0xc) {
		*len = (value & 15) + 1;
		*idx = CUW_CDE_NONE;
	} else if (tag == 0xd) {
		*len = ((value >> 12) & 0xff) + 1;
		*idx = value & 0xfff;
	} else {
		*len = ((value >> 16) & 0xfff) + 1;
		*idx = value & 0xffff;
	}
}

static bool cuw_read_chunk(struct cuw_page_stream *s, u32 *len, u16 *idx)
{
	int tag = cuw_nibble(s);
	u32 value, count;

	/* Padding before the target, exhaustion and faults are all misses. */
	if (tag < 0 || tag == 0xf)
		return false;
	count = cuw_chunk_size[tag] - 1;
	value = tag;
	while (count--) {
		int digit = cuw_nibble(s);

		if (digit < 0)
			return false;
		value = (value << 4) | digit;
	}
	cuw_decode_chunk(tag, value, len, idx);
	return true;
}

enum cuw_rule_result {
	CUW_RULE_MISS,
	CUW_RULE_FOUND,
	CUW_RULE_STOP,
	CUW_RULE_NO_RULE,
};

static __always_inline bool cuw_scan_page_user(const u8 __user *p, u32 bytes, u32 limit,
					       u32 target, u32 *out_cur, u32 *out_len,
					       u16 *out_idx, bool *faulted)
{
	u32 nibbles = bytes * 2;
	u32 pos = 0, cur = 0, steps = 0;
	u8 byte = 0;

	while (cur < limit && pos < nibbles) {
		u32 tag, count, value, len, i;
		u16 idx;

		if (unlikely(steps++ >= CUW_MAX_BLOCK_CHUNKS))
			return false;

		if (!(pos & 1))
			unsafe_get_user(byte, p + (pos >> 1), efault);
		tag = (pos & 1) ? (byte >> 4) : (byte & 15);
		count = cuw_chunk_size[tag];
		if (unlikely(!count || pos + count > nibbles))
			return false;
		value = tag;
		pos++;
		for (i = 1; i < count; i++, pos++) {
			if (!(pos & 1))
				unsafe_get_user(byte, p + (pos >> 1), efault);
			value = (value << 4) | ((pos & 1) ? (byte >> 4) : (byte & 15));
		}
		cuw_decode_chunk(tag, value, &len, &idx);
		if (len > limit - cur)
			return false;
		if (cur + len > target) {
			*out_cur = cur;
			*out_len = len;
			*out_idx = idx;
			return true;
		}
		cur += len;
	}
	return false;
efault:
	*faulted = true;
	return false;
}

static enum cuw_rule_result cuw_table_rule_fast(const struct cuw_region *r, u64 ip,
						struct cuw_rule *rule, bool *faulted)
{
	const struct cuw_table_hdr *h = &r->hdr;
	const u8 __user *base = u64_to_user_ptr(r->user_addr);
	u64 off = ip - r->start, chunk_start, cde_raw;
	u32 shift = h->block_shift, block_size = 1U << shift;
	u32 page = off >> shift, span0, span1;
	u32 target = off & (block_size - 1);
	struct cuw_stream stream;
	struct cuw_cde c;
	u32 cur = 0, len = 0, limit, fre_n = 0;
	u16 idx = 0;
	bool ok;

	pagefault_disable();
	if (!user_read_access_begin(base, h->total_size)) {
		pagefault_enable();
		*faulted = true;
		return CUW_RULE_MISS;
	}
	if (page + 1 < h->nr_pages) {
		u64 pair;

		unsafe_get_user(pair, (const u64 __user *)(base + h->page_dir_off +
							   page * sizeof(u32)), efault);
		span0 = (u32)pair;
		span1 = (u32)(pair >> 32);
	} else {
		unsafe_get_user(span0, (const u32 __user *)(base + h->page_dir_off +
							    page * sizeof(u32)), efault);
		span1 = h->chunk_stream_size;
	}
	if (span0 >= span1 || span1 > h->chunk_stream_size)
		goto miss;
	limit = min(block_size, h->code_end - (page << shift));
	ok = cuw_scan_page_user(base + h->chunk_stream_off + span0,
				span1 - span0, limit, target, &cur, &len, &idx, faulted);
	if (!ok)
		goto miss;
	chunk_start = ((u64)page << shift) + cur;
	if (idx == CUW_CDE_STOP) {
		user_read_access_end();
		pagefault_enable();
		return CUW_RULE_STOP;
	}
	if (idx == CUW_CDE_NONE) {
		user_read_access_end();
		pagefault_enable();
		return CUW_RULE_NO_RULE;
	}
	if (idx >= h->nr_cdes)
		goto miss;
	unsafe_get_user(cde_raw, (const u64 __user *)(base + h->cdes_off +
						      (u64)idx * sizeof(c)), efault);
	memcpy(&c, &cde_raw, sizeof(c));
	if (c.flags & CUW_CDE_F_INLINE) {
		u8 bits = c.in.rule_bits;

		user_read_access_end();
		pagefault_enable();
		if ((bits & CUW_RULE_CFA_REG_MASK) > CUW_CFA_REG_FP ||
		    (bits & BIT(7)) || c.in.reserved)
			return CUW_RULE_MISS;
		cuw_init_rule(rule, bits, c.flags);
		rule->cfa = c.in.cfa;
		if (bits & CUW_RULE_HAS_RA_OFF)
			rule->ra = c.in.ra;
		if (rule->has_fp)
			rule->fp = c.in.fp;
		return CUW_RULE_FOUND;
	}
	if (c.fre_off >= h->fre_data_size)
		goto miss;
	fre_n = min_t(u32, h->fre_data_size - c.fre_off, 32);
	{
		const u8 __user *fp = base + h->fre_data_off + c.fre_off;
		u32 i = 0;

		for (; i + 8 <= fre_n; i += 8) {
			u64 w;

			unsafe_get_user(w, (const u64 __user *)(fp + i), efault);
			memcpy(stream.buf + i, &w, 8);
		}
		for (; i < fre_n; i++)
			unsafe_get_user(stream.buf[i], fp + i, efault);
	}
	user_read_access_end();
	pagefault_enable();
	stream.user = base + h->fre_data_off + c.fre_off + fre_n;
	stream.left = h->fre_data_size - c.fre_off - fre_n;
	stream.pos = 0;
	stream.len = fre_n;
	return cuw_fres(&stream, c.nr_fres, c.fre_type, c.flags, off - chunk_start, rule) ?
	       CUW_RULE_FOUND : CUW_RULE_MISS;
efault:
	*faulted = true;
miss:
	user_read_access_end();
	pagefault_enable();
	return CUW_RULE_MISS;
}

static enum cuw_rule_result cuw_table_rule(const struct cuw_region *r, u64 ip,
					   struct cuw_rule *rule)
{
	const struct cuw_table_hdr *h = &r->hdr;
	u64 off = ip - r->start, chunk_start, cde_raw;
	u32 shift = h->block_shift, block_size = 1U << shift;
	u32 page = off >> shift, span0, span1;
	u32 target = off & (block_size - 1);
	struct cuw_page_stream chunks;
	struct cuw_stream stream;
	struct cuw_cde c;
	u32 cur = 0, len = 0, limit;
	u16 idx = 0;
	bool faulted = false;
	enum cuw_rule_result res;

	if (off >= h->code_end || page >= h->nr_pages)
		return CUW_RULE_NO_RULE;
	res = cuw_table_rule_fast(r, ip, rule, &faulted);
	if (likely(!faulted))
		return res;
	if (page + 1 < h->nr_pages) {
		u64 pair;

		if (get_user(pair, (const u64 __user *)(unsigned long)(r->user_addr +
								       h->page_dir_off +
								       page * sizeof(u32))))
			return CUW_RULE_MISS;
		span0 = (u32)pair;
		span1 = (u32)(pair >> 32);
	} else {
		if (get_user(span0, (const u32 __user *)(unsigned long)(r->user_addr +
									h->page_dir_off +
									page * sizeof(u32))))
			return CUW_RULE_MISS;
		span1 = h->chunk_stream_size;
	}
	if (span0 >= span1 || span1 > h->chunk_stream_size)
		return CUW_RULE_MISS;
	limit = min(block_size, h->code_end - (page << shift));
	chunks.user = u64_to_user_ptr(r->user_addr + h->chunk_stream_off + span0);
	chunks.left = span1 - span0;
	chunks.pos = 0;
	chunks.nibbles = 0;
	{
		u32 steps = 0;

		while (cur < limit) {
			if (unlikely(steps++ >= CUW_MAX_BLOCK_CHUNKS))
				return CUW_RULE_MISS;
			if (!cuw_read_chunk(&chunks, &len, &idx) || len > limit - cur)
				return CUW_RULE_MISS;
			if (cur + len > target)
				break;
			cur += len;
		}
		if (cur >= limit)
			return CUW_RULE_MISS;
	}
	chunk_start = ((u64)page << shift) + cur;
	if (idx == CUW_CDE_STOP)
		return CUW_RULE_STOP;
	if (idx == CUW_CDE_NONE)
		return CUW_RULE_NO_RULE;
	if (idx >= h->nr_cdes)
		return CUW_RULE_MISS;
	if (get_user(cde_raw, (const u64 __user *)(unsigned long)(r->user_addr + h->cdes_off +
								  (u64)idx * sizeof(c))))
		return CUW_RULE_MISS;
	memcpy(&c, &cde_raw, sizeof(c));
	if (c.flags & CUW_CDE_F_INLINE) {
		u8 bits = c.in.rule_bits;

		if ((bits & CUW_RULE_CFA_REG_MASK) > CUW_CFA_REG_FP ||
		    (bits & BIT(7)) || c.in.reserved)
			return CUW_RULE_MISS;
		cuw_init_rule(rule, bits, c.flags);
		rule->cfa = c.in.cfa;
		if (bits & CUW_RULE_HAS_RA_OFF)
			rule->ra = c.in.ra;
		if (rule->has_fp)
			rule->fp = c.in.fp;
		return CUW_RULE_FOUND;
	}
	if (c.fre_off >= h->fre_data_size)
		return CUW_RULE_MISS;
	stream = (struct cuw_stream) {
		.user = u64_to_user_ptr(r->user_addr + h->fre_data_off + c.fre_off),
		.left = h->fre_data_size - c.fre_off,
	};
	return cuw_fres(&stream, c.nr_fres, c.fre_type, c.flags, off - chunk_start, rule) ?
	       CUW_RULE_FOUND : CUW_RULE_MISS;
}

static bool cuw_user_word(u64 addr, u64 *word)
{
	return !get_user(*word, (u64 __user *)(unsigned long)addr);
}

static bool cuw_jit_start(const struct cuw_jit_region_desc *j, u64 off,
			  u64 *bucket, u64 *start)
{
	u64 b = off >> j->bucket_shift;
	u64 word_idx = b >> 4;
	u64 pos = word_idx * 8;
	u64 bytes = min_t(u64, 8, j->nibble_map_size - pos);
	const __le64 __user *p = u64_to_user_ptr(j->nibble_map_addr + pos);
	const u32 __user *heads = u64_to_user_ptr(j->block_head_addr);
	const u8 __user *map = u64_to_user_ptr(j->nibble_map_addr);
	u64 word, head_bucket, sub;
	__le64 raw = 0;
	u32 head;
	u8 byte, nib;

	/* The last word may contain fewer than sixteen buckets. */
	if (likely(bytes == 8)) {
		if (get_user(raw, p))
			return false;
	} else if (copy_from_user(&raw, p, bytes)) {
		return false;
	}
	word = le64_to_cpu(raw) & GENMASK_ULL((b & 15) * 4 + 3, 0);
	while (word) {
		unsigned int shift = (fls64(word) - 1) & ~3U;

		sub = ((word >> shift) - 1) << j->sub_shift;
		if (sub >= BIT_ULL(j->bucket_shift))
			return false;
		*bucket = (word_idx << 4) + shift / 4;
		*start = (*bucket << j->bucket_shift) + sub;
		if (*start <= off)
			return true;
		/* The sampled PC precedes this bucket's method. */
		word &= ~(0xfULL << shift);
	}

	/* Follow at most one head, strictly into an earlier word. */
	if (!word_idx || get_user(head, heads + word_idx) || !head)
		return false;
	head_bucket = head - 1;
	if (head_bucket >= (word_idx << 4))
		return false;
	if (get_user(byte, map + (head_bucket >> 1)))
		return false;
	nib = (byte >> ((head_bucket & 1) * 4)) & 0xf;
	if (!nib)
		return false;
	sub = ((u64)nib - 1) << j->sub_shift;
	if (sub >= BIT_ULL(j->bucket_shift))
		return false;
	*bucket = head_bucket;
	*start = (head_bucket << j->bucket_shift) + sub;
	return *start <= off;
}

static void cuw_inline_rule(u32 slot, u64 pc, struct cuw_rule *rule)
{
	*rule = (struct cuw_rule) { .cfa = 8, .ra = -8 };
	if (pc < (slot & CUW_JIT_INLINE_PROLOG_MASK))
		return;
	rule->use_fp = slot & CUW_JIT_INLINE_USE_FP;
	rule->has_fp = slot & CUW_JIT_INLINE_HAS_FP;
	rule->cfa = ((slot >> CUW_JIT_INLINE_CFA_SHIFT) & CUW_JIT_INLINE_CFA_MASK) * 8;
	rule->fp = -8LL * ((slot >> CUW_JIT_INLINE_FP_SHIFT) & CUW_JIT_INLINE_FP_MASK);
}

static bool cuw_jit_rule(const struct cuw_jit_region_desc *j, u64 ip, struct cuw_rule *rule)
{
	struct cuw_jit_method_meta meta;
	u64 off = ip - j->code_base;
	u64 bucket, start, addr, left;
	struct cuw_stream stream;
	u32 slot;

	if (!cuw_jit_start(j, off, &bucket, &start))
		return false;
	/* Read the index only after observing the published nibble. */
	smp_rmb();
	addr = j->meta_index_addr + bucket * sizeof(slot);
	if (get_user(slot, (u32 __user *)(unsigned long)addr) || !slot)
		return false;
	if (slot & CUW_JIT_META_INLINE_BIT) {
		if (off - start >= BIT_ULL(j->bucket_shift) ||
		    (off >> j->bucket_shift) != bucket)
			return false;
		cuw_inline_rule(slot, off - start, rule);
		return true;
	}
	if (slot >= j->meta_arena_size)
		return false;
	/* The slot publishes the native arena contents. */
	smp_rmb();
	addr = j->meta_arena_addr + slot;
	left = j->meta_arena_size - slot;
	if (left < sizeof(meta))
		return false;
	stream = (struct cuw_stream) {
		.user = u64_to_user_ptr(addr),
		.left = left,
	};
	if (offset_in_page(addr) > PAGE_SIZE - sizeof(meta)) {
		if (copy_from_user(&meta, stream.user, sizeof(meta)))
			return false;
		stream.user += sizeof(meta);
		stream.left -= sizeof(meta);
	} else {
		if (!cuw_stream_fill(&stream, sizeof(stream.buf)))
			return false;
		memcpy(&meta, stream.buf, sizeof(meta));
		stream.pos = sizeof(meta);
	}
	if (off - start >= meta.code_size || meta.code_size > j->code_size - start)
		return false;
	return cuw_fres(&stream, meta.nr_fres, meta.fre_type, meta.flags,
			off - start, rule);
}

static bool cuw_advance(struct cuw_frame *f, u64 ip, u64 sp, u64 fp, bool exact_ip)
{
#ifdef CONFIG_ARM64
	ip = ptrauth_strip_user_insn_pac(ip);
#endif
	if (!ip || ip >= TASK_SIZE || !sp || sp >= TASK_SIZE || !IS_ALIGNED(sp, 8))
		return false;
	*f = (struct cuw_frame) { .ip = ip, .sp = sp, .fp = fp, .is_ret = !exact_ip };
	return true;
}

static bool cuw_apply(struct cuw_frame *f, const struct cuw_rule *rule)
{
	u64 base = rule->use_fp ? f->fp : f->sp;
	u64 cfa = base + rule->cfa;
#ifdef CONFIG_ARM64
	u64 ip = f->lr;
#else
	u64 ip = 0;
#endif
	u64 fp = f->fp;

	if (base < f->sp || base >= TASK_SIZE || cfa <= f->sp ||
	    cfa >= TASK_SIZE || !IS_ALIGNED(cfa, 8))
		return false;
#ifdef CONFIG_ARM64
	if (!rule->ra_in_reg && !cuw_user_word(cfa + rule->ra, &ip))
		return false;
	if (rule->has_fp && !cuw_user_word(cfa + rule->fp, &fp))
		return false;
#else
	if (likely(rule->has_fp && rule->fp + 8 == rule->ra)) {
		const u64 __user *pair = (const u64 __user *)(unsigned long)(cfa + rule->fp);

		if (!user_read_access_begin(pair, 2 * sizeof(u64)))
			return false;
		unsafe_get_user(fp, pair, efault);
		unsafe_get_user(ip, pair + 1, efault);
		user_read_access_end();
		return cuw_advance(f, ip, cfa, fp, rule->signal);
efault:
		user_read_access_end();
		return false;
	}
	if (!cuw_user_word(cfa + rule->ra, &ip))
		return false;
	if (rule->has_fp && !cuw_user_word(cfa + rule->fp, &fp))
		return false;
#endif
	return cuw_advance(f, ip, cfa, fp, rule->signal);
}

static DEFINE_PER_CPU(struct cuw_pcpu_cache *, cuw_cpu_cache);

int cuw_unwind_cache_init(void)
{
	int cpu;

	for_each_possible_cpu(cpu) {
		struct cuw_pcpu_cache *c;

		c = kvzalloc_node(sizeof(*c), GFP_KERNEL, cpu_to_node(cpu));
		if (!c) {
			cuw_unwind_cache_exit();
			return -ENOMEM;
		}
		per_cpu(cuw_cpu_cache, cpu) = c;
	}
	return 0;
}

void cuw_unwind_cache_exit(void)
{
	int cpu;

	for_each_possible_cpu(cpu) {
		kvfree(per_cpu(cuw_cpu_cache, cpu));
		per_cpu(cuw_cpu_cache, cpu) = NULL;
	}
}

static __always_inline u32 cuw_cache_set_idx(u64 ip)
{
	return (u32)((ip * 0x9e3779b97f4a7c15ULL) >> (64 - CUW_CACHE_SETS_SHIFT));
}

static __always_inline u64 cuw_expected_gen(u16 fl, const struct cuw_walk *walk)
{
	return (fl & (CUW_RC_JIT | CUW_RC_NO_RULE)) ? walk->gen : walk->table_gen;
}

/* Lock-free per-CPU exact-IP lookup; caller must hold preempt_disable(). */
static __always_inline bool cuw_probe_way(const struct cuw_pcpu_cache *cache,
					  const struct cuw_walk *walk, u64 ip,
					  struct cuw_rule_cache_entry *hit)
{
	const struct cuw_rule_cache_set *set;
	u32 mm_id = walk->mm_id;
	int w;

	if (unlikely(!mm_id))
		return false;
	set = &cache->sets[cuw_cache_set_idx(ip)];
	for (w = 0; w < 2; w++) {
		const struct cuw_rule_cache_entry *e = &set->way[w];

		if (e->ip != ip || e->mm_id != mm_id)
			continue;
		if (e->mm_gen != cuw_expected_gen(e->flags, walk))
			continue;
		*hit = *e;
		return true;
	}
	return false;
}

static u32 cuw_hit_slot(u16 flags)
{
	return (flags >> CUW_RC_JIT_SLOT_SHIFT) & CUW_RC_JIT_SLOT_MASK;
}

static bool cuw_jit_matches(u64 addr, u64 expected)
{
	u64 gen;

	/* Only completed generations can enter the cache. */
	return addr && cuw_user_word(addr, &gen) && gen == expected;
}

static enum cuw_rule_result cuw_cache_lookup(struct cuw_mm *state,
					     const struct cuw_walk *walk, u64 ip,
					     struct cuw_rule *rule, u32 *used)
{
	struct cuw_rule_cache_entry hit;
	bool found;
	u16 fl;

	preempt_disable();
	found = cuw_probe_way(this_cpu_read(cuw_cpu_cache), walk, ip, &hit);
	preempt_enable();
	if (!found)
		return CUW_RULE_MISS;
	fl = hit.flags;
	if (fl & CUW_RC_JIT) {
		u64 addr = cuw_mm_jit_addr(state, cuw_hit_slot(fl));

		if (!cuw_jit_matches(addr, hit.jit_gen))
			return CUW_RULE_MISS;
		/* Finish reading the slot and counter before checking for reuse. */
		smp_rmb();
		if (cuw_mm_gen(state) != walk->gen)
			return CUW_RULE_MISS;
		*used = CUW_USED_JIT_NIBBLEMAP;
	} else {
		*used = CUW_USED_TABLE;
	}
	if (fl & CUW_RC_STOP)
		return CUW_RULE_STOP;
	if (fl & CUW_RC_NO_RULE)
		return CUW_RULE_NO_RULE;

	*rule = (struct cuw_rule) {
		.cfa = hit.cfa,
		.ra = hit.ra,
		.fp = hit.fp,
		.use_fp = fl & CUW_RC_USE_FP,
		.has_fp = fl & CUW_RC_HAS_FP,
		.signal = fl & CUW_RC_SIGNAL,
#ifdef CONFIG_ARM64
		.ra_in_reg = fl & CUW_RC_RA_IN_REG,
#endif
	};
	return CUW_RULE_FOUND;
}

static void cuw_cache_store(const struct cuw_walk *walk, u64 ip,
			    const struct cuw_rule *rule, u16 fl, u64 jit_gen)
{
	struct cuw_pcpu_cache *cache;
	struct cuw_rule_cache_set *set;
	struct cuw_rule_cache_entry *e;
	u64 gen = cuw_expected_gen(fl, walk);
	u32 mm_id = walk->mm_id, idx;
	int w;

	/* Never alias an old entry when mm_id or generation wraps. */
	if (unlikely(!mm_id || gen > U32_MAX))
		return;
	if (rule) {
		if (rule->cfa < S16_MIN || rule->cfa > S16_MAX ||
		    rule->ra < S16_MIN || rule->ra > S16_MAX ||
		    rule->fp < S16_MIN || rule->fp > S16_MAX)
			return;
		fl |= (rule->use_fp ? CUW_RC_USE_FP : 0) |
		      (rule->has_fp ? CUW_RC_HAS_FP : 0) |
#ifdef CONFIG_ARM64
		      (rule->ra_in_reg ? CUW_RC_RA_IN_REG : 0) |
#endif
		      (rule->signal ? CUW_RC_SIGNAL : 0);
	}
	idx = cuw_cache_set_idx(ip);
	preempt_disable();
	cache = this_cpu_read(cuw_cpu_cache);
	set = &cache->sets[idx];
	for (w = 0; w < 2; w++) {
		e = &set->way[w];
		if ((e->ip == ip && e->mm_id == mm_id) || e->mm_id != mm_id ||
		    e->mm_gen != cuw_expected_gen(e->flags, walk))
			break;
	}
	if (w == 2) {
		w = cache->rr[idx] & 1;
		cache->rr[idx] ^= 1;
		e = &set->way[w];
	}
	e->mm_id = mm_id;
	e->mm_gen = (u32)gen;
	e->ip = ip;
	e->jit_gen = jit_gen;
	e->flags = fl;
	if (rule) {
		e->cfa = (s16)rule->cfa;
		e->ra = (s16)rule->ra;
		e->fp = (s16)rule->fp;
	}
	preempt_enable();
}

struct cuw_trace {
	u64 *entries;
	u32 max_entries;
	u32 nr;
	u32 used;
};

static bool cuw_append_interp(const struct cuw_interp_desc *d, const struct cuw_frame *f,
			      struct cuw_trace *trace, struct cuw_switch_out *sw_out)
{
	int emitted;

	emitted = cuw_interp_run(d, f->ip, f->sp, f->fp, trace->entries + trace->nr,
				 trace->max_entries - trace->nr, sw_out);
	/* Discard partial output from a faulted or over-budget program. */
	if (emitted <= 0)
		return false;
	trace->nr += emitted;
	trace->used |= CUW_USED_INTERP;
	return d->flags & CUW_INTERP_F_STOP_NATIVE;
}

/* Cache by the adjusted lookup PC and the region selected for this frame.
 * A JIT writer may replace a method even between two steps of the same walk.
 */
static enum cuw_rule_result cuw_native_rule(struct cuw_region *r, u64 ip,
					    const struct cuw_walk *walk, struct cuw_rule *rule)
{
	const struct cuw_jit_region_desc *j = &r->jit;
	u64 gen;

	if (r->kind == CUW_TABLE) {
		enum cuw_rule_result result = cuw_table_rule(r, ip, rule);

		if (result == CUW_RULE_FOUND)
			cuw_cache_store(walk, ip, rule, 0, 0);
		else if (result == CUW_RULE_STOP)
			cuw_cache_store(walk, ip, NULL, CUW_RC_STOP, 0);
		else if (result == CUW_RULE_NO_RULE)
			cuw_cache_store(walk, ip, NULL, CUW_RC_NO_RULE, 0);
		return result;
	}
	if (j->meta_arena_size < sizeof(gen) || !IS_ALIGNED(j->meta_arena_addr, sizeof(gen)) ||
	    !cuw_user_word(j->meta_arena_addr, &gen))
		return cuw_jit_rule(j, ip, rule) ? CUW_RULE_FOUND : CUW_RULE_MISS;
	if (gen & CUW_JIT_UPDATING)
		return CUW_RULE_MISS;
	/* Observe the metadata published with this generation. */
	smp_rmb();
	/* Decode failures include transient faults and must not be cached. */
	if (!cuw_jit_rule(j, ip, rule))
		return CUW_RULE_MISS;
	/* Reject a decode spanning a concurrent metadata update. */
	smp_rmb();
	if (!cuw_jit_matches(j->meta_arena_addr, gen))
		return CUW_RULE_MISS;
	if (r->jit_slot < CUW_MAX_JIT_SLOTS)
		cuw_cache_store(walk, ip, rule,
				CUW_RC_JIT | (r->jit_slot << CUW_RC_JIT_SLOT_SHIFT), gen);
	return CUW_RULE_FOUND;
}

#ifdef CONFIG_X86_64
/*
 * Batch one stack window and at most one JIT generation using the per-CPU
 * rule cache under preempt_disable() + pagefault_disable(). Any fault drops
 * cleanly to the sleepable cuw_step() slow path.
 */
static bool cuw_fast_walk_x86(struct cuw_mm *state, const struct cuw_walk *walk,
			      u32 flags, struct cuw_frame *f, struct cuw_trace *trace,
			      bool *cache_missed)
{
	struct cuw_rule_cache_entry hit;
	struct cuw_frame initial = *f;
	const struct cuw_pcpu_cache *cache;
	u32 nr = trace->nr, used = trace->used;
	u64 win_start = f->sp, win_end;
	u64 lookup_ip = f->is_ret ? f->ip - 1 : f->ip;
	u64 jit_addr = 0, jit_gen = 0;
	u32 slot = CUW_MAX_JIT_SLOTS;
	bool found, stopped = false;

	*cache_missed = false;
	if (!win_start || win_start >= TASK_SIZE || trace->nr >= trace->max_entries)
		return false;
	if (unlikely(f->ip >= walk->sw_min && f->ip < walk->sw_max))
		return false;
	preempt_disable();
	found = cuw_probe_way(this_cpu_read(cuw_cpu_cache), walk, lookup_ip, &hit);
	preempt_enable();
	if (!found) {
		*cache_missed = true;
		return false;
	}
	if (hit.flags & CUW_RC_JIT) {
		slot = cuw_hit_slot(hit.flags);
		jit_addr = cuw_mm_jit_addr(state, slot);
		jit_gen = hit.jit_gen;
		if (!cuw_jit_matches(jit_addr, jit_gen))
			return false;
	}
	win_end = win_start + min_t(u64, SZ_64K, TASK_SIZE - win_start);
	preempt_disable();
	pagefault_disable();
	cache = this_cpu_read(cuw_cpu_cache);
	if (!user_read_access_begin((const void __user *)(unsigned long)win_start,
				    win_end - win_start)) {
		pagefault_enable();
		preempt_enable();
		return false;
	}

	for (;;) {
		u64 base, cfa, ra_addr, fp_addr, next_ip, next_fp;
		u16 fl = hit.flags;
		bool restore_fp = fl & (CUW_RC_NO_RULE | CUW_RC_HAS_FP);
		u32 source;

		if (fl & CUW_RC_STOP) {
			stopped = true;
			break;
		}
		if ((fl & CUW_RC_JIT) && (cuw_hit_slot(fl) != slot || hit.jit_gen != jit_gen))
			break;
		if (fl & CUW_RC_NO_RULE) {
			if (flags & CUW_NO_FP)
				break;
			base = f->fp;
			cfa = base + 16;
			ra_addr = cfa - 8;
			fp_addr = cfa - 16;
			source = CUW_USED_FP_FALLBACK;
		} else {
			base = (fl & CUW_RC_USE_FP) ? f->fp : f->sp;
			cfa = base + (s64)hit.cfa;
			ra_addr = cfa + (s64)hit.ra;
			fp_addr = cfa + (s64)hit.fp;
			source = (fl & CUW_RC_JIT) ? CUW_USED_JIT_NIBBLEMAP : CUW_USED_TABLE;
		}
		if (unlikely(base < f->sp || base >= TASK_SIZE ||
			     cfa <= f->sp || cfa >= TASK_SIZE || !IS_ALIGNED(cfa, 8) ||
			     ra_addr < win_start || ra_addr > win_end - sizeof(u64)))
			break;
		if (restore_fp && (fp_addr < win_start || fp_addr > win_end - sizeof(u64)))
			break;
		barrier_nospec();
		next_fp = f->fp;
		if (restore_fp) {
			unsafe_get_user(next_fp, (const u64 __user *)(unsigned long)fp_addr,
					efault);
		}
		unsafe_get_user(next_ip, (const u64 __user *)(unsigned long)ra_addr, efault);
		if (unlikely(!next_ip || next_ip >= TASK_SIZE))
			break;
		trace->used |= source;
		f->ip = next_ip;
		f->sp = cfa;
		f->fp = next_fp;
		f->is_ret = (fl & CUW_RC_NO_RULE) ? true : !(fl & CUW_RC_SIGNAL);
		trace->entries[trace->nr++] = next_ip;
		if (trace->nr >= trace->max_entries)
			break;
		if (unlikely(f->ip >= walk->sw_min && f->ip < walk->sw_max))
			break;
		lookup_ip = f->is_ret ? f->ip - 1 : f->ip;
		if (!cuw_probe_way(cache, walk, lookup_ip, &hit)) {
			*cache_missed = true;
			break;
		}
	}
efault:
	user_read_access_end();
	pagefault_enable();
	preempt_enable();
	if ((jit_addr && !cuw_jit_matches(jit_addr, jit_gen)) || cuw_mm_gen(state) != walk->gen) {
		*f = initial;
		trace->nr = nr;
		trace->used = used;
		*cache_missed = false;
		return false;
	}
	return stopped;
}
#endif

static u32 cuw_step(struct cuw_mm *state, struct cuw_frame *f, u32 flags,
		    u32 switches, struct cuw_trace *trace, struct cuw_walk *walk,
		    bool skip_cache)
{
	static const struct cuw_rule fp_rule = {
		.use_fp = true, .has_fp = true, .cfa = 16, .ra = -8, .fp = -16,
	};
	enum cuw_rule_result result;
	struct cuw_region *r;
	struct cuw_rule rule;
	u64 lookup_ip = f->is_ret ? f->ip - 1 : f->ip;
	u32 used;

	if (!state)
		goto fallback;
	/* A signal trampoline pushes its exact entry address as a return PC. */
	if (unlikely(f->ip >= walk->sw_min && f->ip < walk->sw_max)) {
		r = cuw_lookup(state, CUW_SWITCH, f->ip);
		if (r) {
			struct cuw_switch_out sw;
			bool stop;

			if (switches >= CUW_MAX_STACK_SWITCHES) {
				cuw_region_put(r);
				return 0;
			}
			stop = cuw_append_interp(r->interp, f, trace, &sw);
			cuw_region_put(r);
			if (stop || trace->nr == trace->max_entries)
				return 0;
			if (sw.switched && cuw_advance(f, sw.ip, sw.sp, sw.fp, sw.exact_ip))
				return CUW_USED_STACK_SWITCH;
		}
	}
	if (!skip_cache) {
		result = cuw_cache_lookup(state, walk, lookup_ip, &rule, &used);
		if (likely(result == CUW_RULE_FOUND)) {
			if (likely(cuw_apply(f, &rule)))
				return used;
			goto fallback;
		}
		if (unlikely(result == CUW_RULE_STOP))
			return 0;
		if (result == CUW_RULE_NO_RULE)
			goto fallback;
	}
	r = cuw_lookup_native(state, lookup_ip, &walk->jit, walk->tables);
	if (r) {
		result = cuw_native_rule(r, lookup_ip, walk, &rule);
		if (result == CUW_RULE_STOP)
			return 0;
		if (result == CUW_RULE_FOUND && cuw_apply(f, &rule))
			return r->kind == CUW_JIT ? CUW_USED_JIT_NIBBLEMAP : CUW_USED_TABLE;
	} else {
		cuw_cache_store(walk, lookup_ip, NULL, CUW_RC_NO_RULE, 0);
	}
fallback:
	if (!(flags & CUW_NO_FP) && cuw_apply(f, &fp_rule))
		return CUW_USED_FP_FALLBACK;
	return 0;
}

int cuw_unwind_current(u64 *entries, u32 max_entries, u32 flags, u32 *used_mask)
{
	struct pt_regs *regs = task_pt_regs(current);
	struct cuw_trace trace = { .entries = entries };
	u32 switches = 0;
	struct cuw_frame frame = {};
	struct cuw_walk walk = {};
	struct cuw_region *r;
	struct cuw_mm *state;
	u32 ran_ids[CUW_MAX_TRACE_ENTRIES];
	u32 nr_ran = 0, remaining = 0;
	unsigned long index = 0;
	bool stop = false;

	might_fault();
	if (used_mask)
		*used_mask = 0;
	if (!entries || !max_entries)
		return -EINVAL;
	if (!current->mm || current->flags & PF_KTHREAD || !user_mode(regs))
		return 0;
#ifdef CONFIG_X86_64
	if (!user_64bit_mode(regs))
		return -EOPNOTSUPP;
#elif defined(CONFIG_ARM64)
	if (compat_user_mode(regs))
		return -EOPNOTSUPP;
	frame.lr = regs->regs[30];
#endif
	frame.ip = instruction_pointer(regs);
	frame.sp = user_stack_pointer(regs);
	frame.fp = frame_pointer(regs);
	trace.max_entries = min_t(u32, max_entries, CUW_MAX_TRACE_ENTRIES);
	state = cuw_current_mm();
	if (state) {
		/* Bound the scan even if another thread keeps registering programs. */
		remaining = cuw_mm_nr_interps(state);
		while (remaining && trace.nr < trace.max_entries) {
			r = cuw_next_entry_interp(state, &index);
			if (!r)
				break;
			stop |= cuw_append_interp(r->interp, &frame, &trace, NULL);
			cuw_region_put(r);
			remaining--;
		}
		if (stop || trace.nr == trace.max_entries)
			goto out;
	}
	while (frame.ip && frame.ip < TASK_SIZE) {
		bool skip_cache = false;
		u32 step;

		entries[trace.nr++] = frame.ip;
		if (trace.nr == trace.max_entries)
			break;
		r = remaining ? cuw_lookup(state, CUW_INTERP, frame.ip) : NULL;
		if (r) {
			u32 i;

			for (i = 0; i < nr_ran; i++)
				if (ran_ids[i] == r->id)
					break;
			if (i == nr_ran) {
				/* At most one range can match each native entry. */
				ran_ids[nr_ran++] = r->id;
				remaining--;
				stop = cuw_append_interp(r->interp, &frame, &trace, NULL);
			}
			cuw_region_put(r);
			if (stop || trace.nr == trace.max_entries)
				break;
		}
		if (state && unlikely(walk.gen != cuw_mm_gen(state)))
			cuw_walk_refresh(state, &walk);
#ifdef CONFIG_X86_64
		if (state && !remaining) {
			if (cuw_fast_walk_x86(state, &walk, flags, &frame, &trace,
					      &skip_cache) ||
			    trace.nr == trace.max_entries)
				break;
			if (unlikely(walk.gen != cuw_mm_gen(state))) {
				cuw_walk_refresh(state, &walk);
				skip_cache = false;
			}
		}
#endif
		step = cuw_step(state, &frame, flags, switches, &trace, &walk, skip_cache);
		if (!step)
			break;
		if (step == CUW_USED_STACK_SWITCH)
			switches++;
		trace.used |= step;
	}
out:
	if (walk.jit)
		cuw_region_put(walk.jit);
	if (walk.tables[0])
		cuw_region_put(walk.tables[0]);
	if (walk.tables[1])
		cuw_region_put(walk.tables[1]);
	if (used_mask)
		*used_mask = trace.used;
	return trace.nr;
}

int cuw_unwind_into_trace(struct unwind_stacktrace *trace, u32 max_entries)
{
	int nr;

	trace->nr = 0;
	nr = cuw_unwind_current((u64 *)trace->entries, max_entries, 0, NULL);
	if (nr < 0)
		return nr;
	trace->nr = nr;
	return 0;
}
