// SPDX-License-Identifier: GPL-2.0
#include <linux/ptrace.h>
#include <linux/sched/task_stack.h>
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

/* User-space stream (file-backed CUW3 table or native user JIT metadata). */
struct cuw_stream {
	const u8 __user *user;
	u64 left;
};

static bool cuw_read(struct cuw_stream *s, unsigned int width, u32 *val)
{
	u8 buf[4];

	if (s->left < width || copy_from_user(buf, s->user, width))
		return false;
	s->user += width;
	s->left -= width;
	*val = width == 1 ? buf[0] : width == 2 ? get_unaligned_le16(buf) : get_unaligned_le32(buf);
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

static bool cuw_fres(struct cuw_stream *s, u16 nr, u8 type, u8 flags,
		     u64 pc, struct cuw_rule *rule)
{
	u32 i, prev = 0;

	if (type > CUW_FRE_ADDR_U32)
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
		if (reg > CUW_CFA_REG_FP || !cuw_offset(s, size, &rule->cfa) ||
		    ((bits & CUW_RULE_HAS_RA_OFF) && !cuw_offset(s, size, &rule->ra)) ||
		    (rule->has_fp && !cuw_offset(s, size, &rule->fp)))
			return false;
	}
	return i != 0;
}

struct cuw_page_stream {
	const u8 __user *user;
	u32 left;
	u32 pos, nibbles;
	u8 buf[256];
};

static int cuw_nibble(struct cuw_page_stream *s)
{
	u32 pos;

	if (s->pos == s->nibbles) {
		u32 bytes = min_t(u32, s->left, sizeof(s->buf));

		if (!bytes || copy_from_user(s->buf, s->user, bytes))
			return -1;
		s->user += bytes;
		s->left -= bytes;
		s->pos = 0;
		s->nibbles = bytes * 2;
	}
	pos = s->pos++;
	return (s->buf[pos / 2] >> (4 * (pos & 1))) & 15;
}

static bool cuw_read_chunk(struct cuw_page_stream *s, u32 *len, u16 *idx)
{
	int tag = cuw_nibble(s);
	u32 value, count;

	/* Padding before the target, exhaustion and faults are all misses. */
	if (tag < 0 || tag == 0xf)
		return false;
	count = tag == 0xe ? 7 : (tag < 8 || tag == 0xc) ? 2 : 4;
	value = tag;
	while (count--) {
		int digit = cuw_nibble(s);

		if (digit < 0)
			return false;
		value = (value << 4) | digit;
	}
	if (tag < 8) {
		*len = (value >> 4) + 1;
		*idx = value & 15;
	} else if (tag < 0xc) {
		*len = ((value >> 8) & 0x3ff) + 1;
		*idx = value & 0xff;
	} else if (tag == 0xc) {
		*len = (value & 0xff) + 1;
		*idx = CUW_CDE_NONE;
	} else if (tag == 0xd) {
		*len = ((value >> 4) & 0xfff) + 1;
		*idx = value & 15;
	} else {
		*len = ((value >> 16) & 0xfff) + 1;
		*idx = value & 0xffff;
	}
	return true;
}

enum cuw_rule_result {
	CUW_RULE_MISS,
	CUW_RULE_FOUND,
	CUW_RULE_STOP,
};

static enum cuw_rule_result cuw_table_rule(const struct cuw_region *r, u64 ip,
					   struct cuw_rule *rule)
{
	const struct cuw_table_hdr *h = &r->hdr;
	u64 off = ip - r->start, chunk_start;
	u32 page = off >> CUW_PAGE_SHIFT, span[2];
	u32 target = off & (CUW_PAGE_SIZE - 1);
	struct cuw_page_stream chunks;
	struct cuw_stream stream;
	struct cuw_cde c;
	u32 cur = 0, len, limit;
	u16 idx;

	if (off >= h->code_end || page >= h->nr_pages)
		return CUW_RULE_MISS;
	if (copy_from_user(span, u64_to_user_ptr(r->user_addr + h->page_dir_off +
						 page * sizeof(u32)), sizeof(span)))
		return CUW_RULE_MISS;
	if (span[0] > span[1] || span[1] > h->chunk_stream_size)
		return CUW_RULE_MISS;
	chunks.user = u64_to_user_ptr(r->user_addr + h->chunk_stream_off + span[0]);
	chunks.left = span[1] - span[0];
	chunks.pos = 0;
	chunks.nibbles = 0;
	limit = min(CUW_PAGE_SIZE, h->code_end - (page << CUW_PAGE_SHIFT));
	while (cur < limit) {
		if (!cuw_read_chunk(&chunks, &len, &idx) || len > limit - cur)
			return CUW_RULE_MISS;
		if (cur + len > target)
			break;
		cur += len;
	}
	if (cur >= limit)
		return CUW_RULE_MISS;
	chunk_start = ((u64)page << CUW_PAGE_SHIFT) + cur;
	if (idx == CUW_CDE_STOP)
		return CUW_RULE_STOP;
	if (idx == CUW_CDE_NONE || idx >= h->nr_cdes)
		return CUW_RULE_MISS;
	if (copy_from_user(&c,
			   u64_to_user_ptr(r->user_addr + h->cdes_off +
					   (u64)idx * sizeof(c)),
			   sizeof(c)))
		return CUW_RULE_MISS;
	if (c.fre_off >= h->fre_data_size)
		return CUW_RULE_MISS;
	stream = (struct cuw_stream) {
		.user = u64_to_user_ptr(r->user_addr + h->fre_data_off + c.fre_off),
		.left = h->fre_data_size - c.fre_off,
	};
	if (!cuw_fres(&stream, c.nr_fres, c.fre_type, c.flags, off - chunk_start, rule))
		return CUW_RULE_MISS;
	return CUW_RULE_FOUND;
}

static bool cuw_user_word(u64 addr, u64 *word)
{
	return !get_user(*word, (u64 __user *)(unsigned long)addr);
}

static bool cuw_jit_start(const struct cuw_jit_region_desc *j, u64 off,
			  u64 *bucket, u64 *start)
{
	u64 b = off >> j->bucket_shift;
	u64 pos = (b / 16) * 8;
	u64 mask = GENMASK_ULL((b % 16) * 4 + 3, 0);
	u32 i;

	for (i = 0; i < j->max_scan_words; i++) {
		u64 bytes = min_t(u64, 8, j->nibble_map_size - pos);
		__le64 raw = 0;
		u64 word;

		/* The last group may contain fewer than sixteen buckets. */
		if (copy_from_user(&raw, u64_to_user_ptr(j->nibble_map_addr + pos), bytes))
			return false;
		word = le64_to_cpu(raw) & mask;
		while (word) {
			unsigned int shift = (fls64(word) - 1) & ~3U;
			u64 sub = ((word >> shift) - 1) << j->sub_shift;

			if (sub >= BIT_ULL(j->bucket_shift))
				return false;
			*bucket = pos * 2 + shift / 4;
			*start = (*bucket << j->bucket_shift) + sub;
			if (*start <= off)
				return true;
			/* The sampled PC precedes this bucket's method. */
			word &= ~((u64)0xf << shift);
		}
		if (!pos)
			break;
		pos -= 8;
		mask = U64_MAX;
	}
	return false;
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
	if (left < sizeof(meta) || copy_from_user(&meta, u64_to_user_ptr(addr), sizeof(meta)) ||
	    off - start >= meta.code_size || meta.code_size > j->code_size - start)
		return false;
	stream = (struct cuw_stream) {
		.user = u64_to_user_ptr(addr + sizeof(meta)),
		.left = left - sizeof(meta),
	};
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
#else
	if (!cuw_user_word(cfa + rule->ra, &ip))
		return false;
#endif
	if (rule->has_fp && !cuw_user_word(cfa + rule->fp, &fp))
		return false;
	return cuw_advance(f, ip, cfa, fp, rule->signal);
}

static inline u32 cuw_cache_slot(u64 ip)
{
	u64 h = ip * 0x9e3779b97f4a7c15ULL;

	return (u32)((h >> 32) % CUW_CACHE_BUCKETS);
}

static bool cuw_cache_lookup(struct cuw_rule_cache_entry *cache, u32 owner, u64 gen,
			     u64 ip, struct cuw_rule *rule)
{
	struct cuw_rule_cache_entry *e = &cache[cuw_cache_slot(ip)];
	u32 s1, s2, e_owner;
	u64 e_ip, e_gen;
	s32 cfa, ra, fp;
	u16 fl;

	/* Pair with the writer's release of the completed cache entry. */
	s1 = smp_load_acquire(&e->seq);
	if (s1 & 1)
		return false;
	e_ip = READ_ONCE(e->ip);
	e_owner = READ_ONCE(e->owner);
	e_gen = READ_ONCE(e->gen);
	fl = READ_ONCE(e->flags);
	cfa = READ_ONCE(e->cfa);
	ra = READ_ONCE(e->ra);
	fp = READ_ONCE(e->fp);
	/* Finish reading the payload before checking for a concurrent write. */
	smp_rmb();
	s2 = READ_ONCE(e->seq);
	if (s1 != s2 || e_owner != owner || e_ip != ip || e_gen != gen)
		return false;

	*rule = (struct cuw_rule) {
		.cfa = cfa,
		.ra = ra,
		.fp = fp,
		.use_fp = fl & CUW_RC_USE_FP,
		.has_fp = fl & CUW_RC_HAS_FP,
		.signal = fl & CUW_RC_SIGNAL,
#ifdef CONFIG_ARM64
		.ra_in_reg = fl & CUW_RC_RA_IN_REG,
#endif
	};
	return true;
}

static void cuw_cache_store(struct cuw_rule_cache_entry *cache, u32 owner, u64 gen,
			    u64 ip, const struct cuw_rule *rule)
{
	struct cuw_rule_cache_entry *e = &cache[cuw_cache_slot(ip)];
	u32 seq;
	u16 fl;

	if (rule->cfa < S32_MIN || rule->cfa > S32_MAX ||
	    rule->ra < S32_MIN || rule->ra > S32_MAX ||
	    rule->fp < S32_MIN || rule->fp > S32_MAX)
		return;
	seq = READ_ONCE(e->seq);
	if ((seq & 1) || !try_cmpxchg(&e->seq, &seq, seq + 1))
		return;
	fl = (rule->use_fp ? CUW_RC_USE_FP : 0) |
	     (rule->has_fp ? CUW_RC_HAS_FP : 0) |
#ifdef CONFIG_ARM64
	     (rule->ra_in_reg ? CUW_RC_RA_IN_REG : 0) |
#endif
	     (rule->signal ? CUW_RC_SIGNAL : 0);
	WRITE_ONCE(e->owner, owner);
	WRITE_ONCE(e->ip, ip);
	WRITE_ONCE(e->gen, gen);
	WRITE_ONCE(e->flags, fl);
	WRITE_ONCE(e->cfa, (s32)rule->cfa);
	WRITE_ONCE(e->ra, (s32)rule->ra);
	WRITE_ONCE(e->fp, (s32)rule->fp);
	/* Publish the payload before making the sequence even again. */
	smp_store_release(&e->seq, seq + 2);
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
					    struct cuw_rule_cache_entry *cache,
					    struct cuw_rule *rule)
{
	bool jit = r->kind == CUW_JIT;
	u64 gen = 0, after;
	enum cuw_rule_result result;

	if (jit) {
		if (r->jit.meta_arena_size < sizeof(gen) ||
		    !IS_ALIGNED(r->jit.meta_arena_addr, sizeof(gen)) ||
		    !cuw_user_word(r->jit.meta_arena_addr, &gen))
			return cuw_jit_rule(&r->jit, ip, rule) ? CUW_RULE_FOUND : CUW_RULE_MISS;
		if (gen & CUW_JIT_UPDATING)
			return CUW_RULE_MISS;
		/* Observe the metadata published with this generation. */
		smp_rmb();
	}
	if (cuw_cache_lookup(cache, r->id, gen, ip, rule))
		return CUW_RULE_FOUND;
	if (!jit) {
		result = cuw_table_rule(r, ip, rule);
		if (result != CUW_RULE_FOUND)
			return result;
	} else {
		if (!cuw_jit_rule(&r->jit, ip, rule))
			return CUW_RULE_MISS;
		/* Reject a decode spanning a concurrent metadata update. */
		smp_rmb();
		if (!cuw_user_word(r->jit.meta_arena_addr, &after) || after != gen)
			return CUW_RULE_MISS;
	}
	cuw_cache_store(cache, r->id, gen, ip, rule);
	return CUW_RULE_FOUND;
}

static u32 cuw_step(struct cuw_mm *state, struct cuw_frame *f, u32 flags,
		    u32 switches, struct cuw_trace *trace, struct cuw_region **cached_jit,
		    struct cuw_region **cached_tbl)
{
	static const struct cuw_rule fp_rule = {
		.use_fp = true, .has_fp = true, .cfa = 16, .ra = -8, .fp = -16,
	};
	struct cuw_region *r;
	struct cuw_rule rule;
	u64 lookup_ip = f->is_ret ? f->ip - 1 : f->ip;

	if (!state)
		goto fallback;
	/* A signal trampoline pushes its exact entry address as a return PC. */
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
	r = cuw_lookup_native(state, lookup_ip, cached_jit, cached_tbl);
	if (r) {
		enum cuw_rule_result result;

		result = cuw_native_rule(r, lookup_ip, cuw_mm_cache(state), &rule);
		if (result == CUW_RULE_STOP)
			return 0;
		if (result == CUW_RULE_FOUND && cuw_apply(f, &rule))
			return r->kind == CUW_JIT ? CUW_USED_JIT_NIBBLEMAP : CUW_USED_TABLE;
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
	struct cuw_region *cached_jit = NULL, *cached_tbl = NULL;
	struct cuw_region *r;
	struct cuw_mm *state;
	u64 gen = 0;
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
		if (state && gen != cuw_mm_gen(state)) {
			gen = cuw_mm_gen(state);
			if (cached_jit)
				cuw_region_put(cached_jit);
			if (cached_tbl)
				cuw_region_put(cached_tbl);
			cached_jit = NULL;
			cached_tbl = NULL;
		}
		step = cuw_step(state, &frame, flags, switches, &trace, &cached_jit, &cached_tbl);
		if (!step)
			break;
		if (step == CUW_USED_STACK_SWITCH)
			switches++;
		trace.used |= step;
	}
out:
	if (cached_jit)
		cuw_region_put(cached_jit);
	if (cached_tbl)
		cuw_region_put(cached_tbl);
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
