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
#ifdef CONFIG_ARM64
	u64 lr;
#endif
};

struct cuw_rule {
	s64 cfa, ra, fp;
	bool use_fp, has_fp;
#ifdef CONFIG_ARM64
	bool ra_in_reg;
#endif
};

/* User-space stream (file-backed CUW1 table or native user JIT metadata). */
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
		     u64 pc, u16 delta, struct cuw_rule *rule)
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
#ifdef CONFIG_ARM64
			.ra_in_reg = (bits & CUW_RULE_RA_IN_REG) ||
				     (flags & CUW_CDE_F_LEAF_RA_REG),
#endif
		};
		if (reg > CUW_CFA_REG_FP || !cuw_offset(s, size, &rule->cfa) ||
		    ((bits & CUW_RULE_HAS_RA_OFF) && !cuw_offset(s, size, &rule->ra)) ||
		    (rule->has_fp && !cuw_offset(s, size, &rule->fp)))
			return false;
		if (!rule->use_fp)
			rule->cfa += delta * 8;
	}
	return i != 0;
}

static bool cuw_read_chunk(const struct cuw_region *r, u32 idx, struct cuw_addr_chunk *out)
{
	return !copy_from_user(out,
			       u64_to_user_ptr(r->user_addr + r->hdr.addr_chunks_off +
					       (u64)idx * sizeof(*out)),
			       sizeof(*out));
}

static bool cuw_table_rule(const struct cuw_region *r, u64 ip, struct cuw_rule *rule)
{
	const struct cuw_table_hdr *h = &r->hdr;
	struct cuw_addr_chunk first, last, cur, midc;
	struct cuw_cde c;
	u32 lo = 0, hi = h->nr_addr_chunks - 1;
	u64 off = ip - r->start;
	struct cuw_stream stream;

	if (!cuw_read_chunk(r, 0, &first) || !cuw_read_chunk(r, hi, &last))
		return false;
	if (off < first.start_off || off >= last.start_off)
		return false;
	cur = first;
	while (hi - lo > 1) {
		u32 mid = lo + (hi - lo) / 2;

		if (!cuw_read_chunk(r, mid, &midc))
			return false;
		if (midc.start_off <= off) {
			lo = mid;
			cur = midc;
		} else {
			hi = mid;
		}
	}
	if (cur.cde_idx == CUW_CDE_NONE || cur.cde_idx >= h->nr_cdes)
		return false;
	if (copy_from_user(&c,
			   u64_to_user_ptr(r->user_addr + h->cdes_off +
					   (u64)cur.cde_idx * sizeof(c)),
			   sizeof(c)))
		return false;
	if (c.fre_off >= h->fre_data_size)
		return false;
	stream = (struct cuw_stream) {
		.user = u64_to_user_ptr(r->user_addr + h->fre_data_off + c.fre_off),
		.left = h->fre_data_size - c.fre_off,
	};
	return cuw_fres(&stream, c.nr_fres, c.fre_type, c.flags,
			off - cur.start_off, cur.cfa_delta, rule);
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
	if (j->meta_mode == CUW_JIT_META_INLINE_HDR) {
		addr = j->code_base + start + j->inline_hdr_off;
		if (addr < j->code_base || addr >= j->code_base + j->code_size)
			return false;
		left = j->code_base + j->code_size - addr;
	} else {
		addr = j->meta_index_addr + bucket * sizeof(slot);
		if (get_user(slot, (u32 __user *)(unsigned long)addr) || !slot)
			return false;
		if (slot & CUW_JIT_META_INLINE_BIT) {
			cuw_inline_rule(slot, off - start, rule);
			return true;
		}
		if (slot >= j->meta_arena_size)
			return false;
		/* The slot publishes the native arena contents. */
		smp_rmb();
		addr = j->meta_arena_addr + slot;
		left = j->meta_arena_size - slot;
	}
	if (left < sizeof(meta) || copy_from_user(&meta, u64_to_user_ptr(addr), sizeof(meta)) ||
	    off - start >= meta.code_size || meta.code_size > j->code_size - start)
		return false;
	stream = (struct cuw_stream) {
		.user = u64_to_user_ptr(addr + sizeof(meta)),
		.left = left - sizeof(meta),
	};
	return cuw_fres(&stream, meta.nr_fres, meta.fre_type, meta.flags,
			off - start, 0, rule);
}

static bool cuw_advance(struct cuw_frame *f, u64 ip, u64 sp, u64 fp)
{
#ifdef CONFIG_ARM64
	ip = ptrauth_strip_user_insn_pac(ip);
#endif
	if (!ip || ip >= TASK_SIZE || !sp || sp >= TASK_SIZE || !IS_ALIGNED(sp, 8))
		return false;
	*f = (struct cuw_frame) { .ip = ip, .sp = sp, .fp = fp };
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
	return cuw_advance(f, ip, cfa, fp);
}

static bool cuw_switch(struct cuw_frame *f, const struct cuw_stack_switch_desc *d)
{
	u64 base, ip, sp, fp = f->fp;

	switch (d->base_src) {
	case CUW_BASE_SP:
		base = f->sp;
		break;
	case CUW_BASE_FP:
		base = f->fp;
		break;
#ifdef CONFIG_X86_64
	case CUW_BASE_TLS_FS:
		base = current->thread.fsbase;
		break;
	case CUW_BASE_TLS_GS:
		base = current->thread.gsbase;
		break;
#endif
	case CUW_BASE_ABS_ADDR:
		base = d->abs_addr;
		break;
	default:
		return false;
	}
	base += d->base_off;
	if (d->flags & CUW_SWITCH_F_DEREF1) {
		if (!cuw_user_word(base, &base))
			return false;
		base += d->deref1_off;
	}
	if (d->flags & CUW_SWITCH_F_DEREF2) {
		if (!cuw_user_word(base, &base))
			return false;
		base += d->deref2_off;
	}
	if (!cuw_user_word(base + d->ip_off, &ip) ||
	    !cuw_user_word(base + d->sp_off, &sp) ||
	    ((d->flags & CUW_SWITCH_F_HAS_FP) && !cuw_user_word(base + d->fp_off, &fp)))
		return false;
	return cuw_advance(f, ip, sp, fp);
}

static inline u32 cuw_cache_slot(u64 ip, bool is_ret)
{
	u64 h = (ip ^ (u64)is_ret) * 0x9e3779b97f4a7c15ULL;

	return (u32)((h >> 32) % CUW_CACHE_BUCKETS);
}

static bool cuw_cache_lookup(struct cuw_rule_cache_entry *cache, u64 table_gen,
			     u64 jit_gen, u64 ip, bool is_ret,
			     struct cuw_rule *rule, u32 *used_bit)
{
	struct cuw_rule_cache_entry *e = &cache[cuw_cache_slot(ip, is_ret)];
	u32 s1, s2;
	u64 e_ip, e_gen, want_gen;
	s32 cfa, ra, fp;
	u16 fl;

	/* Pair with the writer's release of the completed cache entry. */
	s1 = smp_load_acquire(&e->seq);
	if (s1 & 1)
		return false;
	e_ip = READ_ONCE(e->ip);
	e_gen = READ_ONCE(e->gen);
	fl = READ_ONCE(e->flags);
	cfa = READ_ONCE(e->cfa);
	ra = READ_ONCE(e->ra);
	fp = READ_ONCE(e->fp);
	/* Finish reading the payload before checking for a concurrent write. */
	smp_rmb();
	s2 = READ_ONCE(e->seq);
	want_gen = (fl & CUW_RC_KIND_JIT) ? jit_gen : table_gen;
	if (s1 != s2 || e_ip != ip || e_gen != want_gen ||
	    (bool)(fl & CUW_RC_IS_RET) != is_ret)
		return false;

	*rule = (struct cuw_rule) {
		.cfa = cfa,
		.ra = ra,
		.fp = fp,
		.use_fp = fl & CUW_RC_USE_FP,
		.has_fp = fl & CUW_RC_HAS_FP,
#ifdef CONFIG_ARM64
		.ra_in_reg = fl & CUW_RC_RA_IN_REG,
#endif
	};
	*used_bit = (fl & CUW_RC_KIND_JIT) ? CUW_USED_JIT_NIBBLEMAP : CUW_USED_TABLE;
	return true;
}

static void cuw_cache_store(struct cuw_rule_cache_entry *cache, u64 gen,
			    u64 ip, bool is_ret, const struct cuw_rule *rule, bool is_jit)
{
	struct cuw_rule_cache_entry *e = &cache[cuw_cache_slot(ip, is_ret)];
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
	     (is_ret ? CUW_RC_IS_RET : 0) |
	     (is_jit ? CUW_RC_KIND_JIT : 0);
	WRITE_ONCE(e->ip, ip);
	WRITE_ONCE(e->gen, gen);
	WRITE_ONCE(e->flags, fl);
	WRITE_ONCE(e->cfa, (s32)rule->cfa);
	WRITE_ONCE(e->ra, (s32)rule->ra);
	WRITE_ONCE(e->fp, (s32)rule->fp);
	/* Publish the payload before making the sequence even again. */
	smp_store_release(&e->seq, seq + 2);
}

static u32 cuw_step(struct cuw_mm *state, struct cuw_rule_cache_entry *cache,
		    u64 table_gen, u64 jit_gen, struct cuw_frame *f, bool is_ret,
		    u32 flags, u32 switches,
		    struct cuw_region **cached_jit,
		    struct cuw_region **cached_tbl)
{
	static const struct cuw_rule fp_rule = {
		.use_fp = true, .has_fp = true, .cfa = 16, .ra = -8, .fp = -16,
	};
	struct cuw_region *r;
	struct cuw_rule rule;
	u64 lookup_ip = is_ret ? f->ip - 1 : f->ip;
	u32 used_bit = 0;
	bool need_put = false;
	bool ok;

	if (!state)
		goto fallback;
	if (cache && cuw_cache_lookup(cache, table_gen, jit_gen, f->ip, is_ret,
				      &rule, &used_bit)) {
		if (cuw_apply(f, &rule))
			return used_bit;
	}
	/* Match stack-switch descriptors against exact frame.ip (signal trampolines
	 * push the exact entry address __restore_rt as the return address), and
	 * match JIT/table frames against lookup_ip (ra - 1 for return sites).
	 */
	r = cuw_lookup_frame(state, f->ip, true, cached_jit, cached_tbl, &need_put);
	if (r && r->kind == CUW_SWITCH) {
		ok = switches < CUW_MAX_STACK_SWITCHES && cuw_switch(f, &r->sw);
		if (need_put)
			cuw_region_put(r);
		if (ok)
			return CUW_USED_STACK_SWITCH;
		if (switches >= CUW_MAX_STACK_SWITCHES)
			return 0;
		r = NULL;
	} else if (r && need_put) {
		cuw_region_put(r);
		r = NULL;
	}
	r = cuw_lookup_frame(state, lookup_ip, false, cached_jit, cached_tbl, &need_put);
	if (r) {
		if (r->kind == CUW_JIT) {
			ok = cuw_jit_rule(&r->jit, lookup_ip, &rule);
			if (need_put)
				cuw_region_put(r);
			if (ok) {
				if (cache)
					cuw_cache_store(cache, jit_gen, f->ip, is_ret, &rule, true);
				if (cuw_apply(f, &rule))
					return CUW_USED_JIT_NIBBLEMAP;
			}
		} else if (r->kind == CUW_TABLE) {
			ok = cuw_table_rule(r, lookup_ip, &rule);
			if (need_put)
				cuw_region_put(r);
			if (ok) {
				if (cache)
					cuw_cache_store(cache, table_gen, f->ip, is_ret, &rule, false);
				if (cuw_apply(f, &rule))
					return CUW_USED_TABLE;
			}
		} else if (need_put) {
			cuw_region_put(r);
		}
	}
fallback:
	if (!(flags & CUW_NO_FP) && cuw_apply(f, &fp_rule))
		return CUW_USED_FP_FALLBACK;
	return 0;
}

static bool cuw_append_interp(const struct cuw_interp_desc *d, const struct cuw_frame *f,
			      u64 *entries, u32 max_entries, u32 *nr, u32 *used)
{
	int emitted;

	emitted = cuw_interp_run(d, f->ip, f->sp, f->fp, entries + *nr, max_entries - *nr);
	*nr += emitted;
	*used |= CUW_USED_INTERP;
	return emitted && (d->flags & CUW_INTERP_F_STOP_NATIVE);
}

int cuw_unwind_current(u64 *entries, u32 max_entries, u32 flags, u32 *used_mask)
{
	struct pt_regs *regs = task_pt_regs(current);
	u32 nr = 0, used = 0, switches = 0;
	struct cuw_frame frame = {};
	struct cuw_region *cached_jit = NULL, *cached_tbl = NULL;
	struct cuw_rule_cache_entry *cache = NULL;
	struct cuw_region *r;
	struct cuw_mm *state;
	u64 table_gen = 0, jit_gen = 0;
	u32 ran_ids[CUW_MAX_TRACE_ENTRIES];
	u32 nr_ran = 0, remaining = 0;
	unsigned long index = 0;
	bool stop = false, is_ret = false;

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
	max_entries = min_t(u32, max_entries, CUW_MAX_TRACE_ENTRIES);
	state = cuw_current_mm();
	if (state) {
		/* Bound the scan even if another thread keeps registering programs. */
		remaining = cuw_mm_nr_interps(state);
		while (remaining && nr < max_entries) {
			r = cuw_next_entry_interp(state, &index);
			if (!r)
				break;
			stop |= cuw_append_interp(r->interp, &frame, entries, max_entries,
						  &nr, &used);
			cuw_region_put(r);
			remaining--;
		}
		if (stop || nr == max_entries)
			goto out;
		table_gen = cuw_mm_gen(state);
		jit_gen = cuw_mm_jit_gen(state);
		cache = cuw_mm_cache(state);
	}
	while (frame.ip && frame.ip < TASK_SIZE) {
		u32 step;

		entries[nr++] = frame.ip;
		if (nr == max_entries)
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
				stop = cuw_append_interp(r->interp, &frame, entries, max_entries,
							 &nr, &used);
			}
			cuw_region_put(r);
			if (stop || nr == max_entries)
				break;
		}
		step = cuw_step(state, cache, table_gen, jit_gen, &frame, is_ret,
				flags, switches, &cached_jit, &cached_tbl);
		if (!step)
			break;
		is_ret = step != CUW_USED_STACK_SWITCH;
		if (!is_ret)
			switches++;
		used |= step;
	}
out:
	if (cached_jit)
		cuw_region_put(cached_jit);
	if (cached_tbl)
		cuw_region_put(cached_tbl);
	if (used_mask)
		*used_mask = used;
	return nr;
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
