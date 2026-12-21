// SPDX-License-Identifier: GPL-2.0
#include <linux/mmu_notifier.h>
#include <linux/module.h>
#include <linux/sizes.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/xarray.h>

#include "cuw_internal.h"

#ifndef CONFIG_MMU_NOTIFIER
#error "compact_unwind requires CONFIG_MMU_NOTIFIER"
#endif

struct cuw_mm {
	struct mmu_notifier notifier;
	struct rw_semaphore lock;
	struct rb_root ranges[CUW_NR_KINDS];
	struct xarray ids;
	struct cuw_rule_cache_entry *cache;
	u64 gen;
	u32 next_id;
	u32 count;
	u32 kind_count[CUW_NR_KINDS];
};

static DEFINE_XARRAY(cuw_mms);
static DEFINE_MUTEX(cuw_release_lock);

/* Entry programs need no IP range. XA_MARK_0 is reserved for free IDs. */
#define CUW_ENTRY_MARK XA_MARK_1

/*
 * Only the current address space is accessible. Its mm_users reference
 * prevents ->release, and the caller pins the module against teardown.
 * xa_load() supplies the RCU read section, including in the ftrace hook.
 */
struct cuw_mm *cuw_current_mm(void)
{
	struct cuw_mm *state = xa_load(&cuw_mms, (unsigned long)current->mm);

	return state && READ_ONCE(state->count) ? state : NULL;
}

u64 cuw_mm_gen(struct cuw_mm *state)
{
	return READ_ONCE(state->gen);
}

/*
 * Fold per-JIT-region user-space generation counters (at meta_arena_addr + 0)
 * with state->gen once per unwind so JIT method unloads/recompilations
 * invalidate cached JIT rules immediately with zero ioctls.
 */
u64 cuw_mm_jit_gen(struct cuw_mm *state)
{
	u64 base = READ_ONCE(state->gen);
	u64 acc = 0;
	u64 addrs[16];
	unsigned int n = 0, i;
	struct rb_node *node;

	if (!READ_ONCE(state->kind_count[CUW_JIT]))
		return base;

	down_read(&state->lock);
	for (node = rb_first(&state->ranges[CUW_JIT]); node && n < ARRAY_SIZE(addrs);
	     node = rb_next(node)) {
		struct cuw_region *r = rb_entry(node, struct cuw_region, node);

		if (r->jit.meta_mode == CUW_JIT_META_SLOT_TABLE &&
		    r->jit.meta_arena_size >= sizeof(u64))
			addrs[n++] = r->jit.meta_arena_addr;
	}
	up_read(&state->lock);

	for (i = 0; i < n; i++) {
		u64 g = 0;

		if (!get_user(g, (u64 __user *)(unsigned long)addrs[i]))
			acc += g * 0x9e3779b97f4a7c15ULL + (i + 1);
	}
	return (base << 32) ^ acc;
}

struct cuw_rule_cache_entry *cuw_mm_cache(struct cuw_mm *state)
{
	return state->cache;
}

u32 cuw_mm_nr_interps(struct cuw_mm *state)
{
	return READ_ONCE(state->kind_count[CUW_INTERP]);
}

struct cuw_region *cuw_next_entry_interp(struct cuw_mm *state, unsigned long *index)
{
	struct cuw_region *r;

	guard(rwsem_read)(&state->lock);
	r = xa_find(&state->ids, index, U32_MAX, CUW_ENTRY_MARK);
	if (r) {
		refcount_inc(&r->refs);
		(*index)++;
	}
	return r;
}

static struct cuw_region *cuw_find_locked(struct cuw_mm *state, enum cuw_kind kind, u64 ip)
{
	struct rb_node *node = state->ranges[kind].rb_node;

	while (node) {
		struct cuw_region *r = rb_entry(node, struct cuw_region, node);

		if (ip < r->start)
			node = node->rb_left;
		else if (ip >= r->end)
			node = node->rb_right;
		else
			return r;
	}
	return NULL;
}

struct cuw_region *cuw_lookup(struct cuw_mm *state, enum cuw_kind kind, u64 ip)
{
	struct cuw_region *region;

	down_read(&state->lock);
	region = cuw_find_locked(state, kind, ip);
	if (region)
		refcount_inc(&region->refs);
	up_read(&state->lock);
	return region;
}

/*
 * Fast-path frame lookup: reuses cached JIT/table regions without taking
 * state->lock when no stack-switch descriptors exist, and falls back to a
 * single down_read() covering all three region kinds.
 */
struct cuw_region *cuw_lookup_frame(struct cuw_mm *state, u64 ip, bool allow_switch,
				    struct cuw_region **cached_jit,
				    struct cuw_region **cached_tbl,
				    bool *need_put)
{
	struct cuw_region *r;

	*need_put = false;
	if (!allow_switch || !READ_ONCE(state->kind_count[CUW_SWITCH])) {
		if (*cached_jit && ip >= (*cached_jit)->start && ip < (*cached_jit)->end)
			return *cached_jit;
		if (*cached_tbl && ip >= (*cached_tbl)->start && ip < (*cached_tbl)->end)
			return *cached_tbl;
	}

	down_read(&state->lock);
	if (allow_switch && state->kind_count[CUW_SWITCH]) {
		r = cuw_find_locked(state, CUW_SWITCH, ip);
		if (r) {
			refcount_inc(&r->refs);
			up_read(&state->lock);
			*need_put = true;
			return r;
		}
	}
	if (state->kind_count[CUW_JIT]) {
		if (*cached_jit && ip >= (*cached_jit)->start && ip < (*cached_jit)->end) {
			up_read(&state->lock);
			return *cached_jit;
		}
		r = cuw_find_locked(state, CUW_JIT, ip);
		if (r) {
			refcount_inc(&r->refs);
			up_read(&state->lock);
			if (*cached_jit)
				cuw_region_put(*cached_jit);
			*cached_jit = r;
			return r;
		}
	}
	if (state->kind_count[CUW_TABLE]) {
		if (*cached_tbl && ip >= (*cached_tbl)->start && ip < (*cached_tbl)->end) {
			up_read(&state->lock);
			return *cached_tbl;
		}
		r = cuw_find_locked(state, CUW_TABLE, ip);
		if (r) {
			refcount_inc(&r->refs);
			up_read(&state->lock);
			if (*cached_tbl)
				cuw_region_put(*cached_tbl);
			*cached_tbl = r;
			return r;
		}
	}
	up_read(&state->lock);
	return NULL;
}

void cuw_region_put(struct cuw_region *r)
{
	if (!refcount_dec_and_test(&r->refs))
		return;
	if (r->kind == CUW_INTERP || r->kind == CUW_SWITCH)
		kfree(r->interp);
	kfree(r);
}

static bool cuw_is_entry_interp(const struct cuw_region *r)
{
	return r->kind == CUW_INTERP && (r->interp->flags & CUW_INTERP_F_RUN_AT_ENTRY);
}

static int cuw_insert(struct cuw_mm *state, struct cuw_region *r)
{
	struct rb_root *root = &state->ranges[r->kind];
	struct rb_node **link = &root->rb_node, *parent = NULL;
	bool entry = cuw_is_entry_interp(r);
	int ret;

	guard(rwsem_write)(&state->lock);
	while (!entry && *link) {
		struct cuw_region *other = rb_entry(*link, struct cuw_region, node);

		parent = *link;
		if (r->end <= other->start)
			link = &parent->rb_left;
		else if (r->start >= other->end)
			link = &parent->rb_right;
		else
			return -EEXIST;
	}

	ret = xa_alloc_cyclic(&state->ids, &r->id, r, XA_LIMIT(1, U32_MAX),
			      &state->next_id, GFP_KERNEL_ACCOUNT);
	if (ret)
		return ret;
	refcount_inc(&r->refs);
	if (r->kind == CUW_INTERP || r->kind == CUW_SWITCH)
		r->interp->id = r->id;
	if (entry) {
		xa_set_mark(&state->ids, r->id, CUW_ENTRY_MARK);
	} else {
		rb_link_node(&r->node, parent, link);
		rb_insert_color(&r->node, root);
	}
	WRITE_ONCE(state->kind_count[r->kind], state->kind_count[r->kind] + 1);
	WRITE_ONCE(state->count, state->count + 1);
	WRITE_ONCE(state->gen, state->gen + 1);
	return 0;
}

static void cuw_erase(struct cuw_mm *state, struct cuw_region *r)
{
	xa_erase(&state->ids, r->id);
	if (!cuw_is_entry_interp(r))
		rb_erase(&r->node, &state->ranges[r->kind]);
	WRITE_ONCE(state->kind_count[r->kind], state->kind_count[r->kind] - 1);
	WRITE_ONCE(state->count, state->count - 1);
	WRITE_ONCE(state->gen, state->gen + 1);
	cuw_region_put(r);
}

static int cuw_remove(struct cuw_mm *state, enum cuw_kind kind, u32 id,
		      struct cuw_region *expected)
{
	struct cuw_region *r;

	guard(rwsem_write)(&state->lock);
	r = xa_load(&state->ids, id);
	/* Only userspace bytecode carries CUW_INTERP_F_SWITCH. */
	if (r && kind == CUW_INTERP && r->kind == CUW_SWITCH &&
	    (r->interp->flags & CUW_INTERP_F_SWITCH))
		kind = CUW_SWITCH;
	if (!r || r->kind != kind || (expected && r != expected))
		return -ENOENT;
	cuw_erase(state, r);
	return 0;
}

static void cuw_clear(struct cuw_mm *state)
{
	struct cuw_region *r;
	unsigned long id;

	guard(rwsem_write)(&state->lock);
	xa_for_each(&state->ids, id, r)
		cuw_erase(state, r);
}

static struct mmu_notifier *cuw_alloc_notifier(struct mm_struct *mm)
{
	struct cuw_mm *state = kzalloc_obj(*state, GFP_KERNEL_ACCOUNT);

	if (!state)
		return ERR_PTR(-ENOMEM);
	state->cache = kvcalloc(CUW_CACHE_BUCKETS, sizeof(*state->cache), GFP_KERNEL_ACCOUNT);
	if (!state->cache) {
		kfree(state);
		return ERR_PTR(-ENOMEM);
	}
	init_rwsem(&state->lock);
	xa_init_flags(&state->ids, XA_FLAGS_ALLOC1);
	state->next_id = 1;
	state->gen = 1;
	return &state->notifier;
}

static void cuw_free_notifier(struct mmu_notifier *mn)
{
	struct cuw_mm *state = container_of(mn, struct cuw_mm, notifier);

	kvfree(state->cache);
	kfree(state);
}

/* Process exit and rmmod can race. Only the eraser drops the registry pin. */
static void cuw_detach(unsigned long key)
{
	struct cuw_mm *state;

	lockdep_assert_held(&cuw_release_lock);
	state = xa_erase(&cuw_mms, key);
	if (!state)
		return;
	cuw_clear(state);
	xa_destroy(&state->ids);
	mmu_notifier_put(&state->notifier);
}

static void cuw_release(struct mmu_notifier *mn, struct mm_struct *mm)
{
	guard(mutex)(&cuw_release_lock);
	cuw_detach((unsigned long)mm);
}

static const struct mmu_notifier_ops cuw_notifier_ops = {
	.alloc_notifier = cuw_alloc_notifier,
	.free_notifier = cuw_free_notifier,
	.release = cuw_release,
};

static struct cuw_mm *cuw_get_or_create(void)
{
	unsigned long key = (unsigned long)current->mm;
	struct cuw_mm *state = xa_load(&cuw_mms, key);
	struct mmu_notifier *mn;
	void *old;

	if (state)
		return state;

	/* Concurrent creators get references to the same per-mm notifier. */
	mn = mmu_notifier_get(&cuw_notifier_ops, current->mm);
	if (IS_ERR(mn))
		return ERR_CAST(mn);
	state = container_of(mn, struct cuw_mm, notifier);
	old = xa_cmpxchg(&cuw_mms, key, NULL, state, GFP_KERNEL_ACCOUNT);
	if (old)
		mmu_notifier_put(mn);
	return xa_is_err(old) ? ERR_PTR(xa_err(old)) : state;
}

void cuw_registry_exit(void)
{
	struct cuw_mm *state;
	unsigned long key;

	/* Serialize the last puts, then let any racing ->release finish. */
	mutex_lock(&cuw_release_lock);
	xa_for_each(&cuw_mms, key, state)
		cuw_detach(key);
	mutex_unlock(&cuw_release_lock);
	mmu_notifier_synchronize();
	xa_destroy(&cuw_mms);
}

static bool cuw_user_span(u64 addr, u64 size)
{
	return size && addr < TASK_SIZE && size <= TASK_SIZE - addr;
}

static int cuw_validate_hdr(const struct cuw_table_hdr *h, u32 size)
{
	if (h->magic != CUW_TABLE_MAGIC || h->version != CUW_TABLE_VERSION ||
	    h->arch != CUW_NATIVE_ARCH || h->total_size != size ||
	    h->nr_addr_chunks < 2 || h->nr_cdes > CUW_CDE_NONE ||
	    h->addr_chunks_off < sizeof(*h) ||
	    !IS_ALIGNED(h->addr_chunks_off, __alignof__(struct cuw_addr_chunk)) ||
	    !IS_ALIGNED(h->cdes_off, __alignof__(struct cuw_cde)) ||
	    h->addr_chunks_off + (u64)h->nr_addr_chunks * sizeof(struct cuw_addr_chunk) >
	    h->cdes_off ||
	    h->cdes_off + (u64)h->nr_cdes * sizeof(struct cuw_cde) > h->fre_data_off ||
	    h->fre_data_off + (u64)h->fre_data_size > size)
		return -EINVAL;
	return 0;
}

static int cuw_prepare_table(struct cuw_region *r, const struct cuw_reg_table_req *req)
{
	u32 size = req->table_size;
	struct cuw_addr_chunk last;
	u64 last_off;
	int ret;

	if (!cuw_user_span(req->code_base, req->code_size) ||
	    !cuw_user_span(req->table_addr, size) ||
	    size < sizeof(struct cuw_table_hdr) || size > SZ_64M)
		return -EINVAL;
	if (copy_from_user(&r->hdr, u64_to_user_ptr(req->table_addr), sizeof(r->hdr)))
		return -EFAULT;
	ret = cuw_validate_hdr(&r->hdr, size);
	if (ret)
		return ret;
	last_off = r->hdr.addr_chunks_off +
		   (u64)(r->hdr.nr_addr_chunks - 1) * sizeof(last);
	if (copy_from_user(&last, u64_to_user_ptr(req->table_addr + last_off),
			   sizeof(last)))
		return -EFAULT;
	if (last.cde_idx != CUW_CDE_NONE || last.start_off > req->code_size)
		return -EINVAL;
	r->start = req->code_base;
	r->end = r->start + req->code_size;
	r->user_addr = req->table_addr;
	return 0;
}

static void cuw_emit(struct cuw_interp_desc *prog, u8 op, u8 dst, u8 src, u8 aux, s32 imm)
{
	prog->insns[prog->nr_insns++] = (struct cuw_bc_insn) {
		.op = op, .dst = dst, .src = src, .aux = aux, .imm = imm,
	};
}

static int cuw_prepare_switch(struct cuw_region *r, const struct cuw_stack_switch_desc *d)
{
	struct cuw_interp_desc *prog;
	bool has_fp = d->flags & CUW_SWITCH_F_HAS_FP;
	u8 base = 1 + d->base_src;
	s32 off = d->base_off;

	if (d->ip_start >= d->ip_end || d->ip_end > TASK_SIZE ||
	    d->base_src > CUW_BASE_ABS_ADDR ||
	    d->kind < CUW_SWITCH_SIGALTSTACK || d->kind > CUW_SWITCH_COROUTINE ||
	    d->flags & ~(CUW_SWITCH_F_DEREF1 | CUW_SWITCH_F_DEREF2 |
			 CUW_SWITCH_F_HAS_FP | CUW_SWITCH_F_SIGNAL))
		return -EINVAL;
	if (!IS_ENABLED(CONFIG_X86_64) &&
	    (d->base_src == CUW_BASE_TLS_FS || d->base_src == CUW_BASE_TLS_GS))
		return -EOPNOTSUPP;

	prog = kzalloc_obj(*prog, GFP_KERNEL_ACCOUNT);
	if (!prog)
		return -ENOMEM;
	r->interp = prog;
	r->start = d->ip_start;
	r->end = d->ip_end;
	prog->root_addr = d->abs_addr;

	/*
	 * CUW_BASE_SP through CUW_BASE_ABS_ADDR map to r1 through r5.
	 * Fold each offset into the next load, leaving the final base in r0.
	 */
	if (d->flags & CUW_SWITCH_F_DEREF1) {
		cuw_emit(prog, CUW_BC_LOAD_U64, 0, base, 0, off);
		base = 0;
		off = d->deref1_off;
	}
	if (d->flags & CUW_SWITCH_F_DEREF2) {
		cuw_emit(prog, CUW_BC_LOAD_U64, 0, base, 0, off);
		base = 0;
		off = d->deref2_off;
	}
	cuw_emit(prog, CUW_BC_ADD_IMM, 0, base, 0, off);
	cuw_emit(prog, CUW_BC_LOAD_U64, 5, 0, 0, d->ip_off);
	cuw_emit(prog, CUW_BC_LOAD_U64, 6, 0, 0, d->sp_off);
	if (has_fp)
		cuw_emit(prog, CUW_BC_LOAD_U64, 7, 0, 0, d->fp_off);
	cuw_emit(prog, CUW_BC_SWITCH, 5, 6, has_fp ? 7 : 2, 0);
	return 0;
}

static int cuw_prepare_jit(struct cuw_region *r)
{
	struct cuw_jit_region_desc *j = &r->jit;
	u64 buckets;

	if (!j->bucket_shift) {
		j->bucket_shift = 5;
		if (!j->sub_shift)
			j->sub_shift = 1;
	}
	if (!j->max_scan_words)
		j->max_scan_words = 128;
	if (!cuw_user_span(j->code_base, j->code_size) ||
	    j->bucket_shift > 31 || j->sub_shift >= j->bucket_shift ||
	    j->max_scan_words > CUW_MAX_SCAN_WORDS ||
	    j->meta_mode > CUW_JIT_META_INLINE_HDR)
		return -EINVAL;
	buckets = ((j->code_size - 1) >> j->bucket_shift) + 1;
	if (!cuw_user_span(j->nibble_map_addr, j->nibble_map_size) ||
	    j->nibble_map_size < DIV_ROUND_UP_ULL(buckets, 2))
		return -EINVAL;
	if (j->meta_mode == CUW_JIT_META_SLOT_TABLE &&
	    (!cuw_user_span(j->meta_index_addr, j->meta_index_size) ||
	     !IS_ALIGNED(j->meta_index_addr, sizeof(u32)) ||
	     j->meta_index_size / sizeof(u32) < buckets ||
	     (j->meta_arena_size && !cuw_user_span(j->meta_arena_addr, j->meta_arena_size))))
		return -EINVAL;
	r->start = j->code_base;
	r->end = r->start + j->code_size;
	return 0;
}

static int cuw_prepare_interp(struct cuw_region *r)
{
	const struct cuw_interp_desc *d = r->interp;

	if (d->flags & ~(CUW_INTERP_F_RUN_AT_ENTRY | CUW_INTERP_F_STOP_NATIVE |
			 CUW_INTERP_F_SWITCH))
		return -EINVAL;
	if (d->flags & CUW_INTERP_F_RUN_AT_ENTRY) {
		if (d->flags & CUW_INTERP_F_SWITCH)
			return -EINVAL;
	} else {
		if (d->flags & CUW_INTERP_F_SWITCH)
			r->kind = CUW_SWITCH;
		if (d->ip_start >= d->ip_end || d->ip_end > TASK_SIZE)
			return -EINVAL;
		r->start = d->ip_start;
		r->end = d->ip_end;
	}

	return cuw_interp_validate(d);
}

static int cuw_register(unsigned int cmd, void __user *arg)
{
	struct cuw_reg_table_req req;
	struct cuw_stack_switch_desc sw;
	struct cuw_region *r;
	struct cuw_mm *state;
	u32 __user *id;
	int ret = -EFAULT;

	r = kzalloc_obj(*r, GFP_KERNEL_ACCOUNT);
	if (!r)
		return -ENOMEM;
	refcount_set(&r->refs, 1);
	switch (cmd) {
	case CUW_IOC_REG_TABLE:
		r->kind = CUW_TABLE;
		if (copy_from_user(&req, arg, sizeof(req)))
			goto out;
		id = &((struct cuw_reg_table_req __user *)arg)->id;
		ret = cuw_prepare_table(r, &req);
		break;
	case CUW_IOC_REG_SWITCH:
		r->kind = CUW_SWITCH;
		if (copy_from_user(&sw, arg, sizeof(sw)))
			goto out;
		id = &((struct cuw_stack_switch_desc __user *)arg)->id;
		ret = cuw_prepare_switch(r, &sw);
		break;
	case CUW_IOC_REG_INTERP:
		r->kind = CUW_INTERP;
		r->interp = kzalloc_obj(*r->interp, GFP_KERNEL_ACCOUNT);
		if (!r->interp) {
			ret = -ENOMEM;
			goto out;
		}
		if (copy_from_user(r->interp, arg, sizeof(*r->interp)))
			goto out;
		id = &((struct cuw_interp_desc __user *)arg)->id;
		ret = cuw_prepare_interp(r);
		break;
	default:
		r->kind = CUW_JIT;
		if (copy_from_user(&r->jit, arg, sizeof(r->jit)))
			goto out;
		id = &((struct cuw_jit_region_desc __user *)arg)->id;
		ret = cuw_prepare_jit(r);
		break;
	}
	if (ret)
		goto out;
	state = cuw_get_or_create();
	if (IS_ERR(state)) {
		ret = PTR_ERR(state);
		goto out;
	}
	ret = cuw_insert(state, r);
	if (!ret && put_user(r->id, id)) {
		cuw_remove(state, r->kind, r->id, r);
		ret = -EFAULT;
	}
out:
	cuw_region_put(r);
	return ret;
}

static int cuw_unwind_self(void __user *arg)
{
	struct cuw_unwind_self_req req = {};
	int nr;

	if (copy_from_user(&req, arg, offsetof(struct cuw_unwind_self_req, entries)))
		return -EFAULT;
	if (!req.max_entries || req.max_entries > CUW_MAX_TRACE_ENTRIES ||
	    req.flags & ~CUW_NO_FP)
		return -EINVAL;
	nr = cuw_unwind_current(req.entries, req.max_entries, req.flags, &req.status);
	if (nr < 0)
		return nr;
	req.nr_entries = nr;
	return copy_to_user(arg, &req, sizeof(req)) ? -EFAULT : 0;
}

long cuw_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *ptr = (void __user *)arg;
	struct cuw_unreg_req req;
	struct cuw_mm *state;
	enum cuw_kind kind;

	if (!current->mm)
		return -EINVAL;
	switch (cmd) {
	case CUW_IOC_REG_TABLE:
	case CUW_IOC_REG_SWITCH:
	case CUW_IOC_REG_JIT:
	case CUW_IOC_REG_INTERP:
		return cuw_register(cmd, ptr);
	case CUW_IOC_UNREG_TABLE:
	case CUW_IOC_UNREG_SWITCH:
	case CUW_IOC_UNREG_JIT:
	case CUW_IOC_UNREG_INTERP:
		if (copy_from_user(&req, ptr, sizeof(req)))
			return -EFAULT;
		kind = cmd == CUW_IOC_UNREG_TABLE ? CUW_TABLE :
		       cmd == CUW_IOC_UNREG_SWITCH ? CUW_SWITCH :
		       cmd == CUW_IOC_UNREG_JIT ? CUW_JIT : CUW_INTERP;
		state = cuw_current_mm();
		return state ? cuw_remove(state, kind, req.id, NULL) : -ENOENT;
	case CUW_IOC_UNWIND_SELF:
		return cuw_unwind_self(ptr);
	case CUW_IOC_CLEAR_ALL:
		state = cuw_current_mm();
		if (state)
			cuw_clear(state);
		return 0;
	default:
		return -ENOTTY;
	}
}
