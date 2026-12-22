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
	u64 gen;
	u64 table_gen;
	u64 switch_min;
	u64 switch_max;
	u64 jit_min;
	u64 jit_max;
	u64 jit_addrs[CUW_MAX_JIT_SLOTS];
	u32 mm_id;
	u32 next_id;
	u32 count;
	u32 kind_count[CUW_NR_KINDS];
};

static DEFINE_XARRAY(cuw_mms);
static DEFINE_MUTEX(cuw_release_lock);
static atomic64_t cuw_next_mm_id = ATOMIC64_INIT(0);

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
	/* Pair with smp_store_release() in cuw_changed(). */
	return smp_load_acquire(&state->gen);
}

/* Take both generations and switch bounds from the same registry snapshot. */
void cuw_walk_refresh(struct cuw_mm *state, struct cuw_walk *walk)
{
	if (walk->jit)
		cuw_region_put(walk->jit);
	if (walk->tables[0])
		cuw_region_put(walk->tables[0]);
	if (walk->tables[1])
		cuw_region_put(walk->tables[1]);
	guard(rwsem_read)(&state->lock);
	*walk = (struct cuw_walk) {
		.gen = state->gen,
		.table_gen = state->table_gen,
		.sw_min = state->switch_min,
		.sw_max = state->switch_max,
		.mm_id = state->mm_id,
	};
}

static void cuw_update_bounds(struct cuw_mm *state, enum cuw_kind kind)
{
	struct rb_node *first = rb_first(&state->ranges[kind]);
	struct rb_node *last = rb_last(&state->ranges[kind]);
	u64 lo = U64_MAX, hi = 0;

	if (first && last) {
		lo = rb_entry(first, struct cuw_region, node)->start;
		hi = rb_entry(last, struct cuw_region, node)->end;
	}
	if (kind == CUW_SWITCH) {
		state->switch_min = lo;
		state->switch_max = hi;
	} else if (kind == CUW_JIT) {
		WRITE_ONCE(state->jit_min, lo);
		WRITE_ONCE(state->jit_max, hi);
	}
}

u64 cuw_mm_jit_addr(struct cuw_mm *state, u32 slot)
{
	return slot < CUW_MAX_JIT_SLOTS ? READ_ONCE(state->jit_addrs[slot]) : 0;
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

	if (!READ_ONCE(state->kind_count[kind]))
		return NULL;
	down_read(&state->lock);
	region = cuw_find_locked(state, kind, ip);
	if (region)
		refcount_inc(&region->refs);
	up_read(&state->lock);
	return region;
}

/* Each cache slot owns one reference until replacement or the end of the walk. */
static struct cuw_region *cuw_lookup_cached(struct cuw_mm *state, enum cuw_kind kind,
					    u64 ip, struct cuw_region **cached)
{
	struct cuw_region *r = *cached;

	if (r && ip >= r->start && ip < r->end)
		return r;
	r = cuw_lookup(state, kind, ip);
	if (r) {
		if (*cached)
			cuw_region_put(*cached);
		*cached = r;
	}
	return r;
}

struct cuw_region *cuw_lookup_native(struct cuw_mm *state, u64 ip,
				     struct cuw_region **cached_jit,
				     struct cuw_region *cached_tbl[2])
{
	struct cuw_region *r;

	if (READ_ONCE(state->kind_count[CUW_JIT]) &&
	    ip >= READ_ONCE(state->jit_min) && ip < READ_ONCE(state->jit_max)) {
		r = cuw_lookup_cached(state, CUW_JIT, ip, cached_jit);
		if (r)
			return r;
	}
	if (cached_tbl[0] && ip >= cached_tbl[0]->start && ip < cached_tbl[0]->end)
		return cached_tbl[0];
	if (cached_tbl[1] && ip >= cached_tbl[1]->start && ip < cached_tbl[1]->end) {
		swap(cached_tbl[0], cached_tbl[1]);
		return cached_tbl[0];
	}
	r = cuw_lookup(state, CUW_TABLE, ip);
	if (r) {
		if (cached_tbl[1])
			cuw_region_put(cached_tbl[1]);
		cached_tbl[1] = cached_tbl[0];
		cached_tbl[0] = r;
	}
	return r;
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

static bool cuw_overlaps_locked(struct cuw_mm *state, enum cuw_kind kind, u64 start, u64 end)
{
	struct rb_node *node = state->ranges[kind].rb_node;

	while (node) {
		struct cuw_region *r = rb_entry(node, struct cuw_region, node);

		if (end <= r->start)
			node = node->rb_left;
		else if (start >= r->end)
			node = node->rb_right;
		else
			return true;
	}
	return false;
}

/* Each slot belongs to one registration. Excess regions decode uncached. */
static u32 cuw_alloc_jit_slot(struct cuw_mm *state, const struct cuw_jit_region_desc *j)
{
	u32 i;

	if (j->meta_arena_size < sizeof(u64) || !j->meta_arena_addr ||
	    !IS_ALIGNED(j->meta_arena_addr, sizeof(u64)))
		return CUW_MAX_JIT_SLOTS;
	for (i = 0; i < CUW_MAX_JIT_SLOTS; i++) {
		if (!state->jit_addrs[i]) {
			WRITE_ONCE(state->jit_addrs[i], j->meta_arena_addr);
			break;
		}
	}
	return i;
}

static void cuw_changed(struct cuw_mm *state, const struct cuw_region *r)
{
	/* JIT ranges shadow tables, including cached STOP rows. */
	if (r->kind == CUW_TABLE ||
	    (r->kind == CUW_JIT && cuw_overlaps_locked(state, CUW_TABLE, r->start, r->end)))
		state->table_gen++;
	/* Publish the registry and slot changes to cuw_mm_gen() readers. */
	smp_store_release(&state->gen, state->gen + 1);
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
	if (entry) {
		xa_set_mark(&state->ids, r->id, CUW_ENTRY_MARK);
	} else {
		rb_link_node(&r->node, parent, link);
		rb_insert_color(&r->node, root);
		if (r->kind == CUW_SWITCH || r->kind == CUW_JIT)
			cuw_update_bounds(state, r->kind);
		if (r->kind == CUW_JIT)
			r->jit_slot = cuw_alloc_jit_slot(state, &r->jit);
	}
	WRITE_ONCE(state->kind_count[r->kind], state->kind_count[r->kind] + 1);
	WRITE_ONCE(state->count, state->count + 1);
	cuw_changed(state, r);
	return 0;
}

static void cuw_erase(struct cuw_mm *state, struct cuw_region *r)
{
	xa_erase(&state->ids, r->id);
	if (!cuw_is_entry_interp(r)) {
		rb_erase(&r->node, &state->ranges[r->kind]);
		if (r->kind == CUW_SWITCH || r->kind == CUW_JIT)
			cuw_update_bounds(state, r->kind);
	}
	WRITE_ONCE(state->kind_count[r->kind], state->kind_count[r->kind] - 1);
	WRITE_ONCE(state->count, state->count - 1);
	if (r->kind == CUW_JIT && r->jit_slot < CUW_MAX_JIT_SLOTS)
		WRITE_ONCE(state->jit_addrs[r->jit_slot], 0);
	cuw_changed(state, r);
	cuw_region_put(r);
}

static int cuw_remove(struct cuw_mm *state, enum cuw_kind kind, u32 id,
		      struct cuw_region *expected)
{
	struct cuw_region *r;

	guard(rwsem_write)(&state->lock);
	r = xa_load(&state->ids, id);
	if (r && kind == CUW_INTERP && r->kind == CUW_SWITCH)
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
	s64 id;

	if (!state)
		return ERR_PTR(-ENOMEM);
	init_rwsem(&state->lock);
	xa_init_flags(&state->ids, XA_FLAGS_ALLOC1);
	id = atomic64_inc_return(&cuw_next_mm_id);
	state->mm_id = id <= U32_MAX ? (u32)id : 0;
	state->next_id = 1;
	state->gen = 1;
	state->table_gen = 1;
	state->switch_min = U64_MAX;
	state->jit_min = U64_MAX;
	return &state->notifier;
}

static void cuw_free_notifier(struct mmu_notifier *mn)
{
	struct cuw_mm *state = container_of(mn, struct cuw_mm, notifier);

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

/* All-inline tables can end at fre_data_off with zero FRE bytes. */
static int cuw_validate_hdr(const struct cuw_table_hdr *h, u32 size)
{
	if (h->magic != CUW_TABLE_MAGIC || h->version != CUW_TABLE_VERSION ||
	    h->arch != CUW_NATIVE_ARCH || h->total_size != size ||
	    !h->code_end || h->nr_pages != ((h->code_end - 1) >> CUW_PAGE_SHIFT) + 1 ||
	    !h->chunk_stream_size || h->nr_cdes > CUW_CDE_STOP ||
	    h->page_dir_off < sizeof(*h) || !IS_ALIGNED(h->page_dir_off, sizeof(u32)) ||
	    h->page_dir_off + (h->nr_pages + 1ULL) * sizeof(u32) > h->chunk_stream_off ||
	    h->chunk_stream_off + (u64)h->chunk_stream_size > h->cdes_off ||
	    !IS_ALIGNED(h->cdes_off, __alignof__(struct cuw_cde)) ||
	    h->cdes_off + (u64)h->nr_cdes * sizeof(struct cuw_cde) > h->fre_data_off ||
	    h->fre_data_off + (u64)h->fre_data_size > size)
		return -EINVAL;
	return 0;
}

static int cuw_prepare_table(struct cuw_region *r, const struct cuw_reg_table_req *req)
{
	u32 size = req->table_size;
	const u32 __user *dir;
	u32 first, last;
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
	if (r->hdr.code_end > req->code_size)
		return -EINVAL;
	dir = u64_to_user_ptr(req->table_addr + r->hdr.page_dir_off);
	if (copy_from_user(&first, dir, sizeof(first)) ||
	    copy_from_user(&last, dir + r->hdr.nr_pages, sizeof(last)))
		return -EFAULT;
	if (first || last != r->hdr.chunk_stream_size)
		return -EINVAL;
	r->start = req->code_base;
	r->end = r->start + req->code_size;
	r->user_addr = req->table_addr;
	return 0;
}

static int cuw_prepare_jit(struct cuw_region *r)
{
	struct cuw_jit_region_desc *j = &r->jit;
	u64 buckets, nr_words;

	if (!j->bucket_shift) {
		j->bucket_shift = 5;
		if (!j->sub_shift)
			j->sub_shift = 1;
	}
	if (!cuw_user_span(j->code_base, j->code_size) ||
	    j->bucket_shift > 31 || j->sub_shift >= j->bucket_shift)
		return -EINVAL;
	buckets = ((j->code_size - 1) >> j->bucket_shift) + 1;
	nr_words = DIV_ROUND_UP_ULL(buckets, 16);
	if (!cuw_user_span(j->nibble_map_addr, j->nibble_map_size) ||
	    j->nibble_map_size < DIV_ROUND_UP_ULL(buckets, 2))
		return -EINVAL;
	if (!cuw_user_span(j->block_head_addr, j->block_head_size) ||
	    !IS_ALIGNED(j->block_head_addr, sizeof(u32)) ||
	    j->block_head_size / sizeof(u32) < nr_words)
		return -EINVAL;
	if (!cuw_user_span(j->meta_index_addr, j->meta_index_size) ||
	    !IS_ALIGNED(j->meta_index_addr, sizeof(u32)) ||
	    j->meta_index_size / sizeof(u32) < buckets ||
	    (j->meta_arena_size && !cuw_user_span(j->meta_arena_addr, j->meta_arena_size)))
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
	case CUW_IOC_REG_JIT:
	case CUW_IOC_REG_INTERP:
		return cuw_register(cmd, ptr);
	case CUW_IOC_UNREG_TABLE:
	case CUW_IOC_UNREG_JIT:
	case CUW_IOC_UNREG_INTERP:
		if (copy_from_user(&req, ptr, sizeof(req)))
			return -EFAULT;
		kind = cmd == CUW_IOC_UNREG_TABLE ? CUW_TABLE :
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
