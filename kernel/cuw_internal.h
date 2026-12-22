/* SPDX-License-Identifier: GPL-2.0 */
#ifndef CUW_INTERNAL_H
#define CUW_INTERNAL_H

#include <linux/fs.h>
#include <linux/rbtree.h>
#include <linux/refcount.h>
#include <linux/unwind_user_types.h>
#include <uapi/compact_unwind.h>

#if defined(CONFIG_X86_64)
#define CUW_NATIVE_ARCH CUW_ARCH_X86_64
#elif defined(CONFIG_ARM64)
#define CUW_NATIVE_ARCH CUW_ARCH_ARM64
#else
#error "compact_unwind requires x86-64 or arm64"
#endif

#define CUW_MAX_STACK_SWITCHES 16
#define CUW_NO_FP BIT(0)
#define CUW_CACHE_SETS_SHIFT 12U
#define CUW_CACHE_SETS (1U << CUW_CACHE_SETS_SHIFT)
#define CUW_RANGE_SETS_SHIFT 9U
#define CUW_RANGE_SETS (1U << CUW_RANGE_SETS_SHIFT)
#define CUW_RANGE_BLOCK_SHIFT 6U
#define CUW_MAX_JIT_SLOTS 64U

/* Cached rule flags (bits 8..13 hold the 6-bit JIT slot index) */
#define CUW_RC_USE_FP         BIT(0)
#define CUW_RC_HAS_FP         BIT(1)
#define CUW_RC_RA_IN_REG      BIT(2)
#define CUW_RC_SIGNAL         BIT(3)
#define CUW_RC_STOP           BIT(4)
#define CUW_RC_JIT            BIT(5)
#define CUW_RC_NO_RULE        BIT(6)
#define CUW_RC_JIT_SLOT_SHIFT 8U
#define CUW_RC_JIT_SLOT_MASK  0x3FU

/* Two 32-byte entries pack into one 64-byte cache line (per-CPU, 2-way). */
struct cuw_rule_cache_entry {
	u32 mm_id;
	u32 mm_gen;
	u64 ip;
	u64 jit_gen;
	u16 flags;
	s16 cfa;
	s16 ra;
	s16 fp;
};

static_assert(sizeof(struct cuw_rule_cache_entry) == 32);

struct cuw_rule_cache_set {
	struct cuw_rule_cache_entry way[2];
} __aligned(64);

/* Two 32-byte range entries pack into one 64-byte cache line (per-CPU, 2-way). */
struct cuw_range_entry {
	u64 start;
	u32 len;
	u32 mm_id;
	u32 tbl_gen;
	u16 flags;
	s16 cfa;
	s16 ra;
	s16 fp;
	u32 pad;
};

static_assert(sizeof(struct cuw_range_entry) == 32);

struct cuw_range_set {
	struct cuw_range_entry way[2];
} __aligned(64);

struct cuw_pcpu_cache {
	struct cuw_rule_cache_set sets[CUW_CACHE_SETS];
	struct cuw_range_set ranges[CUW_RANGE_SETS];
	u8 rr[CUW_CACHE_SETS];
	u8 range_rr[CUW_RANGE_SETS];
};

enum cuw_kind {
	CUW_TABLE,
	CUW_SWITCH,
	CUW_JIT,
	CUW_INTERP,
	CUW_NR_KINDS,
};

struct cuw_mm;

struct cuw_walk {
	u64 gen, table_gen;
	u64 sw_min, sw_max;
	u32 mm_id;
	struct cuw_region *jit, *tables[2];
};

/* Immutable after publication. A lookup pins the region across user faults. */
struct cuw_region {
	struct rb_node node;
	refcount_t refs;
	enum cuw_kind kind;
	u32 id;
	u32 jit_slot;
	u64 start;
	u64 end;
	union {
		struct {
			struct cuw_table_hdr hdr;
			u64 user_addr;
		};
		struct cuw_jit_region_desc jit;
		struct cuw_interp_desc *interp;
	};
};

struct cuw_mm *cuw_current_mm(void);
u64 cuw_mm_gen(struct cuw_mm *state);
void cuw_walk_refresh(struct cuw_mm *state, struct cuw_walk *walk);
u64 cuw_mm_jit_addr(struct cuw_mm *state, u32 slot);
int cuw_unwind_cache_init(void);
void cuw_unwind_cache_exit(void);
u32 cuw_mm_nr_interps(struct cuw_mm *state);
struct cuw_region *cuw_next_entry_interp(struct cuw_mm *state, unsigned long *index);
struct cuw_region *cuw_lookup(struct cuw_mm *state, enum cuw_kind kind, u64 ip);
struct cuw_region *cuw_lookup_native(struct cuw_mm *state, u64 ip,
				     struct cuw_region **cached_jit,
				     struct cuw_region *cached_tbl[2]);
void cuw_region_put(struct cuw_region *region);
void cuw_registry_exit(void);
long cuw_ioctl(struct file *file, unsigned int cmd, unsigned long arg);

struct cuw_switch_out {
	u64 ip, sp, fp;
	bool switched, exact_ip;
};

int cuw_interp_validate(const struct cuw_interp_desc *d);
int cuw_interp_run(const struct cuw_interp_desc *d, u64 ip, u64 sp, u64 fp,
		   u64 *entries, u32 max_entries, struct cuw_switch_out *sw_out);
int cuw_unwind_current(u64 *entries, u32 max_entries, u32 flags, u32 *used_mask);
int cuw_unwind_into_trace(struct unwind_stacktrace *trace, u32 max_entries);
int cuw_register_kfuncs(void);

#endif
