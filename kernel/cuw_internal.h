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
#define CUW_MAX_SCAN_WORDS 4096
#define CUW_NO_FP BIT(0)
#define CUW_CACHE_BUCKETS 1021U /* prime-sized replace-on-collision rule cache */

/* Cached rule flags */
#define CUW_RC_USE_FP    BIT(0)
#define CUW_RC_HAS_FP    BIT(1)
#define CUW_RC_RA_IN_REG BIT(2)
#define CUW_RC_IS_RET    BIT(3)
#define CUW_RC_KIND_JIT  BIT(4)

struct cuw_rule_cache_entry {
	u32 seq;
	u16 flags;
	u16 pad;
	u64 gen;
	u64 ip;
	s32 cfa;
	s32 ra;
	s32 fp;
	u32 pad2;
};

enum cuw_kind {
	CUW_TABLE,
	CUW_SWITCH,
	CUW_JIT,
	CUW_INTERP,
	CUW_NR_KINDS,
};

struct cuw_mm;

/* Immutable after publication. A lookup pins the region across user faults. */
struct cuw_region {
	struct rb_node node;
	refcount_t refs;
	enum cuw_kind kind;
	u32 id;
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
u64 cuw_mm_jit_gen(struct cuw_mm *state);
struct cuw_rule_cache_entry *cuw_mm_cache(struct cuw_mm *state);
u32 cuw_mm_nr_interps(struct cuw_mm *state);
struct cuw_region *cuw_next_entry_interp(struct cuw_mm *state, unsigned long *index);
struct cuw_region *cuw_lookup(struct cuw_mm *state, enum cuw_kind kind, u64 ip);
struct cuw_region *cuw_lookup_frame(struct cuw_mm *state, u64 ip, bool allow_switch,
				    struct cuw_region **cached_jit,
				    struct cuw_region **cached_tbl,
				    bool *need_put);
void cuw_region_put(struct cuw_region *region);
void cuw_registry_exit(void);
long cuw_ioctl(struct file *file, unsigned int cmd, unsigned long arg);

struct cuw_switch_out {
	u64 ip, sp, fp;
	bool switched;
};

int cuw_interp_validate(const struct cuw_interp_desc *d);
int cuw_interp_run(const struct cuw_interp_desc *d, u64 ip, u64 sp, u64 fp,
		   u64 *entries, u32 max_entries, struct cuw_switch_out *sw_out);
int cuw_unwind_current(u64 *entries, u32 max_entries, u32 flags, u32 *used_mask);
int cuw_unwind_into_trace(struct unwind_stacktrace *trace, u32 max_entries);
int cuw_register_kfuncs(void);

#endif
