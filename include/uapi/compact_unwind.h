/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * Compact Out-of-Tree In-Kernel User Unwinder UAPI
 *
 * Shared between the DKMS kernel module (compact_unwind.ko), BPF programs,
 * the DWARF/PE converter, the reentrancy-safe ptrace injector/agent, and tests.
 */
#ifndef _UAPI_COMPACT_UNWIND_H
#define _UAPI_COMPACT_UNWIND_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/ioctl.h>
#else
#include <stdint.h>
#include <linux/ioctl.h>
typedef uint8_t  __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint64_t __u64;
typedef int8_t   __s8;
typedef int16_t  __s16;
typedef int32_t  __s32;
typedef int64_t  __s64;
#endif

#define CUW_DEVICE_NAME         "compact_unwind"
#define CUW_DEVICE_PATH         "/dev/compact_unwind"

#define CUW_TABLE_MAGIC         0x31575543U /* "CUW1" */
#define CUW_TABLE_VERSION       1U

#define CUW_ARCH_X86_64         1U
#define CUW_ARCH_ARM64          2U

#define CUW_CDE_NONE            0xFFFFU /* Gap / no unwind info */

/* CDE fre_type: width of per-FRE address offset relative to chunk start */
#define CUW_FRE_ADDR_U8         0U
#define CUW_FRE_ADDR_U16        1U
#define CUW_FRE_ADDR_U32        2U

/* CDE flags */
#define CUW_CDE_F_SIGNAL_FRAME  (1U << 0)
#define CUW_CDE_F_STACK_SWITCH  (1U << 1)
#define CUW_CDE_F_LEAF_RA_REG   (1U << 2)

/*
 * FRE rule byte layout:
 *   bits [1:0] : cfa_reg (CUW_CFA_REG_*)
 *   bit  [2]   : has_ra_off (if 0 on x86_64, default ra = *(cfa - 8))
 *   bit  [3]   : has_fp_off (if 0, fp is unchanged)
 *   bit  [4]   : ra_in_reg  (e.g. ARM64 LR / leaf)
 *   bits [6:5] : off_size   (CUW_OFF_S8_X8, CUW_OFF_S16_X8, CUW_OFF_S32_RAW)
 *   bit  [7]   : reserved
 */
#define CUW_CFA_REG_SP          0U
#define CUW_CFA_REG_FP          1U
#define CUW_CFA_REG_SWITCH      2U
#define CUW_CFA_REG_INVALID     3U

#define CUW_RULE_CFA_REG_MASK   0x03U
#define CUW_RULE_HAS_RA_OFF     (1U << 2)
#define CUW_RULE_HAS_FP_OFF     (1U << 3)
#define CUW_RULE_RA_IN_REG      (1U << 4)
#define CUW_RULE_OFF_SIZE_SHIFT 5U
#define CUW_RULE_OFF_SIZE_MASK  (0x03U << CUW_RULE_OFF_SIZE_SHIFT)

#define CUW_OFF_S8_X8           0U /* signed 8-bit * 8 (range -1024..+1016) */
#define CUW_OFF_S16_X8          1U /* signed 16-bit * 8 (range -262144..+262136) */
#define CUW_OFF_S32_RAW         2U /* signed 32-bit unscaled */

static inline __u8 cuw_make_rule(__u8 cfa_reg, __u8 has_ra, __u8 has_fp,
				 __u8 ra_in_reg, __u8 off_size)
{
	return (cfa_reg & CUW_RULE_CFA_REG_MASK) |
	       (has_ra ? CUW_RULE_HAS_RA_OFF : 0) |
	       (has_fp ? CUW_RULE_HAS_FP_OFF : 0) |
	       (ra_in_reg ? CUW_RULE_RA_IN_REG : 0) |
	       ((off_size & 0x3U) << CUW_RULE_OFF_SIZE_SHIFT);
}

/*
 * CUW1 Binary Table Header
 * Followed by:
 *   - struct cuw_addr_chunk addr_chunks[nr_addr_chunks] (at addr_chunks_off)
 *   - struct cuw_cde        cdes[nr_cdes]               (at cdes_off)
 *   - __u8                  fre_data[fre_data_size]     (at fre_data_off)
 */
struct cuw_table_hdr {
	__u32 magic;
	__u16 version;
	__u16 arch;
	__u32 flags;
	__u32 total_size;
	__u32 nr_addr_chunks;
	__u32 addr_chunks_off;
	__u32 nr_cdes;
	__u32 cdes_off;
	__u32 fre_data_size;
	__u32 fre_data_off;
	__u32 reserved[2];
};

/*
 * Level 1: Address-to-Chunk entry (8 bytes, sorted ascending by start_off).
 * The last entry is a sentinel with cde_idx = CUW_CDE_NONE marking code end.
 * cfa_delta is an optional additive CFA offset in 8-byte words applied to
 * SP-relative FREs, allowing body chunks with identical register saves but
 * different stack frame sizes to share a single CDE.
 */
struct cuw_addr_chunk {
	__u32 start_off;
	__u16 cde_idx;
	__u16 cfa_delta;
};

/*
 * Level 2: Deduplicated Chunk Descriptor Entry (8 bytes).
 */
struct cuw_cde {
	__u32 fre_off;
	__u16 nr_fres;
	__u8  fre_type;
	__u8  flags;
};

/* =========================================================================
 * Stack-Switch Descriptors (sigaltstack, Wine PE/Unix, future Go/ARM64 DBT)
 * ========================================================================= */

enum cuw_switch_kind {
	CUW_SWITCH_SIGALTSTACK = 1,
	CUW_SWITCH_WINE_UNIX   = 2,
	CUW_SWITCH_GO_STACK    = 3, /* Go g0 <-> goroutine gobuf */
	CUW_SWITCH_ARM64_DBT   = 4, /* Reserved for ARM64 DBT trampolines */
	CUW_SWITCH_COROUTINE   = 5, /* User-space coroutines / ucontext_t / green threads */
};

enum cuw_switch_base_src {
	CUW_BASE_SP       = 0, /* base = state->sp + base_off */
	CUW_BASE_FP       = 1, /* base = state->fp + base_off */
	CUW_BASE_TLS_FS   = 2, /* base = task fsbase + base_off (x86_64 TLS) */
	CUW_BASE_TLS_GS   = 3, /* base = task gsbase + base_off (Wine TEB / GS) */
	CUW_BASE_ABS_ADDR = 4, /* base = abs_addr + base_off */
};

#define CUW_SWITCH_F_DEREF1     (1U << 0) /* base = *(u64 *)base + deref1_off */
#define CUW_SWITCH_F_DEREF2     (1U << 1) /* base = *(u64 *)base + deref2_off */
#define CUW_SWITCH_F_HAS_FP     (1U << 2) /* restore fp from *(base + fp_off) */
#define CUW_SWITCH_F_SIGNAL     (1U << 3) /* marks signal-frame transition */

struct cuw_stack_switch_desc {
	__u64 ip_start;
	__u64 ip_end;
	__u64 abs_addr;   /* used only when base_src == CUW_BASE_ABS_ADDR */
	__u32 kind;       /* enum cuw_switch_kind */
	__u32 flags;      /* CUW_SWITCH_F_* */
	__u32 base_src;   /* enum cuw_switch_base_src */
	__s32 base_off;
	__s32 deref1_off;
	__s32 deref2_off;
	__s32 ip_off;
	__s32 sp_off;
	__s32 fp_off;
	__u32 id;         /* out: assigned descriptor id (or in for unreg) */
};

/* =========================================================================
 * JIT NibbleMap Metadata Region (Non-Binary-Search, Zero GC Load Barrier)
 * ========================================================================= */

#define CUW_JIT_META_SLOT_TABLE   0U /* meta_index[bucket] -> inline rule or meta_arena offset */
#define CUW_JIT_META_INLINE_HDR   1U /* native header at method_start + inline_hdr_off */

/*
 * meta_index[start_bucket] encoding (32-bit u32):
 *   If bit 31 (CUW_JIT_META_INLINE_BIT) == 1:
 *     Fast-path inline unwind rule (no extra memory dereference!):
 *       bit  [31]    : 1 (inline)
 *       bit  [30]    : use_fp (0 = SP-relative, 1 = FP-relative)
 *       bit  [29]    : has_fp (1 = restore saved FP from CFA + fp_off)
 *       bits [28:17] : cfa_off_words (12-bit unsigned, * 8 bytes => up to 32760B)
 *       bits [16:9]  : fp_off_neg_words (8-bit unsigned, fp_off = -(val * 8))
 *       bits [8:0]   : prolog_len (9-bit unsigned, bytes; if pc - start < prolog_len,
 *                      fallback to entry rule CFA = SP + 8)
 *   If bit 31 == 0 and value != 0:
 *     Byte offset (in 4-byte units or raw bytes, here raw byte offset) into
 *     meta_arena pointing to struct cuw_jit_method_meta.
 *   Value == 0:
 *     No metadata registered for this bucket.
 */
#define CUW_JIT_META_INLINE_BIT         (1U << 31)
#define CUW_JIT_INLINE_USE_FP           (1U << 30)
#define CUW_JIT_INLINE_HAS_FP           (1U << 29)
#define CUW_JIT_INLINE_CFA_SHIFT        17U
#define CUW_JIT_INLINE_CFA_MASK         0xFFFU
#define CUW_JIT_INLINE_FP_SHIFT         9U
#define CUW_JIT_INLINE_FP_MASK          0xFFU
#define CUW_JIT_INLINE_PROLOG_MASK      0x1FFU

static inline __u32 cuw_jit_make_inline(__u8 use_fp, __u8 has_fp,
					__u16 cfa_off_words,
					__u8 fp_off_neg_words,
					__u16 prolog_len)
{
	return CUW_JIT_META_INLINE_BIT |
	       (use_fp ? CUW_JIT_INLINE_USE_FP : 0U) |
	       (has_fp ? CUW_JIT_INLINE_HAS_FP : 0U) |
	       (((__u32)(cfa_off_words & CUW_JIT_INLINE_CFA_MASK)) << CUW_JIT_INLINE_CFA_SHIFT) |
	       (((__u32)(fp_off_neg_words & CUW_JIT_INLINE_FP_MASK)) << CUW_JIT_INLINE_FP_SHIFT) |
	       ((__u32)(prolog_len & CUW_JIT_INLINE_PROLOG_MASK));
}

/*
 * Out-of-line multi-FRE JIT method descriptor in meta_arena.
 * Immediately followed by nr_fres compact FREs encoded using fre_type.
 */
struct cuw_jit_method_meta {
	__u32 code_size;
	__u16 nr_fres;
	__u8  fre_type;  /* CUW_FRE_ADDR_U8 / U16 / U32 */
	__u8  flags;     /* CUW_CDE_F_* */
};

struct cuw_jit_region_desc {
	__u64 code_base;
	__u64 code_size;
	__u64 nibble_map_addr; /* user VA of flat native nibble map */
	__u64 nibble_map_size;
	__u64 meta_index_addr; /* user VA of u32 meta_index[nr_buckets] */
	__u64 meta_index_size;
	__u64 meta_arena_addr; /* user VA of out-of-line cuw_jit_method_meta pool */
	__u64 meta_arena_size;
	__u32 bucket_shift;    /* default 5 (32-byte buckets) */
	__u32 sub_shift;       /* default 1 (2-byte alignment inside bucket) */
	__u32 meta_mode;       /* CUW_JIT_META_SLOT_TABLE or CUW_JIT_META_INLINE_HDR */
	__u32 max_scan_words;  /* max 64-bit nibble words to scan backwards (default 128) */
	__s32 inline_hdr_off;  /* for CUW_JIT_META_INLINE_HDR */
	__u32 flags;
	__u32 id;              /* out: assigned region id */
	__u32 reserved;
};

/* =========================================================================
 * Programmable Interpreter Frame Walker (Bounded Register Bytecode VM)
 *
 * Allows arbitrary interpreter frame layouts (CPython _PyInterpreterFrame
 * linked lists, Lua CallInfo lists, Ruby YARV contiguous CFP arrays, PHP
 * Zend execute_data, etc.) to be walked safely in kernel faultable context
 * without hardcoding per-interpreter C code in the kernel.
 * ========================================================================= */

#define CUW_INTERP_MAX_INSNS    64U
#define CUW_INTERP_MAX_STEPS    1024U
#define CUW_INTERP_NR_REGS      8U

/*
 * Register conventions on bytecode VM entry:
 *   r0 = triggering native IP (or topmost IP if RUN_AT_ENTRY)
 *   r1 = triggering native SP
 *   r2 = triggering native FP
 *   r3 = task fsbase (x86_64 TLS)
 *   r4 = task gsbase (x86_64 GS)
 *   r5 = desc->root_addr (runtime-supplied global/thread root pointer)
 *   r6 = 0
 *   r7 = 0
 */
enum cuw_bc_op {
	CUW_BC_STOP      = 0,  /* halt interpreter walk */
	CUW_BC_MOV_IMM   = 1,  /* r[dst] = (s64)imm */
	CUW_BC_MOV       = 2,  /* r[dst] = r[src] */
	CUW_BC_ADD_IMM   = 3,  /* r[dst] = r[src] + (s64)imm */
	CUW_BC_ADD_REG   = 4,  /* r[dst] = r[src] + r[aux] */
	CUW_BC_SUB_REG   = 5,  /* r[dst] = r[src] - r[aux] */
	CUW_BC_AND_IMM   = 6,  /* r[dst] = r[src] & (u64)(u32)imm */
	CUW_BC_SHR_IMM   = 7,  /* r[dst] = r[src] >> (imm & 63) */
	CUW_BC_SHL_IMM   = 8,  /* r[dst] = r[src] << (imm & 63) */
	CUW_BC_LOAD_U8   = 9,  /* r[dst] = *(u8  __user *)(r[src] + imm) */
	CUW_BC_LOAD_U16  = 10, /* r[dst] = *(u16 __user *)(r[src] + imm) */
	CUW_BC_LOAD_U32  = 11, /* r[dst] = *(u32 __user *)(r[src] + imm) */
	CUW_BC_LOAD_U64  = 12, /* r[dst] = *(u64 __user *)(r[src] + imm) */
	CUW_BC_JZ        = 13, /* if (r[src] == 0) pc = (u32)imm */
	CUW_BC_JNZ       = 14, /* if (r[src] != 0) pc = (u32)imm */
	CUW_BC_JEQ_REG   = 15, /* if (r[dst] == r[src]) pc = (u32)imm */
	CUW_BC_JNE_REG   = 16, /* if (r[dst] != r[src]) pc = (u32)imm */
	CUW_BC_JGE_REG   = 17, /* if (r[dst] >= r[src]) pc = (u32)imm (unsigned) */
	CUW_BC_JMP       = 18, /* pc = (u32)imm */
	CUW_BC_EMIT      = 19, /* emit frame: (r[src] & ~tag_mask) | ((u64)aux << 56) */
	CUW_BC_OR_IMM    = 20, /* r[dst] = r[src] | (u64)(u32)imm */
	CUW_BC_SWITCH    = 21, /* switch stack: ip=r[dst], sp=r[src], fp=r[aux] */
	CUW_BC_MAX_OP,
};

struct cuw_bc_insn {
	__u8  op;
	__u8  dst;
	__u8  src;
	__u8  aux;
	__s32 imm;
};

#define CUW_INTERP_F_RUN_AT_ENTRY (1U << 0) /* run once at unwind start regardless of IP */
#define CUW_INTERP_F_STOP_NATIVE  (1U << 1) /* stop native walk after interpreter frames */
#define CUW_INTERP_F_SWITCH       (1U << 2) /* register as a programmable stack-switch bytecode */

/* High-byte frame tag convention for emitted interpreter frames (aux in CUW_BC_EMIT) */
#define CUW_FRAME_TAG_SHIFT       56U
#define CUW_FRAME_TAG_PYTHON      0x81U
#define CUW_FRAME_TAG_LUA         0x82U
#define CUW_FRAME_TAG_RUBY        0x83U
#define CUW_FRAME_TAG_CUSTOM      0x8FU

struct cuw_interp_desc {
	__u64 ip_start;         /* [ip_start, ip_end) native trigger range (0 if RUN_AT_ENTRY) */
	__u64 ip_end;
	__u64 root_addr;        /* initial value loaded into r5 */
	__u32 flags;            /* CUW_INTERP_F_* */
	__u32 nr_insns;         /* <= CUW_INTERP_MAX_INSNS */
	__u32 max_frames;       /* max interpreter frames to emit per unwind (0 = default 64) */
	__u32 id;               /* out: assigned descriptor id */
	struct cuw_bc_insn insns[CUW_INTERP_MAX_INSNS];
};

/* =========================================================================
 * IOCTL Interface (/dev/compact_unwind)
 * ========================================================================= */

struct cuw_reg_table_req {
	__u64 code_base;       /* runtime VA base that chunk start_off is relative to */
	__u64 code_size;       /* VA span of executable mapping */
	__u64 table_addr;      /* user VA of CUW1 table blob */
	__u32 table_size;      /* byte size of CUW1 table blob */
	__u32 flags;
	__u32 id;              /* out: assigned table id */
	__u32 reserved;
};

struct cuw_unreg_req {
	__u32 id;
	__u32 reserved;
};

#define CUW_MAX_TRACE_ENTRIES   128U

struct cuw_unwind_self_req {
	__u32 max_entries;     /* in: capacity of entries[] (<= CUW_MAX_TRACE_ENTRIES) */
	__u32 nr_entries;      /* out: number of captured IPs */
	__u32 flags;           /* in: 0 = default, bit 0 = disable FP fallback */
	__u32 status;          /* out: bitmask of unwinders used (CUW_USED_*) */
	__u64 entries[CUW_MAX_TRACE_ENTRIES];
};

#define CUW_USED_TABLE          (1U << 0)
#define CUW_USED_JIT_NIBBLEMAP  (1U << 1)
#define CUW_USED_STACK_SWITCH   (1U << 2)
#define CUW_USED_FP_FALLBACK    (1U << 3)
#define CUW_USED_INTERP         (1U << 4)

#define CUW_IOC_MAGIC           'U'
#define CUW_IOC_REG_TABLE       _IOWR(CUW_IOC_MAGIC, 1, struct cuw_reg_table_req)
#define CUW_IOC_UNREG_TABLE     _IOW(CUW_IOC_MAGIC,  2, struct cuw_unreg_req)
#define CUW_IOC_REG_SWITCH      _IOWR(CUW_IOC_MAGIC, 3, struct cuw_stack_switch_desc)
#define CUW_IOC_UNREG_SWITCH    _IOW(CUW_IOC_MAGIC,  4, struct cuw_unreg_req)
#define CUW_IOC_REG_JIT         _IOWR(CUW_IOC_MAGIC, 5, struct cuw_jit_region_desc)
#define CUW_IOC_UNREG_JIT       _IOW(CUW_IOC_MAGIC,  6, struct cuw_unreg_req)
#define CUW_IOC_UNWIND_SELF     _IOWR(CUW_IOC_MAGIC, 7, struct cuw_unwind_self_req)
#define CUW_IOC_CLEAR_ALL       _IO(CUW_IOC_MAGIC,   8)
#define CUW_IOC_REG_INTERP      _IOWR(CUW_IOC_MAGIC, 9, struct cuw_interp_desc)
#define CUW_IOC_UNREG_INTERP    _IOW(CUW_IOC_MAGIC, 10, struct cuw_unreg_req)

#endif /* _UAPI_COMPACT_UNWIND_H */
