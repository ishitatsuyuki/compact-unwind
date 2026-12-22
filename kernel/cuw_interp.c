// SPDX-License-Identifier: GPL-2.0
#include <linux/sched.h>
#include <linux/uaccess.h>

#include "cuw_internal.h"

static bool cuw_interp_load(u64 addr, u32 width, u64 *value)
{
	const void __user *ptr = u64_to_user_ptr(addr);

	if (addr >= TASK_SIZE || width > TASK_SIZE - addr)
		return false;

	switch (width) {
	case 1:
		return !get_user(*value, (const u8 __user *)ptr);
	case 2:
		return !get_user(*value, (const u16 __user *)ptr);
	case 4:
		return !get_user(*value, (const u32 __user *)ptr);
	case 8:
		return !get_user(*value, (const u64 __user *)ptr);
	default:
		return false;
	}
}

int cuw_interp_validate(const struct cuw_interp_desc *d)
{
	u32 i;

	if (!d->nr_insns || d->nr_insns > CUW_INTERP_MAX_INSNS)
		return -EINVAL;
	for (i = 0; i < d->nr_insns; i++) {
		const struct cuw_bc_insn *insn = &d->insns[i];

		if (insn->op >= CUW_BC_MAX_OP || insn->dst >= CUW_INTERP_NR_REGS ||
		    insn->src >= CUW_INTERP_NR_REGS)
			return -EINVAL;
		switch (insn->op) {
		case CUW_BC_SWITCH:
			if (!(d->flags & CUW_INTERP_F_SWITCH) ||
			    (insn->imm & ~CUW_BC_SWITCH_EXACT_IP))
				return -EINVAL;
			fallthrough;
		case CUW_BC_ADD_REG:
		case CUW_BC_SUB_REG:
			if (insn->aux >= CUW_INTERP_NR_REGS)
				return -EINVAL;
			break;
		case CUW_BC_JZ:
		case CUW_BC_JNZ:
		case CUW_BC_JEQ_REG:
		case CUW_BC_JNE_REG:
		case CUW_BC_JGE_REG:
		case CUW_BC_JMP:
			if (insn->imm < 0 || (u32)insn->imm >= d->nr_insns)
				return -EINVAL;
			break;
		}
	}
	return 0;
}

/* The registry validates every instruction and pins the immutable program. */
int cuw_interp_run(const struct cuw_interp_desc *d, u64 ip, u64 sp, u64 fp,
		   u64 *entries, u32 max_entries, struct cuw_switch_out *sw_out)
{
	u64 r[CUW_INTERP_NR_REGS] = {
		[0] = ip, [1] = sp, [2] = fp,
#ifdef CONFIG_X86_64
		[3] = current->thread.fsbase,
		[4] = current->thread.gsbase,
#endif
		[5] = d->root_addr,
	};
	u32 limit = min(max_entries, d->max_frames ?: 64U);
	u32 emitted = 0, pc = 0, step;

	if (sw_out)
		sw_out->switched = false;
	for (step = 0; step < CUW_INTERP_MAX_STEPS && pc < d->nr_insns; step++) {
		const struct cuw_bc_insn *insn = &d->insns[pc++];
		u64 src = r[insn->src];
		u64 *dst = &r[insn->dst];
		s32 imm = insn->imm;
		u8 aux = insn->aux;

		switch (insn->op) {
		case CUW_BC_MOV_IMM:
			*dst = (s64)imm;
			break;
		case CUW_BC_MOV:
			*dst = src;
			break;
		case CUW_BC_ADD_IMM:
			*dst = src + (s64)imm;
			break;
		case CUW_BC_ADD_REG:
			*dst = src + r[aux];
			break;
		case CUW_BC_SUB_REG:
			*dst = src - r[aux];
			break;
		case CUW_BC_AND_IMM:
			*dst = src & (u32)imm;
			break;
		case CUW_BC_OR_IMM:
			*dst = src | (u32)imm;
			break;
		case CUW_BC_SHR_IMM:
			*dst = src >> (imm & 63);
			break;
		case CUW_BC_SHL_IMM:
			*dst = src << (imm & 63);
			break;
		case CUW_BC_LOAD_U8:
		case CUW_BC_LOAD_U16:
		case CUW_BC_LOAD_U32:
		case CUW_BC_LOAD_U64:
			if (!cuw_interp_load(src + (s64)imm, 1U << (insn->op - CUW_BC_LOAD_U8),
					     dst))
				return -EFAULT;
			break;
		case CUW_BC_JZ:
			if (!src)
				pc = imm;
			break;
		case CUW_BC_JNZ:
			if (src)
				pc = imm;
			break;
		case CUW_BC_JEQ_REG:
			if (*dst == src)
				pc = imm;
			break;
		case CUW_BC_JNE_REG:
			if (*dst != src)
				pc = imm;
			break;
		case CUW_BC_JGE_REG:
			if (*dst >= src)
				pc = imm;
			break;
		case CUW_BC_JMP:
			pc = imm;
			break;
		case CUW_BC_EMIT:
			/* A switch may follow even when the emission budget is exhausted. */
			if (emitted == limit)
				break;
			if (aux)
				src = (src & GENMASK_ULL(CUW_FRAME_TAG_SHIFT - 1, 0)) |
				      ((u64)aux << CUW_FRAME_TAG_SHIFT);
			entries[emitted++] = src;
			if (!sw_out && emitted == limit)
				return emitted;
			break;
		case CUW_BC_SWITCH:
			if (!sw_out || !*dst || *dst >= TASK_SIZE || !src || src >= TASK_SIZE ||
			    !IS_ALIGNED(src, 8))
				return -EINVAL;
			sw_out->ip = *dst;
			sw_out->sp = src;
			sw_out->fp = r[aux];
			sw_out->exact_ip = imm & CUW_BC_SWITCH_EXACT_IP;
			sw_out->switched = true;
			return emitted;
		case CUW_BC_STOP:
		default:
			return emitted;
		}
	}
	return pc < d->nr_insns ? -ELOOP : (int)emitted;
}
