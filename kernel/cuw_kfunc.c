// SPDX-License-Identifier: GPL-2.0
#include <linux/bpf.h>
#include <linux/btf.h>
#include <linux/btf_ids.h>
#include <linux/module.h>

#include "cuw_internal.h"

__bpf_kfunc_start_defs();

__bpf_kfunc s32 bpf_cuw_unwind_user(u64 *buf, u32 buf__sz)
{
	if (buf__sz < sizeof(*buf) || !IS_ALIGNED(buf__sz, sizeof(*buf)))
		return -EINVAL;
	return cuw_unwind_current(buf, buf__sz / sizeof(*buf), 0, NULL);
}

__bpf_kfunc_end_defs();

BTF_KFUNCS_START(cuw_kfunc_ids)
BTF_ID_FLAGS(func, bpf_cuw_unwind_user, KF_SLEEPABLE)
BTF_KFUNCS_END(cuw_kfunc_ids)

static const struct btf_kfunc_id_set cuw_kfunc_set = {
	.owner = THIS_MODULE,
	.set = &cuw_kfunc_ids,
};

int cuw_register_kfuncs(void)
{
	/*
	 * bpf_prog_type_to_kfunc_hook() maps BPF_PROG_TYPE_PERF_EVENT and
	 * BPF_PROG_TYPE_TRACING to BTF_KFUNC_HOOK_TRACING. A module may
	 * register only one set per hook. Module BTF owns its lifetime.
	 */
	return register_btf_kfunc_id_set(BPF_PROG_TYPE_TRACING, &cuw_kfunc_set);
}
