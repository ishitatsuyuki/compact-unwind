// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/ftrace.h>
#include <linux/kprobes.h>
#include <linux/miscdevice.h>
#include <linux/module.h>

#include "cuw_internal.h"

static bool hook_unwind_user = true;
module_param(hook_unwind_user, bool, 0444);
MODULE_PARM_DESC(hook_unwind_user, "Redirect unwind_user for registered address spaces");

static const struct file_operations cuw_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = cuw_ioctl,
};

static struct miscdevice cuw_device = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = CUW_DEVICE_NAME,
	.fops = &cuw_fops,
};

#if defined(CONFIG_KPROBES) && defined(CONFIG_UNWIND_USER) && \
	defined(CONFIG_DYNAMIC_FTRACE_WITH_REGS) && defined(CONFIG_DYNAMIC_FTRACE_WITH_ARGS)

/* The redirected invocation can sleep long after the ftrace callback returns. */
static int notrace cuw_redirect(struct unwind_stacktrace *trace, unsigned int max_entries)
{
	int ret = cuw_unwind_into_trace(trace, max_entries);

	module_put(THIS_MODULE);
	return ret;
}

static void notrace cuw_hook(unsigned long ip, unsigned long parent_ip,
			     struct ftrace_ops *ops, struct ftrace_regs *regs)
{
	if (current->mm && cuw_current_mm() && try_module_get(THIS_MODULE))
		ftrace_regs_set_instruction_pointer(regs, (unsigned long)cuw_redirect);
}

static struct ftrace_ops cuw_ops = {
	.func = cuw_hook,
	.flags = FTRACE_OPS_FL_IPMODIFY | FTRACE_OPS_FL_SAVE_REGS |
		 FTRACE_OPS_FL_RECURSION | FTRACE_OPS_FL_RCU,
};

static bool cuw_hooked;

static int cuw_hook_init(void)
{
	struct kprobe kp = { .symbol_name = "unwind_user" };
	unsigned long addr;
	int ret;

	ret = register_kprobe(&kp);
	if (ret)
		return ret;
	addr = (unsigned long)kp.addr;
	unregister_kprobe(&kp);

	ret = ftrace_set_filter_ip(&cuw_ops, addr, 0, 1);
	if (!ret)
		ret = register_ftrace_function(&cuw_ops);
	if (ret)
		ftrace_free_filter(&cuw_ops);
	else
		cuw_hooked = true;
	return ret;
}

static void cuw_hook_exit(void)
{
	if (cuw_hooked) {
		unregister_ftrace_function(&cuw_ops);
		ftrace_free_filter(&cuw_ops);
	}
}
#else
static int cuw_hook_init(void)
{
	return -EOPNOTSUPP;
}

static void cuw_hook_exit(void)
{
}
#endif

static int __init cuw_init(void)
{
	int ret;

	ret = cuw_unwind_cache_init();
	if (ret)
		return ret;
	ret = cuw_register_kfuncs();
	if (ret) {
		cuw_unwind_cache_exit();
		return ret;
	}
	ret = misc_register(&cuw_device);
	if (ret) {
		cuw_unwind_cache_exit();
		return ret;
	}
	if (hook_unwind_user) {
		ret = cuw_hook_init();
		if (ret)
			pr_warn("unwind_user hook unavailable (%d), continuing without it\n", ret);
	}
	return 0;
}

static void __exit cuw_exit(void)
{
	cuw_hook_exit();
	misc_deregister(&cuw_device);
	cuw_registry_exit();
	cuw_unwind_cache_exit();
}

module_init(cuw_init);
module_exit(cuw_exit);

MODULE_DESCRIPTION("Compact faultable user stack unwinder");
MODULE_LICENSE("GPL");
