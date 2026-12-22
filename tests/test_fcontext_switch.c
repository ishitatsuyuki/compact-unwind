// SPDX-License-Identifier: GPL-2.0-only
#include <fcntl.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include "test_common.h"

/* Low to high addresses after jump_fcontext saves the nonvolatile registers.
 * The call instruction itself supplies rip.
 */
struct saved_frame {
	uintptr_t r15, r14, r13, r12, rbp, rbx, rip;
};

struct fiber {
	struct saved_frame *saved_sp;
	struct fiber *prev_fiber;
};

void jump_fcontext(struct fiber *from, struct fiber *to) asm(".Ljump_fcontext");
asm(
	".text\n"
	".type .Ljump_fcontext, @function\n"
	".Ljump_fcontext:\n"
	"	push %rbx\n"
	"	push %rbp\n"
	"	push %r12\n"
	"	push %r13\n"
	"	push %r14\n"
	"	push %r15\n"
	"	mov %rsp, (%rdi)\n"
	"	mov (%rsi), %rsp\n"
	"	pop %r15\n"
	"	pop %r14\n"
	"	pop %r13\n"
	"	pop %r12\n"
	"	pop %rbp\n"
	"	pop %rbx\n"
	"	ret\n"
	".size .Ljump_fcontext, .-.Ljump_fcontext\n"
);

struct fiber_stack {
	char space[128 * 1024];
	struct saved_frame initial;
	uintptr_t return_ip;
};

enum { DEPTH = 8 };

static _Alignas(16) struct fiber_stack stack_a, stack_b;
static struct fiber root, a, b;
static struct cuw_unwind_self_req q = { .max_entries = CUW_MAX_TRACE_ENTRIES, .flags = 1 };
static uintptr_t expected[DEPTH];
static int result = 1;

/*
 * A fresh fiber starts with a return address just as if called. On return
 * SP is 16-byte aligned for the next call. Both the VM and this trampoline
 * follow prev_fiber from the current fiber in callee-saved rbp.
 */
[[gnu::naked]]
static void fiber_return(void)
{
	asm("mov %rbp, %rdi\n"
	    "mov 8(%rbp), %rsi\n"
	    "call .Ljump_fcontext\n"
	    "ud2");
}

static void init_fiber(struct fiber *f, struct fiber *prev, struct fiber_stack *stack,
		       void (*entry)(void))
{
	f->prev_fiber = prev;
	f->saved_sp = &stack->initial;
	*f->saved_sp = (struct saved_frame) {
		.rbp = (uintptr_t)f, .rip = (uintptr_t)entry,
	};
	stack->return_ip = (uintptr_t)fiber_return;
}

[[gnu::noinline]]
static void capture(void)
{
	uintptr_t tag = (uintptr_t)CUW_FRAME_TAG_CUSTOM << CUW_FRAME_TAG_SHIFT;

	expected[0] = (uintptr_t)__builtin_return_address(0); /* fiber_b */
	expected[1] = (uintptr_t)fiber_return;
	expected[2] = tag | (uintptr_t)&b;
	expected[3] = a.saved_sp->rip; /* fiber_a */
	expected[4] = (uintptr_t)fiber_return;
	expected[5] = tag | (uintptr_t)&a;
	expected[6] = root.saved_sp->rip; /* scheduler */
	result = cuw_capture(&q);
}

static void fiber_b(void)
{
	capture();
}

static void fiber_a(void)
{
	jump_fcontext(&a, &b);
}

[[gnu::noinline]]
static void scheduler(void)
{
	expected[7] = (uintptr_t)__builtin_return_address(0); /* main */
	jump_fcontext(&root, &a);
}

int main(void)
{
	struct cuw_interp_desc d = {
		.ip_start = (uintptr_t)fiber_return, .ip_end = (uintptr_t)fiber_return + 1,
		.flags = CUW_INTERP_F_SWITCH, .nr_insns = 7, .max_frames = 1,
		.insns = {
			{ CUW_BC_LOAD_U64, 5, 2, 0, offsetof(struct fiber, prev_fiber) },
			{ CUW_BC_LOAD_U64, 6, 5, 0, offsetof(struct fiber, saved_sp) },
			{ CUW_BC_LOAD_U64, 7, 6, 0, offsetof(struct saved_frame, rbp) },
			{ CUW_BC_LOAD_U64, 5, 6, 0, offsetof(struct saved_frame, rip) },
			{ CUW_BC_ADD_IMM, 6, 6, 0, sizeof(struct saved_frame) },
			{ CUW_BC_EMIT, 0, 2, CUW_FRAME_TAG_CUSTOM, 0 },
			{ CUW_BC_SWITCH, 5, 6, 7, 0 }, /* saved call return PC */
		},
	};
	struct cuw_unreg_req u = {};
	int fd, rc = prepare();

	if (rc)
		return rc;
	init_fiber(&a, &root, &stack_a, fiber_a);
	init_fiber(&b, &a, &stack_b, fiber_b);
	fd = open(CUW_DEVICE_PATH, O_RDWR | O_CLOEXEC);
	if (fd < 0 || ioctl(fd, CUW_IOC_REG_INTERP, &d) < 0) {
		perror("CUW_IOC_REG_INTERP");
		return 1;
	}
	scheduler();
	rc = result || check_trace(&q, CUW_USED_TABLE | CUW_USED_STACK_SWITCH | CUW_USED_INTERP,
				   expected, DEPTH);
	u.id = d.id;
	if (ioctl(fd, CUW_IOC_UNREG_INTERP, &u) < 0) {
		perror("CUW_IOC_UNREG_INTERP");
		rc = 1;
	}
	close(fd);
	if (rc)
		return rc;
	printf("PASS fcontext fiber_b -> fiber_a -> scheduler -> %s without FP fallback\n",
	       __func__);
	return 0;
}
