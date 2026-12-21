// SPDX-License-Identifier: GPL-2.0-only
#include "test_interp.h"

/* Ruby 3.2 x86-64 rb_control_frame_t fixture. rb_profile_frames advances
 * by 0x40 and reads iseq at +0x10. The oldest sentinel is excluded. */
struct control_frame {
	uintptr_t pc, sp, iseq, self, ep, block_code, bp, jit_return;
};

struct bounds {
	struct control_frame *cfp, *base_cfp;
};

int main(void)
{
	static const struct cuw_bc_insn program[] = {
		BC(LOAD_U64, 0, 5, offsetof(struct bounds, cfp)),
		BC(LOAD_U64, 1, 5, offsetof(struct bounds, base_cfp)),
		BC(JGE_REG, 0, 1, 7),
		BC(LOAD_U64, 2, 0, offsetof(struct control_frame, iseq)),
		EMIT(2, RUBY),
		BC(ADD_IMM, 0, 0, sizeof(struct control_frame)),
		BC(JMP, 0, 0, 2),
		BC(STOP, 0, 0, 0),
	};
	uintptr_t expected[8], iseq[8];
	struct control_frame stack[9] = { 0 };
	struct bounds b = { stack + 8, stack + 8 };
	int rc;

	for (int i = 7; i >= 0; i--)
		(--b.cfp)->iseq = expected[i] = (uintptr_t)&iseq[i];
	rc = run_interp(&b, program, ARRAY_SIZE(program), CUW_FRAME_TAG_RUBY,
			expected, ARRAY_SIZE(expected));
	if (!rc)
		puts("PASS YARV control frame array");
	return rc;
}
