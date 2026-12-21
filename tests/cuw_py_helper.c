// SPDX-License-Identifier: GPL-2.0-only
#include "test_interp.h"

/* CPython 3.12 x86-64. See objdump -d --disassemble=PyThreadState_GetFrame
 * and PyFrame_GetBack in deck-dev's /usr/bin/python3.12. PyDLL holds the GIL. */
extern void *PyThreadState_Get(void);
enum { CFRAME = 56, CURRENT = 0, CODE = 0, PREVIOUS = 8, OWNER = 70, SHIM = 3 };

int python_capture(const uintptr_t *expected, unsigned int depth)
{
	static const struct cuw_bc_insn program[] = {
		BC(LOAD_U64, 0, 5, CFRAME),
		BC(LOAD_U64, 0, 0, CURRENT),
		BC(MOV_IMM, 1, 0, SHIM),
		BC(JZ, 0, 0, 10),              /* 3: loop */
		BC(LOAD_U8, 2, 0, OWNER),
		BC(JEQ_REG, 2, 1, 8),
		BC(LOAD_U64, 2, 0, CODE),
		EMIT(2, PYTHON),
		BC(LOAD_U64, 0, 0, PREVIOUS),  /* 8: next */
		BC(JMP, 0, 0, 3),
		BC(STOP, 0, 0, 0),
	};
	void *ts = PyThreadState_Get();
	void *cf = (void *)pointer_at(ts, CFRAME);
	const unsigned char *frame = (void *)pointer_at(cf, CURRENT);
	unsigned int i = 0, shims = 0;

	/* Cross-check the private layout against the public Python frame chain. */
	while (frame && i + shims < CUW_MAX_TRACE_ENTRIES) {
		if (frame[OWNER] == SHIM)
			shims++;
		else if (i == depth || pointer_at(frame, CODE) != expected[i++])
			break;
		frame = (void *)pointer_at(frame, PREVIOUS);
	}
	if (frame || i != depth || !shims) {
		fprintf(stderr, "unexpected CPython frame layout (%u frames, %u shims)\n", i, shims);
		return 1;
	}
	return run_interp(ts, program, ARRAY_SIZE(program), CUW_FRAME_TAG_PYTHON, expected, depth);
}
