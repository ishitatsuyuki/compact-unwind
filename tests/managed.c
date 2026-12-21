// SPDX-License-Identifier: GPL-2.0-only
#include "test_common.h"

int managed_capture(void)
{
	struct cuw_unwind_self_req q = { .max_entries = CUW_MAX_TRACE_ENTRIES, .flags = 1 };
	int rc = prepare();

	if (rc)
		return rc;
	if (cuw_capture(&q))
		return 1;
	printf("managed capture status=%#x depth=%u\n", q.status, q.nr_entries);
	return check_trace(&q, CUW_USED_JIT_NIBBLEMAP, NULL, 0);
}

/* JNI static native method. The x86-64 ABI passes JNIEnv* and jclass as
 * opaque pointers. No JNI calls or JDK headers needed for this helper.
 */
int Java_TestHotSpot_capture(void *env, void *klass, int do_capture)
{
	(void)env;
	(void)klass;
	if (!do_capture)
		return 0;
	return managed_capture();
}
