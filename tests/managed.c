// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <dlfcn.h>
#include <string.h>
#include <unistd.h>
#include "test_common.h"

static int managed_callers(const struct cuw_unwind_self_req *q)
{
	char path[64], line[1024];
	int hot[CUW_MAX_TRACE_ENTRIES] = { 0 };
	int wrapper[CUW_MAX_TRACE_ENTRIES] = { 0 };
	FILE *map;

	snprintf(path, sizeof(path), "/tmp/perf-%d.map", getpid());
	map = fopen(path, "r");
	if (!map)
		return 1;
	while (fgets(line, sizeof(line), map)) {
		unsigned long start, size;
		int *hits;

		if (strstr(line, "TestHotSpot.hot(") || strstr(line, "Program::Hot("))
			hits = hot;
		else if (strstr(line, "TestHotSpot.capture("))
			hits = wrapper;
		else
			continue;
		if (sscanf(line, "%lx %lx", &start, &size) != 2)
			continue;
		for (unsigned int i = 0; i < q->nr_entries; i++)
			if (q->entries[i] > start && q->entries[i] - start <= size)
				hits[i] = 1;
	}
	fclose(map);
	for (unsigned int i = 1; i < q->nr_entries; i++)
		if (hot[i] && (wrapper[i - 1] || hot[i - 1]))
			return 0;
	fprintf(stderr, "missing managed caller sequence\n");
	for (unsigned int i = 0; i < q->nr_entries; i++)
		fprintf(stderr, "  %#lx\n", (uintptr_t)q->entries[i]);
	return 1;
}

int managed_capture(void)
{
	struct cuw_unwind_self_req q = { .max_entries = CUW_MAX_TRACE_ENTRIES, .flags = 1 };
	int rc = prepare();

	if (rc)
		return rc;
	if (cuw_capture(&q))
		return 1;
	printf("managed capture status=%#x depth=%u\n", q.status, q.nr_entries);
	return check_trace(&q, CUW_USED_JIT_NIBBLEMAP, NULL, 0) || managed_callers(&q);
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

/* LuaJIT compiles the FFI call in the loop. Only sample the final iteration. */
int luajit_capture(int remaining, uintptr_t start, uintptr_t end)
{
	struct cuw_unwind_self_req q = { .max_entries = CUW_MAX_TRACE_ENTRIES, .flags = 1 };
	int rc;

	if (remaining || !start)
		return 0;
	rc = prepare();
	if (rc)
		return rc;
	if (cuw_capture(&q) || check_trace(&q, CUW_USED_JIT_NIBBLEMAP, NULL, 0))
		return 1;
	for (unsigned i = 0; i + 1 < q.nr_entries; i++)
		if (start < q.entries[i] && q.entries[i] <= end) {
			Dl_info caller;
			void *ip = (void *)(uintptr_t)q.entries[i + 1];

			if (!dladdr(ip, &caller) || !caller.dli_sname ||
			    strcmp(caller.dli_sname, "lua_pcall")) {
				fprintf(stderr, "expected lua_pcall, got %p\n", ip);
				return 1;
			}
			printf("PASS LuaJIT trace %#lx -> lua_pcall\n", (uintptr_t)q.entries[i]);
			return 0;
		}
	fprintf(stderr, "no unwind through LuaJIT trace [%#lx, %#lx)\n", start, end);
	return 1;
}
