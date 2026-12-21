// SPDX-License-Identifier: GPL-2.0-only
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "cuw_agent.h"
#include "symbolize.h"

int main(int argc, char **argv)
{
	struct cuw_unwind_self_req trace = { .max_entries = CUW_MAX_TRACE_ENTRIES };
	char *end;
	unsigned long pid;
	int i, rc;

	if (argc == 2 && !strcmp(argv[1], "self")) {
		rc = cuw_refresh();
		if (rc >= 0)
			rc = cuw_capture(&trace);
		if (rc < 0) {
			fprintf(stderr, "unwind failed (%d) via %s\n", rc, CUW_DEVICE_PATH);
			return 1;
		}
		printf("status=%#x\n", trace.status);
		return cuw_symbolize(getpid(), trace.entries, trace.nr_entries, NULL);
	}
	if (argc < 4 || strcmp(argv[1], "symbols") || argc > 3 + (int)CUW_MAX_TRACE_ENTRIES)
		goto usage;
	pid = strtoul(argv[2], &end, 10);
	if (!pid || pid > INT32_MAX || *end)
		goto usage;
	for (i = 3; i < argc; i++) {
		trace.entries[i - 3] = strtoull(argv[i], &end, 16);
		if (*end || end == argv[i])
			goto usage;
		trace.nr_entries++;
	}
	return cuw_symbolize(pid, trace.entries, trace.nr_entries, getenv("CUW_JITDUMP"));
usage:
	fprintf(stderr, "usage: cuw_prof self | cuw_prof symbols PID HEX_IP...\n");
	return 2;
}
