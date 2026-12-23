// SPDX-License-Identifier: GPL-2.0-only
#include <stdio.h>
#include "cuw_agent_syscall.h"

int main(int argc, char **argv)
{
	struct arena a = { .size = 512UL << 20 };
	struct cuw_conversion c = { .opaque = &a, .alloc = bump };
	size_t size = 0;
	uint8_t *p;
	int pe, rc;
	FILE *out;

	if (argc != 3) {
		fprintf(stderr, "usage: cuw_convert INPUT OUTPUT.cuw4\n");
		return 2;
	}
	p = file_bytes(argv[1], &size);
	if (!p) {
		fprintf(stderr, "cannot read %s\n", argv[1]);
		return 1;
	}
	a.data = pages(a.size);
	pe = size >= 2 && equal(p, "MZ", 2);
	rc = pe ? cuw_pe(&c, p, size) : cuw_dwarf(&c, p, size);
	release(p, size);
	if (rc) {
		fprintf(stderr, "invalid, unsupported or empty unwind data in %s\n", argv[1]);
		return 1;
	}
	out = fopen(argv[2], "wb");
	if (!out) {
		perror(argv[2]);
		return 1;
	}
	rc = fwrite(c.table, c.table->total_size, 1, out) != 1;
	if (fclose(out) || rc) {
		perror(argv[2]);
		return 1;
	}
	printf("%s=%zu CUW4=%u %s=%u skipped=%u nr_blocks=%u stream_bytes=%u ",
	       pe ? ".pdata+.xdata" : ".eh_frame", c.source_bytes,
	       c.table->total_size, pe ? "functions" : "FDEs", c.functions,
	       c.skipped, c.table->nr_blocks, c.table->chunk_stream_size);
	printf("entries=%u bits/entry=%.2f unique_CDEs=%u dedup=%.2fx image_base=%#llx\n",
	       c.entries, 8.0 * c.table->chunk_stream_size / c.entries, c.table->nr_cdes,
	       c.table->nr_cdes ? (double)c.chunks / c.table->nr_cdes : 0.0,
	       (unsigned long long)c.image_base);
	release(a.data, a.size);
	return 0;
}
