// SPDX-License-Identifier: GPL-2.0-only
#include <stdio.h>
#include "symbolize.h"
#include "cuw_agent_syscall.h"
#include "records.h"

struct result {
	const uint64_t *entries;
	unsigned int nr;
	char names[CUW_MAX_TRACE_ENTRIES][512];
};

static void match(void *arg, const struct symbol *s)
{
	struct result *r = arg;
	unsigned int i;

	for (i = 0; i < r->nr; i++) {
		uint64_t offset = r->entries[i] - s->addr;

		if (offset < s->size || !offset)
			snprintf(r->names[i], sizeof(r->names[i]), "%.*s+%#llx",
				 (int)(s->length > 480 ? 480 : s->length), s->name,
				 (unsigned long long)offset);
	}
}

int cuw_symbolize(unsigned int pid, const uint64_t *entries, unsigned int nr,
		  const char *dump)
{
	struct result result = { .entries = entries, .nr = nr };
	char path[64], line[8192];
	struct mapping m;
	FILE *maps;
	unsigned int i;
	size_t len;

	if (nr > CUW_MAX_TRACE_ENTRIES)
		return 1;
	snprintf(path, sizeof(path), "/proc/%u/maps", pid);
	maps = fopen(path, "r");
	if (!maps) {
		perror(path);
		return 1;
	}
	uint64_t prev_base = 0;
	char prev_name[256] = { 0 };

	while (fgets(line, sizeof(line), maps)) {
		struct elf_image elf;
		char *p = line;
		uint8_t *file;
		const char *base_name = NULL;

		if (next_mapping(&p, &m) != 1)
			continue;
		if (*m.path == '/' && m.offset == 0) {
			const char *slash = m.path;
			for (p = (char *)m.path; *p; p++)
				if (*p == '/')
					slash = p + 1;
			prev_base = m.start;
			snprintf(prev_name, sizeof(prev_name), "%s", slash);
		}
		if (!m.executable)
			continue;
		for (i = 0; i < nr; i++)
			if (entries[i] >= m.start && entries[i] < m.end)
				break;
		if (i == nr)
			continue;
		if (*m.path != '/') {
			/* Anonymous .text following a PE header mapping (Wine) */
			if (prev_base && *prev_name && m.start >= prev_base &&
			    m.start - prev_base < (64ULL << 20)) {
				for (i = 0; i < nr; i++)
					if (entries[i] >= m.start && entries[i] < m.end &&
					    !*result.names[i])
						snprintf(result.names[i], sizeof(result.names[i]),
							 "%s+%#llx", prev_name,
							 (unsigned long long)(entries[i] - prev_base));
			}
			continue;
		}
		base_name = m.path;
		for (p = (char *)m.path; *p; p++)
			if (*p == '/')
				base_name = p + 1;
		file = file_bytes(m.path, &len);
		if (!file)
			continue;
		if (!elf_open(&elf, file, len)) {
			unsigned int j;

			for (j = 0; j < elf.h.e_phnum; j++) {
				Elf64_Phdr ph;

				copy_bytes(&ph, file + elf.h.e_phoff + j * sizeof(ph), sizeof(ph));
				if (ph.p_type == PT_LOAD && (ph.p_flags & PF_X) &&
				    (ph.p_offset & ~4095ULL) == m.offset) {
					elf_symbols(&elf, m.start - (ph.p_vaddr & ~4095ULL) +
						    elf.base, match, &result);
					break;
				}
			}
		} else {
			/* Fallback for PE modules (.dll/.exe) */
			uint64_t img_base = (prev_base && m.start >= prev_base &&
					     m.start - prev_base < (64ULL << 20)) ?
					    prev_base : m.start;
			for (i = 0; i < nr; i++)
				if (entries[i] >= m.start && entries[i] < m.end &&
				    !*result.names[i])
					snprintf(result.names[i], sizeof(result.names[i]),
						 "%s+%#llx", base_name,
						 (unsigned long long)(entries[i] - img_base));
		}
		release(file, len);
	}
	fclose(maps);
	for (i = 0; i < 2; i++) {
		uint8_t *p;

		perf_path(path, pid, i);
		p = file_bytes(i && dump ? dump : path, &len);
		if (p) {
			jit_symbols(p, len, match, &result);
			release(p, len);
		}
	}
	for (i = 0; i < nr; i++)
		printf("%3u  %#018llx  %s\n", i, (unsigned long long)entries[i],
		       *result.names[i] ? result.names[i] : "??");
	return 0;
}
