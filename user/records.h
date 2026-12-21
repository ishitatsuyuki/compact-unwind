/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef CUW_RECORDS_H
#define CUW_RECORDS_H
#include "elf_image.h"

struct mapping {
	uint64_t start, end, offset, inode;
	const char *path;
	int executable;
};

struct symbol {
	uint64_t addr, size;
	const char *name;
	size_t length;
	const uint8_t *code;
};

typedef void (*visitor)(void *, const struct symbol *);
int cuw_maps(char *buf, size_t size);
int next_mapping(char **cursor, struct mapping *m);
void elf_symbols(const struct elf_image *e, uint64_t base, visitor visit, void *arg);
void jit_symbols(const uint8_t *p, size_t len, visitor visit, void *arg);
void perf_path(char *dst, unsigned int pid, int dump);
int contains(const char *path, const char *part);
#endif
