/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef CUW_SYMBOLIZE_H
#define CUW_SYMBOLIZE_H
#include <stdint.h>

int cuw_symbolize(unsigned int pid, const uint64_t *entries, unsigned int nr,
		  const char *dump);
#endif
