// SPDX-License-Identifier: GPL-2.0-only
#include "internal.h"

struct pe {
	const uint8_t *image, *sections;
	size_t len;
	unsigned int count;
};

static const uint8_t *resolve(const struct pe *pe, uint32_t rva, size_t n)
{
	unsigned int i;

	for (i = 0; i < pe->count; i++) {
		const uint8_t *s = pe->sections + i * 40;
		uint32_t va = little(s + 12, 4), raw = little(s + 20, 4);
		uint64_t offset = (uint64_t)rva - va;

		if (fits(little(s + 16, 4), offset, n) &&
		    fits(pe->len, raw + offset, n))
			return pe->image + raw + offset;
	}
	return NULL;
}

/* Codes are stored in reverse instruction order. Apply the parent
 * chain first, then replay the local prologue forwards.
 */
static int decode(const struct pe *pe, const uint8_t *p, size_t len,
		  struct cuw_row *rows, unsigned int cap, unsigned int depth)
{
	uint8_t slots[256];
	unsigned int i, count = 0, nr = 1, flags;
	struct cuw_row r = { .cfa = 8, .ra = -8 };
	int64_t sp;

	if (len < 4 || (p[0] & 7) != 1 || depth > 16 || !cap)
		return -1;
	flags = p[0] >> 3;
	if (4U + 2U * p[2] > len)
		return -1;
	if (flags & 4) {
		size_t pos = 4 + 2 * ((p[2] + 1) & ~1U);
		const uint8_t *parent;
		int n;

		if (!pe || flags != 4 || !fits(len, pos, 12))
			return -1;
		parent = resolve(pe, little(p + pos + 8, 4), 4);
		if (!parent)
			return -1;
		n = decode(pe, parent, pe->len - (parent - pe->image),
			   rows, cap, depth + 1);
		if (n < 1)
			return -1;
		r = rows[n - 1];
		r.pc = 0;
	}
	rows[0] = r;
	sp = r.cfa;
	for (i = 0; i < p[2];) {
		unsigned int code = p[5 + 2 * i], op = code & 15;

		slots[count++] = i++;
		if (op == 1)
			i += 1 + (code >> 4);
		else if (op == 4 || op == 8)
			i++;
		else if (op == 5 || op == 9)
			i += 2;
		if (i > p[2])
			return -1;
	}
	while (count) {
		const uint8_t *c = p + 4 + 2 * slots[--count];
		unsigned int op = c[1] & 15, info = c[1] >> 4;
		int64_t saved;

		if (c[0] < r.pc || c[0] > p[1])
			return -1;
		switch (op) {
		case 0: /* PUSH_NONVOL */
			sp += 8;
			if (info == 5) {
				r.has_fp = 1;
				r.fp = -sp;
			}
			break;
		case 1: /* ALLOC_LARGE */
			if (info > 1)
				return -1;
			sp += info ? little(c + 2, 4) : little(c + 2, 2) * 8;
			break;
		case 2: sp += info * 8 + 8; break;
		case 3: /* SET_FPREG */
			if ((p[3] & 15) != 5)
				return -1;
			r.reg = CUW_CFA_REG_FP;
			r.cfa = sp - (p[3] >> 4) * 16;
			break;
		case 4: case 5: /* SAVE_NONVOL[_FAR] */
			if (info != 5)
				continue;
			saved = op == 4 ? little(c + 2, 2) * 8 : little(c + 2, 4);
			if (saved - sp > INT32_MAX)
				return -1;
			r.has_fp = 1;
			r.fp = saved - sp;
			break;
		case 8: case 9: continue; /* XMM saves */
		case 10: /* PUSH_MACHFRAME: RIP, CS, EFLAGS, RSP, SS */
			if (info > 1)
				return -1;
			sp += 32 + info * 8;
			r.ra = -40;
			break;
		default: return -1;
		}
		if (sp > INT32_MAX)
			return -1;
		if (r.reg == CUW_CFA_REG_SP)
			r.cfa = sp;
		if (c[0] != r.pc && ++nr > cap)
			return -1;
		r.pc = c[0];
		rows[nr - 1] = r;
	}
	return nr;
}

int cuw_x64_info(const void *data, size_t len, struct cuw_row *rows,
		 unsigned int capacity)
{
	return decode(NULL, data, len, rows, capacity, 0);
}

int cuw_pe(struct cuw_conversion *out, const void *image, size_t size)
{
	struct pe pe = { .image = image, .len = size };
	const uint8_t *nt, *opt, *pdata;
	struct builder b = { .out = out };
	struct cuw_row rows[256];
	size_t off, bytes, i, optional;

	if (size < 64 || !equal(image, "MZ", 2))
		return -1;
	off = little(pe.image + 60, 4);
	if (!fits(size, off, 24))
		return -1;
	nt = pe.image + off;
	optional = little(nt + 20, 2);
	pe.count = little(nt + 6, 2);
	if (!equal(nt, "PE\0\0\x64\x86", 6) || optional < 144 ||
	    !fits(size, off + 24, optional + 40 * pe.count))
		return -1;
	opt = nt + 24;
	if (little(opt, 2) != 0x20b || little(opt + 108, 4) < 4)
		return -1;
	out->image_base = little(opt + 24, 8);
	pe.sections = opt + optional;
	bytes = little(opt + 140, 4);
	pdata = resolve(&pe, little(opt + 136, 4), bytes);
	if (!pdata || bytes % 12)
		return -1;
	out->source_bytes = bytes;
	for (i = 0; i < bytes; i += 12) {
		uint32_t start = little(pdata + i, 4), end = little(pdata + i + 4, 4);
		uint32_t rva = little(pdata + i + 8, 4);
		const uint8_t *p = resolve(&pe, rva, 4);
		int n, j;

		if (!p || start >= end)
			goto skip;
		n = decode(&pe, p, size - (p - pe.image), rows, 256, 0);
		if (n < 1 || rows[n - 1].pc >= end - start)
			goto skip;
		out->source_bytes += 4 + 2 * p[2];
		for (j = 0; j < n; j++)
			rows[j].pc += start;
		if (cuw_function(&b, rows, n, end, 0))
			return -1;
		continue;
skip:
		out->skipped++;
	}
	return cuw_finish(&b);
}
