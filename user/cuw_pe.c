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
		  struct cuw_row *rows, unsigned int cap, unsigned int depth, int64_t *stack)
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
			   rows, cap, depth + 1, stack);
		if (n < 1)
			return -1;
		r = rows[n - 1];
		r.pc = 0;
	}
	rows[0] = r;
	sp = flags & 4 ? *stack : r.cfa;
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
	*stack = sp;
	return nr;
}

int cuw_x64_info(const void *data, size_t len, struct cuw_row *rows,
		 unsigned int capacity)
{
	int64_t stack;

	return decode(NULL, data, len, rows, capacity, 0, &stack);
}

/* Decode a complete x64 exit before committing any rows. The restore
 * instruction itself still uses the body rule. Each following PC sees
 * the effect of the preceding instruction, including a restored RBP.
 */
static unsigned int epilogue(const uint8_t *code, uint32_t len, uint32_t at,
			     struct cuw_row body, int64_t stack, struct cuw_row *out)
{
	const uint8_t *p = code + at;
	uint32_t left = len - at, pc = at;
	struct cuw_row r = body;
	unsigned int n = 0;
	int valid = body.ra == -8;
	int64_t cfa = stack;

	if (left >= 4 && equal(p, "\x48\x83\xc4", 3)) {
		cfa -= (int8_t)p[3];
		pc += 4;
	} else if (left >= 7 && equal(p, "\x48\x81\xc4", 3)) {
		cfa -= (int32_t)little(p + 3, 4);
		pc += 7;
	} else if (left >= 4 && equal(p, "\x48\x8d\x65", 3)) {
		valid &= body.reg == CUW_CFA_REG_FP;
		cfa = (int64_t)body.cfa - (int8_t)p[3];
		pc += 4;
	} else if (left >= 7 && equal(p, "\x48\x8d\xa5", 3)) {
		valid &= body.reg == CUW_CFA_REG_FP;
		cfa = (int64_t)body.cfa - (int32_t)little(p + 3, 4);
		pc += 7;
	} else if (left >= 3 && (equal(p, "\x48\x89\xec", 3) ||
				  equal(p, "\x48\x8b\xe5", 3))) {
		valid &= body.reg == CUW_CFA_REG_FP;
		cfa = body.cfa;
		pc += 3;
	} else if (*p == 0xc9) { /* leave */
		valid &= body.reg == CUW_CFA_REG_FP && body.has_fp && body.fp == -(int64_t)body.cfa;
		cfa = (int64_t)body.cfa - 8;
		r.has_fp = 0;
		pc++;
	}
	r.reg = CUW_CFA_REG_SP;
	if (pc != at) {
		r.pc = pc;
		r.cfa = cfa;
		out[n++] = r;
	}
	/* At most sixteen GPRs, with an optional REX prefix per pop. */
	for (unsigned int i = 0; pc < len && i < 16; i++) {
		unsigned int rex = (code[pc] & 0xf0) == 0x40;
		unsigned int reg;

		if (pc + rex >= len || (code[pc + rex] & 0xf8) != 0x58)
			break;
		reg = (code[pc + rex] & 7) + (rex && (code[pc] & 1) ? 8 : 0);
		if (reg == 4)
			valid = 0;
		if (reg == 5) {
			valid &= r.has_fp && r.fp == -cfa;
			r.has_fp = 0;
		}
		pc += rex + 1;
		cfa -= 8;
		r.pc = pc;
		r.cfa = cfa;
		out[n++] = r;
	}
	if (!n || pc == len)
		return 0;
	if (code[pc] == 0xc3)
		pc++;
	else if (len - pc >= 3 && code[pc] == 0xc2)
		pc += 3;
	else if (len - pc >= 2 && equal(code + pc, "\xf3\xc3", 2))
		pc += 2;
	else if (len - pc >= 5 && code[pc] == 0xe9) {
		/* A branch may enter a shared exit. Do not infer its target rule. */
		pc += 5;
		valid = 0;
	} else if (len - pc >= 2 && code[pc] == 0xeb) {
		pc += 2;
		valid = 0;
	} else {
		return 0;
	}

	if (!valid || cfa != 8) {
		/* The sequence disagrees with UNWIND_INFO. Leave a gap. */
		out[0].reg = CUW_CFA_REG_INVALID;
		n = 1;
	}
	if (pc < len) {
		body.pc = pc;
		out[n++] = body;
	}
	return n;
}

/* Keep the prologue and every exit in one function. Grow only for functions
 * with many distinct exits. Each candidate needs at most 18 scratch rows.
 */
static int emit_pe(struct builder *b, const uint8_t *code, uint32_t len, uint32_t start,
		   uint32_t prolog, struct cuw_row *rows, unsigned int n, int64_t stack)
{
	struct cuw_row body = rows[n - 1], exit_rows[18];
	unsigned int capacity = 256;
	uint32_t pc = prolog;

	while (pc < len) {
		unsigned int count;

		if ((code[pc] < 0x40 || code[pc] > 0x4f) &&
		    (code[pc] & 0xf8) != 0x58 && code[pc] != 0xc9) {
			pc++;
			continue;
		}
		count = epilogue(code, len, pc, body, stack, exit_rows);

		if (!count) {
			pc++;
			continue;
		}
		if (count > capacity - n) {
			struct cuw_row *more;

			if (capacity > UINT32_MAX / 2)
				return -1;
			capacity *= 2;
			more = b->out->alloc(b->out->opaque, capacity * sizeof(*more));
			if (!more)
				return -1;
			copy_bytes(more, rows, n * sizeof(*more));
			rows = more;
		}
		copy_bytes(rows + n, exit_rows, count * sizeof(*rows));
		n += count;
		pc = rows[n - 1].pc;
	}
	for (unsigned int i = 0; i < n; i++)
		rows[i].pc += start;
	return cuw_function(b, rows, n, start + len, 0);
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
		const uint8_t *code;
		int64_t stack;
		int n;

		if (!p || start >= end)
			goto skip;
		code = resolve(&pe, start, end - start);
		if (!code || p[1] > end - start)
			goto skip;
		n = decode(&pe, p, size - (p - pe.image), rows, 256, 0, &stack);
		if (n < 1 || rows[n - 1].pc >= end - start)
			goto skip;
		out->source_bytes += 4 + 2 * p[2];
		if (emit_pe(&b, code, end - start, start, p[1], rows, n, stack))
			return -1;
		continue;
skip:
		out->skipped++;
	}
	return cuw_finish(&b);
}
