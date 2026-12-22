// SPDX-License-Identifier: GPL-2.0-only
#include "elf_image.h"

struct cursor {
	const uint8_t *p, *end;
	int error;
};

struct state {
	int64_t reg, cfa, ra, fp;
	enum { UNSET, SAVED, UNKNOWN } ra_kind, fp_kind;
};

struct cie {
	uint64_t code;
	int64_t data;
	uint8_t encoding, lsda, flags, z;
	struct state initial;
};

struct frame {
	const uint8_t *section;
	uint64_t address;
	struct builder builder;
	struct cuw_row *rows;
	unsigned int nr, capacity;
};

static uint64_t read_n(struct cursor *c, unsigned int n)
{
	if ((size_t)(c->end - c->p) < n) {
		c->error = 1;
		return 0;
	}
	c->p += n;
	return little(c->p - n, n);
}

static uint64_t leb(struct cursor *c, int sign)
{
	uint64_t v = 0;
	unsigned int shift, b;

	for (shift = 0; shift < 64; shift += 7) {
		b = read_n(c, 1);
		if (shift == 63 && b > 1 && !(sign && b == 127))
			c->error = 1;
		v |= (uint64_t)(b & 127) << shift;
		if (!(b & 128)) {
			if (sign && (b & 64) && shift < 57)
				v |= UINT64_MAX << (shift + 7);
			return v;
		}
	}
	c->error = 1;
	return 0;
}

static struct cursor block(struct cursor *c)
{
	uint64_t n = leb(c, 0);
	struct cursor r = { c->p, c->p, 0 };

	if (n > (uint64_t)(c->end - c->p))
		c->error = 1;
	else
		r.end = c->p += n;
	return r;
}

static uint64_t pointer(struct frame *f, struct cursor *c, uint8_t enc)
{
	uint64_t base = 0;
	unsigned int form = enc & 15;

	if ((enc & 112) == 16)
		base = f->address + (c->p - f->section);
	else if (enc & 112)
		c->error = 1;
	switch (form) {
	case 0: case 4: case 12: return base + read_n(c, 8);
	case 1: case 9: return base + leb(c, form == 9);
	case 2: return base + read_n(c, 2);
	case 3: return base + read_n(c, 4);
	case 10: return base + (int16_t)read_n(c, 2);
	case 11: return base + (int32_t)read_n(c, 4);
	default: c->error = 1; return 0;
	}
}

static int row(struct frame *f, const struct state *s, uint32_t pc)
{
	struct cuw_row r = {
		.pc = pc, .reg = s->reg == 7 ? 0 : 1, .cfa = s->cfa,
		.ra = s->ra, .has_fp = s->fp_kind == SAVED, .fp = s->fp
	};

	if (s->ra_kind == UNSET)
		r = (struct cuw_row){ .pc = pc, .reg = CUW_ROW_STOP };
	else if ((s->reg != 6 && s->reg != 7) || s->ra_kind == UNKNOWN ||
		 s->fp_kind == UNKNOWN || r.cfa != s->cfa || r.ra != s->ra ||
		 (r.has_fp && r.fp != s->fp))
		r.reg = CUW_CFA_REG_INVALID;
	if (f->nr) {
		struct cuw_row *prev = &f->rows[f->nr - 1];

		if (prev->reg == r.reg && prev->ra == r.ra && prev->cfa == r.cfa &&
		    prev->has_fp == r.has_fp && (!r.has_fp || prev->fp == r.fp))
			return 0;
	}
	if (f->nr == f->capacity) {
		struct cuw_conversion *out = f->builder.out;
		struct cuw_row *p;

		f->capacity = f->capacity * 2 + 64;
		p = out->alloc(out->opaque, f->capacity * sizeof(*p));
		if (!p)
			return -1;
		copy_bytes(p, f->rows, f->nr * sizeof(*p));
		f->rows = p;
	}
	f->rows[f->nr++] = r;
	return 0;
}

/* DW_OP_breg6/7 or DW_OP_bregx, optionally followed by plus_uconst.
 * Dereferences and PC-dependent expressions cannot be encoded by CUW3.
 */
static void expression(struct state *s, struct cursor x)
{
	int op = read_n(&x, 1);
	uint64_t reg = op == 0x92 ? leb(&x, 0) : (uint64_t)(op - 0x70);
	uint64_t off = leb(&x, 1);

	if (x.p < x.end) {
		if (read_n(&x, 1) != 0x23)
			x.error = 1;
		else
			off += leb(&x, 0);
	}
	s->reg = x.error || x.p != x.end || reg > 7 ? -1 : (int)reg;
	s->cfa = off;
}

static int64_t scaled(struct cursor *c, const struct cie *ci, int sign)
{
	int64_t value, factor = leb(c, sign);

	if ((!sign && factor < 0) ||
	    __builtin_mul_overflow(factor, ci->data, &value)) {
		c->error = 1;
		return 0;
	}
	return value;
}

static int run(struct frame *f, struct cie *ci, struct cursor c,
	       uint64_t pc, uint64_t end)
{
	struct state s = ci->initial, stack[32];
	unsigned int depth = 0;

	while (!c.error && c.p < c.end) {
		unsigned int op = read_n(&c, 1), primary = op >> 6;
		uint64_t reg = op & 63, next, advance;
		int64_t value;

		if (primary == 1 || (op >= 1 && op <= 4)) {
			if (op == 1) {
				next = pointer(f, &c, ci->encoding) - f->builder.out->image_base;
			} else {
				advance = primary ? reg : read_n(&c, 1U << (op - 2));
				if (advance > (end - pc) / ci->code)
					return -1;
				next = pc + advance * ci->code;
			}
			if (next < pc || next > end)
				return -1;
			if (next > pc && row(f, &s, pc))
				return -2;
			pc = next;
			continue;
		}
		if (primary == 2 || op == 5 || op == 17 || op == 0x2f) {
			if (!primary)
				reg = leb(&c, 0);
			value = scaled(&c, ci, op == 17);
			if (op == 0x2f)
				value = 0ULL - value;
			if (reg == 6) {
				s.fp_kind = SAVED;
				s.fp = value;
			} else if (reg == 16) {
				s.ra_kind = SAVED;
				s.ra = value;
			}
			continue;
		}
		if (primary == 3 || op == 6) {
			if (!primary)
				reg = leb(&c, 0);
			if (reg == 6) {
				s.fp = ci->initial.fp;
				s.fp_kind = ci->initial.fp_kind;
			} else if (reg == 16) {
				s.ra = ci->initial.ra;
				s.ra_kind = ci->initial.ra_kind;
			}
			continue;
		}
		switch (op) {
		case 0: break;
		case 7: case 8: case 9: /* undefined, same_value, register */
		case 16: case 20: case 21: case 22: /* expression / val_* */
			reg = leb(&c, 0);
			value = -1;
			if (op == 9 || op == 20 || op == 21)
				value = leb(&c, op == 21);
			if (op == 16 || op == 22)
				block(&c);
			if (reg == 6)
				s.fp_kind = op == 8 || (op == 9 && value == 6) ?
					    UNSET : UNKNOWN;
			if (reg == 16)
				s.ra_kind = op == 7 ? UNSET : UNKNOWN;
			break;
		case 10:
			if (depth == 32)
				return -1;
			stack[depth++] = s;
			break;
		case 11:
			if (!depth)
				return -1;
			s = stack[--depth];
			break;
		case 12: case 18: /* def_cfa / def_cfa_sf */
			s.reg = leb(&c, 0);
			s.cfa = op == 12 ? (int64_t)leb(&c, 0) : scaled(&c, ci, 1);
			break;
		case 13: s.reg = leb(&c, 0); break;
		case 14: s.cfa = leb(&c, 0); break;
		case 15: expression(&s, block(&c)); break;
		case 19: s.cfa = scaled(&c, ci, 1); break;
		case 0x2e: leb(&c, 0); break;
		default: return -1;
		}
	}
	if (c.error)
		return -1;
	if (!end)
		ci->initial = s;
	else if (pc < end && row(f, &s, pc))
		return -2;
	return 0;
}

static int parse_cie(struct frame *f, struct cie *ci, struct cursor c)
{
	unsigned int version = read_n(&c, 1);
	const uint8_t *aug = c.p;
	struct cursor a;

	if (version != 1 && version != 3 && version != 4)
		return -1;
	while (read_n(&c, 1))
		;
	if (c.error || (version == 4 && (read_n(&c, 1) != 8 || read_n(&c, 1))))
		return -1;
	ci->code = leb(&c, 0);
	ci->data = leb(&c, 1);
	if (!ci->code || (version == 1 ? read_n(&c, 1) : leb(&c, 0)) != 16)
		return -1;
	ci->lsda = 255;
	if (*aug == 'z') {
		ci->z = 1;
		a = block(&c);
		while (*++aug) {
			switch (*aug) {
			case 'R': ci->encoding = read_n(&a, 1); break;
			case 'L': ci->lsda = read_n(&a, 1); break;
			case 'P': pointer(f, &a, read_n(&a, 1)); break;
			case 'S': ci->flags |= CUW_CDE_F_SIGNAL_FRAME; break;
			default: return -1;
			}
		}
		if (a.error || ci->encoding & 128)
			return -1;
	} else if (*aug) {
		return -1;
	}
	return run(f, ci, c, 0, 0);
}

static int record(struct cursor *all, struct cursor *c, unsigned int *width)
{
	uint64_t n = read_n(all, 4);

	*width = 4;
	if (n == UINT32_MAX) {
		n = read_n(all, 8);
		*width = 8;
	}
	if (all->error || n > (uint64_t)(all->end - all->p))
		return -1;
	if (!n)
		return 0;
	if (n < *width)
		return -1;
	*c = (struct cursor){ all->p, all->p + n, 0 };
	all->p += n;
	return 1;
}

static int frames(struct frame *f, size_t size)
{
	struct cuw_conversion *out = f->builder.out;
	struct cursor all = { f->section, f->section + size, 0 }, c;
	struct cie ci = { 0 };
	const uint8_t *cached = NULL;
	unsigned int w;
	int ret;

	while (all.p != all.end) {
		const uint8_t *record_start = all.p, *id;
		uint64_t distance, start, len;

		ret = record(&all, &c, &w);
		if (ret < 0)
			return -1;
		if (!ret)
			break;
		id = c.p;
		distance = read_n(&c, w);
		if (!distance)
			continue;
		if (distance > (uint64_t)(id - f->section))
			return -1;
		if (cached != id - distance) {
			struct cursor prev = { id - distance, record_start, 0 }, body;

			if (prev.p >= record_start || record(&prev, &body, &w) != 1 ||
			    read_n(&body, w))
				return -1;
			cached = NULL;
			ci = (struct cie){ 0 };
			if (parse_cie(f, &ci, body))
				goto skip;
			cached = id - distance;
		}
		start = pointer(f, &c, ci.encoding) - out->image_base;
		len = pointer(f, &c, ci.encoding & 15);
		if (ci.z) {
			struct cursor a = block(&c);

			if (ci.lsda != 255)
				pointer(f, &a, ci.lsda);
			if (a.error)
				goto skip;
		}
		if (c.error || !len || start > UINT32_MAX || len > UINT32_MAX - start)
			goto skip;
		f->nr = 0;
		ret = run(f, &ci, c, start, start + len);
		if (ret == -2)
			return -1;
		if (ret)
			goto skip;
		if (cuw_function(&f->builder, f->rows, f->nr, start + len, ci.flags))
			return -1;
		continue;
skip:
		out->skipped++;
	}
	return cuw_finish(&f->builder);
}

int cuw_dwarf(struct cuw_conversion *out, const void *image, size_t size)
{
	struct elf_image e;
	Elf64_Shdr names, s;
	const uint8_t *str, *p;
	unsigned int i;

	if (elf_open(&e, image, size))
		return -1;
	str = section(&e, e.h.e_shstrndx, &names);
	if (!str)
		return -1;
	out->image_base = e.base;
	for (i = 0; i < e.h.e_shnum; i++) {
		p = section(&e, i, &s);
		if (p && fits(names.sh_size, s.sh_name, sizeof(".eh_frame")) &&
		    equal(str + s.sh_name, ".eh_frame", sizeof(".eh_frame"))) {
			struct frame f = {
				.section = p, .address = s.sh_addr, .builder.out = out
			};

			out->source_bytes = s.sh_size;
			return frames(&f, s.sh_size);
		}
	}
	return -1;
}
