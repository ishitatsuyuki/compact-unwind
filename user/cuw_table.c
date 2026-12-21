// SPDX-License-Identifier: GPL-2.0-only
#include "internal.h"

struct span {
	struct cuw_addr_chunk chunk;
	uint32_t end;
};

struct descriptor {
	struct cuw_cde cde;
	uint32_t length, next;
};

static int width(int32_t v)
{
	if (v % 8 || v < -262144 || v > 262136)
		return CUW_OFF_S32_RAW;
	return v < -1024 || v > 1016;
}

static uint8_t *put(uint8_t *p, uint32_t v, unsigned int n)
{
	while (n--) {
		*p++ = v;
		v >>= 8;
	}
	return p;
}

int cuw_encode(uint8_t *dest, const struct cuw_row *rows, unsigned int nr,
	       uint8_t type, uint16_t delta)
{
	uint8_t *p = dest;
	unsigned int i;

	for (i = 0; i < nr; i++) {
		struct cuw_row r = rows[i];
		int w, scale;

		if (r.reg == CUW_CFA_REG_SP)
			r.cfa -= delta * 8;
		w = width(r.cfa);
		if (width(r.ra) > w)
			w = width(r.ra);
		if (r.has_fp && width(r.fp) > w)
			w = width(r.fp);
		scale = w == CUW_OFF_S32_RAW ? 1 : 8;
		p = put(p, r.pc - rows->pc, 1U << type);
		*p++ = cuw_make_rule(r.reg, r.ra != -8, r.has_fp, 0, w);
		p = put(p, r.cfa / scale, 1U << w);
		if (r.ra != -8)
			p = put(p, r.ra / scale, 1U << w);
		if (r.has_fp)
			p = put(p, r.fp / scale, 1U << w);
	}
	return p - dest;
}

static void *grow(struct builder *b, void *old, size_t used, size_t total)
{
	struct cuw_conversion *out = b->out;
	void *p = out->alloc(out->opaque, total);

	if (p && used)
		copy_bytes(p, old, used);
	return p;
}

static int chunk(struct builder *b, struct cuw_row *r, uint32_t n,
		 uint32_t end, uint8_t flags)
{
	uint32_t last = r[n - 1].pc - r->pc;
	uint8_t type = last > 65535 ? 2 : last > 255;
	uint32_t hash = flags * 3 + type, len, i, idx;
	uint16_t delta = 0;
	struct descriptor *d;
	uint8_t *p;

	if (!b->hash) {
		b->hash = grow(b, NULL, 0, 65536 * sizeof(*b->hash));
		if (!b->hash)
			return -1;
		for (i = 0; i < 65536; i++)
			b->hash[i] = 0;
	}
	if (n == 1 && !r->reg && !(r->cfa % 8) &&
	    r->cfa >= 8 && r->cfa / 8 <= 65536)
		delta = r->cfa / 8 - 1;
	if (n > UINT16_MAX || b->used > (UINT32_MAX - n * 17 - 1024) / 2)
		return -1;
	if (b->used + n * 17 > b->bytes) {
		b->bytes = b->used * 2 + n * 17 + 1024;
		b->data = grow(b, b->data, b->used, b->bytes);
		if (!b->data)
			return -1;
	}
	p = b->data + b->used;
	len = cuw_encode(p, r, n, type, delta);
	for (i = 0; i < len; i++)
		hash = (hash ^ p[i]) * 16777619U;
	hash &= 65535;
	for (idx = b->hash[hash]; idx; idx = d->next) {
		d = &b->dict[idx - 1];
		if (d->length == len && d->cde.nr_fres == n &&
		    d->cde.fre_type == type && d->cde.flags == flags &&
		    equal(b->data + d->cde.fre_off, p, len))
			break;
	}
	if (!idx) {
		if (b->unique == CUW_CDE_NONE)
			return -1;
		if (b->unique == b->slots) {
			b->slots = b->slots * 2 + 64;
			b->dict = grow(b, b->dict, b->unique * sizeof(*d),
				       b->slots * sizeof(*d));
			if (!b->dict)
				return -1;
		}
		d = &b->dict[b->unique++];
		*d = (struct descriptor){
			{ b->used, n, type, flags }, len, b->hash[hash]
		};
		b->used += len;
		idx = b->hash[hash] = b->unique;
	}
	if (b->count == b->capacity) {
		b->capacity = 2 * b->capacity + 256;
		b->spans = grow(b, b->spans, b->count * sizeof(*b->spans),
				b->capacity * sizeof(*b->spans));
		if (!b->spans)
			return -1;
	}
	b->spans[b->count++] = (struct span){ { r->pc, idx - 1, delta }, end };
	return 0;
}

/* The longest stable interval is the body. Unrepresentable rows break
 * the function into independent runs, leaving explicit gaps at finish.
 */
int cuw_function(struct builder *b, struct cuw_row *r, unsigned int n,
		 uint32_t end, uint8_t flags)
{
	unsigned int i = 0, start, body, longest, len;

	b->out->functions++;
	while (i < n) {
		if (r[i].reg == CUW_CFA_REG_INVALID) {
			i++;
			continue;
		}
		start = body = i;
		longest = 0;
		while (i < n && r[i].reg != CUW_CFA_REG_INVALID) {
			len = (i + 1 < n ? r[i + 1].pc : end) - r[i].pc;
			if (len > longest) {
				longest = len;
				body = i;
			}
			i++;
		}
		if (body > start && chunk(b, r + start, body - start, r[body].pc, flags))
			return -1;
		if (chunk(b, r + body, 1, body + 1 < n ? r[body + 1].pc : end, flags))
			return -1;
		if (i > body + 1 && chunk(b, r + body + 1, i - body - 1,
					 i < n ? r[i].pc : end, flags))
			return -1;
	}
	return 0;
}

static void sift(struct span *v, uint32_t i, uint32_t n)
{
	struct span x = v[i];
	uint32_t j;

	while ((j = i * 2 + 1) < n) {
		if (j + 1 < n && v[j].chunk.start_off < v[j + 1].chunk.start_off)
			j++;
		if (x.chunk.start_off >= v[j].chunk.start_off)
			break;
		v[i] = v[j];
		i = j;
	}
	v[i] = x;
}

int cuw_finish(struct builder *b)
{
	struct cuw_conversion *out = b->out;
	struct span *s = b->spans;
	struct cuw_table_hdr *h;
	struct cuw_addr_chunk *a;
	struct cuw_cde *d;
	uint32_t i, n = 0, end = 0;
	uint64_t size = sizeof(*h) + (2ULL * b->count + 1) * sizeof(*a) +
			b->unique * sizeof(*d) + b->used;

	if (!b->count || size > UINT32_MAX)
		return -1;
	for (i = b->count / 2; i; i--)
		sift(s, i - 1, b->count);
	for (i = b->count - 1; i; i--) {
		struct span t = s[i];

		s[i] = s[0];
		s[0] = t;
		sift(s, 0, i);
	}
	h = out->alloc(out->opaque, size);
	if (!h)
		return -1;
	a = (void *)(h + 1);
	for (i = 0; i < b->count; i++) {
		if (s[i].chunk.start_off < end)
			return -1;
		if (s[i].chunk.start_off > end)
			a[n++] = (struct cuw_addr_chunk){ end, CUW_CDE_NONE, 0 };
		a[n++] = s[i].chunk;
		end = s[i].end;
	}
	a[n++] = (struct cuw_addr_chunk){ end, CUW_CDE_NONE, 0 };
	d = (void *)(a + n);
	for (i = 0; i < b->unique; i++)
		d[i] = b->dict[i].cde;
	copy_bytes(d + b->unique, b->data, b->used);
	*h = (struct cuw_table_hdr){
		.magic = CUW_TABLE_MAGIC, .version = CUW_TABLE_VERSION,
		.arch = CUW_ARCH_X86_64, .nr_addr_chunks = n,
		.addr_chunks_off = sizeof(*h), .nr_cdes = b->unique,
		.cdes_off = sizeof(*h) + n * sizeof(*a),
		.fre_data_size = b->used,
		.fre_data_off = sizeof(*h) + n * sizeof(*a) + b->unique * sizeof(*d),
	};
	h->total_size = h->fre_data_off + b->used;
	out->chunks = b->count;
	out->table = h;
	return 0;
}
