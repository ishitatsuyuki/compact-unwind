// SPDX-License-Identifier: GPL-2.0-only
#include "internal.h"

struct span {
	uint32_t start, end;
	uint16_t idx;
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
	       uint8_t type)
{
	uint8_t *p = dest;
	unsigned int i;

	for (i = 0; i < nr; i++) {
		struct cuw_row r = rows[i];
		int w, scale;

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

static int add_span(struct builder *b, uint32_t start, uint32_t end, uint16_t idx)
{
	if (b->count == b->capacity) {
		b->capacity = 2 * b->capacity + 256;
		b->spans = grow(b, b->spans, b->count * sizeof(*b->spans),
				b->capacity * sizeof(*b->spans));
		if (!b->spans)
			return -1;
	}
	b->spans[b->count++] = (struct span){ start, end, idx };
	return 0;
}

static int encode_chunk(struct builder *b, struct cuw_row *r, uint32_t n,
			uint32_t end, uint8_t flags)
{
	uint32_t last = r[n - 1].pc - r->pc;
	uint8_t type = last > 255;
	uint32_t hash = flags * 3 + type, len, i, idx;
	struct descriptor *d;
	uint8_t *p;

	if (!b->hash) {
		b->hash = grow(b, NULL, 0, 65536 * sizeof(*b->hash));
		if (!b->hash)
			return -1;
		for (i = 0; i < 65536; i++)
			b->hash[i] = 0;
	}
	if (n > UINT16_MAX || b->used > (UINT32_MAX - n * 17 - 1024) / 2)
		return -1;
	if (b->used + n * 17 > b->bytes) {
		b->bytes = b->used * 2 + n * 17 + 1024;
		b->data = grow(b, b->data, b->used, b->bytes);
		if (!b->data)
			return -1;
	}
	p = b->data + b->used;
	len = cuw_encode(p, r, n, type);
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
		if (b->unique == CUW_CDE_STOP)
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
	return add_span(b, r->pc, end, idx - 1);
}

/* Bound multi-row runs at FRE boundaries even for unusually large FDEs.
 * A single long row can be repeated across any number of pages.
 */
static int chunk(struct builder *b, struct cuw_row *r, uint32_t n,
		 uint32_t end, uint8_t flags)
{
	while (n) {
		uint32_t take = n;

		if (end - r->pc > UINT16_MAX && n > 1) {
			take = 1;
			while (take + 1 < n && r[take + 1].pc - r->pc <= UINT16_MAX)
				take++;
		}
		if (encode_chunk(b, r, take, take < n ? r[take].pc : end, flags))
			return -1;
		r += take;
		n -= take;
	}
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
		if (r[i].reg > CUW_CFA_REG_FP) {
			if (r[i].reg == CUW_ROW_STOP &&
			    add_span(b, r[i].pc, i + 1 < n ? r[i + 1].pc : end, CUW_CDE_STOP))
				return -1;
			i++;
			continue;
		}
		start = body = i;
		longest = 0;
		while (i < n && r[i].reg <= CUW_CFA_REG_FP) {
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
		if (j + 1 < n && v[j].start < v[j + 1].start)
			j++;
		if (x.start >= v[j].start)
			break;
		v[i] = v[j];
		i = j;
	}
	v[i] = x;
}

/* Spans, including gaps, partition [0, code_end). A straddling
 * multi-FRE span keeps its original base and precedes dir[page].
 */
static uint32_t emit_span(uint32_t *dir, struct cuw_addr_chunk *a, uint32_t n,
			  struct span s, int repeat)
{
	uint32_t page = s.start >> 16;

	if (!(s.start & 0xffff))
		dir[page] = n;
	a[n++] = (struct cuw_addr_chunk){ s.start, s.idx };
	while (page < ((s.end - 1) >> 16)) {
		dir[++page] = n;
		if (repeat)
			a[n++] = (struct cuw_addr_chunk){ 0, s.idx };
	}
	return n;
}

int cuw_finish(struct builder *b)
{
	struct cuw_conversion *out = b->out;
	struct span *s = b->spans;
	struct cuw_table_hdr *h;
	struct cuw_addr_chunk *a;
	struct cuw_cde *d;
	uint32_t i, n = 0, end = 0;
	uint32_t pages, *dir, refs = 0;
	uint64_t size;

	if (!b->count)
		return -1;
	for (i = b->count / 2; i; i--)
		sift(s, i - 1, b->count);
	for (i = b->count - 1; i; i--) {
		struct span t = s[i];

		s[i] = s[0];
		s[0] = t;
		sift(s, 0, i);
	}
	for (i = 1; i < b->count; i++)
		if (s[i].start < s[i - 1].end)
			return -1;
	pages = ((s[b->count - 1].end - 1) >> 16) + 1;
	/* At most one gap per span and one extra chunk per page boundary. */
	size = sizeof(*h) + (pages + 1) * sizeof(*dir) +
	       (2ULL * b->count + pages - 1) * sizeof(*a) +
	       b->unique * sizeof(*d) + b->used;
	if (size > UINT32_MAX)
		return -1;
	h = out->alloc(out->opaque, size);
	if (!h)
		return -1;
	dir = (void *)(h + 1);
	a = (void *)(dir + pages + 1);
	for (i = 0; i < b->count; i++) {
		uint16_t idx = s[i].idx;

		if (s[i].start > end) {
			struct span gap = { end, s[i].start, CUW_CDE_NONE };

			n = emit_span(dir, a, n, gap, 1);
		}
		if (idx == CUW_CDE_STOP) {
			n = emit_span(dir, a, n, s[i], 1);
		} else {
			uint32_t first = n;

			n = emit_span(dir, a, n, s[i], b->dict[idx].cde.nr_fres == 1);
			refs += n - first;
		}
		end = s[i].end;
	}
	dir[pages] = n;
	d = (void *)(a + n);
	for (i = 0; i < b->unique; i++)
		d[i] = b->dict[i].cde;
	copy_bytes(d + b->unique, b->data, b->used);
	*h = (struct cuw_table_hdr){
		.magic = CUW_TABLE_MAGIC, .version = CUW_TABLE_VERSION,
		.arch = CUW_ARCH_X86_64, .nr_addr_chunks = n,
		.code_end = end, .nr_pages = pages, .page_dir_off = sizeof(*h),
		.addr_chunks_off = (uint8_t *)a - (uint8_t *)h, .nr_cdes = b->unique,
		.cdes_off = (uint8_t *)d - (uint8_t *)h,
		.fre_data_size = b->used,
		.fre_data_off = (uint8_t *)(d + b->unique) - (uint8_t *)h,
	};
	h->total_size = h->fre_data_off + b->used;
	out->chunks = refs;
	out->table = h;
	return 0;
}
