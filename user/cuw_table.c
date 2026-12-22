// SPDX-License-Identifier: GPL-2.0-only
#include "internal.h"

struct span {
	uint32_t start, end;
	uint16_t idx;
};

struct descriptor {
	struct cuw_cde cde;
	uint32_t length, next, refs, rank;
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
			.cde = { b->used, n, type, flags },
			.length = len, .next = b->hash[hash]
		};
		b->used += len;
		idx = b->hash[hash] = b->unique;
	}
	b->dict[idx - 1].refs++;
	return add_span(b, r->pc, end, idx - 1);
}

static uint32_t page_limit(uint32_t start, uint32_t end)
{
	uint32_t left = CUW_PAGE_SIZE - (start & (CUW_PAGE_SIZE - 1));

	return end - start > left ? start + left : end;
}

/* Split before interning the FREs. Reuse the last consumed row when
 * its rule remains active across the boundary.
 */
static int chunk(struct builder *b, struct cuw_row *r, uint32_t n,
		 uint32_t end, uint8_t flags)
{
	while (n) {
		uint32_t limit = page_limit(r->pc, end);
		uint32_t take = 1;

		while (take < n && r[take].pc < limit)
			take++;
		if (r->reg == CUW_ROW_STOP) {
			if (add_span(b, r->pc, limit, CUW_CDE_STOP))
				return -1;
		} else if (encode_chunk(b, r, take, limit, flags)) {
			return -1;
		}
		if (limit < end && (take == n || r[take].pc != limit)) {
			take--;
			r[take].pc = limit;
		}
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
			    chunk(b, r + i, 1, i + 1 < n ? r[i + 1].pc : end, flags))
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

/* Reuse the hash buckets as a min-heap of descriptor IDs. For equal
 * counts prefer the descriptor encountered first.
 */
static int colder(const struct descriptor *d, uint32_t a, uint32_t b)
{
	return d[a].refs != d[b].refs ? d[a].refs < d[b].refs : a > b;
}

static void rank_cdes(struct builder *b)
{
	uint32_t *heap = b->hash, n = b->unique, i;
	struct descriptor *d = b->dict;

	for (i = 0; i < n; i++) {
		uint32_t j = i;

		while (j && colder(d, i, heap[(j - 1) / 2])) {
			heap[j] = heap[(j - 1) / 2];
			j = (j - 1) / 2;
		}
		heap[j] = i;
	}
	while (n) {
		uint32_t id = heap[0], last = heap[--n], j;

		d[id].rank = n;
		for (i = 0; (j = 2 * i + 1) < n; i = j) {
			if (j + 1 < n && colder(d, heap[j + 1], heap[j]))
				j++;
			if (!colder(d, heap[j], last))
				break;
			heap[i] = heap[j];
		}
		heap[i] = last;
	}
}

struct writer {
	uint8_t *base, *p;
	uint32_t *dir, entries;
	int high;
};

static void nibbles(struct writer *w, uint32_t value, unsigned int count)
{
	while (count) {
		uint8_t digit = (value >> (4 * --count)) & 15;

		if (w->high)
			*w->p++ |= digit << 4;
		else
			*w->p = digit;
		w->high ^= 1;
	}
}

static void emit(struct writer *w, uint32_t start, uint32_t end, uint16_t idx)
{
	uint32_t len = end - start, v = len - 1;

	w->entries++;
	if (!(start & (CUW_PAGE_SIZE - 1)))
		w->dir[start >> CUW_PAGE_SHIFT] = w->p - w->base;
	if (len <= 128 && idx < 16)
		nibbles(w, (v << 4) | idx, 3);
	else if (len <= 256 && idx == CUW_CDE_NONE)
		nibbles(w, 0xc00 | v, 3);
	else if (len <= 1024 && idx < 256)
		nibbles(w, 0x80000 | (v << 8) | idx, 5);
	else if (idx < 16)
		nibbles(w, 0xd0000 | (v << 4) | idx, 5);
	else
		nibbles(w, 0xe0000000U | (v << 16) | idx, 8);
	if (w->high && !(end & (CUW_PAGE_SIZE - 1)))
		nibbles(w, 0xf, 1);
}

int cuw_finish(struct builder *b)
{
	struct cuw_conversion *out = b->out;
	struct span *s = b->spans;
	struct cuw_table_hdr *h;
	struct writer w;
	struct cuw_cde *d;
	uint32_t i, end = 0;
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
	pages = ((s[b->count - 1].end - 1) >> CUW_PAGE_SHIFT) + 1;
	/* Each entry takes at most four bytes, including any page pad.
	 * Allow one gap per span and one extra gap per page boundary.
	 */
	size = sizeof(*h) + (pages + 1) * sizeof(*dir) +
	       (2ULL * b->count + pages - 1) * 4 + b->unique * sizeof(*d) + b->used;
	if (size > UINT32_MAX)
		return -1;
	h = out->alloc(out->opaque, size);
	if (!h)
		return -1;
	dir = (void *)(h + 1);
	w = (struct writer){ .base = (void *)(dir + pages + 1), .dir = dir };
	w.p = w.base;
	rank_cdes(b);
	for (i = 0; i < b->count; i++) {
		uint16_t idx = s[i].idx;

		while (end < s[i].start) {
			uint32_t limit = page_limit(end, s[i].start);

			emit(&w, end, limit, CUW_CDE_NONE);
			end = limit;
		}
		if (idx != CUW_CDE_STOP) {
			idx = b->dict[idx].rank;
			refs++;
		}
		emit(&w, end, s[i].end, idx);
		end = s[i].end;
	}
	if (w.high)
		nibbles(&w, 0xf, 1);
	dir[pages] = w.p - w.base;
	while ((w.p - w.base) % 4)
		*w.p++ = 0;
	d = (void *)w.p;
	for (i = 0; i < b->unique; i++)
		d[b->dict[i].rank] = b->dict[i].cde;
	copy_bytes(d + b->unique, b->data, b->used);
	*h = (struct cuw_table_hdr){
		.magic = CUW_TABLE_MAGIC, .version = CUW_TABLE_VERSION,
		.arch = CUW_ARCH_X86_64, .chunk_stream_size = dir[pages],
		.code_end = end, .nr_pages = pages, .page_dir_off = sizeof(*h),
		.chunk_stream_off = w.base - (uint8_t *)h, .nr_cdes = b->unique,
		.cdes_off = (uint8_t *)d - (uint8_t *)h,
		.fre_data_size = b->used,
		.fre_data_off = (uint8_t *)(d + b->unique) - (uint8_t *)h,
	};
	h->total_size = h->fre_data_off + b->used;
	out->chunks = refs;
	out->entries = w.entries;
	out->table = h;
	return 0;
}
