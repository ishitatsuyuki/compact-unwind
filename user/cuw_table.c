// SPDX-License-Identifier: GPL-2.0-only
#include "internal.h"

_Static_assert(sizeof(struct cuw_cde) == 8, "CDE size");
_Static_assert(_Alignof(struct cuw_cde) == 4, "CDE alignment");
_Static_assert(offsetof(struct cuw_cde, flags) == 7, "CDE flags");
_Static_assert(offsetof(struct cuw_cde, in.flags) == 7, "inline CDE flags");

#define MAX_M 8
#define GAP_CAP 24
#define SCALE 16
#define INACTIVE UINT32_MAX

struct run {
	uint32_t row_off, nr_rows, end;
	uint8_t flags;
};

struct span {
	uint32_t start, end;
	uint16_t idx;
};

struct descriptor {
	struct cuw_cde cde;
	uint32_t length, refs, rank;
	uint32_t savings; /* stream nibbles saved over individual rows */
	union {
		uint32_t next;
		uint32_t overhead; /* scaled nibbles, after mining */
	};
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

static uint8_t *encode_fre(uint8_t *p, struct cuw_row r, uint32_t base, uint8_t type)
{
	int w, scale;

	w = width(r.cfa);
	if (width(r.ra) > w)
		w = width(r.ra);
	if (r.has_fp && width(r.fp) > w)
		w = width(r.fp);
	scale = w == CUW_OFF_S32_RAW ? 1 : 8;
	p = put(p, r.pc - base, 1U << type);
	*p++ = cuw_make_rule(r.reg, r.ra != -8, r.has_fp, 0, w);
	p = put(p, r.cfa / scale, 1U << w);
	if (r.ra != -8)
		p = put(p, r.ra / scale, 1U << w);
	if (r.has_fp)
		p = put(p, r.fp / scale, 1U << w);
	return p;
}

int cuw_encode(uint8_t *dest, const struct cuw_row *rows, unsigned int nr,
	       uint8_t type)
{
	uint8_t *p = dest;
	unsigned int i;

	for (i = 0; i < nr; i++)
		p = encode_fre(p, rows[i], rows->pc, type);
	return p - dest;
}

static void *alloc(struct builder *b, size_t size)
{
	return b->out->alloc(b->out->opaque, size);
}

/* Keep the old capacity usable if mining has to abandon a resize. */
static void *grow(struct builder *b, void *old, uint32_t used, uint32_t *capacity,
		  size_t width, uint32_t extra)
{
	uint32_t n;
	void *p;

	if (*capacity > (UINT32_MAX - extra) / 2)
		return NULL;
	n = 2 * *capacity + extra;
	p = alloc(b, n * width);
	if (p) {
		copy_bytes(p, old, used * width);
		*capacity = n;
	}
	return p;
}

static int add_span(struct builder *b, uint32_t start, uint32_t end, uint16_t idx)
{
	if (b->count == b->capacity) {
		b->spans = grow(b, b->spans, b->count, &b->capacity, sizeof(*b->spans), 256);
		if (!b->spans)
			return -1;
	}
	b->spans[b->count++] = (struct span){ start, end, idx };
	return 0;
}

/* The same storage serves as hash buckets during interning and as a
 * ranking heap once the dictionary closes. No live links need rehashing.
 */
static int init_hash(struct builder *b, uint32_t min)
{
	uint32_t i, size = 256;

	while (size < min) {
		if (size > UINT32_MAX / 2)
			return -1;
		size *= 2;
	}
	if (size > b->buckets) {
		uint32_t *p = alloc(b, size * sizeof(*p));

		if (!p)
			return -1;
		b->hash = p;
		b->buckets = size;
	}
	for (i = 0; i < b->buckets; i++)
		b->hash[i] = 0;
	return 0;
}

static uint32_t hash_bytes(uint32_t hash, const uint8_t *p, const uint8_t *end)
{
	while (p < end)
		hash = (hash ^ *p++) * 16777619U;
	return hash;
}

static uint32_t row_count(const struct descriptor *d)
{
	return d->cde.flags & CUW_CDE_F_INLINE ? 1 : d->cde.nr_fres;
}

static int can_inline(const struct cuw_row *r)
{
	return r->cfa >= INT16_MIN && r->cfa <= INT16_MAX &&
	       (!r->has_fp || (r->fp >= INT16_MIN && r->fp <= INT16_MAX)) &&
	       !(r->ra & 7) && r->ra >= -1024 && r->ra <= 1016;
}

/* Mining and final page splitting intern independently. IDs are
 * one-based so zero can mark both an empty bucket and allocation failure.
 */
static uint32_t intern(struct builder *b, uint32_t hash, const uint8_t *p,
		       uint32_t len, struct cuw_cde cde)
{
	struct descriptor *d;
	uint32_t idx, bucket = hash & (b->buckets - 1);

	for (idx = b->hash[bucket]; idx; idx = d->next) {
		d = &b->dict[idx - 1];
		if (d->length != len || d->cde.flags != cde.flags)
			continue;
		if (cde.flags & CUW_CDE_F_INLINE) {
			if (!equal(&d->cde, &cde, sizeof(cde)))
				continue;
		} else if (d->cde.nr_fres != cde.nr_fres ||
			   !equal(b->data + d->cde.fre_off, p, len)) {
			continue;
		}
		d->refs++;
		return idx;
	}
	if (b->unique == b->slots) {
		d = grow(b, b->dict, b->unique, &b->slots, sizeof(*d), 64);
		if (!d)
			return 0;
		b->dict = d;
	}
	if (len > b->bytes - b->used) {
		uint8_t *data = grow(b, b->data, b->used, &b->bytes, 1, len + 1024);

		if (!data)
			return 0;
		b->data = data;
	}
	d = &b->dict[b->unique++];
	*d = (struct descriptor){
		.cde = cde,
		.length = len, .next = b->hash[bucket], .refs = 1
	};
	if (len) {
		d->cde.fre_off = b->used;
		copy_bytes(b->data + b->used, p, len);
		b->used += len;
	}
	b->hash[bucket] = b->unique;
	return b->unique;
}

static uint32_t intern_inline(struct builder *b, const struct cuw_row *r, uint8_t flags)
{
	struct cuw_cde cde = { .in = {
		.cfa = r->cfa, .fp = r->has_fp ? r->fp : 0, .ra = r->ra / 8,
		.rule_bits = cuw_make_rule(r->reg, r->ra != -8, r->has_fp, 0, 0),
		.flags = flags | CUW_CDE_F_INLINE,
	} };
	const uint8_t *p = (const uint8_t *)&cde;

	return intern(b, hash_bytes(0, p, p + sizeof(cde)), NULL, 0, cde);
}

static uint32_t intern_fres(struct builder *b, uint32_t hash, const uint8_t *p,
			    uint32_t len, uint32_t n, uint8_t flags)
{
	struct cuw_cde cde = { .nr_fres = n, .fre_type = CUW_FRE_ADDR_U8, .flags = flags };

	return intern(b, hash, p, len, cde);
}

/* One U8 address, one rule byte and at most three raw 32-bit offsets. */
#define MAX_FRE_BYTES 14

static int encode_chunk(struct builder *b, struct cuw_row *r, uint32_t n,
			uint32_t end, uint8_t flags)
{
	uint8_t data[MAX_M * MAX_FRE_BYTES];
	uint32_t len, hash, idx;

	if (n > MAX_M || r[n - 1].pc - r->pc > UINT8_MAX)
		return -1;
	if (n == 1 && can_inline(r)) {
		idx = intern_inline(b, r, flags);
	} else {
		len = cuw_encode(data, r, n, CUW_FRE_ADDR_U8);
		hash = hash_bytes(flags, data, data + len);
		idx = intern_fres(b, hash, data, len, n, flags);
	}
	if (!idx || idx > CUW_CDE_STOP)
		return -1;
	return add_span(b, r->pc, end, idx - 1);
}

static uint32_t block_limit(uint32_t start, uint32_t end, uint8_t shift)
{
	uint32_t bsz = 1U << shift;
	uint32_t left = bsz - (start & (bsz - 1));

	return end - start > left ? start + left : end;
}

/* Split before interning the FREs. Reuse the last consumed row when
 * its rule remains active across the boundary.
 */
static int chunk(struct builder *b, struct cuw_row *r, uint32_t n,
		 uint32_t end, uint8_t flags)
{
	while (n) {
		uint32_t limit = block_limit(r->pc, end, b->block_shift);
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

static int append_row(struct builder *b, const struct cuw_row *row)
{
	if (b->nr_rows == b->row_cap) {
		b->rows = grow(b, b->rows, b->nr_rows, &b->row_cap, sizeof(*b->rows), 256);
		if (!b->rows)
			return -1;
	}
	b->rows[b->nr_rows++] = *row;
	return 0;
}

static int add_run(struct builder *b, uint32_t start, uint32_t end, uint8_t flags)
{
	uint32_t n = b->nr_rows - start;

	if (b->nr_runs == b->run_cap) {
		b->runs = grow(b, b->runs, b->nr_runs, &b->run_cap, sizeof(*b->runs), 64);
		if (!b->runs)
			return -1;
	}
	b->runs[b->nr_runs++] = (struct run){ start, n, end, flags };
	if (n > b->max_run)
		b->max_run = n;
	return 0;
}

int cuw_function(struct builder *b, struct cuw_row *r, unsigned int n,
		 uint32_t end, uint8_t flags)
{
	uint32_t i, start = b->nr_rows;

	b->out->functions++;
	for (i = 0; i < n; i++) {
		uint32_t next = i + 1 < n ? r[i + 1].pc : end;

		if (r[i].pc >= next)
			continue;
		if (r[i].reg <= CUW_CFA_REG_FP) {
			if (start != b->nr_rows && same_rule(&b->rows[b->nr_rows - 1], &r[i]))
				continue;
			if (append_row(b, &r[i]))
				return -1;
			continue;
		}
		if (start != b->nr_rows && add_run(b, start, r[i].pc, flags))
			return -1;
		start = b->nr_rows;
		if (r[i].reg == CUW_ROW_STOP) {
			if (add_span(b, r[i].pc, next, CUW_CDE_STOP))
				return -1;
		} else if (add_span(b, r[i].pc, next, CUW_CDE_NONE)) {
			return -1;
		}
	}
	return start == b->nr_rows ? 0 : add_run(b, start, end, flags);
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

static int rank_cdes(struct builder *b)
{
	uint32_t *heap, n = 0, i;
	struct descriptor *d = b->dict;

	if (b->unique > b->buckets && init_hash(b, b->unique))
		return -1;
	heap = b->hash;
	for (i = 0; i < b->unique; i++) {
		uint32_t j;

		/* Unused singletons remain eligible for the next round. */
		if (!d[i].refs && row_count(&d[i]) > 1)
			continue;
		j = n++;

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
	return 0;
}

/* Cache the dictionary IDs for both rounds. A zero terminates a short
 * list. The hash buckets and collision links are free for reuse afterwards.
 */
struct matches {
	uint32_t id[MAX_M];
};

static int mine_run(struct builder *b, struct matches *matches, const struct run *run)
{
	const struct cuw_row *r = b->rows + run->row_off;
	uint32_t i, m;

	for (i = 0; i < run->nr_rows; i++) {
		uint8_t data[MAX_M * MAX_FRE_BYTES], *p = data;
		uint32_t hash = run->flags;

		for (m = 0; m < MAX_M && m < run->nr_rows - i; m++) {
			const struct cuw_row *row = &r[i + m];
			uint32_t row_end = (i + m + 1 < run->nr_rows) ? r[i + m + 1].pc : run->end;
			uint8_t *prev = p;

			if (m && (row->pc - row[-1].pc >= GAP_CAP ||
				  row->pc - r[i].pc > UINT8_MAX ||
				  (can_inline(row) && row_end - row->pc >= 64)))
				break;
			p = encode_fre(p, *row, r[i].pc, CUW_FRE_ADDR_U8);
			hash = hash_bytes(hash, prev, p);
			if (!m && can_inline(row))
				matches[i].id[m] = intern_inline(b, row, run->flags);
			else
				matches[i].id[m] = intern_fres(b, hash, data, p - data,
							       m + 1, run->flags);
			if (!matches[i].id[m])
				return -1;
		}
		if (m < MAX_M)
			matches[i].id[m] = 0;
	}
	return 0;
}

static uint32_t stream_nibbles(uint32_t rank, uint32_t span)
{
	if (span <= 64 && rank < 256)
		return rank < 16 ? 3 : 4;
	if (span <= 1024 && rank < 256)
		return 5;
	if (span <= 256 && rank < 4096)
		return 6;
	return 8;
}

static uint32_t dict_nibbles(const struct descriptor *d)
{
	return 16 + 2 * d->length;
}

static void filter_patterns(struct builder *b)
{
	uint32_t i;

	for (i = 0; i < b->unique; i++) {
		struct descriptor *d = &b->dict[i];
		uint32_t m = row_count(d);

		/* Even replacing m full escapes with one hot entry must pay. */
		if (m > 1 && (d->refs < 3 || dict_nibbles(d) >= (8ULL * m - 3) * d->refs))
			d->refs = 0;
	}
}

/* refs starts as the raw occurrence count. Each pass consumes those
 * counts for pricing, then backtracking fills in the actual usage.
 */
static int price_patterns(struct builder *b, int prune)
{
	uint32_t i;

	if (rank_cdes(b))
		return -1;
	for (i = 0; i < b->unique; i++) {
		struct descriptor *d = &b->dict[i];
		uint64_t refs = d->refs, cost = dict_nibbles(d);
		uint32_t m = row_count(d);

		d->refs = 0;
		/* Single rows form the baseline dictionary. Charge a sequence
		 * only when its selected uses save enough stream nibbles.
		 */
		if (m == 1)
			d->overhead = 0;
		else if (!refs || (prune && cost >= d->savings))
			d->overhead = INACTIVE;
		else
			d->overhead = cost * SCALE / refs;
		d->savings = 0;
	}
	return 0;
}

struct step {
	uint64_t cost;
	uint32_t id;
};

static void segment_run(struct builder *b, const struct run *run, struct step *dp,
			const struct matches *matches, uint8_t *lengths)
{
	const struct cuw_row *r = b->rows + run->row_off;
	uint32_t i, m, n = run->nr_rows;

	dp[0].cost = 0;
	for (i = 1; i <= n; i++)
		dp[i].cost = UINT64_MAX;
	for (i = 0; i < n; i++) {
		for (m = 0; m < MAX_M && matches[i].id[m]; m++) {
			uint32_t id = matches[i].id[m], next = i + m + 1;
			const struct descriptor *d = &b->dict[id - 1];
			uint32_t end;
			uint64_t cost;

			if (d->overhead == INACTIVE)
				continue;
			end = next == n ? run->end : r[next].pc;
			cost = dp[i].cost + d->overhead +
			       SCALE * stream_nibbles(d->rank, end - r[i].pc);
			if (cost < dp[next].cost)
				dp[next] = (struct step){ cost, id };
		}
	}
	for (i = n; i;) {
		uint32_t id = dp[i].id;
		struct descriptor *d = &b->dict[id - 1];
		uint32_t end = i == n ? run->end : r[i].pc;
		uint32_t count = row_count(d);

		d->refs++;
		i -= count;
		lengths[i] = count;
		if (count > 1) {
			uint32_t j, singles = 0;

			for (j = i; j < i + count; j++) {
				uint32_t rank = b->dict[matches[j].id[0] - 1].rank;
				uint32_t next = j + 1 == n ? run->end : r[j + 1].pc;

				singles += stream_nibbles(rank, next - r[j].pc);
			}
			d->savings += singles - stream_nibbles(d->rank, end - r[i].pc);
		}
	}
}

static uint8_t *split_runs(struct builder *b, struct matches *matches)
{
	struct step *dp;
	uint8_t *lengths;
	uint32_t i, round;

	if (init_hash(b, b->nr_rows))
		return NULL;
	dp = alloc(b, (b->max_run + 1) * sizeof(*dp));
	if (!dp)
		return NULL;
	lengths = alloc(b, b->nr_rows);
	if (!lengths)
		return NULL;
	for (i = 0; i < b->nr_runs; i++) {
		const struct run *run = &b->runs[i];

		if (mine_run(b, matches + run->row_off, run))
			return NULL;
	}
	filter_patterns(b);
	if (price_patterns(b, 0))
		return NULL;
	for (round = 0; round < 2; round++) {
		for (i = 0; i < b->nr_runs; i++) {
			const struct run *run = &b->runs[i];

			segment_run(b, run, dp, matches + run->row_off, lengths + run->row_off);
		}
		if (price_patterns(b, 1))
			return NULL;
	}

	/* Replace each rejected segment with its constituent single rows. */
	for (i = 0; i < b->nr_rows;) {
		uint32_t n = lengths[i], id = matches[i].id[n - 1];

		if (b->dict[id - 1].overhead == INACTIVE) {
			uint32_t j;

			for (j = 0; j < n; j++)
				lengths[i + j] = 1;
		}
		i += n;
	}
	return lengths;
}

static int emit_runs(struct builder *b)
{
	struct matches *matches = alloc(b, b->nr_rows * sizeof(*matches));
	uint8_t *lengths = matches ? split_runs(b, matches) : NULL;
	size_t capacity = b->nr_rows * sizeof(*matches) / sizeof(*b->spans);
	uint32_t i;

	/* Recycle the candidate storage even on the single-row fallback.
	 * Only STOP spans have been emitted so far.
	 */
	if (matches && capacity > b->capacity) {
		copy_bytes(matches, b->spans, b->count * sizeof(*b->spans));
		b->spans = (void *)matches;
		b->capacity = capacity > UINT32_MAX ? UINT32_MAX : capacity;
	}
	b->unique = b->used = 0;
	if (init_hash(b, 256))
		return -1;
	for (i = 0; i < b->nr_runs; i++) {
		const struct run *run = &b->runs[i];
		struct cuw_row *r = b->rows + run->row_off;
		uint32_t j = 0;

		while (j < run->nr_rows) {
			uint32_t n = lengths ? lengths[run->row_off + j] : 1;
			uint32_t end = j + n == run->nr_rows ? run->end : r[j + n].pc;

			if (chunk(b, r + j, n, end, run->flags))
				return -1;
			j += n;
		}
	}
	return 0;
}

struct writer {
	uint8_t *base, *p;
	uint32_t *dir, entries;
	uint8_t shift;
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
	uint32_t bsz = 1U << w->shift, len = end - start, v = len - 1;

	w->entries++;
	if (!(start & (bsz - 1)))
		w->dir[start >> w->shift] = w->p - w->base;
	if (idx == CUW_CDE_NONE && len <= 16) {
		nibbles(w, 0xc0 | v, 2);
	} else {
		switch (stream_nibbles(idx, len)) {
		case 3:
			nibbles(w, (v << 4) | idx, 3);
			break;
		case 4:
			nibbles(w, 0x4000 | (v << 8) | idx, 4);
			break;
		case 5:
			nibbles(w, 0x80000 | (v << 8) | idx, 5);
			break;
		case 6:
			nibbles(w, 0xd00000 | (v << 12) | idx, 6);
			break;
		default:
			nibbles(w, 0xe0000000U | (v << 16) | idx, 8);
		}
	}
	if (w->high && !(end & (bsz - 1)))
		nibbles(w, 0xf, 1);
}

static int block_exceeds_cap(const struct builder *b, uint8_t shift)
{
	uint32_t i, cur_blk = UINT32_MAX, cnt = 0;

	/* Runs and spans are emitted in roughly increasing PC order; a conservative
	 * per-block count of rows + spans guarantees we drop to shift=9 (512 B,
	 * where >512 positive-length chunks is impossible) whenever dense.
	 */
	for (i = 0; i < b->nr_runs; i++) {
		const struct run *run = &b->runs[i];
		const struct cuw_row *r = b->rows + run->row_off;
		uint32_t j;

		for (j = 0; j < run->nr_rows; j++) {
			uint32_t blk = r[j].pc >> shift;

			if (blk != cur_blk) {
				cur_blk = blk;
				cnt = 0;
			}
			/* Account for a potential gap before each row. */
			cnt += 2;
			if (cnt > CUW_MAX_BLOCK_CHUNKS)
				return 1;
		}
	}
	return 0;
}

static uint8_t choose_block_shift(const struct builder *b)
{
	uint32_t max_end = 0, i;
	uint64_t stream_est = (uint64_t)b->nr_rows * 3 / 2;
	uint8_t shift = CUW_BLOCK_SHIFT_MAX;

	for (i = 0; i < b->nr_runs; i++)
		if (b->runs[i].end > max_end)
			max_end = b->runs[i].end;
	for (i = 0; i < b->count; i++)
		if (b->spans[i].end > max_end)
			max_end = b->spans[i].end;
	if (!max_end)
		return shift;
	while (shift > 10) {
		uint64_t next_dir = ((((uint64_t)max_end - 1) >> (shift - 1)) + 1) * 4;

		if (next_dir > stream_est / 3)
			break;
		shift--;
	}
	while (shift > 9 && block_exceeds_cap(b, shift))
		shift--;
	return shift;
}

int cuw_finish(struct builder *b)
{
	struct cuw_conversion *out = b->out;
	struct span *s;
	struct cuw_table_hdr *h;
	struct writer w;
	struct cuw_cde *d;
	uint32_t i, end = 0;
	uint32_t pages, *dir, refs = 0;
	uint64_t size;

	if (!b->block_shift)
		b->block_shift = choose_block_shift(b);
	if (b->nr_runs && emit_runs(b))
		return -1;
	s = b->spans;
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
	/* Absorb <= 15 B alignment padding before 16-byte aligned functions,
	 * coalescing adjacent identical inline rules across the gap.
	 */
	{
		uint32_t out_n = 0;

		for (i = 0; i < b->count; i++) {
			struct span cur = s[i];

			if (out_n) {
				struct span *prev = &s[out_n - 1];
				uint32_t gap = cur.start - prev->end;

				if (gap && gap <= 15 && !(cur.start & 15) &&
				    prev->idx < CUW_CDE_STOP && cur.idx < CUW_CDE_STOP) {
					int prev_inl = b->dict[prev->idx].cde.flags &
						       CUW_CDE_F_INLINE;

					if (prev->idx == cur.idx && prev_inl) {
						prev->end = cur.end;
						continue;
					}
					if (prev_inl ||
					    ((prev->start >> b->block_shift) ==
					     ((cur.start - 1) >> b->block_shift)))
						prev->end = cur.start;
				}
			}
			s[out_n++] = cur;
		}
		b->count = out_n;
	}
	/* Recount emitted CDE references after coalescing before final ranking. */
	for (i = 0; i < b->unique; i++)
		b->dict[i].refs = 0;
	for (i = 0; i < b->count; i++) {
		if (s[i].idx < CUW_CDE_STOP) {
			uint32_t cur = s[i].start;

			while (cur < s[i].end) {
				b->dict[s[i].idx].refs++;
				cur = block_limit(cur, s[i].end, b->block_shift);
			}
		}
	}
	pages = ((s[b->count - 1].end - 1) >> b->block_shift) + 1;
	/* Each entry takes at most four bytes, including any block pad.
	 * Allow one gap per span and one extra split per block boundary.
	 */
	size = sizeof(*h) + (uint64_t)(pages + 1) * sizeof(*dir) +
	       (2ULL * b->count + 2ULL * pages) * 4 + b->unique * sizeof(*d) + b->used;
	if (size > UINT32_MAX)
		return -1;
	/* The collected rows are dead once all block spans are encoded. */
	h = size <= b->row_cap * sizeof(*b->rows) ? (void *)b->rows : alloc(b, size);
	if (!h)
		return -1;
	dir = (void *)(h + 1);
	w = (struct writer){
		.base = (void *)(dir + pages + 1), .dir = dir, .shift = b->block_shift
	};
	w.p = w.base;
	if (rank_cdes(b))
		return -1;
	for (i = 0; i < b->count; i++) {
		uint16_t idx = s[i].idx;

		while (end < s[i].start) {
			uint32_t limit = block_limit(end, s[i].start, b->block_shift);

			emit(&w, end, limit, CUW_CDE_NONE);
			end = limit;
		}
		if (idx < CUW_CDE_STOP) {
			idx = b->dict[idx].rank;
			refs++;
		}
		while (end < s[i].end) {
			uint32_t limit = block_limit(end, s[i].end, b->block_shift);

			emit(&w, end, limit, idx);
			end = limit;
		}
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
		.arch = CUW_ARCH_X86_64, .block_shift = b->block_shift,
		.chunk_stream_size = dir[pages],
		.code_end = end, .nr_blocks = pages, .block_dir_off = sizeof(*h),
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
