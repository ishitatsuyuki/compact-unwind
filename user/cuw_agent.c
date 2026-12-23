// SPDX-License-Identifier: GPL-2.0-only
#include <errno.h>
#include <fcntl.h>
#include "cuw_agent.h"
#include "cuw_agent_syscall.h"
#include "cuw_tracefs.h"
#include "records.h"

#define MAP_BYTES (4UL << 20)
#define SCRATCH_BYTES (256UL << 20)
#define MAX_MODULES 2048

#define MAX_SWITCHES 4

/* Registration state belongs to this library. Never clear another
 * consumer's tables in the same mm.
 */
struct module {
	uint64_t base, inode, end;
	uint32_t table_id, switch_ids[MAX_SWITCHES];
	unsigned int nr_switches;
	int seen;
	uint8_t *table_map;
	size_t table_map_len;
	struct cuw_region jit, pending;
};

static struct module modules[MAX_MODULES];
static int device = -1;
static unsigned char busy;
static int trace_marker_fd = -1;
static int trace_pipe_fd = -1;
static int inotify_fd = -1;
static uint32_t cache_tmp_seq;
static uint8_t *hook_tramp_page;
static size_t hook_tramp_used;

/* Compilers can lower aggregate copies into these even in freestanding C. */
__attribute__((visibility("hidden")))
void *memcpy(void *dst, const void *src, size_t n)
{
	copy_bytes(dst, src, n);
	return dst;
}

__attribute__((visibility("hidden")))
void *memset(void *dst, int value, size_t n)
{
	volatile uint8_t *p = dst;

	while (n--)
		*p++ = value;
	return dst;
}

static int self_read(void *dest, uint64_t addr, size_t len)
{
	struct vector { uint64_t address, size; };
	struct vector local = { (uintptr_t)dest, len }, remote = { addr, len };
	long pid = syscall6(39, 0, 0, 0, 0, 0, 0);

	return syscall6(310, pid, (long)&local, 1, (long)&remote, 1, 0) == (long)len;
}

static struct module *lookup(const struct mapping *map, int jit)
{
	struct module *empty = NULL;
	unsigned int i;

	for (i = 0; i < MAX_MODULES; i++) {
		struct module *m = modules + i;

		if (!m->base && !empty)
			empty = m;
		if (m->base == map->start && m->inode == map->inode &&
		    m->end == map->end && !!m->jit.desc.code_size == jit) {
			m->seen = 1;
			return m;
		}
	}
	return empty;
}

static int detect_wine_gs_off(uint64_t ip, uint64_t size)
{
	uint8_t buf[32];
	size_t n = size < sizeof(buf) ? size : sizeof(buf), i;

	if (n >= 9 && self_read(buf, ip, n)) {
		/* Match: mov %gs:disp32, %rcx  (65 48 8b 0c 25 <disp32>) */
		for (i = 0; i + 9 <= n; i++) {
			if (buf[i] == 0x65 && buf[i + 1] == 0x48 &&
			    buf[i + 2] == 0x8b && buf[i + 3] == 0x0c &&
			    buf[i + 4] == 0x25) {
				uint32_t off = (uint32_t)little(buf + i + 5, 4);
				if (off < 0x1000)
					return (int)off;
			}
		}
	}
	return 0x328; /* Wine 9.x default */
}

static void ensure_tracefs(void)
{
	int marker, pipe;

	/* The injector may already have created the instance. raw_open adds O_CLOEXEC. */
	raw_mkdir(CUW_INSTANCE, 0755);
	marker = raw_open(CUW_MARKER, O_WRONLY);
	if (marker < 0)
		return;
	pipe = raw_open(CUW_PIPE, O_RDONLY | O_NONBLOCK);
	if (pipe < 0) {
		raw_close(marker);
		return;
	}
	trace_pipe_fd = pipe;
	trace_marker_fd = marker;
}

/*
 * Install a register-, flag-, and red-zone-preserving inline hook that writes
 * a six-byte loader tag directly to the instance's trace_marker
 * using raw __NR_write (syscall 1), then executes the original prologue bytes
 * and returns/jumps back.
 */
static void install_trace_hook(uint64_t addr, const uint8_t *orig, size_t orig_len,
			       int is_ret_only, const char *tag_ptr)
{
	uint8_t *tramp;
	uint64_t page = addr & ~4095ULL;
	uint64_t back = addr + orig_len;
	uint64_t fd_addr = (uintptr_t)&trace_marker_fd;
	uint64_t tag_addr = (uintptr_t)tag_ptr;
	uint8_t patch[16];
	size_t pos = 0, i;

	if (trace_marker_fd < 0 || orig_len < 14 || orig_len > 16)
		return;
	if (!hook_tramp_page) {
		hook_tramp_page = (uint8_t *)syscall6(9, 0, 4096, 7 /* RWX */, 0x22, -1, 0);
		if ((long)hook_tramp_page < 0) {
			hook_tramp_page = NULL;
			return;
		}
	}
	if (hook_tramp_used + 128 > 4096)
		return;
	tramp = hook_tramp_page + hook_tramp_used;
	hook_tramp_used += 128;

	/* Skip red zone (-128), save flags & syscall-clobbered regs (rax,rdi,rsi,rdx,rcx,r11) */
	/* sub rsp, 128: 48 81 ec 80 00 00 00 */
	copy_bytes(tramp + pos, "\x48\x81\xec\x80\x00\x00\x00", 7); pos += 7;
	tramp[pos++] = 0x9c; /* pushfq */
	tramp[pos++] = 0x50; /* push rax */
	tramp[pos++] = 0x57; /* push rdi */
	tramp[pos++] = 0x56; /* push rsi */
	tramp[pos++] = 0x52; /* push rdx */
	tramp[pos++] = 0x51; /* push rcx */
	tramp[pos++] = 0x41; tramp[pos++] = 0x53; /* push r11 */

	/* movabs rax, &trace_marker_fd; mov edi, [rax] (zero-extended) */
	tramp[pos++] = 0x48; tramp[pos++] = 0xb8;
	copy_bytes(tramp + pos, &fd_addr, 8); pos += 8;
	tramp[pos++] = 0x8b; tramp[pos++] = 0x38; /* mov edi, [rax] */

	/* movabs rsi, tag_ptr */
	tramp[pos++] = 0x48; tramp[pos++] = 0xbe;
	copy_bytes(tramp + pos, &tag_addr, 8); pos += 8;

	/* mov edx, 6; mov eax, 1 (__NR_write); syscall */
	copy_bytes(tramp + pos, "\xba\x06\x00\x00\x00\xb8\x01\x00\x00\x00\x0f\x05", 12);
	pos += 12;

	/* restore regs, flags, and red zone */
	tramp[pos++] = 0x41; tramp[pos++] = 0x5b; /* pop r11 */
	tramp[pos++] = 0x59; /* pop rcx */
	tramp[pos++] = 0x5a; /* pop rdx */
	tramp[pos++] = 0x5e; /* pop rsi */
	tramp[pos++] = 0x5f; /* pop rdi */
	tramp[pos++] = 0x58; /* pop rax */
	tramp[pos++] = 0x9d; /* popfq */
	/* add rsp, 128: 48 81 c4 80 00 00 00 */
	copy_bytes(tramp + pos, "\x48\x81\xc4\x80\x00\x00\x00", 7); pos += 7;

	if (is_ret_only) {
		tramp[pos++] = 0xc3; /* ret */
	} else {
		copy_bytes(tramp + pos, orig, orig_len);
		pos += orig_len;
		copy_bytes(tramp + pos, "\xff\x25\x00\x00\x00\x00", 6); pos += 6;
		copy_bytes(tramp + pos, &back, 8); pos += 8;
	}

	copy_bytes(patch, "\xff\x25\x00\x00\x00\x00", 6);
	copy_bytes(patch + 6, &tramp, 8);
	for (i = 14; i < orig_len; i++)
		patch[i] = 0x90;

	if (syscall6(10, (long)page, 8192, 7, 0, 0, 0) < 0)
		return;
	copy_bytes((void *)(uintptr_t)addr, patch, orig_len);
	syscall6(10, (long)page, 8192, 5, 0, 0, 0);
}

static void hook_wine_loader(uint64_t addr)
{
	uint8_t orig[15];

	if (!self_read(orig, addr, sizeof(orig)))
		return;
	/* Standard Wine ntdll.so prologue (zero RIP-relative bytes):
	 *   endbr64; push %rbp; mov %rsp,%rbp; push %r15; ... (15 bytes)
	 */
	if (!equal(orig, "\xf3\x0f\x1e\xfa\x55\x48\x89\xe5\x41\x57", 10))
		return;
	install_trace_hook(addr, orig, sizeof(orig), 0, "cuw:W\n");
}

static void hook_ld_debug_state(void *arg, const struct symbol *s)
{
	uint8_t orig[16];

	(void)arg;
	if (s->length != sizeof("_dl_debug_state") - 1 ||
	    !equal(s->name, "_dl_debug_state", s->length))
		return;
	if (!self_read(orig, s->addr, sizeof(orig)))
		return;
	/* glibc _dl_debug_state: endbr64; ret; nop-pad (16 bytes) */
	if (!equal(orig, "\xf3\x0f\x1e\xfa\xc3", 5))
		return;
	install_trace_hook(s->addr, orig, 14, 1, "cuw:L\n");
}

static void transition(struct module *m, uint64_t ip, uint64_t size, int wine)
{
	struct cuw_interp_desc d = {
		.ip_start = ip, .ip_end = ip + size,
		.flags = CUW_INTERP_F_SWITCH, .nr_insns = 5,
		.insns = {
			{ CUW_BC_MOV, 5, 1, 0, 0 },
			{ CUW_BC_LOAD_U64, 0, 5, 0, wine ? 0x70 : 0xa8 },
			{ CUW_BC_LOAD_U64, 1, 5, 0, wine ? 0x88 : 0xa0 },
			{ CUW_BC_LOAD_U64, 2, 5, 0, wine ? 0x98 : 0x78 },
			{ CUW_BC_SWITCH, 0, 1, 2, CUW_BC_SWITCH_EXACT_IP },
		},
	};

	if (wine)
		d.insns[0] = (struct cuw_bc_insn){
			CUW_BC_LOAD_U64, 5, 4, 0, detect_wine_gs_off(ip, size)
		};
	if (m->nr_switches < MAX_SWITCHES && size &&
	    request(device, CUW_IOC_REG_INTERP, &d) >= 0) {
		m->switch_ids[m->nr_switches++] = d.id;
	}
}

static void dispatcher(void *arg, const struct symbol *s)
{
	if ((s->length == sizeof("__wine_syscall_dispatcher") - 1 &&
	     equal(s->name, "__wine_syscall_dispatcher", s->length)) ||
	    (s->length == sizeof("__wine_unix_call_dispatcher") - 1 &&
	     equal(s->name, "__wine_unix_call_dispatcher", s->length))) {
		transition(arg, s->addr, s->size, 1);
	} else if ((s->length == sizeof("NtMapViewOfSection") - 1 &&
		    equal(s->name, "NtMapViewOfSection", s->length)) ||
		   (s->length == sizeof("NtMapViewOfSectionEx") - 1 &&
		    equal(s->name, "NtMapViewOfSectionEx", s->length))) {
		hook_wine_loader(s->addr);
	}
}

/* glibc hides __restore_rt even from dynsym. Match only executable
 * sections and verify the runtime bytes before registering the range.
 */
static void restorer(struct module *m, const struct elf_image *e)
{
	static const uint8_t sigreturn[] = { 0x48, 0xc7, 0xc0, 15, 0, 0, 0, 15, 5 };
	unsigned int i;

	for (i = 0; i < e->h.e_shnum; i++) {
		Elf64_Shdr s;
		const uint8_t *p = section(e, i, &s);
		size_t j;

		if (!p || !(s.sh_flags & SHF_EXECINSTR))
			continue;
		for (j = 0; j + sizeof(sigreturn) <= s.sh_size; j++) {
			uint8_t bytes[sizeof(sigreturn)];
			uint64_t ip = m->base + s.sh_addr - e->base + j;

			if (equal(p + j, sigreturn, sizeof(bytes)) &&
			    self_read(bytes, ip, sizeof(bytes)) &&
			    equal(bytes, sigreturn, sizeof(bytes))) {
				transition(m, ip, sizeof(bytes), 0);
				return;
			}
		}
	}
}

static char hex_digit(unsigned int v)
{
	return v < 10 ? (char)('0' + v) : (char)('a' + v - 10);
}

static size_t append_str(char *dst, size_t cap, size_t pos, const char *s)
{
	while (*s && pos + 1 < cap)
		dst[pos++] = *s++;
	dst[pos] = 0;
	return pos;
}

static size_t append_hex_u64(char *dst, size_t cap, size_t pos, uint64_t v)
{
	char tmp[16];
	unsigned int n = 0;

	do {
		tmp[n++] = hex_digit((unsigned int)(v & 0xf));
		v >>= 4;
	} while (v);
	while (n && pos + 1 < cap)
		dst[pos++] = tmp[--n];
	dst[pos] = 0;
	return pos;
}

static int elf_build_id(const struct elf_image *e, uint8_t *out, size_t max_out)
{
	unsigned int i;

	for (i = 0; i < e->h.e_shnum; i++) {
		Elf64_Shdr s;
		const uint8_t *p = section(e, i, &s);
		size_t off = 0;

		if (!p || s.sh_type != SHT_NOTE)
			continue;
		while (off + 12 <= s.sh_size) {
			uint32_t namesz = (uint32_t)little(p + off, 4);
			uint32_t descsz = (uint32_t)little(p + off + 4, 4);
			uint32_t type   = (uint32_t)little(p + off + 8, 4);
			size_t name_off = off + 12;
			size_t desc_off = name_off + ((namesz + 3U) & ~3U);
			size_t next_off = desc_off + ((descsz + 3U) & ~3U);

			if (next_off > s.sh_size || next_off <= off)
				break;
			if (type == 3 /* NT_GNU_BUILD_ID */ && namesz == 4 &&
			    equal(p + name_off, "GNU\0", 4) && descsz > 0 && descsz <= max_out) {
				copy_bytes(out, p + desc_off, descsz);
				return (int)descsz;
			}
			off = next_off;
		}
	}
	return 0;
}

static void make_cache_path(char *out, size_t cap, int pe, const struct elf_image *elf,
			   const uint8_t *file, size_t len)
{
	uint8_t bid[32];
	size_t pos = 0;
	uint64_t hash = 14695981039346656037ULL;
	int bid_len;

	pos = append_str(out, cap, pos, "/tmp/cuw-cache/v8-");
	if (!pe && elf) {
		bid_len = elf_build_id(elf, bid, sizeof(bid));
		if (bid_len > 0) {
			int i;
			pos = append_str(out, cap, pos, "elf-");
			for (i = 0; i < bid_len && pos + 3 < cap; i++) {
				out[pos++] = hex_digit(bid[i] >> 4);
				out[pos++] = hex_digit(bid[i] & 0xf);
			}
			out[pos] = 0;
			append_str(out, cap, pos, ".cuw4");
			return;
		}
	}
	for (size_t i = 0; i < len; i++)
		hash = (hash ^ file[i]) * 1099511628211ULL;
	pos = append_str(out, cap, pos, pe ? "pe-" : "file-");
	pos = append_hex_u64(out, cap, pos, hash);
	append_str(out, cap, pos, ".cuw4");
}

static uint8_t *cache_store_and_map(const char *cache_path, const void *table, size_t size,
				    size_t *mapped_len)
{
	char tmp_path[160];
	size_t pos = 0;
	long fd;
	uint32_t seq = __atomic_fetch_add(&cache_tmp_seq, 1, __ATOMIC_RELAXED);
	long pid = syscall6(39, 0, 0, 0, 0, 0, 0);

	raw_mkdir("/tmp/cuw-cache", 0777);
	pos = append_str(tmp_path, sizeof(tmp_path), pos, "/tmp/cuw-cache/.tmp-");
	pos = append_hex_u64(tmp_path, sizeof(tmp_path), pos, (uint64_t)pid);
	pos = append_str(tmp_path, sizeof(tmp_path), pos, "-");
	pos = append_hex_u64(tmp_path, sizeof(tmp_path), pos, seq);
	append_str(tmp_path, sizeof(tmp_path), pos, ".cuw4");

	/* O_WRONLY | O_CREAT | O_EXCL = 0x1 | 0x40 | 0x80 = 0xc1 */
	fd = raw_open_mode(tmp_path, 0xc1, 0644);
	if (fd < 0)
		return NULL;
	if (raw_write_all(fd, table, size) < 0) {
		raw_close(fd);
		raw_unlink(tmp_path);
		return NULL;
	}
	raw_close(fd);
	if (raw_rename(tmp_path, cache_path) < 0) {
		raw_unlink(tmp_path);
		return NULL;
	}
	return mmap_file_shared(cache_path, mapped_len);
}

static void trace_module(uint64_t base, uint64_t size, const char *path)
{
	char record[1024];
	size_t n;

	if (trace_marker_fd < 0)
		return;
	n = append_str(record, sizeof(record), 0, "cuw:mod ");
	n = append_hex_u64(record, sizeof(record), n, base);
	record[n++] = ' ';
	n = append_hex_u64(record, sizeof(record), n, size);
	record[n++] = ' ';
	n = append_str(record, sizeof(record), n, path);
	record[n++] = '\n';
	/* One best-effort __NR_write, even if the path was truncated. */
	syscall6(1, trace_marker_fd, (long)record, n, 0, 0, 0);
}

static int register_table(struct module *m, uint8_t *data, size_t len, const char *path)
{
	const struct cuw_table_hdr *h = (const void *)data;
	struct cuw_reg_table_req req = {
		.code_base = m->base, .table_addr = (uintptr_t)data, .table_size = len
	};

	if (len < sizeof(*h) || h->magic != CUW_TABLE_MAGIC || h->version != CUW_TABLE_VERSION ||
	    h->arch != CUW_ARCH_X86_64 ||
	    h->block_shift < CUW_BLOCK_SHIFT_MIN || h->block_shift > CUW_BLOCK_SHIFT_MAX ||
	    h->total_size != len || !h->code_end ||
	    h->nr_pages != ((h->code_end - 1) >> h->block_shift) + 1 ||
	    h->chunk_stream_size >= CUW_PAGE_UNIFORM || h->nr_cdes > CUW_CDE_STOP)
		return -1;
	req.code_size = h->code_end;
	if (request(device, CUW_IOC_REG_TABLE, &req) < 0)
		return -1;
	m->table_id = req.id;
	m->table_map = data;
	m->table_map_len = len;
	trace_module(req.code_base, req.code_size, path);
	return 0;
}

static void load(const struct mapping *map, struct arena *scratch)
{
	struct module *m = lookup(map, 0);
	struct cuw_conversion c = { .alloc = bump, .opaque = scratch };
	struct elf_image elf;
	int vdso = contains(map->path, "[vdso]"), pe, elf_ok = 0;
	char cache_path[160];
	size_t len = map->end - map->start, mapped_len = 0;
	uint8_t *p, *cached = NULL;

	if (!m || m->table_id)
		return;
	if (vdso) {
		p = pages(len);
		if (!p || !self_read(p, map->start, len))
			goto out;
	} else {
		p = file_bytes(map->path, &len);
		if (!p)
			return;
	}
	if (!m->base)
		*m = (struct module){
			.base = map->start, .inode = map->inode, .end = map->end, .seen = 1
		};
	pe = len >= 2 && equal(p, "MZ", 2);
	if (!pe && !elf_open(&elf, p, len)) {
		elf_ok = 1;
		if (!m->nr_switches && (vdso || contains(map->path, "/libc.so")))
			restorer(m, &elf);
		if (!m->nr_switches && contains(map->path, "ntdll.so"))
			elf_symbols(&elf, m->base, dispatcher, m);
		if (contains(map->path, "ld-linux"))
			elf_symbols(&elf, m->base, hook_ld_debug_state, m);
	}

	if (!vdso) {
		make_cache_path(cache_path, sizeof(cache_path), pe, elf_ok ? &elf : NULL, p, len);
		cached = mmap_file_shared(cache_path, &mapped_len);
	}
	if (cached) {
		if (!register_table(m, cached, mapped_len, map->path))
			goto out;
		release(cached, mapped_len);
		cached = NULL;
	}

	scratch->used = 0;
	if (pe ? cuw_pe(&c, p, len) : cuw_dwarf(&c, p, len))
		goto out;
	if (!vdso)
		cached = cache_store_and_map(cache_path, c.table, c.table->total_size, &mapped_len);
	if (!cached || mapped_len != c.table->total_size) {
		if (cached)
			release(cached, mapped_len);
		mapped_len = c.table->total_size;
		cached = pages(mapped_len);
		if (!cached)
			goto out;
		copy_bytes(cached, c.table, mapped_len);
	}
	if (register_table(m, cached, mapped_len, map->path))
		release(cached, mapped_len);
out:
	if (!m->table_id && !m->nr_switches)
		*m = (struct module){ 0 };
	release(p, len);
}

static int unload(struct module *m)
{
	struct cuw_unreg_req u = { 0 };
	int rc;

	while (m->nr_switches) {
		u.id = m->switch_ids[m->nr_switches - 1];
		rc = request(device, CUW_IOC_UNREG_INTERP, &u);
		if (rc < 0 && rc != -ENOENT)
			return rc;
		m->nr_switches--;
	}
	u.id = m->table_id;
	if (m->table_id) {
		rc = request(device, CUW_IOC_UNREG_TABLE, &u);
		if (rc < 0 && rc != -ENOENT)
			return rc;
	}
	m->table_id = 0;
	if (m->table_map) {
		release(m->table_map, m->table_map_len);
		m->table_map = NULL;
		m->table_map_len = 0;
	}
	rc = cuw_region_close(&m->jit);
	if (rc)
		return rc;
	*m = (struct module){ 0 };
	return 0;
}

#define METHOD_BUCKETS 16384

struct method_record {
	struct symbol symbol;
	struct method_record *next;
};

struct scan {
	struct mapping *maps;
	unsigned int n;
	int hotspot, error;
	struct arena *scratch;
	struct method_record **records;
};

static int v8_trampoline(const struct symbol *s)
{
	static const char api[] = "Builtin:CallApiCallback";
	static const char ignition[] = "Builtin:InterpreterEntryTrampoline";

	return (s->length >= sizeof(api) - 1 && equal(s->name, api, sizeof(api) - 1)) ||
	       (s->length >= sizeof(ignition) - 1 &&
		equal(s->name, ignition, sizeof(ignition) - 1));
}

/* perf maps and jitdumps may contain several versions at one address. */
static void remember_method(void *arg, const struct symbol *s)
{
	struct scan *scan = arg;
	unsigned int h = (s->addr >> 4) % METHOD_BUCKETS;
	struct method_record *r;

	for (r = scan->records[h]; r; r = r->next)
		if (r->symbol.addr == s->addr)
			break;
	if (!r) {
		r = bump(scan->scratch, sizeof(*r));
		if (!r) {
			scan->error = -ENOMEM;
			return;
		}
		r->next = scan->records[h];
		scan->records[h] = r;
	}
	r->symbol = *s;
}

static void method(struct scan *scan, const struct symbol *s)
{
	uint8_t code[160];
	int rc, trampoline = v8_trampoline(s);
	size_t off = 0, n = trampoline ? sizeof(code) : 96;
	unsigned int i;

	if (!s->size || s->size > UINT32_MAX)
		return;
	if (n > s->size)
		n = s->size;
	for (i = 0; i < scan->n; i++) {
		struct mapping *map = scan->maps + i;
		struct module *m;

		/* Node can remap V8 builtins from the executable into the code range. */
		if (!map->executable || !fits(map->end - map->start, s->addr - map->start, s->size))
			continue;
		if (*map->path == '/' && !contains(map->path, "memfd:") &&
		    !contains(map->path, "doublemapper") &&
		    !(trampoline && (contains(map->path, "/node") || contains(map->path, "/libnode") ||
				      contains(map->path, "/libv8") || contains(map->path, "/d8"))))
			continue;
		if (!self_read(code, s->addr, n) || (s->code && !equal(code, s->code, n)))
			return;
		if (trampoline) {
			/* Only scan past the argument shuffle in known V8 builtins. */
			while (off + 4 <= n && !equal(code + off, "\x55\x48\x89\xe5", 4))
				off++;
			if (off + 4 > n)
				return;
		}
		m = lookup(map, 1);
		if (!m) {
			scan->error = -ENOSPC;
			return;
		}
		if (!m->base) {
			rc = cuw_region_init(&m->jit, device, map->start, map->end - map->start);
			if (rc) {
				scan->error = rc;
				return;
			}
			m->base = map->start;
			m->end = map->end;
			m->inode = map->inode;
			m->seen = 1;
		}
		if (!m->pending.desc.code_size &&
		    cuw_region_init(&m->pending, -1, m->base, m->end - m->base)) {
			scan->error = -ENOMEM;
			return;
		}
		rc = cuw_prologue(&m->pending, s->addr + off, s->size - off, code + off,
				  n - off, scan->hotspot);
		if (rc && rc != -EOPNOTSUPP) /* unrecognized prologues are normal */
			scan->error = rc;
		return;
	}
}

static int refresh_jit(struct scan *scan)
{
	char path[48];
	size_t len[2] = { 0 };
	uint8_t *files[2];
	unsigned int i;

	scan->scratch->used = 0;
	scan->records = bump(scan->scratch, METHOD_BUCKETS * sizeof(*scan->records));
	if (!scan->records)
		return -ENOMEM;
	memset(scan->records, 0, METHOD_BUCKETS * sizeof(*scan->records));
	for (i = 0; i < 2; i++) {
		perf_path(path, syscall6(39, 0, 0, 0, 0, 0, 0), i);
		files[i] = file_bytes(path, &len[i]);
		if (files[i])
			jit_symbols(files[i], len[i], remember_method, scan);
	}
	for (i = 0; i < METHOD_BUCKETS; i++) {
		struct method_record *r;

		for (r = scan->records[i]; r; r = r->next)
			method(scan, &r->symbol);
	}
	for (i = 0; i < 2; i++)
		release(files[i], len[i]);
	for (i = 0; i < MAX_MODULES; i++) {
		struct module *m = modules + i;

		if (!m->jit.desc.code_size)
			continue;
		if (m->pending.desc.code_size) {
			cuw_sync_jit(&m->jit, &m->pending);
			cuw_region_close(&m->pending);
		} else {
			int rc = unload(m);

			if (rc)
				scan->error = rc;
		}
	}
	return scan->error;
}

static int native_mapping(const struct scan *scan, unsigned int i)
{
	const struct mapping *m = scan->maps + i;

	if (m->offset)
		return 0;
	if (contains(m->path, "[vdso]"))
		return 1;
	if (*m->path != '/' || !m->inode || contains(m->path, " (deleted)"))
		return 0;
	/* Wine may map PE .text anonymously when FileAlignment < 4096. */
	if (contains(m->path, ".exe") || contains(m->path, ".dll") ||
	    contains(m->path, ".EXE") || contains(m->path, ".DLL"))
		return 1;
	for (; i < scan->n; i++)
		if (scan->maps[i].inode == m->inode && scan->maps[i].executable)
			return 1;
	return 0;
}

int cuw_refresh(void)
{
	struct arena a = { .size = SCRATCH_BYTES };
	struct scan scan = { .scratch = &a };
	unsigned int i;
	char *buf, *cursor;
	uint8_t *selected;
	int rc = -ENOMEM;

	if (__atomic_test_and_set(&busy, __ATOMIC_ACQUIRE))
		return -EBUSY;
	if (device < 0)
		device = raw_open(CUW_DEVICE_PATH, 2);
	if (device < 0) {
		rc = device;
		goto done;
	}
	buf = pages(MAP_BYTES);
	scan.maps = pages(MAP_BYTES);
	a.data = pages(a.size);
	if (!buf || !scan.maps || !a.data || cuw_maps(buf, MAP_BYTES))
		goto free;
	cursor = buf;
	while (*cursor) {
		struct mapping *m = &scan.maps[scan.n];

		if (scan.n >= MAP_BYTES / sizeof(*m) || next_mapping(&cursor, m) != 1)
			goto free;
		scan.n++;
		scan.hotspot |= contains(m->path, "/libjvm.so");
	}
	for (i = 0; i < MAX_MODULES; i++)
		modules[i].seen = 0;
	/* Keep selection outside the scratch space reset by each converter. */
	a.size -= scan.n;
	selected = a.data + a.size;
	for (i = 0; i < scan.n; i++) {
		struct mapping *m = scan.maps + i;

		selected[i] = native_mapping(&scan, i);
		if (selected[i])
			lookup(m, 0);
		if (m->executable)
			lookup(m, 1);
	}
	/* Release obsolete ranges before any potentially overlapping insertion. */
	for (i = 0; i < MAX_MODULES; i++) {
		if (modules[i].base && !modules[i].seen) {
			rc = unload(&modules[i]);
			if (rc)
				goto free;
		}
	}
	for (i = 0; i < scan.n; i++)
		if (selected[i])
			load(scan.maps + i, &a);
	rc = refresh_jit(&scan);
	if (!rc)
		for (i = 0; i < MAX_MODULES; i++)
			rc += !!modules[i].table_id;
free:
	release(a.data, SCRATCH_BYTES);
	release(scan.maps, MAP_BYTES);
	release(buf, MAP_BYTES);
done:
	__atomic_clear(&busy, __ATOMIC_RELEASE);
	return rc;
}

int cuw_capture(struct cuw_unwind_self_req *trace)
{
	return request(device, CUW_IOC_UNWIND_SELF, trace);
}

void cuw_shutdown(void)
{
	unsigned int i;
	int left = 0;

	if (__atomic_test_and_set(&busy, __ATOMIC_ACQUIRE))
		return;
	for (i = 0; i < MAX_MODULES; i++) {
		if (modules[i].base)
			unload(&modules[i]);
		left |= !!modules[i].base;
	}
	if (!left && device >= 0) {
		raw_close(device);
		device = -1;
	}
	__atomic_clear(&busy, __ATOMIC_RELEASE);
}

void cuw_agent_loop(volatile uint32_t *stop_flag)
{
	struct raw_pollfd pfds[2];
	uint8_t drain[4096];
	int nfds = 0, pipe_idx = -1, watch_idx = -1;

	ensure_tracefs();
	/* IN_CLOEXEC | IN_NONBLOCK = 0x80800 */
	inotify_fd = (int)raw_inotify_init1(0x80800);
	/* IN_MODIFY | IN_MOVED_TO | IN_CREATE | IN_DELETE */
	if (inotify_fd >= 0 && raw_inotify_add_watch(inotify_fd, "/tmp", 0x382) < 0) {
		raw_close(inotify_fd);
		inotify_fd = -1;
	}

	/* Initial scan & hook installation */
	cuw_refresh();

	if (trace_pipe_fd >= 0) {
		pipe_idx = nfds;
		pfds[nfds].fd = trace_pipe_fd;
		pfds[nfds].events = 1; /* POLLIN */
		nfds++;
	}
	if (inotify_fd >= 0) {
		watch_idx = nfds;
		pfds[nfds].fd = inotify_fd;
		pfds[nfds].events = 1; /* POLLIN */
		nfds++;
	}

	while (!__atomic_load_n(stop_flag, __ATOMIC_ACQUIRE)) {
		/* poll with zero descriptors still supplies the reconciliation timer. */
		long ready = raw_poll(pfds, nfds, 500);

		if (ready < 0)
			continue;
		if (pipe_idx >= 0 && (pfds[pipe_idx].revents & 1))
			while (raw_read(trace_pipe_fd, drain, sizeof(drain)) > 0)
				;
		if (watch_idx >= 0 && (pfds[watch_idx].revents & 1))
			while (raw_read(inotify_fd, drain, sizeof(drain)) > 0)
				;
		cuw_refresh();
	}
	if (inotify_fd >= 0) {
		raw_close(inotify_fd);
		inotify_fd = -1;
	}
	if (trace_pipe_fd >= 0) {
		/* Installed hooks still load this fd after the worker exits. */
		int marker = __atomic_exchange_n(&trace_marker_fd, -1, __ATOMIC_RELAXED);

		raw_close(marker);
		raw_close(trace_pipe_fd);
		trace_pipe_fd = -1;
	}
	cuw_shutdown();
	syscall6(60, 0, 0, 0, 0, 0, 0); /* exit this thread only */
	__builtin_unreachable();
}
