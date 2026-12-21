// SPDX-License-Identifier: GPL-2.0-only
#include "cuw_agent.h"
#include "cuw_agent_syscall.h"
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
	int seen, table;
	uint8_t *table_map;
	size_t table_map_len;
	struct cuw_region jit;
};

static struct module modules[MAX_MODULES];
static int device = -1;
static unsigned char busy;
static int ev_pipe[2] = { -1, -1 };
static int inotify_fd = -1;
static uint32_t cache_tmp_seq;
static uint8_t *hook_tramp_page;
static size_t hook_tramp_used;
static uint8_t hook_tag_ld = 'L';
static uint8_t hook_tag_wine = 'W';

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

static void ensure_event_pipe(void)
{
	if (ev_pipe[0] >= 0)
		return;
	/* O_CLOEXEC | O_NONBLOCK = 0x80000 | 0x800 = 0x80800 */
	if (raw_pipe2(ev_pipe, 0x80800) < 0) {
		ev_pipe[0] = -1;
		ev_pipe[1] = -1;
	}
}

/*
 * Install a register-, flag-, and red-zone-preserving inline hook that writes
 * a single event byte directly to the non-blocking trace pipe (ev_pipe[1])
 * using raw __NR_write (syscall 1), then executes the original prologue bytes
 * and returns/jumps back.
 */
static void install_pipe_hook(uint64_t addr, const uint8_t *orig, size_t orig_len,
			      int is_ret_only, const uint8_t *tag_ptr)
{
	uint8_t *tramp;
	uint64_t page = addr & ~4095ULL;
	uint64_t back = addr + orig_len;
	uint64_t fd_addr = (uintptr_t)&ev_pipe[1];
	uint64_t tag_addr = (uintptr_t)tag_ptr;
	uint8_t patch[16];
	size_t pos = 0, i;

	ensure_event_pipe();
	if (ev_pipe[1] < 0 || orig_len < 14 || orig_len > 16)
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

	/* movabs rax, &ev_pipe[1]; mov edi, [rax] (zero-extended) */
	tramp[pos++] = 0x48; tramp[pos++] = 0xb8;
	copy_bytes(tramp + pos, &fd_addr, 8); pos += 8;
	tramp[pos++] = 0x8b; tramp[pos++] = 0x38; /* mov edi, [rax] */

	/* movabs rsi, tag_ptr */
	tramp[pos++] = 0x48; tramp[pos++] = 0xbe;
	copy_bytes(tramp + pos, &tag_addr, 8); pos += 8;

	/* mov edx, 1; mov eax, 1 (__NR_write); syscall */
	copy_bytes(tramp + pos, "\xba\x01\x00\x00\x00\xb8\x01\x00\x00\x00\x0f\x05", 12);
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
	install_pipe_hook(addr, orig, sizeof(orig), 0, &hook_tag_wine);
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
	install_pipe_hook(s->addr, orig, 14, 1, &hook_tag_ld);
}

static void transition(struct module *m, uint64_t ip, uint64_t size, int wine)
{
	int gs_off = wine ? detect_wine_gs_off(ip, size) : 0;
	struct cuw_stack_switch_desc d = {
		.ip_start = ip, .ip_end = ip + size,
		.kind = wine ? CUW_SWITCH_WINE_UNIX : CUW_SWITCH_SIGALTSTACK,
		.base_src = wine ? CUW_BASE_TLS_GS : CUW_BASE_SP,
		.base_off = gs_off,
		.flags = CUW_SWITCH_F_HAS_FP |
			 (wine ? CUW_SWITCH_F_DEREF1 : CUW_SWITCH_F_SIGNAL),
		.ip_off = wine ? 0x70 : 0xa8, .sp_off = wine ? 0x88 : 0xa0,
		.fp_off = wine ? 0x98 : 0x78,
	};

	if (m->nr_switches < MAX_SWITCHES && size &&
	    request(device, CUW_IOC_REG_SWITCH, &d) >= 0) {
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

static int make_cache_path(char *out, size_t cap, int pe, const struct elf_image *elf,
			   const uint8_t *file, size_t len, uint64_t inode)
{
	uint8_t bid[32];
	size_t pos = 0;
	int bid_len;

	pos = append_str(out, cap, pos, "/tmp/cuw-cache/");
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
			append_str(out, cap, pos, ".cuw1");
			return 1;
		}
	} else if (pe && len >= 0x40) {
		uint32_t pe_off = (uint32_t)little(file + 0x3c, 4);
		if (pe_off + 0x58 <= len && equal(file + pe_off, "PE\0\0", 4)) {
			uint32_t ts = (uint32_t)little(file + pe_off + 8, 4);
			uint32_t img_sz = (uint32_t)little(file + pe_off + 0x50, 4);
			pos = append_str(out, cap, pos, "pe-");
			pos = append_hex_u64(out, cap, pos, ts);
			pos = append_str(out, cap, pos, "-");
			pos = append_hex_u64(out, cap, pos, img_sz);
			append_str(out, cap, pos, ".cuw1");
			return 1;
		}
	}
	if (!inode)
		return 0;
	pos = append_str(out, cap, pos, "ino-");
	pos = append_hex_u64(out, cap, pos, inode);
	pos = append_str(out, cap, pos, "-");
	pos = append_hex_u64(out, cap, pos, len);
	append_str(out, cap, pos, ".cuw1");
	return 1;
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
	append_str(tmp_path, sizeof(tmp_path), pos, ".cuw1");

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

static void load(const struct mapping *map, struct arena *scratch)
{
	struct module *m = lookup(map, 0);
	struct cuw_conversion c = { .alloc = bump, .opaque = scratch };
	struct cuw_reg_table_req req = { 0 };
	struct cuw_addr_chunk *a;
	struct elf_image elf;
	int vdso = contains(map->path, "[vdso]"), pe, elf_ok = 0, has_key = 0;
	char cache_path[160];
	size_t len = map->end - map->start, mapped_len = 0;
	uint8_t *p, *cached = NULL;

	if (!m || m->base)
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
	*m = (struct module){
		.base = map->start, .inode = map->inode, .end = map->end, .seen = 1
	};
	pe = len >= 2 && equal(p, "MZ", 2);
	if (!pe && !elf_open(&elf, p, len)) {
		elf_ok = 1;
		if (vdso || contains(map->path, "/libc.so"))
			restorer(m, &elf);
		if (contains(map->path, "ntdll.so"))
			elf_symbols(&elf, m->base, dispatcher, m);
		if (contains(map->path, "ld-linux"))
			elf_symbols(&elf, m->base, hook_ld_debug_state, m);
	}

	if (!vdso)
		has_key = make_cache_path(cache_path, sizeof(cache_path), pe,
					  elf_ok ? &elf : NULL, p, len, map->inode);
	if (has_key)
		cached = mmap_file_shared(cache_path, &mapped_len);
	if (cached) {
		const struct cuw_table_hdr *h = (const void *)cached;
		if (h->magic == CUW_TABLE_MAGIC && h->version == CUW_TABLE_VERSION &&
		    h->total_size == mapped_len && h->nr_addr_chunks >= 2 &&
		    h->addr_chunks_off + (uint64_t)h->nr_addr_chunks * sizeof(*a) <= mapped_len) {
			a = (void *)(cached + h->addr_chunks_off);
			req.code_base = m->base;
			req.code_size = a[h->nr_addr_chunks - 1].start_off;
			req.table_size = h->total_size;
			req.table_addr = (uintptr_t)cached;
			if (request(device, CUW_IOC_REG_TABLE, &req) >= 0) {
				m->table_id = req.id;
				m->table = 1;
				m->table_map = cached;
				m->table_map_len = mapped_len;
				goto out;
			}
		}
		release(cached, mapped_len);
		cached = NULL;
	}

	scratch->used = 0;
	if (pe ? cuw_pe(&c, p, len) : cuw_dwarf(&c, p, len))
		goto out;
	a = (void *)((uint8_t *)c.table + c.table->addr_chunks_off);
	req.code_base = m->base;
	req.code_size = a[c.table->nr_addr_chunks - 1].start_off;
	req.table_size = c.table->total_size;
	if (has_key)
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
	req.table_addr = (uintptr_t)cached;
	if (request(device, CUW_IOC_REG_TABLE, &req) >= 0) {
		m->table_id = req.id;
		m->table = 1;
		m->table_map = cached;
		m->table_map_len = mapped_len;
	} else {
		release(cached, mapped_len);
	}
out:
	release(p, len);
}

static void unload(struct module *m)
{
	struct cuw_unreg_req u;

	while (m->nr_switches) {
		u.id = m->switch_ids[m->nr_switches - 1];
		if (request(device, CUW_IOC_UNREG_SWITCH, &u) < 0)
			return;
		m->nr_switches--;
	}
	u.id = m->table_id;
	if (m->table && request(device, CUW_IOC_UNREG_TABLE, &u) < 0)
		return;
	m->table = 0;
	if (m->table_map) {
		release(m->table_map, m->table_map_len);
		m->table_map = NULL;
		m->table_map_len = 0;
	}
	if (cuw_region_close(&m->jit))
		return;
	*m = (struct module){ 0 };
}

struct scan {
	struct mapping *maps;
	unsigned int n;
	int hotspot;
};

static int v8_trampoline(const struct symbol *s)
{
	static const char api[] = "Builtin:CallApiCallback";
	static const char ignition[] = "Builtin:InterpreterEntryTrampoline";

	return (s->length >= sizeof(api) - 1 && equal(s->name, api, sizeof(api) - 1)) ||
	       (s->length >= sizeof(ignition) - 1 &&
		equal(s->name, ignition, sizeof(ignition) - 1));
}

static void method(void *arg, const struct symbol *s)
{
	struct scan *scan = arg;
	uint8_t code[160];
	int trampoline = v8_trampoline(s);
	size_t off = 0, n = trampoline ? sizeof(code) : 96;
	unsigned int i;

	if (!s->size || s->size > 65024)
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
		if (!m)
			return;
		if (!m->base) {
			if (cuw_region_init(&m->jit, device, map->start, map->end - map->start))
				return;
			m->base = map->start;
			m->end = map->end;
			m->inode = map->inode;
			m->seen = 1;
		}
		cuw_prologue(&m->jit, s->addr + off, s->size - off, code + off, n - off,
			     scan->hotspot);
		return;
	}
}

static void refresh_jit(struct scan *scan)
{
	char path[48];
	int i;

	for (i = 0; i < 2; i++) {
		size_t len;
		uint8_t *p;

		perf_path(path, syscall6(39, 0, 0, 0, 0, 0, 0), i);
		p = file_bytes(path, &len);
		if (p) {
			jit_symbols(p, len, method, scan);
			release(p, len);
		}
	}
}

int cuw_refresh(void)
{
	struct arena a = { .size = SCRATCH_BYTES };
	struct scan scan = { 0 };
	unsigned int i, j;
	char *buf, *cursor;
	int rc = -12;

	if (__atomic_test_and_set(&busy, __ATOMIC_ACQUIRE))
		return -16;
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
	for (i = 0; i < scan.n; i++) {
		struct mapping *m = scan.maps + i;

		if (m->offset)
			continue;
		if (contains(m->path, "[vdso]")) {
			load(m, &a);
			continue;
		}
		if (*m->path != '/' || !m->inode || contains(m->path, " (deleted)"))
			continue;
		if (contains(m->path, ".exe") || contains(m->path, ".dll") ||
		    contains(m->path, ".EXE") || contains(m->path, ".DLL")) {
			/* Wine may map PE .text anonymously when FileAlignment < 4096. */
			load(m, &a);
			continue;
		}
		for (j = i; j < scan.n; j++)
			if (scan.maps[j].inode == m->inode && scan.maps[j].executable) {
				load(m, &a);
				break;
			}
	}
	/* Probe both files directly. Node/libnode, LuaJIT, CoreCLR and other
	 * perf producers need no loader-name heuristic (including static builds). */
	refresh_jit(&scan);
	rc = 0;
	for (i = 0; i < MAX_MODULES; i++) {
		if (modules[i].base && !modules[i].seen)
			unload(&modules[i]);
		rc += modules[i].table;
	}
free:
	release(a.data, a.size);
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

int cuw_agent_once(void)
{
	return cuw_refresh();
}

void cuw_agent_loop(volatile uint32_t *stop_flag)
{
	struct raw_pollfd pfds[2];
	uint8_t drain[256];
	int nfds = 0;

	ensure_event_pipe();
	/* IN_CLOEXEC | IN_NONBLOCK = 0x80800 */
	inotify_fd = (int)raw_inotify_init1(0x80800);
	if (inotify_fd >= 0)
		/* IN_MODIFY (0x2) | IN_MOVED_TO (0x80) | IN_CREATE (0x100) */
		raw_inotify_add_watch(inotify_fd, "/tmp", 0x182);

	/* Initial scan & hook installation */
	cuw_refresh();

	if (ev_pipe[0] >= 0) {
		pfds[nfds].fd = ev_pipe[0];
		pfds[nfds].events = 1; /* POLLIN */
		nfds++;
	}
	if (inotify_fd >= 0) {
		pfds[nfds].fd = inotify_fd;
		pfds[nfds].events = 1; /* POLLIN */
		nfds++;
	}

	while (!__atomic_load_n(stop_flag, __ATOMIC_ACQUIRE)) {
		long ready = nfds ? raw_poll(pfds, (unsigned long)nfds, 500) : -1;

		if (ready <= 0)
			continue;
		if (ev_pipe[0] >= 0 && (pfds[0].revents & 1))
			while (raw_read(ev_pipe[0], drain, sizeof(drain)) > 0)
				;
		if (inotify_fd >= 0 && nfds > 1 && (pfds[1].revents & 1))
			while (raw_read(inotify_fd, drain, sizeof(drain)) > 0)
				;
		cuw_refresh();
	}
	if (inotify_fd >= 0) {
		raw_close(inotify_fd);
		inotify_fd = -1;
	}
	if (ev_pipe[0] >= 0) {
		raw_close(ev_pipe[0]);
		raw_close(ev_pipe[1]);
		ev_pipe[0] = -1;
		ev_pipe[1] = -1;
	}
	cuw_shutdown();
	syscall6(60, 0, 0, 0, 0, 0, 0); /* exit this thread only */
	__builtin_unreachable();
}
