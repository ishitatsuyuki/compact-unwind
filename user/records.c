// SPDX-License-Identifier: GPL-2.0-only
#include "records.h"
#include "cuw_agent_syscall.h"

int contains(const char *path, const char *part)
{
	for (; *path; path++) {
		size_t i = 0;

		while (part[i] && path[i] == part[i])
			i++;
		if (!part[i])
			return 1;
	}
	return 0;
}

int cuw_maps(char *buf, size_t size)
{
	long fd = raw_open("/proc/self/maps", 0);
	size_t done = 0;
	long n;

	if (fd < 0)
		return -1;
	do {
		n = syscall6(0, fd, (long)buf + done, size - done - 1, 0, 0, 0);
		if (n > 0)
			done += n;
	} while (n > 0 || n == -4);
	raw_close(fd);
	buf[done] = 0;
	return n < 0 || done == size - 1 ? -1 : 0;
}

static uint64_t number(const char **p, const char *end, unsigned int base)
{
	uint64_t value = 0;

	while (*p < end && **p == ' ')
		(*p)++;
	if (base == 16 && end - *p >= 2 && (*p)[0] == '0' && (((*p)[1] | 32) == 'x'))
		*p += 2;
	while (*p < end) {
		unsigned int c = **p, x;

		if (c >= '0' && c <= '9')
			x = c - '0';
		else if ((c | 32) >= 'a' && (c | 32) <= 'f')
			x = (c | 32) - 'a' + 10;
		else
			break;
		if (x >= base || value > (UINT64_MAX - x) / base)
			break;
		value = value * base + x;
		(*p)++;
	}
	return value;
}

int next_mapping(char **cursor, struct mapping *m)
{
	char *end = *cursor;
	const char *p = end;

	if (!*p)
		return 0;
	while (*end && *end != '\n')
		end++;
	*cursor = *end ? end + 1 : end;
	*end = 0;
	m->start = number(&p, end, 16);
	if (p == end || *p++ != '-')
		return -1;
	m->end = number(&p, end, 16);
	if (end - p < 6 || m->end <= m->start)
		return -1;
	m->executable = p[3] == 'x';
	p += 5;
	m->offset = number(&p, end, 16);
	number(&p, end, 16);
	if (p == end || *p++ != ':')
		return -1;
	number(&p, end, 16);
	m->inode = number(&p, end, 10);
	while (*p == ' ')
		p++;
	m->path = p;
	return 1;
}

void elf_symbols(const struct elf_image *e, uint64_t base, visitor visit, void *arg)
{
	unsigned int i;

	for (i = 0; i < e->h.e_shnum; i++) {
		Elf64_Shdr s, strings;
		const uint8_t *tab = section(e, i, &s), *names;
		size_t off;

		if (!tab || (s.sh_type != SHT_SYMTAB && s.sh_type != SHT_DYNSYM) ||
		    s.sh_entsize != sizeof(Elf64_Sym))
			continue;
		names = section(e, s.sh_link, &strings);
		if (!names)
			continue;
		for (off = 0; off + sizeof(Elf64_Sym) <= s.sh_size; off += sizeof(Elf64_Sym)) {
			Elf64_Sym sym;
			struct symbol entry;
			size_t n;

			copy_bytes(&sym, tab + off, sizeof(sym));
			if (!sym.st_shndx || sym.st_name >= strings.sh_size ||
			    ELF64_ST_TYPE(sym.st_info) != STT_FUNC)
				continue;
			for (n = sym.st_name; n < strings.sh_size && names[n]; n++)
				;
			if (n == strings.sh_size)
				continue;
			entry = (struct symbol){
				base + sym.st_value - e->base, sym.st_size,
				(const char *)names + sym.st_name, n - sym.st_name, NULL
			};
			visit(arg, &entry);
		}
	}
}

void jit_symbols(const uint8_t *data, size_t len, visitor visit, void *arg)
{
	const char *p = (const char *)data, *end = p + len;
	struct symbol s = { 0 };

	if (len >= 40 && little(data, 4) == 0x4a695444) {
		size_t off = little(data + 8, 4);

		if (off < 40 || little(data + 12, 4) != EM_X86_64)
			return;
		while (fits(len, off, 16)) {
			const uint8_t *rec = data + off;
			size_t n = little(rec + 4, 4), pos;

			if (n < 16 || !fits(len, off, n))
				break;
			off += n;
			if (little(rec, 4) || n < 57)
				continue;
			s.addr = little(rec + 32, 8);
			s.size = little(rec + 40, 8);
			for (pos = 56; pos < n && rec[pos]; pos++)
				;
			if (!fits(n, pos + 1, s.size))
				continue;
			s.name = (const char *)rec + 56;
			s.length = pos - 56;
			s.code = rec + pos + 1;
			visit(arg, &s);
		}
		return;
	}
	while (p < end) {
		const char *line = p;

		while (p < end && *p != '\n')
			p++;
		s.addr = number(&line, p, 16);
		s.size = number(&line, p, 16);
		while (line < p && *line == ' ')
			line++;
		s.name = line;
		s.length = p - line;
		if (s.addr && s.size && s.length)
			visit(arg, &s);
		if (p < end)
			p++;
	}
}

void perf_path(char *dst, unsigned int pid, int dump)
{
	char digits[10];
	unsigned int n = 0;

	copy_bytes(dst, dump ? "/tmp/jit-" : "/tmp/perf-", dump ? 9 : 10);
	dst += dump ? 9 : 10;
	do {
		digits[n++] = '0' + pid % 10;
		pid /= 10;
	} while (pid);
	while (n)
		*dst++ = digits[--n];
	copy_bytes(dst, dump ? ".dump" : ".map", dump ? 6 : 5);
}
