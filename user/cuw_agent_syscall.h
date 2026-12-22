/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef CUW_AGENT_SYSCALL_H
#define CUW_AGENT_SYSCALL_H
#include "internal.h"

static inline long syscall6(long nr, long a, long b, long c, long d, long e, long f)
{
	register long r10 __asm__("r10") = d;
	register long r8 __asm__("r8") = e;
	register long r9 __asm__("r9") = f;

	__asm__ volatile("syscall" : "+a"(nr)
			 : "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
			 : "rcx", "r11", "cc", "memory");
	return nr;
}

static inline long raw_open(const char *path, int flags)
{
	return syscall6(257, -100, (long)path, flags | 0x80000, 0, 0, 0);
}

static inline long raw_open_mode(const char *path, int flags, int mode)
{
	return syscall6(257, -100, (long)path, flags | 0x80000, mode, 0, 0);
}

static inline void raw_close(int fd)
{
	syscall6(3, fd, 0, 0, 0, 0, 0);
}

static inline long raw_mkdir(const char *path, int mode)
{
	return syscall6(83, (long)path, mode, 0, 0, 0, 0);
}

static inline long raw_rename(const char *oldpath, const char *newpath)
{
	return syscall6(82, (long)oldpath, (long)newpath, 0, 0, 0, 0);
}

static inline long raw_unlink(const char *path)
{
	return syscall6(87, (long)path, 0, 0, 0, 0, 0);
}

static inline long raw_pipe2(int fds[2], int flags)
{
	return syscall6(293, (long)fds, flags, 0, 0, 0, 0);
}

struct raw_pollfd {
	int fd;
	short events;
	short revents;
};

static inline long raw_poll(struct raw_pollfd *fds, unsigned long nfds, int timeout_ms)
{
	return syscall6(7, (long)fds, (long)nfds, timeout_ms, 0, 0, 0);
}

static inline long raw_read(int fd, void *buf, size_t len)
{
	return syscall6(0, fd, (long)buf, len, 0, 0, 0);
}

static inline long raw_inotify_init1(int flags)
{
	return syscall6(294, flags, 0, 0, 0, 0, 0);
}

static inline long raw_inotify_add_watch(int fd, const char *path, uint32_t mask)
{
	return syscall6(254, fd, (long)path, mask, 0, 0, 0);
}

static inline int raw_write_all(long fd, const void *buf, size_t len)
{
	const uint8_t *p = buf;
	size_t done = 0;

	while (done < len) {
		long n = syscall6(1, fd, (long)(p + done), len - done, 0, 0, 0);

		if (n == -4)
			continue;
		if (n <= 0)
			return -1;
		done += (size_t)n;
	}
	return 0;
}

static inline uint8_t *mmap_file_shared(const char *path, size_t *out_len)
{
	long fd = raw_open(path, 0);
	long len, addr;

	if (fd < 0)
		return NULL;
	len = syscall6(8, fd, 0, 2, 0, 0, 0);
	if (len < (long)sizeof(struct cuw_table_hdr) || len > 64L * 1024 * 1024) {
		raw_close(fd);
		return NULL;
	}
	/* PROT_READ (1), MAP_SHARED | MAP_POPULATE (0x8001) */
	addr = syscall6(9, 0, len, 1, 0x8001, fd, 0);
	raw_close(fd);
	if (addr < 0)
		return NULL;
	*out_len = (size_t)len;
	return (uint8_t *)addr;
}

static inline int request(int fd, unsigned long op, void *arg)
{
	return syscall6(16, fd, op, (long)arg, 0, 0, 0);
}

static inline void *pages(size_t n)
{
	long p = syscall6(9, 0, n, 3, 0x22, -1, 0);

	return p < 0 ? NULL : (void *)p;
}

static inline void release(void *p, size_t n)
{
	if (p)
		syscall6(11, (long)p, n, 0, 0, 0, 0);
}

struct arena {
	uint8_t *data;
	size_t size, used;
};

static inline void *bump(void *ctx, size_t n)
{
	struct arena *a = ctx;
	size_t off = (a->used + 15) & ~(size_t)15;

	if (!a->data || !fits(a->size, off, n))
		return NULL;
	a->used = off + n;
	return a->data + off;
}

/* Read into private memory. Truncation of a mapped file during a
 * loader refresh must not deliver SIGBUS to the host application.
 */
static inline uint8_t *file_bytes(const char *path, size_t *size)
{
	long fd = raw_open(path, 0x20800); /* O_NOFOLLOW | O_NONBLOCK */
	long len, n, done = 0;
	uint8_t *data = NULL;

	if (fd < 0)
		return NULL;
	len = syscall6(8, fd, 0, 2, 0, 0, 0);
	if (len <= 0 || len > 512L * 1024 * 1024)
		goto out;
	data = pages(len);
	if (!data)
		goto out;
	while (done < len) {
		n = syscall6(17, fd, (long)data + done, len - done, done, 0, 0);
		if (n == -4)
			continue;
		if (n <= 0) {
			release(data, len);
			data = NULL;
			goto out;
		}
		done += n;
	}
	*size = len;
out:
	raw_close(fd);
	return data;
}
#endif
