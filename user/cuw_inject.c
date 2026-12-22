// SPDX-License-Identifier: GPL-2.0-only
/*
 * Reentrancy-safe ptrace injector for compact_unwind.
 *
 * Maps the freestanding (-nostdlib) cuw_agent.so directly into an unmodified
 * target process using raw Linux syscalls only (mmap, mprotect, clone), never
 * invoking dlopen(), malloc(), or touching glibc locks/TLS in the interrupted
 * thread.
 */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>
#include "cuw_tracefs.h"

#ifndef PAGE_SIZE
#define PAGE_SIZE 4096UL
#endif
#define ALIGN_DOWN(x, a) ((x) & ~((a) - 1))
#define ALIGN_UP(x, a)   (((x) + ((a) - 1)) & ~((a) - 1))

#ifndef PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG
#define PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG 0x4210
#endif
#ifndef PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG
#define PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG 0x4211
#endif
#ifndef PR_SYS_DISPATCH_OFF
#define PR_SYS_DISPATCH_OFF 0
#endif

struct cuw_sud_config {
	uint64_t mode;
	uint64_t selector;
	uint64_t offset;
	uint64_t len;
};

static int wait_stop(pid_t pid)
{
	int status;

	for (;;) {
		if (waitpid(pid, &status, 0) < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (WIFSTOPPED(status))
			return WSTOPSIG(status);
		return -1;
	}
}

static int write_remote(pid_t pid, uint64_t addr, const void *buf, size_t len)
{
	struct iovec local = { .iov_base = (void *)buf, .iov_len = len };
	struct iovec remote = { .iov_base = (void *)addr, .iov_len = len };
	ssize_t n = process_vm_writev(pid, &local, 1, &remote, 1, 0);
	size_t off;

	if (n == (ssize_t)len)
		return 0;

	/* Fallback to PTRACE_POKEDATA */
	for (off = 0; off < len; off += sizeof(long)) {
		long word = 0;
		size_t chunk = len - off < sizeof(long) ? len - off : sizeof(long);

		if (chunk < sizeof(long)) {
			errno = 0;
			word = ptrace(PTRACE_PEEKDATA, pid, addr + off, NULL);
			if (errno)
				return -1;
		}
		memcpy(&word, (const uint8_t *)buf + off, chunk);
		if (ptrace(PTRACE_POKEDATA, pid, addr + off, word) < 0)
			return -1;
	}
	return 0;
}

static int read_remote(pid_t pid, uint64_t addr, void *buf, size_t len)
{
	struct iovec local = { .iov_base = buf, .iov_len = len };
	struct iovec remote = { .iov_base = (void *)addr, .iov_len = len };
	ssize_t n = process_vm_readv(pid, &local, 1, &remote, 1, 0);
	size_t off;

	if (n == (ssize_t)len)
		return 0;
	for (off = 0; off < len; off += sizeof(long)) {
		long word;
		size_t chunk = len - off < sizeof(long) ? len - off : sizeof(long);

		errno = 0;
		word = ptrace(PTRACE_PEEKDATA, pid, addr + off, NULL);
		if (errno)
			return -1;
		memcpy((uint8_t *)buf + off, &word, chunk);
	}
	return 0;
}

/* Scan /proc/<pid>/maps for an existing 'syscall' (0f 05) instruction in an
 * r-xp mapping so we can execute remote syscalls via PTRACE_SINGLESTEP without
 * patching live code pages shared with other threads.
 */
static uint64_t find_syscall_insn(pid_t pid)
{
	char maps_path[64], line[512];
	FILE *f;
	uint8_t buf[PAGE_SIZE];

	snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", pid);
	f = fopen(maps_path, "r");
	if (!f)
		return 0;

	while (fgets(line, sizeof(line), f)) {
		unsigned long long start, end;
		char perms[8];
		uint64_t addr;

		if (sscanf(line, "%llx-%llx %7s", &start, &end, perms) != 3)
			continue;
		if (perms[0] != 'r' || perms[2] != 'x')
			continue;
		for (addr = start; addr < end; addr += sizeof(buf) - 1) {
			size_t chunk = (size_t)(end - addr);
			size_t i;

			if (chunk > sizeof(buf))
				chunk = sizeof(buf);
			if (chunk < 2)
				break;
			if (read_remote(pid, addr, buf, chunk) < 0)
				break;
			for (i = 0; i + 1 < chunk; i++) {
				if (buf[i] == 0x0f && buf[i + 1] == 0x05) {
					fclose(f);
					return addr + i;
				}
			}
		}
	}
	fclose(f);
	return 0;
}

/* Execute a single raw syscall in the stopped target.
 * When single_step is non-zero, stub_ip points to an existing 'syscall'
 * instruction and PTRACE_SINGLESTEP is used (no code patching).
 * Otherwise, stub_ip holds a temporary 'syscall; int3' stub.
 */
static int remote_syscall(pid_t pid, uint64_t stub_ip, int single_step,
			  const struct user_regs_struct *base_regs,
			  long nr, uint64_t a1, uint64_t a2, uint64_t a3,
			  uint64_t a4, uint64_t a5, uint64_t a6,
			  int64_t *ret_out)
{
	struct user_regs_struct regs = *base_regs;
	int sig;

	regs.orig_rax = (uint64_t)-1;
	regs.rip = stub_ip;
	regs.rax = (uint64_t)nr;
	regs.rdi = a1;
	regs.rsi = a2;
	regs.rdx = a3;
	regs.r10 = a4;
	regs.r8  = a5;
	regs.r9  = a6;

	if (ptrace(PTRACE_SETREGS, pid, NULL, &regs) < 0)
		return -1;
	if (ptrace(single_step ? PTRACE_SINGLESTEP : PTRACE_CONT, pid, NULL, NULL) < 0)
		return -1;
	sig = wait_stop(pid);
	if (sig != SIGTRAP) {
		fprintf(stderr, "cuw_inject: expected SIGTRAP after syscall %ld, got sig %d\n",
			nr, sig);
		return -1;
	}
	if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) < 0)
		return -1;
	*ret_out = (int64_t)regs.rax;
	return 0;
}

static uint8_t *read_file_all(const char *path, size_t *out_len)
{
	struct stat st;
	uint8_t *buf;
	int fd = open(path, O_RDONLY);

	if (fd < 0)
		return NULL;
	if (fstat(fd, &st) < 0 || st.st_size <= 0) {
		close(fd);
		return NULL;
	}
	buf = malloc((size_t)st.st_size);
	if (!buf) {
		close(fd);
		return NULL;
	}
	if (read(fd, buf, (size_t)st.st_size) != st.st_size) {
		free(buf);
		close(fd);
		return NULL;
	}
	close(fd);
	*out_len = (size_t)st.st_size;
	return buf;
}

/* Parse ELF64 shared object (cuw_agent.so), prepare contiguous load image,
 * apply R_X86_64_RELATIVE relocations for remote_base, and find cuw_agent_loop.
 */
struct loaded_elf {
	uint8_t *image;
	size_t span;
	uint64_t min_vaddr;
	uint64_t loop_vaddr;
};

static int prepare_agent_image(const uint8_t *file, size_t len,
			       uint64_t remote_base, struct loaded_elf *out)
{
	const Elf64_Ehdr *eh;
	const Elf64_Phdr *ph;
	const Elf64_Shdr *sh;
	uint64_t lo = UINT64_MAX, hi = 0;
	uint64_t loop_off = 0;
	unsigned int i;

	if (len < sizeof(*eh))
		return -1;
	eh = (const Elf64_Ehdr *)file;
	if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 ||
	    eh->e_ident[EI_CLASS] != ELFCLASS64 || eh->e_type != ET_DYN)
		return -1;
	if (eh->e_phoff + (size_t)eh->e_phnum * sizeof(*ph) > len)
		return -1;
	ph = (const Elf64_Phdr *)(file + eh->e_phoff);

	for (i = 0; i < eh->e_phnum; i++) {
		if (ph[i].p_type != PT_LOAD)
			continue;
		if (ph[i].p_vaddr < lo)
			lo = ph[i].p_vaddr;
		if (ph[i].p_vaddr + ph[i].p_memsz > hi)
			hi = ph[i].p_vaddr + ph[i].p_memsz;
	}
	if (lo >= hi)
		return -1;
	lo = ALIGN_DOWN(lo, PAGE_SIZE);
	hi = ALIGN_UP(hi, PAGE_SIZE);

	out->span = hi - lo;
	out->min_vaddr = lo;
	out->image = calloc(1, out->span);
	if (!out->image)
		return -1;

	for (i = 0; i < eh->e_phnum; i++) {
		if (ph[i].p_type != PT_LOAD)
			continue;
		if (ph[i].p_offset + ph[i].p_filesz > len) {
			free(out->image);
			return -1;
		}
		memcpy(out->image + (ph[i].p_vaddr - lo),
		       file + ph[i].p_offset, ph[i].p_filesz);
	}

	/* Apply R_X86_64_RELATIVE relocations from SHT_RELA sections and resolve
	 * cuw_agent_loop from SHT_DYNSYM / SHT_SYMTAB.
	 */
	if (eh->e_shoff && eh->e_shoff + (size_t)eh->e_shnum * sizeof(*sh) <= len) {
		sh = (const Elf64_Shdr *)(file + eh->e_shoff);
		for (i = 0; i < eh->e_shnum; i++) {
			if (sh[i].sh_type == SHT_RELA) {
				size_t cnt = sh[i].sh_size / sizeof(Elf64_Rela);
				const Elf64_Rela *rela = (const Elf64_Rela *)(file + sh[i].sh_offset);
				size_t j;

				for (j = 0; j < cnt; j++) {
					uint32_t type = ELF64_R_TYPE(rela[j].r_info);
					uint64_t r_off = rela[j].r_offset - lo;

					if (type == R_X86_64_RELATIVE && r_off + 8 <= out->span) {
						uint64_t val = remote_base + (uint64_t)rela[j].r_addend - lo;
						memcpy(out->image + r_off, &val, sizeof(val));
					} else if (type != R_X86_64_NONE && type != R_X86_64_RELATIVE) {
						fprintf(stderr, "cuw_inject: unexpected reloc type %u\n", type);
						free(out->image);
						return -1;
					}
				}
			} else if (sh[i].sh_type == SHT_DYNSYM || sh[i].sh_type == SHT_SYMTAB) {
				const Elf64_Sym *syms = (const Elf64_Sym *)(file + sh[i].sh_offset);
				size_t cnt = sh[i].sh_size / sizeof(*syms);
				const char *strs = (const char *)(file + sh[sh[i].sh_link].sh_offset);
				size_t j;

				for (j = 0; j < cnt; j++) {
					if (!strcmp(strs + syms[j].st_name, "cuw_agent_loop"))
						loop_off = syms[j].st_value - lo;
				}
			}
		}
	}

	if (!loop_off) {
		fprintf(stderr, "cuw_inject: cuw_agent_loop symbol not found in agent\n");
		free(out->image);
		return -1;
	}
	out->loop_vaddr = remote_base + loop_off;
	return 0;
}

static size_t agent_image_span(const uint8_t *file, size_t len)
{
	const Elf64_Ehdr *eh = (const Elf64_Ehdr *)file;
	const Elf64_Phdr *ph = (const Elf64_Phdr *)(file + eh->e_phoff);
	uint64_t lo = UINT64_MAX, hi = 0;
	unsigned int i;

	if (len < sizeof(*eh) || memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0)
		return 0;
	for (i = 0; i < eh->e_phnum; i++) {
		if (ph[i].p_type != PT_LOAD)
			continue;
		if (ph[i].p_vaddr < lo)
			lo = ph[i].p_vaddr;
		if (ph[i].p_vaddr + ph[i].p_memsz > hi)
			hi = ph[i].p_vaddr + ph[i].p_memsz;
	}
	return lo < hi ? ALIGN_UP(hi, PAGE_SIZE) - ALIGN_DOWN(lo, PAGE_SIZE) : 0;
}

static void ensure_tracefs_instance(void)
{
	struct stat st;

	if (mkdir(CUW_INSTANCE, 0755) < 0 &&
	    (errno != EEXIST || stat(CUW_INSTANCE, &st) < 0 || !S_ISDIR(st.st_mode)))
		return;
	/* The agent opens these files with the target's credentials. */
	chmod(CUW_INSTANCES, 0751);
	chmod(CUW_INSTANCE, 0755);
	chmod(CUW_MARKER, 0222);
	chmod(CUW_PIPE, 0444);
}

int main(int argc, char **argv)
{
	const char *agent_path = "user/cuw_agent.so";
	pid_t pid;
	uint8_t *agent_file = NULL;
	size_t agent_file_len = 0, agent_span;
	struct user_regs_struct orig_regs, regs;
	struct cuw_sud_config sud_saved = { 0 };
	uint8_t orig_code[8];
	static const uint8_t syscall_stub[8] = { 0x0f, 0x05, 0xcc, 0x90, 0x90, 0x90, 0x90, 0x90 };
	int64_t remote_addr = 0, child_tid = 0;
	struct loaded_elf elf = { 0 };
	size_t stack_size = 64 * 1024;
	size_t total_map;
	uint64_t syscall_ip = 0, tramp_addr, stop_flag_addr, stack_top;
	int attached = 0, patched_code = 0, sud_disabled = 0, restored = 0, rc = 1;

	if (argc < 2 || argc > 3) {
		fprintf(stderr, "usage: %s <pid> [path/to/cuw_agent.so]\n", argv[0]);
		return 2;
	}
	pid = (pid_t)atoi(argv[1]);
	if (pid <= 0) {
		fprintf(stderr, "cuw_inject: invalid pid %s\n", argv[1]);
		return 2;
	}
	if (argc == 3)
		agent_path = argv[2];

	agent_file = read_file_all(agent_path, &agent_file_len);
	if (!agent_file) {
		perror(agent_path);
		return 1;
	}
	agent_span = agent_image_span(agent_file, agent_file_len);
	if (!agent_span) {
		fprintf(stderr, "cuw_inject: invalid ELF %s\n", agent_path);
		goto out;
	}

	/* Layout of single anonymous mapping in target:
	 *   [0 .. agent_span)              : cuw_agent.so PT_LOAD segments
	 *   [agent_span .. +4096)          : trampoline code + stop_flag (at +256)
	 *   [agent_span+4096 .. +stack_sz) : helper thread stack
	 */
	total_map = agent_span + PAGE_SIZE + stack_size;

	ensure_tracefs_instance();
	if (ptrace(PTRACE_ATTACH, pid, NULL, NULL) < 0) {
		perror("ptrace(PTRACE_ATTACH)");
		goto out;
	}
	attached = 1;
	if (wait_stop(pid) < 0) {
		perror("waitpid");
		goto out;
	}
	if (ptrace(PTRACE_GETREGS, pid, NULL, &orig_regs) < 0) {
		perror("ptrace(PTRACE_GETREGS)");
		goto out;
	}

	/* Temporarily disable Syscall User Dispatch (e.g. Wine/Proton) so remote
	 * syscalls and the spawned helper thread do not trigger SIGSYS.
	 */
	if (ptrace(PTRACE_GET_SYSCALL_USER_DISPATCH_CONFIG, pid,
		   sizeof(sud_saved), &sud_saved) == 0 &&
	    sud_saved.mode != PR_SYS_DISPATCH_OFF) {
		struct cuw_sud_config sud_off = { .mode = PR_SYS_DISPATCH_OFF };

		if (ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG, pid,
			   sizeof(sud_off), &sud_off) < 0) {
			perror("ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG off)");
			goto out;
		}
		sud_disabled = 1;
	}

	syscall_ip = find_syscall_insn(pid);
	if (!syscall_ip) {
		if (read_remote(pid, orig_regs.rip, orig_code, sizeof(orig_code)) < 0) {
			perror("read_remote(orig_code)");
			goto out;
		}
		/* Fallback: place 'syscall; int3' stub at orig_regs.rip */
		if (write_remote(pid, orig_regs.rip, syscall_stub, sizeof(syscall_stub)) < 0) {
			perror("write_remote(syscall_stub)");
			goto out;
		}
		patched_code = 1;
	}

	/* 1. Raw mmap(NULL, total_map, RWX, PRIVATE|ANON, -1, 0) */
	if (remote_syscall(pid, syscall_ip ? syscall_ip : orig_regs.rip,
			   syscall_ip != 0, &orig_regs, __NR_mmap,
			   0, total_map, PROT_READ | PROT_WRITE | PROT_EXEC,
			   MAP_PRIVATE | MAP_ANONYMOUS, (uint64_t)-1, 0,
			   &remote_addr) < 0 || remote_addr < 0) {
		fprintf(stderr, "cuw_inject: remote mmap failed (%lld)\n",
			(long long)remote_addr);
		goto restore;
	}

	/* 2. Prepare relocated cuw_agent.so image and write it into target */
	if (prepare_agent_image(agent_file, agent_file_len, (uint64_t)remote_addr, &elf) < 0)
		goto restore;
	if (write_remote(pid, (uint64_t)remote_addr, elf.image, elf.span) < 0) {
		perror("write_remote(agent)");
		goto restore;
	}

	/* 3. Write tiny raw-clone trampoline + child stack frame:
	 *      mov eax, 56          ; b8 38 00 00 00
	 *      syscall              ; 0f 05
	 *      test rax, rax        ; 48 85 c0
	 *      jnz parent_done      ; 75 14
	 *      pop rdi              ; 5f       (stop_flag_addr)
	 *      pop rax              ; 58       (cuw_agent_loop)
	 *      and rsp, -16         ; 48 83 e4 f0
	 *      call rax             ; ff d0
	 *      mov eax, 60          ; b8 3c 00 00 00
	 *      xor edi, edi         ; 31 ff
	 *      syscall              ; 0f 05
	 *    parent_done:
	 *      int3                 ; cc
	 */
	tramp_addr = (uint64_t)remote_addr + agent_span;
	stop_flag_addr = tramp_addr + 256;
	stack_top = (uint64_t)remote_addr + agent_span + PAGE_SIZE + stack_size - 16;

	{
		static const uint8_t tramp[] = {
			0xb8, 0x38, 0x00, 0x00, 0x00, /* mov eax, 56 (__NR_clone) */
			0x0f, 0x05,                   /* syscall */
			0x48, 0x85, 0xc0,             /* test rax, rax */
			0x75, 0x11,                   /* jnz +17 -> int3 */
			0x5f,                         /* pop rdi */
			0x58,                         /* pop rax */
			0x48, 0x83, 0xe4, 0xf0,       /* and rsp, -16 */
			0xff, 0xd0,                   /* call rax */
			0xb8, 0x3c, 0x00, 0x00, 0x00, /* mov eax, 60 (__NR_exit) */
			0x31, 0xff,                   /* xor edi, edi */
			0x0f, 0x05,                   /* syscall */
			0xcc                          /* int3 */
		};
		uint64_t child_frame[2] = { stop_flag_addr, elf.loop_vaddr };
		uint32_t zero = 0;

		if (write_remote(pid, tramp_addr, tramp, sizeof(tramp)) < 0 ||
		    write_remote(pid, stop_flag_addr, &zero, sizeof(zero)) < 0 ||
		    write_remote(pid, stack_top, child_frame, sizeof(child_frame)) < 0) {
			perror("write_remote(trampoline)");
			goto restore;
		}
	}

	/* 4. Execute clone(CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD) */
	regs = orig_regs;
	regs.orig_rax = (uint64_t)-1;
	regs.rip = tramp_addr;
	regs.rdi = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
	regs.rsi = stack_top;
	regs.rdx = 0;
	regs.r10 = 0;
	regs.r8  = 0;

	if (ptrace(PTRACE_SETREGS, pid, NULL, &regs) < 0 ||
	    ptrace(PTRACE_CONT, pid, NULL, NULL) < 0) {
		perror("ptrace(clone)");
		goto restore;
	}
	{
		int sig = wait_stop(pid);
		if (sig != SIGTRAP) {
			ptrace(PTRACE_GETREGS, pid, NULL, &regs);
			fprintf(stderr, "cuw_inject: unexpected stop sig=%d rip=%#llx rax=%#llx tramp=%#llx\n",
				sig, (unsigned long long)regs.rip, (unsigned long long)regs.rax,
				(unsigned long long)tramp_addr);
			goto restore;
		}
	}
	if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) < 0) {
		perror("ptrace(GETREGS after clone)");
		goto restore;
	}
	child_tid = (int64_t)regs.rax;
	if (child_tid <= 0) {
		fprintf(stderr, "cuw_inject: remote clone failed (%lld)\n",
			(long long)child_tid);
		goto restore;
	}

	rc = 0;
	printf("injected pid=%d base=%#llx loop=%#llx tid=%lld stop_flag=%#llx\n",
	       pid, (unsigned long long)remote_addr, (unsigned long long)elf.loop_vaddr,
	       (long long)child_tid, (unsigned long long)stop_flag_addr);

restore:
	if ((!patched_code ||
	     write_remote(pid, orig_regs.rip, orig_code, sizeof(orig_code)) == 0) &&
	    ptrace(PTRACE_SETREGS, pid, NULL, &orig_regs) == 0)
		restored = 1;
	else
		fprintf(stderr, "cuw_inject: WARNING failed to restore target state\n");

out:
	if (attached) {
		if (!restored && patched_code)
			write_remote(pid, orig_regs.rip, orig_code, sizeof(orig_code));
		if (!restored)
			ptrace(PTRACE_SETREGS, pid, NULL, &orig_regs);
		if (sud_disabled &&
		    ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG, pid,
			   sizeof(sud_saved), &sud_saved) < 0)
			perror("ptrace(PTRACE_SET_SYSCALL_USER_DISPATCH_CONFIG restore)");
		ptrace(PTRACE_DETACH, pid, NULL, NULL);
	}
	free(elf.image);
	free(agent_file);
	return rc;
}
