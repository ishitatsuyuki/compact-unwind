/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef CUW_ELF_IMAGE_H
#define CUW_ELF_IMAGE_H
#include <elf.h>
#include "internal.h"

struct elf_image {
	const uint8_t *p;
	size_t size;
	Elf64_Ehdr h;
	uint64_t base;
};

static inline int elf_open(struct elf_image *e, const void *image, size_t len)
{
	Elf64_Ehdr *h = &e->h;
	unsigned int i;

	if (len < sizeof(*h))
		return -1;
	copy_bytes(h, image, sizeof(*h));
	if (!equal(h->e_ident, "\177ELF\2\1", 6) || h->e_machine != EM_X86_64 ||
	    (h->e_type != ET_EXEC && h->e_type != ET_DYN) ||
	    h->e_phentsize != sizeof(Elf64_Phdr) ||
	    h->e_shentsize != sizeof(Elf64_Shdr) || !h->e_shnum ||
	    !fits(len, h->e_phoff, h->e_phnum * sizeof(Elf64_Phdr)) ||
	    !fits(len, h->e_shoff, h->e_shnum * sizeof(Elf64_Shdr)))
		return -1;
	e->p = image;
	e->size = len;
	e->base = UINT64_MAX;
	for (i = 0; i < h->e_phnum; i++) {
		Elf64_Phdr ph;

		copy_bytes(&ph, e->p + h->e_phoff + i * sizeof(ph), sizeof(ph));
		if (ph.p_type == PT_LOAD && ph.p_vaddr < e->base)
			e->base = ph.p_vaddr & ~4095ULL;
	}
	return e->base == UINT64_MAX ? -1 : 0;
}

static inline const uint8_t *section(const struct elf_image *e, uint32_t i,
				     Elf64_Shdr *s)
{
	if (i >= e->h.e_shnum)
		return NULL;
	copy_bytes(s, e->p + e->h.e_shoff + i * sizeof(*s), sizeof(*s));
	if (s->sh_type == SHT_NOBITS || !fits(e->size, s->sh_offset, s->sh_size))
		return NULL;
	return e->p + s->sh_offset;
}
#endif
