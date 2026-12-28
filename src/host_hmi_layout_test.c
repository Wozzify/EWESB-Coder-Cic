/* Host check: run codingmenu im_layout_read() on dumped HmiMain ELF files.
 * Not for the CIC. Usage: host_hmi_layout_test HmiMain [HmiMain ...] */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "codingmenu_core.h"

typedef struct {
	unsigned char *file;
	im_u32 size;
	im_u32 phoff;
	unsigned phnum;
} elf_file;

static int
elf_rd(void *ctx, im_u32 addr, void *buf, im_u32 n)
{
	elf_file *e = (elf_file *)ctx;
	unsigned i;
	unsigned char *out = (unsigned char *)buf;
	im_u32 left = n, at = addr;
	memset(out, 0, n);
	if (!e || !e->file) return -1;
	while (left) {
		int hit = 0;
		for (i = 0; i < e->phnum; i++) {
			unsigned char *ph = e->file + e->phoff + 32 * i;
			im_u32 type, off, vaddr, filesz, memsz, rel, take;
			if (e->phoff + 32 * (i + 1) > e->size) return -1;
			type = im_le32(ph);
			if (type != 1) continue;
			off = im_le32(ph + 4);
			vaddr = im_le32(ph + 8);
			filesz = im_le32(ph + 16);
			memsz = im_le32(ph + 20);
			if (at < vaddr || at >= vaddr + memsz) continue;
			rel = at - vaddr;
			take = memsz - rel;
			if (take > left) take = left;
			if (rel < filesz) {
				im_u32 copy = filesz - rel;
				if (copy > take) copy = take;
				if (off + rel + copy > e->size) return -1;
				memcpy(out, e->file + off + rel, copy);
			}
			out += take;
			at += take;
			left -= take;
			hit = 1;
			break;
		}
		if (!hit) return -1;
	}
	return (int)n;
}

static int
elf_wr(void *ctx, im_u32 addr, const void *buf, im_u32 n)
{
	(void)ctx;
	(void)addr;
	(void)buf;
	(void)n;
	return -1;
}

static const char *
rc_name(int rc)
{
	if (rc == IM_OK) return "IM_OK";
	if (rc == IM_ERR_READ) return "IM_ERR_READ";
	if (rc == IM_ERR_ELF) return "IM_ERR_ELF";
	if (rc == IM_ERR_SYMBOL) return "IM_ERR_SYMBOL";
	if (rc == IM_ERR_GATE) return "IM_ERR_GATE";
	if (rc == IM_ERR_NOT_FOUND) return "IM_ERR_NOT_FOUND";
	return "IM_ERR";
}

static int
load_elf(const char *path, elf_file *e, im_u32 *base)
{
	FILE *f;
	long sz;
	unsigned char eh[52];
	im_u32 lo = 0xffffffffu, i;
	memset(e, 0, sizeof *e);
	f = fopen(path, "rb");
	if (!f) return -1;
	if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
	sz = ftell(f);
	if (sz < 52) { fclose(f); return -1; }
	if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return -1; }
	e->file = (unsigned char *)malloc((size_t)sz);
	if (!e->file) { fclose(f); return -1; }
	if (fread(e->file, 1, (size_t)sz, f) != (size_t)sz) {
		free(e->file);
		fclose(f);
		return -1;
	}
	fclose(f);
	e->size = (im_u32)sz;
	memcpy(eh, e->file, 52);
	if (memcmp(eh, "\177ELF", 4) || eh[4] != 1 || eh[5] != 1) {
		free(e->file);
		return -1;
	}
	e->phoff = im_le32(eh + 28);
	e->phnum = eh[44] | (eh[45] << 8);
	if ((eh[42] | (eh[43] << 8)) != 32 || !e->phnum || e->phnum > 64) {
		free(e->file);
		return -1;
	}
	for (i = 0; i < e->phnum; i++) {
		unsigned char *ph;
		if (e->phoff + 32 * (i + 1) > e->size) {
			free(e->file);
			return -1;
		}
		ph = e->file + e->phoff + 32 * i;
		if (im_le32(ph) == 1 && (im_le32(ph + 8) & ~0xfffu) < lo)
			lo = im_le32(ph + 8) & ~0xfffu;
	}
	if (lo == 0xffffffffu) {
		free(e->file);
		return -1;
	}
	*base = lo;
	return 0;
}

static int
test_one(const char *path)
{
	elf_file e;
	im_io io;
	im_layout l;
	im_u32 base = 0;
	const char *which = "";
	int rc;
	if (load_elf(path, &e, &base) != 0) {
		printf("FAIL %s load\n", path);
		return 1;
	}
	io.ctx = &e;
	io.rd = elf_rd;
	io.wr = elf_wr;
	rc = im_layout_read(&io, base, &l, &which);
	printf("%s %s rc=%d %s which=%s base=0x%x gate=0x%x proxy=0x%x turn=0x%x push=0x%x vals=0x%x range=0x%x ec_gate=0x%x\n",
	       rc == IM_OK ? "IM_OK" : "fail",
	       path, rc, rc_name(rc), which, base,
	       l.k[IM_KIND_CCS].gate, l.k[IM_KIND_CCS].proxy,
	       l.k[IM_KIND_CCS].m_turn, l.k[IM_KIND_CCS].m_push,
	       l.k[IM_KIND_CCS].vals, l.k[IM_KIND_CCS].range,
	       l.k[IM_KIND_EC].gate);
	free(e.file);
	return rc == IM_OK ? 0 : 1;
}

int
main(int argc, char **argv)
{
	int i, fail = 0;
	if (argc < 2) {
		fprintf(stderr, "usage: host_hmi_layout_test HmiMain [HmiMain ...]\n");
		return 2;
	}
	for (i = 1; i < argc; i++)
		fail |= test_one(argv[i]);
	return fail ? 1 : 0;
}
