/* codingmenu_dump.h: CarPlay MMI Extract FS0 copies, for EWESB Settings Dump.
 * Same files CarPlay writes to CICVER/ on the stick:
 *   /etc/L6Version.txt              -> CICVER/L6Version.txt
 *   /mnt/hbdata/.version            -> CICVER/hbdata.version
 *   /etc/starter.cfg                -> CICVER/starter.cfg
 *   /mnt/hbdebug/core/HmiMain*.core -> CICVER/HmiMain*.core  (when present)
 *   /dev/fs0                        -> CICVER/fs0.img       (via fs0.img.part)
 * Read only on the CIC. Does not write coding and does not reboot.
 * Host tests override the source roots. C89. */
#ifndef CODINGMENU_DUMP_H
#define CODINGMENU_DUMP_H

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef CM_DUMP_CHUNK
#define CM_DUMP_CHUNK 65536
#endif

typedef int (*cm_dump_tick_fn)(void *ctx);

static int
cm_dump_copy_file(const char *src, const char *dst, unsigned char *buf, unsigned chunk)
{
	int in, out, r;
	if (!src || !dst || !buf || chunk < 1) return -1;
	in = open(src, O_RDONLY);
	if (in < 0) return errno == ENOENT ? 1 : -1;
	if ((out = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0666)) < 0) {
		close(in);
		return -1;
	}
	while ((r = (int)read(in, buf, chunk)) > 0)
		if (write(out, buf, (size_t)r) != r) { r = -1; break; }
	close(in);
	if (close(out) != 0) r = -1;
	return r < 0 ? -1 : 0;
}

static int
cm_dump_is_hmi_core(const char *name)
{
	size_t len;
	if (!name) return 0;
	len = strlen(name);
	if (strncmp(name, "HmiMain", 7) || len < 5) return 0;
	return strcmp(name + len - 5, ".core") == 0;
}

/* Copy the three small files and any HmiMain cores. Missing small files are
 * skipped, matching CarPlay Extract FS0. A present file that cannot be copied
 * is logged by the caller through the return of each copy. This helper returns
 * 0 when the destination folder exists. */
static int
cm_dump_small_and_cores(const char *dest_dir,
                        const char *l6, const char *hb, const char *starter,
                        const char *core_dir,
                        unsigned char *buf, unsigned chunk)
{
	static const char *dst_name[3] = { "L6Version.txt", "hbdata.version", "starter.cfg" };
	const char *src[3];
	char dst[256], core_src[256];
	DIR *d;
	struct dirent *e;
	int i, r;

	if (!dest_dir || !buf) return -1;
	if (mkdir(dest_dir, 0777) != 0 && errno != EEXIST) return -1;
	src[0] = l6;
	src[1] = hb;
	src[2] = starter;
	for (i = 0; i < 3; i++) {
		if (!src[i]) continue;
		if (snprintf(dst, sizeof dst, "%s/%s", dest_dir, dst_name[i]) >= (int)sizeof dst)
			return -1;
		r = cm_dump_copy_file(src[i], dst, buf, chunk);
		(void)r;
	}
	if (core_dir && (d = opendir(core_dir)) != 0) {
		while ((e = readdir(d)) != 0) {
			if (!cm_dump_is_hmi_core(e->d_name)) continue;
			if (snprintf(core_src, sizeof core_src, "%s/%s", core_dir, e->d_name) >= (int)sizeof core_src)
				continue;
			if (snprintf(dst, sizeof dst, "%s/%s", dest_dir, e->d_name) >= (int)sizeof dst)
				continue;
			(void)cm_dump_copy_file(core_src, dst, buf, chunk);
		}
		closedir(d);
	}
	return 0;
}

/* Raw copy of fs0 to dest_dir/fs0.img, written first as fs0.img.part.
 * tick is called between chunks; a non-zero tick aborts. Returns 0 on success. */
static int
cm_dump_fs0(const char *dest_dir, const char *fs0_dev,
            unsigned char *buf, unsigned chunk,
            cm_dump_tick_fn tick, void *tick_ctx,
            unsigned long long *copied_out)
{
	char part[256], img[256];
	int in, out, r;
	off_t end;
	unsigned long long done = 0;

	if (copied_out) *copied_out = 0;
	if (!dest_dir || !fs0_dev || !buf || chunk < 1) return -1;
	if (snprintf(part, sizeof part, "%s/fs0.img.part", dest_dir) >= (int)sizeof part) return -1;
	if (snprintf(img, sizeof img, "%s/fs0.img", dest_dir) >= (int)sizeof img) return -1;
	unlink(part);
	if ((in = open(fs0_dev, O_RDONLY)) < 0) return -1;
	end = lseek(in, 0, SEEK_END);
	(void)end;
	if (lseek(in, 0, SEEK_SET) != 0) { close(in); unlink(part); return -1; }
	if ((out = open(part, O_WRONLY | O_CREAT | O_TRUNC, 0666)) < 0) {
		close(in);
		unlink(part);
		return -1;
	}
	for (;;) {
		r = (int)read(in, buf, chunk);
		if (r < 0) { close(in); close(out); unlink(part); return -1; }
		if (r == 0) break;
		if (write(out, buf, (size_t)r) != r) {
			close(in);
			close(out);
			unlink(part);
			return -1;
		}
		done += (unsigned long long)r;
		if (tick && tick(tick_ctx) != 0) {
			close(in);
			close(out);
			unlink(part);
			return -1;
		}
	}
	close(in);
	if (close(out) != 0) { unlink(part); return -1; }
	unlink(img);
	if (rename(part, img) != 0) { unlink(part); return -1; }
	if (copied_out) *copied_out = done;
	return 0;
}

static int
cm_dump_all(const char *dest_dir,
            const char *l6, const char *hb, const char *starter,
            const char *core_dir, const char *fs0_dev,
            unsigned char *buf, unsigned chunk,
            cm_dump_tick_fn tick, void *tick_ctx,
            unsigned long long *copied_out)
{
	if (cm_dump_small_and_cores(dest_dir, l6, hb, starter, core_dir, buf, chunk) != 0)
		return -1;
	return cm_dump_fs0(dest_dir, fs0_dev, buf, chunk, tick, tick_ctx, copied_out);
}

#endif
