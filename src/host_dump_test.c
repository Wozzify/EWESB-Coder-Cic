/* Host check for the CarPlay-matching Settings Dump copies. Not for the CIC. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "codingmenu_dump.h"

static int fail;
static unsigned char buf[CM_DUMP_CHUNK];

static void
ok(const char *msg)
{
	printf("OK %s\n", msg);
}

static void
bad(const char *msg)
{
	printf("FAIL %s\n", msg);
	fail = 1;
}

static int
write_file(const char *path, const char *text)
{
	FILE *f = fopen(path, "wb");
	size_t n, w;
	if (!f) return -1;
	n = strlen(text);
	w = fwrite(text, 1, n, f);
	if (fclose(f) != 0) return -1;
	return w == n ? 0 : -1;
}

static int
read_eq(const char *path, const char *want)
{
	FILE *f = fopen(path, "rb");
	char got[256];
	size_t n;
	if (!f) return -1;
	n = fread(got, 1, sizeof got - 1, f);
	fclose(f);
	got[n] = 0;
	return strcmp(got, want) == 0 ? 0 : -1;
}

static int
exists(const char *path)
{
	return access(path, F_OK) == 0;
}

int
main(void)
{
	char root[] = "/tmp/ewesb-dump-host-XXXXXX";
	char dest[256], l6[256], hb[256], starter[256], core[256], fs0[256];
	char p[300];
	unsigned long long copied = 0;

	if (!mkdtemp(root)) {
		perror("mkdtemp");
		return 1;
	}
	snprintf(dest, sizeof dest, "%s/CICVER", root);
	snprintf(l6, sizeof l6, "%s/L6Version.txt", root);
	snprintf(hb, sizeof hb, "%s/hbdata.version", root);
	snprintf(starter, sizeof starter, "%s/starter.cfg", root);
	snprintf(core, sizeof core, "%s/core", root);
	snprintf(fs0, sizeof fs0, "%s/fs0", root);

	if (write_file(l6, "M11381A\n") != 0) bad("write L6Version");
	if (write_file(hb, "LxH_E_M11392A_CL228008_ece_SW_M11381A|8.35.5\n") != 0) bad("write hbdata");
	if (write_file(starter, "<VariantName>CicHighEceUsa</VariantName>\n") != 0) bad("write starter");
	if (mkdir(core, 0755) != 0) bad("mkdir core");
	snprintf(p, sizeof p, "%s/HmiMain.core", core);
	if (write_file(p, "core-bytes") != 0) bad("write core");
	snprintf(p, sizeof p, "%s/other.core", core);
	if (write_file(p, "skip-me") != 0) bad("write other core");
	if (write_file(fs0, "FLASHIMAGE") != 0) bad("write fs0");

	if (!cm_dump_is_hmi_core("HmiMain.core")) bad("HmiMain.core should match");
	else ok("HmiMain.core match");
	if (!cm_dump_is_hmi_core("HmiMain-28714.core")) bad("HmiMain-28714.core should match");
	else ok("HmiMain pid core match");
	if (cm_dump_is_hmi_core("other.core")) bad("other.core should skip");
	else ok("other.core skip");
	if (cm_dump_is_hmi_core("HmiMain.txt")) bad("HmiMain.txt should skip");
	else ok("HmiMain.txt skip");

	if (cm_dump_all(dest, l6, hb, starter, core, fs0, buf, CM_DUMP_CHUNK, 0, 0, &copied) != 0)
		bad("dump_all");
	else
		ok("dump_all");

	snprintf(p, sizeof p, "%s/L6Version.txt", dest);
	if (read_eq(p, "M11381A\n") != 0) bad("CICVER/L6Version.txt");
	else ok("CICVER/L6Version.txt");
	snprintf(p, sizeof p, "%s/hbdata.version", dest);
	if (read_eq(p, "LxH_E_M11392A_CL228008_ece_SW_M11381A|8.35.5\n") != 0) bad("CICVER/hbdata.version");
	else ok("CICVER/hbdata.version");
	snprintf(p, sizeof p, "%s/starter.cfg", dest);
	if (read_eq(p, "<VariantName>CicHighEceUsa</VariantName>\n") != 0) bad("CICVER/starter.cfg");
	else ok("CICVER/starter.cfg");
	snprintf(p, sizeof p, "%s/HmiMain.core", dest);
	if (read_eq(p, "core-bytes") != 0) bad("CICVER/HmiMain.core");
	else ok("CICVER/HmiMain.core");
	snprintf(p, sizeof p, "%s/other.core", dest);
	if (exists(p)) bad("other.core should not be copied");
	else ok("other.core not copied");
	snprintf(p, sizeof p, "%s/fs0.img", dest);
	if (read_eq(p, "FLASHIMAGE") != 0) bad("CICVER/fs0.img");
	else ok("CICVER/fs0.img");
	if (copied != 10) bad("fs0 copied size");
	else ok("fs0 copied size");
	snprintf(p, sizeof p, "%s/fs0.img.part", dest);
	if (exists(p)) bad("fs0.img.part left behind");
	else ok("fs0.img.part gone");

	/* Missing small files still dump fs0, matching CarPlay Extract FS0. */
	{
		char dest2[256], miss[256];
		snprintf(dest2, sizeof dest2, "%s/CICVER2", root);
		snprintf(miss, sizeof miss, "%s/missing", root);
		copied = 0;
		if (cm_dump_all(dest2, miss, miss, miss, miss, fs0, buf, CM_DUMP_CHUNK, 0, 0, &copied) != 0)
			bad("dump with missing small files");
		else
			ok("dump with missing small files");
		snprintf(p, sizeof p, "%s/fs0.img", dest2);
		if (read_eq(p, "FLASHIMAGE") != 0) bad("missing-small fs0.img");
		else ok("missing-small fs0.img");
		snprintf(p, sizeof p, "%s/L6Version.txt", dest2);
		if (exists(p)) bad("missing L6Version should not appear");
		else ok("missing L6Version skipped");
	}

	snprintf(p, sizeof p, "%s/no-fs0", root);
	if (cm_dump_fs0(dest, p, buf, CM_DUMP_CHUNK, 0, 0, &copied) == 0)
		bad("missing fs0 should fail");
	else
		ok("missing fs0 fails");

	return fail ? 1 : 0;
}
