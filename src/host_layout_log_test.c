/* Host check for layout-fail hex lines. Not for the CIC. */
#include <stdio.h>
#include <string.h>
#include "codingmenu_log.h"

static int fail;

static void
expect(const char *got, const char *want)
{
	if (strcmp(got, want) != 0) {
		printf("FAIL got [%s] want [%s]\n", got, want);
		fail = 1;
	} else {
		printf("OK %s\n", got);
	}
}

int
main(void)
{
	char line[80];
	unsigned char b[16];
	int n;

	memset(b, 0, sizeof b);
	b[0] = 0x2f;
	b[1] = 0xe6;
	b[2] = 0x01;
	b[15] = 0xff;
	n = cm_log_hex_line(line, sizeof line, 0x08041234u, b, 16);
	if (n <= 0) fail = 1;
	expect(line, "08041234: 2f e6 01 00 00 00 00 00 00 00 00 00 00 00 00 ff");

	n = cm_log_hex_line(line, sizeof line, 0x08040000u, b, 3);
	if (n <= 0) fail = 1;
	expect(line, "08040000: 2f e6 01");

	if (CM_LOG_CCS_BYTES != 0x800u) {
		printf("FAIL CCS dump size\n");
		fail = 1;
	} else {
		printf("OK CCS dump size 0x800\n");
	}
	if (CM_LOG_EC_BYTES != 0x60u) {
		printf("FAIL EC dump size\n");
		fail = 1;
	} else {
		printf("OK EC dump size 0x60\n");
	}

	if (cm_log_hex_line(line, sizeof line, 0, b, 0) != 0 || line[0]) {
		printf("FAIL empty dump line\n");
		fail = 1;
	} else {
		printf("OK empty dump refused\n");
	}

	return fail ? 1 : 0;
}
