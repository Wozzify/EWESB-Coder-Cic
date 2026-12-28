/* Host check for READ display, toggle page, confirm text, and both writes.
 * Not for the CIC. */
#include <stdio.h>
#include <string.h>
#include "codingmenu_kw.h"
#include "codingmenu_text.h"
#include "codingmenu_core.h"

static int fail;

static void expect(const char *got, const char *want)
{
	if (strcmp(got, want) != 0) {
		printf("FAIL got [%s] want [%s]\n", got, want);
		fail = 1;
	} else {
		printf("OK %s\n", got);
	}
}

static int file_has(const char *path, const char *want)
{
	FILE *f = fopen(path, "r");
	char line[240];

	if (!f)
		return 0;
	while (fgets(line, sizeof line, f)) {
		if (strstr(line, want)) {
			fclose(f);
			return 1;
		}
	}
	fclose(f);
	return 0;
}

static int fn_has(const char *start, const char *end, const char *want)
{
	FILE *f = fopen("codingmenu.c", "r");
	char line[240];
	int in_fn = 0;

	if (!f)
		return 0;
	while (fgets(line, sizeof line, f)) {
		if (strstr(line, start))
			in_fn = 1;
		else if (in_fn && strstr(line, end))
			break;
		if (in_fn && strstr(line, want)) {
			fclose(f);
			return 1;
		}
	}
	fclose(f);
	return 0;
}

int
main(void)
{
	unsigned char before[CM_HMI_LEN], e_after[CM_HMI_LEN], f_after[CM_HMI_LEN];
	int choice[CM_NVALS];
	char labels[CM_NVALS][40];
	char changes[CM_NVALS][40];
	int nchg;

	if (!fn_has("static void fill_main(", "static void fill_settings(", "T_READ") ||
	    !fn_has("static void fill_main(", "static void fill_settings(", "T_SETTINGS") ||
	    !fn_has("static void fill_main(", "static void fill_settings(", "T_CLOSE") ||
	    !fn_has("static void fill_main(", "static void fill_settings(", "fill_toggles")) {
		printf("FAIL fill_main missing READ home or post-READ toggles\n");
		fail = 1;
	} else {
		printf("OK home has READ; after READ fill_main opens toggles\n");
	}
	if (fn_has("static void fill_main(", "static void fill_settings(", "T_SVS_LEAVE") ||
	    fn_has("static void fill_main(", "static void fill_settings(", "svs-toggle") ||
	    fn_has("static void fill_main(", "static void fill_settings(", "open-write")) {
		printf("FAIL menu still hides toggles behind WRITE or SVS Leave\n");
		fail = 1;
	} else {
		printf("OK toggles are not behind a separate WRITE step\n");
	}
	if (!fn_has("static void fill_toggles(", "static void fill_main(", "toggle-param") ||
	    !fn_has("static void fill_toggles(", "static void fill_main(", "T_WRITE") ||
	    !fn_has("static void fill_toggles(", "static void fill_main(", "T_SETTINGS") ||
	    !fn_has("static void fill_toggles(", "static void fill_main(", "T_CLOSE")) {
		printf("FAIL toggle page missing toggles, WRITE, Settings, or Close\n");
		fail = 1;
	} else {
		printf("OK toggle page has six toggles, WRITE, Settings, Close\n");
	}
	if (file_has("codingmenu.c", "\"open-write\"")) {
		printf("FAIL open-write still hides the toggle page\n");
		fail = 1;
	} else {
		printf("OK no separate WRITE step before toggles\n");
	}
	if (!file_has("codingmenu.c", "cm_fill_changes") ||
	    !file_has("codingmenu.c", "WRITE_CONFIRM") ||
	    !file_has("codingmenu.c", "fill_confirm") ||
	    !file_has("codingmenu.c", "confirm-line") ||
	    !file_has("codingmenu.c", "ask-choices")) {
		printf("FAIL confirm screen missing boxed change rows\n");
		fail = 1;
	} else {
		printf("OK confirm screen lists planned changes as boxed rows\n");
	}
	if (!fn_has("static void fill_confirm(", "static void fill_main(", "T_BACK") ||
	    !fn_has("static void fill_confirm(", "static void fill_main(", "T_WRITE")) {
		printf("FAIL confirm page missing Back or WRITE\n");
		fail = 1;
	} else {
		printf("OK confirm page keeps Back and WRITE\n");
	}
	if (!fn_has("static void paint(", "static void show(", "T_READ") ||
	    !fn_has("static void paint(", "static void show(", "g_h / 2 - rh / 2")) {
		printf("FAIL home menu does not place READ in the middle\n");
		fail = 1;
	} else {
		printf("OK home menu places READ in the middle with Settings and Close under it\n");
	}
	if (file_has("codingmenu.c", "\"svs-toggle\"")) {
		printf("FAIL separate SVS item still handled\n");
		fail = 1;
	} else {
		printf("OK no separate SVS Leave item\n");
	}
	if (fn_has("static void fill_settings(", "static int run(", "T_REVERT") ||
	    fn_has("static void fill_settings(", "static int run(", "ask-revert") ||
	    file_has("codingmenu.c", "\"ask-revert\"") ||
	    file_has("codingmenu.c", "\"revert\"") ||
	    file_has("codingmenu.c", "do_revert") ||
	    file_has("codingmenu_text.h", "T_REVERT")) {
		printf("FAIL user-facing Revert path still present\n");
		fail = 1;
	} else {
		printf("OK Settings has no Revert item\n");
	}
	if (!fn_has("static void fill_settings(", "static int run(", "T_DUMP") ||
	    !fn_has("static void fill_settings(", "static int run(", "T_BACK") ||
	    !fn_has("static void fill_settings(", "static int run(", "T_FSPROBE")) {
		printf("FAIL Settings missing Dump, Back, or FS PROBE\n");
		fail = 1;
	} else {
		printf("OK Settings keeps Dump, Back, and F-series FS PROBE\n");
	}

	memset(before, 0, sizeof before);
	before[3] = 0x91;
	before[19] = 0x80;
	before[56] = 0x04;
	if (cm_decode_show(before, CM_HMI_LEN, labels) != 0)
		return 1;
	expect(labels[0], "REMOTE_HMI nicht_aktiv");
	expect(labels[1], "A4A aktiv");
	expect(labels[2], "A4A_REMOTE_APPS aktiv");
	expect(labels[3], "TERMINAL_UI nicht_aktiv");
	expect(labels[4], "CONNECTED_DRIVE nicht_aktiv");
	expect(labels[5], "SVS nicht_aktiv");

	cm_choices_from_read(before, choice);
	choice[0] = 1;
	choice[1] = 0;
	choice[5] = 1;
	nchg = cm_fill_changes(before, choice, changes);
	if (nchg != 3) {
		printf("FAIL confirm change count %d\n", nchg);
		fail = 1;
	} else {
		printf("OK confirm change count 3\n");
	}
	expect(changes[0], "REMOTE_HMI nicht_aktiv > aktiv");
	expect(changes[1], "A4A aktiv > nicht_aktiv");
	expect(changes[2], "SVS nicht_aktiv > aktiv");

	memcpy(e_after, before, CM_HMI_LEN);
	if (!cm_choices_needed(before, CM_HMI_LEN, choice) ||
	    cm_patch_choices(e_after, choice) < 1) {
		printf("FAIL E-series choice write needed\n");
		fail = 1;
	} else {
		printf("OK E-series choice write needed\n");
	}
	if (cm_confirm_choices(before, e_after, CM_HMI_LEN, choice) != 0 ||
	    (e_after[3] & CM_DATE_MASK) == 0) {
		printf("FAIL E-series 2E choice verify\n");
		fail = 1;
	} else {
		printf("OK E-series 2E choice verify keeps neighbour\n");
	}

	memcpy(f_after, before, CM_HMI_LEN);
	if (cm_patch_choices(f_after, choice) < 1 ||
	    memcmp(e_after, f_after, CM_HMI_LEN) != 0) {
		printf("FAIL F-series file-route choice patch\n");
		fail = 1;
	} else {
		printf("OK F-series file-route choice patch matches E payload\n");
	}
	if (cm_confirm_choices(before, f_after, CM_HMI_LEN, choice) != 0) {
		printf("FAIL F-series choice verify\n");
		fail = 1;
	} else {
		printf("OK F-series choice verify\n");
	}

	if (!file_has("diag_write.c", "cm_patch_choices") ||
	    !file_has("diag_write.c", "VERIFY choices_ok") ||
	    !file_has("diag_write.c", "0x2e") ||
	    !file_has("diag_write.c", "RID_MASTER_BEREICH") ||
	    !file_has("diag_write.c", "RID_REFERENZ_CRC")) {
		printf("FAIL E-series writer missing 2E, master copy, CRC, or choices\n");
		fail = 1;
	} else {
		printf("OK E-series writer keeps 2E, master copy, CRC, choices\n");
	}
	if (!file_has("diag_probe.c", "strcmp(flip_mode, \"set\")") ||
	    !file_has("diag_probe.c", "cm_patch_choices") ||
	    !file_has("diag_probe.c", "flip_ok mode=%s")) {
		printf("FAIL F-series probe missing set mode\n");
		fail = 1;
	} else {
		printf("OK F-series probe set mode uses choice patch\n");
	}
	if (!file_has("codingmenu.c", "mode=%s file_route") ||
	    !file_has("codingmenu.c", "WRITEAKTIV")) {
		printf("FAIL menu missing E writer or F file route\n");
		fail = 1;
	} else {
		printf("OK menu keeps E writer and F file route\n");
	}

	return fail ? 1 : 0;
}
