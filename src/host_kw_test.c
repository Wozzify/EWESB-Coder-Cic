/* Host check for the five-keyword decoder and the SVS toggle helpers.
 * Not for the CIC. */
#include <stdio.h>
#include <string.h>
#include "codingmenu_kw.h"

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

static int
load_block(const char *path, unsigned char *hmi)
{
	FILE *fp;
	size_t n;

	fp = fopen(path, "rb");
	if (fp == 0)
		return -1;
	n = fread(hmi, 1, CM_HMI_LEN, fp);
	fclose(fp);
	if (n != CM_HMI_LEN)
		return -1;
	return 0;
}

int
main(void)
{
	unsigned char hmi[CM_HMI_LEN];
	char labels[CM_NVALS][40];

	memset(hmi, 0, sizeof hmi);
	/* aktiv block from the saved HMI bytes: 19=cc, 49=08, 56=44 */
	hmi[19] = 0xcc;
	hmi[49] = 0x08;
	hmi[56] = 0x44;
	if (cm_decode_show(hmi, CM_HMI_LEN, labels) != 0) return 1;
	expect(labels[0], "REMOTE_HMI aktiv");
	expect(labels[1], "A4A aktiv");
	expect(labels[2], "A4A_REMOTE_APPS aktiv");
	expect(labels[3], "TERMINAL_UI aktiv");
	expect(labels[4], "CONNECTED_DRIVE aktiv");
	expect(labels[5], "SVS nicht_aktiv");

	/* nicht_aktiv block: 19=44, 49=00, 56=00 */
	memset(hmi, 0, sizeof hmi);
	hmi[19] = 0x44;
	if (cm_decode_show(hmi, CM_HMI_LEN, labels) != 0) return 1;
	expect(labels[0], "REMOTE_HMI nicht_aktiv");
	expect(labels[1], "A4A nicht_aktiv");
	expect(labels[2], "A4A_REMOTE_APPS nicht_aktiv");
	expect(labels[3], "TERMINAL_UI nicht_aktiv");
	expect(labels[4], "CONNECTED_DRIVE nicht_aktiv");
	expect(labels[5], "SVS nicht_aktiv");

	/* mixed: A4A and TERMINAL_UI aktiv, the other three nicht_aktiv */
	memset(hmi, 0, sizeof hmi);
	hmi[19] = 0x80;
	hmi[49] = 0x08;
	hmi[56] = 0x00;
	if (cm_decode_show(hmi, CM_HMI_LEN, labels) != 0) return 1;
	expect(labels[0], "REMOTE_HMI nicht_aktiv");
	expect(labels[1], "A4A aktiv");
	expect(labels[2], "A4A_REMOTE_APPS nicht_aktiv");
	expect(labels[3], "TERMINAL_UI aktiv");
	expect(labels[4], "CONNECTED_DRIVE nicht_aktiv");

	/* REMOTE_HMI value 2 is restricted, not forced to aktiv or nicht_aktiv */
	memset(hmi, 0, sizeof hmi);
	hmi[19] = 0x10;
	if (cm_decode_show(hmi, CM_HMI_LEN, labels) != 0) return 1;
	expect(labels[0], "REMOTE_HMI restricted");

	if (cm_decode_show(hmi, 10, labels) == 0) {
		printf("FAIL short block accepted\n");
		fail = 1;
	} else {
		printf("OK short block refused\n");
	}

	memset(hmi, 0, sizeof hmi);
	hmi[19] = 0xcc;
	hmi[49] = 0x08;
	hmi[56] = 0x44;
	if (!cm_all_aktiv(hmi, CM_HMI_LEN) || cm_any_nicht_aktiv(hmi, CM_HMI_LEN)) {
		printf("FAIL all-aktiv detect\n");
		fail = 1;
	} else {
		printf("OK all-aktiv detect\n");
	}
	if (cm_write_needed(hmi, CM_HMI_LEN, 0)) {
		printf("FAIL leave write needed when five already aktiv\n");
		fail = 1;
	} else {
		printf("OK leave write skip when five already aktiv\n");
	}

	/* mixed before: A4A and TERMINAL_UI aktiv; after selective aktiv write */
	{
		unsigned char before[CM_HMI_LEN], after[CM_HMI_LEN];
		memset(before, 0, sizeof before);
		before[19] = 0x80;
		before[49] = 0x08;
		memcpy(after, before, CM_HMI_LEN);
		after[19] = 0xcc;
		after[56] = 0x44;
		if (!cm_any_nicht_aktiv(before, CM_HMI_LEN) || cm_all_aktiv(before, CM_HMI_LEN)) {
			printf("FAIL mixed detect\n");
			fail = 1;
		} else {
			printf("OK mixed detect\n");
		}
		if (cm_confirm_aktiv_write(before, after, CM_HMI_LEN) != 0 || !cm_all_aktiv(after, CM_HMI_LEN)) {
			printf("FAIL mixed confirm\n");
			fail = 1;
		} else {
			printf("OK mixed confirm\n");
		}
		after[19] = 0x80; /* A4A dropped back to nicht_aktiv */
		if (cm_confirm_aktiv_write(before, after, CM_HMI_LEN) == 0) {
			printf("FAIL dropped aktiv accepted\n");
			fail = 1;
		} else {
			printf("OK dropped aktiv refused\n");
		}
	}

	/* all five nicht_aktiv */
	memset(hmi, 0, sizeof hmi);
	hmi[19] = 0x44;
	if (!cm_all_nicht_aktiv(hmi, CM_HMI_LEN) || cm_any_aktiv(hmi, CM_HMI_LEN)) {
		printf("FAIL all-nicht detect\n");
		fail = 1;
	} else {
		printf("OK all-nicht detect\n");
	}

	/* mixed before: A4A and TERMINAL_UI aktiv; after selective revert */
	{
		unsigned char before[CM_HMI_LEN], after[CM_HMI_LEN];
		memset(before, 0, sizeof before);
		before[19] = 0x80;
		before[49] = 0x08;
		memcpy(after, before, CM_HMI_LEN);
		after[19] = 0x00;
		after[49] = 0x00;
		if (!cm_any_aktiv(before, CM_HMI_LEN) || cm_all_nicht_aktiv(before, CM_HMI_LEN)) {
			printf("FAIL mixed aktiv detect\n");
			fail = 1;
		} else {
			printf("OK mixed aktiv detect\n");
		}
		if (cm_confirm_nicht_write(before, after, CM_HMI_LEN) != 0 || !cm_all_nicht_aktiv(after, CM_HMI_LEN)) {
			printf("FAIL mixed revert confirm\n");
			fail = 1;
		} else {
			printf("OK mixed revert confirm\n");
		}
		after[49] = 0x08; /* TERMINAL_UI stayed aktiv */
		if (cm_confirm_nicht_write(before, after, CM_HMI_LEN) == 0) {
			printf("FAIL leftover aktiv accepted\n");
			fail = 1;
		} else {
			printf("OK leftover aktiv refused\n");
		}
	}

	/* REMOTE_HMI restricted stays restricted on revert */
	{
		unsigned char before[CM_HMI_LEN], after[CM_HMI_LEN];
		memset(before, 0, sizeof before);
		before[19] = 0x10; /* restricted */
		before[49] = 0x08; /* TERMINAL_UI aktiv */
		memcpy(after, before, CM_HMI_LEN);
		after[49] = 0x00;
		if (cm_confirm_nicht_write(before, after, CM_HMI_LEN) != 0) {
			printf("FAIL restricted keep confirm\n");
			fail = 1;
		} else {
			printf("OK restricted keep confirm\n");
		}
		after[19] = 0x00; /* restricted forced to nicht_aktiv */
		if (cm_confirm_nicht_write(before, after, CM_HMI_LEN) == 0) {
			printf("FAIL restricted change accepted\n");
			fail = 1;
		} else {
			printf("OK restricted change refused\n");
		}
	}

	/* saved E61 dumps: five keywords differ, SVS stays aktiv, byte 3 is d1 */
	{
		unsigned char aktiv[CM_HMI_LEN], nicht[CM_HMI_LEN];
		const char *aktiv_path =
		    "/Users/ted/Documents/Portfolio/Ted/BMWCIC/cic-coding-usb/archive/"
		    "2026-12-21-lexar-diagread-run-1/DIAGREAD/run-1/reads/"
		    "127.0.0.1-6801-3000/coding.raw";
		const char *nicht_path =
		    "/Users/ted/Documents/Portfolio/Ted/BMWCIC/cic-coding-usb/archive/"
		    "2026-12-21-lexar-run-3-readback-fail/CODINGMENU/run-3/read/coding.raw";

		if (load_block(aktiv_path, aktiv) != 0 || load_block(nicht_path, nicht) != 0) {
			printf("FAIL saved dump load\n");
			fail = 1;
		} else {
			if (cm_decode_show(aktiv, CM_HMI_LEN, labels) != 0) return 1;
			expect(labels[0], "REMOTE_HMI aktiv");
			expect(labels[1], "A4A aktiv");
			expect(labels[2], "A4A_REMOTE_APPS aktiv");
			expect(labels[3], "TERMINAL_UI aktiv");
			expect(labels[4], "CONNECTED_DRIVE aktiv");
			expect(labels[5], "SVS aktiv");
			if (aktiv[3] != 0xd1) {
				printf("FAIL saved aktiv byte3 %02x\n", aktiv[3]);
				fail = 1;
			} else {
				printf("OK saved aktiv byte3 d1\n");
			}
			if (cm_decode_show(nicht, CM_HMI_LEN, labels) != 0) return 1;
			expect(labels[0], "REMOTE_HMI nicht_aktiv");
			expect(labels[1], "A4A nicht_aktiv");
			expect(labels[2], "A4A_REMOTE_APPS nicht_aktiv");
			expect(labels[3], "TERMINAL_UI nicht_aktiv");
			expect(labels[4], "CONNECTED_DRIVE nicht_aktiv");
			expect(labels[5], "SVS aktiv");
			if (nicht[3] != 0xd1) {
				printf("FAIL saved nicht byte3 %02x\n", nicht[3]);
				fail = 1;
			} else {
				printf("OK saved nicht byte3 d1\n");
			}
			if (cm_write_needed(aktiv, CM_HMI_LEN, 0) ||
			    !cm_revert_needed(aktiv, CM_HMI_LEN, 0)) {
				printf("FAIL saved aktiv leave decisions\n");
				fail = 1;
			} else {
				printf("OK saved aktiv leave write skip, revert needed\n");
			}
			if (!cm_write_needed(nicht, CM_HMI_LEN, 0) ||
			    cm_revert_needed(nicht, CM_HMI_LEN, 0)) {
				printf("FAIL saved nicht leave decisions\n");
				fail = 1;
			} else {
				printf("OK saved nicht leave write needed, revert skip\n");
			}
			if (cm_revert_needed(nicht, CM_HMI_LEN, 1) == 0) {
				printf("FAIL saved nicht aktiv-toggle revert skipped\n");
				fail = 1;
			} else {
				printf("OK saved nicht aktiv-toggle revert needed\n");
			}
		}
	}

	/* synthetic SVS nicht_aktiv with neighbour ONBOARDCOMPUTER_DATE set */
	{
		unsigned char before[CM_HMI_LEN], leave[CM_HMI_LEN], patched[CM_HMI_LEN];
		unsigned char reverted[CM_HMI_LEN];

		memset(before, 0, sizeof before);
		before[3] = 0x91; /* neighbour 0x80 set, SVS 0x40 clear, other bits 0x11 */
		before[19] = 0xcc;
		before[49] = 0x08;
		before[56] = 0x44;
		if (cm_decode_show(before, CM_HMI_LEN, labels) != 0) return 1;
		expect(labels[5], "SVS nicht_aktiv");
		if (cm_write_needed(before, CM_HMI_LEN, 0)) {
			printf("FAIL leave write needed when only SVS is nicht_aktiv\n");
			fail = 1;
		} else {
			printf("OK leave write skip when only SVS is nicht_aktiv\n");
		}
		if (!cm_write_needed(before, CM_HMI_LEN, 1)) {
			printf("FAIL aktiv toggle write skipped when SVS is nicht_aktiv\n");
			fail = 1;
		} else {
			printf("OK aktiv toggle write needed when SVS is nicht_aktiv\n");
		}
		memcpy(leave, before, CM_HMI_LEN);
		if (cm_confirm_svs_write(before, leave, CM_HMI_LEN, 0) != 0 || leave[3] != 0x91) {
			printf("FAIL leave keep SVS\n");
			fail = 1;
		} else {
			printf("OK leave keep SVS and neighbour\n");
		}
		memcpy(patched, before, CM_HMI_LEN);
		if (!cm_patch_svs_aktiv(patched) || patched[3] != 0xd1) {
			printf("FAIL aktiv SVS patch %02x\n", patched[3]);
			fail = 1;
		} else {
			printf("OK aktiv SVS patch keeps neighbour\n");
		}
		if (cm_confirm_svs_write(before, patched, CM_HMI_LEN, 1) != 0) {
			printf("FAIL aktiv SVS write confirm\n");
			fail = 1;
		} else {
			printf("OK aktiv SVS write confirm\n");
		}
		if (cm_confirm_svs_write(before, patched, CM_HMI_LEN, 0) == 0) {
			printf("FAIL leave accepted SVS change\n");
			fail = 1;
		} else {
			printf("OK leave refused SVS change\n");
		}
		patched[3] = (unsigned char)(patched[3] & (unsigned char)~CM_DATE_MASK);
		if (cm_confirm_svs_write(before, patched, CM_HMI_LEN, 1) == 0) {
			printf("FAIL neighbour drop accepted\n");
			fail = 1;
		} else {
			printf("OK neighbour drop refused\n");
		}

		/* revert with toggle aktiv on SVS aktiv, five already nicht_aktiv */
		memset(before, 0, sizeof before);
		before[3] = 0xd1;
		before[19] = 0x44;
		if (cm_revert_needed(before, CM_HMI_LEN, 0)) {
			printf("FAIL leave revert needed when only SVS is aktiv\n");
			fail = 1;
		} else {
			printf("OK leave revert skip when only SVS is aktiv\n");
		}
		if (!cm_revert_needed(before, CM_HMI_LEN, 1)) {
			printf("FAIL aktiv toggle revert skipped when SVS is aktiv\n");
			fail = 1;
		} else {
			printf("OK aktiv toggle revert needed when SVS is aktiv\n");
		}
		memcpy(reverted, before, CM_HMI_LEN);
		if (!cm_patch_svs_nicht(reverted) || reverted[3] != 0x91) {
			printf("FAIL revert SVS patch %02x\n", reverted[3]);
			fail = 1;
		} else {
			printf("OK revert SVS patch keeps neighbour\n");
		}
		if (cm_confirm_svs_revert(before, reverted, CM_HMI_LEN, 1) != 0) {
			printf("FAIL aktiv SVS revert confirm\n");
			fail = 1;
		} else {
			printf("OK aktiv SVS revert confirm\n");
		}
		if (cm_confirm_svs_revert(before, before, CM_HMI_LEN, 0) != 0) {
			printf("FAIL leave revert keep SVS\n");
			fail = 1;
		} else {
			printf("OK leave revert keep SVS\n");
		}
		if (cm_confirm_svs_revert(before, reverted, CM_HMI_LEN, 0) == 0) {
			printf("FAIL leave revert accepted SVS change\n");
			fail = 1;
		} else {
			printf("OK leave revert refused SVS change\n");
		}
	}

	/* mixed on/off choices, neighbour keep, restricted leave, per-choice verify */
	{
		unsigned char before[CM_HMI_LEN], after[CM_HMI_LEN];
		int choice[CM_NVALS];
		char spec[CM_CHOICE_LEN];

		memset(before, 0, sizeof before);
		before[3] = 0x91; /* neighbour set, SVS off */
		before[19] = 0x80; /* A4A on, REMOTE_HMI off */
		before[49] = 0x00;
		before[56] = 0x04; /* A4A_REMOTE_APPS on */
		if (cm_parse_choices("101010", choice) != 0) {
			printf("FAIL parse mixed choices\n");
			fail = 1;
		} else {
			printf("OK parse mixed choices\n");
		}
		cm_format_choices(choice, spec, (int)sizeof spec);
		expect(spec, "101010");
		memcpy(after, before, CM_HMI_LEN);
		if (!cm_choices_needed(before, CM_HMI_LEN, choice) ||
		    cm_patch_choices(after, choice) < 1) {
			printf("FAIL mixed choices patch needed\n");
			fail = 1;
		} else {
			printf("OK mixed choices patch needed\n");
		}
		if (cm_value6(after, 0) != 1 || cm_value6(after, 1) != 0 ||
		    cm_value6(after, 2) != 1 || cm_value6(after, 3) != 0 ||
		    cm_value6(after, 4) != 1 || cm_value6(after, 5) != 0) {
			printf("FAIL mixed choices values\n");
			fail = 1;
		} else {
			printf("OK mixed choices values\n");
		}
		if ((after[3] & CM_DATE_MASK) == 0 || after[3] != 0x91) {
			printf("FAIL mixed choices neighbour %02x\n", after[3]);
			fail = 1;
		} else {
			printf("OK mixed choices keep neighbour\n");
		}
		if (cm_confirm_choices(before, after, CM_HMI_LEN, choice) != 0) {
			printf("FAIL mixed choices confirm\n");
			fail = 1;
		} else {
			printf("OK mixed choices confirm\n");
		}
		after[19] = (unsigned char)(after[19] | 0x80); /* A4A stayed on */
		if (cm_confirm_choices(before, after, CM_HMI_LEN, choice) == 0) {
			printf("FAIL mixed choices accepted wrong A4A\n");
			fail = 1;
		} else {
			printf("OK mixed choices refused wrong A4A\n");
		}

		/* SVS on while CONNECTED_DRIVE off, neighbour stays */
		memset(before, 0, sizeof before);
		before[3] = 0x91;
		before[19] = 0xcc;
		before[49] = 0x08;
		before[56] = 0x44;
		if (cm_parse_choices("111101", choice) != 0) {
			printf("FAIL parse SVS-on choices\n");
			fail = 1;
		}
		memcpy(after, before, CM_HMI_LEN);
		cm_patch_choices(after, choice);
		if (cm_value6(after, 4) != 0 || cm_value6(after, 5) != 1 ||
		    after[3] != 0xd1) {
			printf("FAIL SVS on CONNECTED_DRIVE off %02x\n", after[3]);
			fail = 1;
		} else {
			printf("OK SVS on CONNECTED_DRIVE off keeps neighbour\n");
		}
		if (cm_confirm_choices(before, after, CM_HMI_LEN, choice) != 0) {
			printf("FAIL SVS mixed confirm\n");
			fail = 1;
		} else {
			printf("OK SVS mixed confirm\n");
		}

		/* restricted REMOTE_HMI stays unless explicitly chosen */
		memset(before, 0, sizeof before);
		before[19] = 0x10; /* restricted */
		cm_choices_from_read(before, choice);
		if (choice[0] != CM_CHOICE_LEAVE) {
			printf("FAIL restricted default leave\n");
			fail = 1;
		} else {
			printf("OK restricted default leave\n");
		}
		memcpy(after, before, CM_HMI_LEN);
		choice[1] = 1; /* turn A4A on, leave REMOTE_HMI */
		cm_patch_choices(after, choice);
		if (cm_value6(after, 0) != 2 || cm_value6(after, 1) != 1) {
			printf("FAIL restricted keep during mixed patch\n");
			fail = 1;
		} else {
			printf("OK restricted keep during mixed patch\n");
		}
		if (cm_confirm_choices(before, after, CM_HMI_LEN, choice) != 0) {
			printf("FAIL restricted leave confirm\n");
			fail = 1;
		} else {
			printf("OK restricted leave confirm\n");
		}
		after[19] = 0x80; /* restricted forced off/on without choice */
		choice[0] = CM_CHOICE_LEAVE;
		if (cm_confirm_choices(before, after, CM_HMI_LEN, choice) == 0) {
			printf("FAIL restricted change accepted\n");
			fail = 1;
		} else {
			printf("OK restricted change refused\n");
		}

		cm_choices_from_read(before, choice);
		if (cm_choices_needed(before, CM_HMI_LEN, choice)) {
			printf("FAIL unchanged choices needed a write\n");
			fail = 1;
		} else {
			printf("OK unchanged choices skip write\n");
		}
	}

	return fail ? 1 : 0;
}
