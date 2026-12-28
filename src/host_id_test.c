/* Host check for firmware, software, and HU parsers. Not for the CIC. */
#include <stdio.h>
#include <string.h>
#include "codingmenu_id.h"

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
	char v[CM_ID_LEN];
	char l6[] = " M11381A\n";
	char sw[] = " LxH_E_M11392A_CL228008_ece_SW_M11381A|8.35.5\n";

	cm_id_trim(l6);
	expect(l6, "M11381A");
	cm_id_trim(sw);
	expect(sw, "LxH_E_M11392A_CL228008_ece_SW_M11381A|8.35.5");

	cm_id_line(v, sizeof v, "Firmware", l6);
	expect(v, "Firmware M11381A");
	cm_id_line(v, sizeof v, "Software", sw);
	expect(v, "Software LxH_E_M11392A_CL228008_ece_SW_M11381A|8.35.5");

	if (cm_id_xml_tag("<VariantName>CicHighEceUsa</VariantName>", "VariantName", v, sizeof v) != 0)
		fail = 1;
	expect(v, "CicHighEceUsa");
	cm_id_line(v, sizeof v, "HU", "CicHighEceUsa");
	expect(v, "HU CicHighEceUsa");

	if (cm_id_xml_tag("<ProcessCount>69</ProcessCount>", "VariantName", v, sizeof v) == 0) {
		printf("FAIL HU invented from other tag\n");
		fail = 1;
	} else {
		printf("OK HU missing refused\n");
	}
	expect(v, "");

	cm_id_line(v, sizeof v, "Firmware", "");
	expect(v, "");

	return fail ? 1 : 0;
}
