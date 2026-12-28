/* codingmenu_kw.h: the five HMI keywords plus the SVS display value.
 * Bits from the codingtool gHMI records, block length 120:
 *   REMOTE_HMI        byte 19 mask 0x38
 *   A4A               byte 19 mask 0x80
 *   TERMINAL_UI       byte 49 mask 0x08
 *   A4A_REMOTE_APPS   byte 56 mask 0x04
 *   CONNECTED_DRIVE   byte 56 mask 0x40
 *   SVS               byte  3 mask 0x40
 * Neighbour ONBOARDCOMPUTER_DATE is byte 3 mask 0x80 and must stay unchanged
 * when SVS is patched. aktiv is field value 1. nicht_aktiv is 0. Each field
 * is decoded on its own, so a mixed block shows mixed values.
 * WRITE applies an independent on/off choice for each of the six.
 * Revert keeps the bulk five-keyword nicht_aktiv contract. */
#ifndef CODINGMENU_KW_H
#define CODINGMENU_KW_H

#define CM_HMI_LEN 120
#define CM_NKEYS 5
#define CM_NVALS 6
#define CM_SVS_BYTE 3
#define CM_SVS_MASK 0x40
#define CM_DATE_MASK 0x80
#define CM_CHOICE_LEAVE (-1)
#define CM_CHOICE_LEN 8

struct cm_keyword {
	const char *name;
	int byte_off;
	unsigned char mask;
};

static const struct cm_keyword CM_KEYS[CM_NKEYS] = {
	{ "REMOTE_HMI", 19, 0x38 },
	{ "A4A", 19, 0x80 },
	{ "A4A_REMOTE_APPS", 56, 0x04 },
	{ "TERMINAL_UI", 49, 0x08 },
	{ "CONNECTED_DRIVE", 56, 0x40 }
};

static int
cm_field_shift(unsigned char mask)
{
	int shift;

	shift = 0;
	while (shift < 8 && ((mask >> shift) & 1) == 0)
		shift++;
	return shift;
}

static unsigned int
cm_field_value(unsigned char byte, unsigned char mask)
{
	return (unsigned int)((byte & mask) >> cm_field_shift(mask));
}

static const char *
cm_field_name(const char *key, unsigned int value)
{
	if (value == 0)
		return "nicht_aktiv";
	if (value == 1)
		return "aktiv";
	if (value == 2 && key != 0 && key[0] == 'R')
		return "restricted";
	return "other";
}

static unsigned int
cm_value(const unsigned char *hmi, int i)
{
	if (hmi == 0 || i < 0 || i >= CM_NKEYS)
		return 0xffffffffu;
	return cm_field_value(hmi[CM_KEYS[i].byte_off], CM_KEYS[i].mask);
}

static unsigned int
cm_svs_value(const unsigned char *hmi, int n)
{
	if (hmi == 0 || n != CM_HMI_LEN)
		return 0xffffffffu;
	return cm_field_value(hmi[CM_SVS_BYTE], CM_SVS_MASK);
}

static int
cm_all_aktiv(const unsigned char *hmi, int n)
{
	int i;

	if (hmi == 0 || n != CM_HMI_LEN)
		return 0;
	for (i = 0; i < CM_NKEYS; i++)
		if (cm_value(hmi, i) != 1)
			return 0;
	return 1;
}

static int
cm_any_nicht_aktiv(const unsigned char *hmi, int n)
{
	int i;

	if (hmi == 0 || n != CM_HMI_LEN)
		return 0;
	for (i = 0; i < CM_NKEYS; i++)
		if (cm_value(hmi, i) == 0)
			return 1;
	return 0;
}

static int
cm_all_nicht_aktiv(const unsigned char *hmi, int n)
{
	int i;

	if (hmi == 0 || n != CM_HMI_LEN)
		return 0;
	for (i = 0; i < CM_NKEYS; i++)
		if (cm_value(hmi, i) != 0)
			return 0;
	return 1;
}

static int
cm_any_aktiv(const unsigned char *hmi, int n)
{
	int i;

	if (hmi == 0 || n != CM_HMI_LEN)
		return 0;
	for (i = 0; i < CM_NKEYS; i++)
		if (cm_value(hmi, i) == 1)
			return 1;
	return 0;
}

/* WRITE AKTIV needs a write when any of the five is nicht_aktiv, or when the
 * SVS toggle is aktiv and SVS is nicht_aktiv. Leave does not force SVS. */
static int
cm_write_needed(const unsigned char *hmi, int n, int svs_want_aktiv)
{
	if (cm_any_nicht_aktiv(hmi, n))
		return 1;
	if (svs_want_aktiv && cm_svs_value(hmi, n) == 0)
		return 1;
	return 0;
}

/* Revert needs a write when any of the five is aktiv, or when the SVS toggle
 * is aktiv and SVS is aktiv. Leave does not change SVS. */
static int
cm_revert_needed(const unsigned char *hmi, int n, int svs_want_aktiv)
{
	if (cm_any_aktiv(hmi, n))
		return 1;
	if (svs_want_aktiv && cm_svs_value(hmi, n) == 1)
		return 1;
	return 0;
}

/* Patch only SVS mask 0x40. Neighbour bit 0x80 stays as it is. */
static int
cm_patch_svs_aktiv(unsigned char *hmi)
{
	unsigned int v;

	if (hmi == 0)
		return 0;
	v = cm_field_value(hmi[CM_SVS_BYTE], CM_SVS_MASK);
	if (v != 0)
		return 0;
	hmi[CM_SVS_BYTE] = (unsigned char)(hmi[CM_SVS_BYTE] | CM_SVS_MASK);
	return 1;
}

static int
cm_patch_svs_nicht(unsigned char *hmi)
{
	unsigned int v;

	if (hmi == 0)
		return 0;
	v = cm_field_value(hmi[CM_SVS_BYTE], CM_SVS_MASK);
	if (v != 1)
		return 0;
	hmi[CM_SVS_BYTE] = (unsigned char)(hmi[CM_SVS_BYTE] & (unsigned char)~CM_SVS_MASK);
	return 1;
}

/* After a write to aktiv: each keyword that was aktiv stays aktiv, each that
 * was nicht_aktiv is now aktiv, and any other value is unchanged. */
static int
cm_confirm_aktiv_write(const unsigned char *before, const unsigned char *after, int n)
{
	int i;
	unsigned int b, a;

	if (before == 0 || after == 0 || n != CM_HMI_LEN)
		return -1;
	for (i = 0; i < CM_NKEYS; i++) {
		b = cm_value(before, i);
		a = cm_value(after, i);
		if (b == 1 && a != 1)
			return -1;
		if (b == 0 && a != 1)
			return -1;
		if (b != 0 && b != 1 && a != b)
			return -1;
	}
	return 0;
}

/* After a revert write: each keyword that was aktiv is now nicht_aktiv, each
 * that was nicht_aktiv stays nicht_aktiv, and any other value is unchanged. */
static int
cm_confirm_nicht_write(const unsigned char *before, const unsigned char *after, int n)
{
	int i;
	unsigned int b, a;

	if (before == 0 || after == 0 || n != CM_HMI_LEN)
		return -1;
	for (i = 0; i < CM_NKEYS; i++) {
		b = cm_value(before, i);
		a = cm_value(after, i);
		if (b == 1 && a != 0)
			return -1;
		if (b == 0 && a != 0)
			return -1;
		if (b != 0 && b != 1 && a != b)
			return -1;
	}
	return 0;
}

/* Leave keeps SVS. aktiv toggle requires SVS aktiv after WRITE AKTIV and
 * SVS nicht_aktiv after Revert when the confirmed READ had a 0/1 SVS value. */
static int
cm_confirm_svs_write(const unsigned char *before, const unsigned char *after, int n, int svs_want_aktiv)
{
	unsigned int b, a;

	if (before == 0 || after == 0 || n != CM_HMI_LEN)
		return -1;
	b = cm_svs_value(before, n);
	a = cm_svs_value(after, n);
	if (!svs_want_aktiv) {
		if (a != b)
			return -1;
		if ((before[CM_SVS_BYTE] & CM_DATE_MASK) != (after[CM_SVS_BYTE] & CM_DATE_MASK))
			return -1;
		return 0;
	}
	if (b == 0 && a != 1)
		return -1;
	if (b == 1 && a != 1)
		return -1;
	if (b != 0 && b != 1 && a != b)
		return -1;
	if ((before[CM_SVS_BYTE] & CM_DATE_MASK) != (after[CM_SVS_BYTE] & CM_DATE_MASK))
		return -1;
	return 0;
}

static int
cm_confirm_svs_revert(const unsigned char *before, const unsigned char *after, int n, int svs_want_aktiv)
{
	unsigned int b, a;

	if (before == 0 || after == 0 || n != CM_HMI_LEN)
		return -1;
	b = cm_svs_value(before, n);
	a = cm_svs_value(after, n);
	if (!svs_want_aktiv) {
		if (a != b)
			return -1;
		if ((before[CM_SVS_BYTE] & CM_DATE_MASK) != (after[CM_SVS_BYTE] & CM_DATE_MASK))
			return -1;
		return 0;
	}
	if (b == 1 && a != 0)
		return -1;
	if (b == 0 && a != 0)
		return -1;
	if (b != 0 && b != 1 && a != b)
		return -1;
	if ((before[CM_SVS_BYTE] & CM_DATE_MASK) != (after[CM_SVS_BYTE] & CM_DATE_MASK))
		return -1;
	return 0;
}

static void
cm_fill_label(char *dst, const char *name, const char *word)
{
	int k;

	k = 0;
	while (*name && k < 38) dst[k++] = *name++;
	if (k < 38) dst[k++] = ' ';
	while (*word && k < 39) dst[k++] = *word++;
	dst[k] = 0;
}

/* Fill names[i] and labels[i] for each of the five keywords. labels look like
 * "REMOTE_HMI nicht_aktiv". Returns 0, or -1 if the block is not 120 bytes. */
static int
cm_decode(const unsigned char *hmi, int n, char labels[CM_NKEYS][40])
{
	int i;
	unsigned int v;
	const char *word;

	if (hmi == 0 || n != CM_HMI_LEN || labels == 0)
		return -1;
	for (i = 0; i < CM_NKEYS; i++) {
		v = cm_field_value(hmi[CM_KEYS[i].byte_off], CM_KEYS[i].mask);
		word = cm_field_name(CM_KEYS[i].name, v);
		labels[i][0] = 0;
		cm_fill_label(labels[i], CM_KEYS[i].name, word);
	}
	return 0;
}

/* Fill the five keyword lines and a sixth SVS line. */
static int
cm_decode_show(const unsigned char *hmi, int n, char labels[CM_NVALS][40])
{
	char five[CM_NKEYS][40];
	int i;
	unsigned int v;

	if (cm_decode(hmi, n, five) != 0 || labels == 0)
		return -1;
	for (i = 0; i < CM_NKEYS; i++) {
		int k;

		for (k = 0; k < 40; k++)
			labels[i][k] = five[i][k];
	}
	v = cm_svs_value(hmi, n);
	cm_fill_label(labels[CM_NKEYS], "SVS", cm_field_name("SVS", v));
	return 0;
}

static const char *
cm_name6(int i)
{
	if (i >= 0 && i < CM_NKEYS)
		return CM_KEYS[i].name;
	if (i == CM_NKEYS)
		return "SVS";
	return "";
}

static unsigned int
cm_value6(const unsigned char *hmi, int i)
{
	if (i == CM_NKEYS)
		return cm_svs_value(hmi, CM_HMI_LEN);
	return cm_value(hmi, i);
}

static int
cm_byte6(int i)
{
	if (i >= 0 && i < CM_NKEYS)
		return CM_KEYS[i].byte_off;
	if (i == CM_NKEYS)
		return CM_SVS_BYTE;
	return -1;
}

static unsigned char
cm_mask6(int i)
{
	if (i >= 0 && i < CM_NKEYS)
		return CM_KEYS[i].mask;
	if (i == CM_NKEYS)
		return CM_SVS_MASK;
	return 0;
}

/* Default each choice to the READ value. restricted/other stay leave. */
static void
cm_choices_from_read(const unsigned char *hmi, int choice[CM_NVALS])
{
	int i;
	unsigned int v;

	if (choice == 0)
		return;
	for (i = 0; i < CM_NVALS; i++) {
		v = cm_value6(hmi, i);
		if (v == 0 || v == 1)
			choice[i] = (int)v;
		else
			choice[i] = CM_CHOICE_LEAVE;
	}
}

/* Parse "10101x" / "10101X". x means leave. Returns 0 or -1. */
static int
cm_parse_choices(const char *spec, int choice[CM_NVALS])
{
	int i;

	if (spec == 0 || choice == 0)
		return -1;
	for (i = 0; i < CM_NVALS; i++) {
		if (spec[i] == '0')
			choice[i] = 0;
		else if (spec[i] == '1')
			choice[i] = 1;
		else if (spec[i] == 'x' || spec[i] == 'X')
			choice[i] = CM_CHOICE_LEAVE;
		else
			return -1;
	}
	if (spec[CM_NVALS] != '\0')
		return -1;
	return 0;
}

static void
cm_format_choices(const int choice[CM_NVALS], char *out, int n)
{
	int i;

	if (out == 0 || n < CM_NVALS + 1)
		return;
	for (i = 0; i < CM_NVALS; i++) {
		if (choice != 0 && choice[i] == 1)
			out[i] = '1';
		else if (choice != 0 && choice[i] == 0)
			out[i] = '0';
		else
			out[i] = 'x';
	}
	out[CM_NVALS] = '\0';
}

static int
cm_set_field6(unsigned char *hmi, int i, int want)
{
	int byte_off, shift;
	unsigned char mask;
	unsigned int v;

	if (hmi == 0 || (want != 0 && want != 1))
		return 0;
	byte_off = cm_byte6(i);
	mask = cm_mask6(i);
	if (byte_off < 0 || mask == 0)
		return 0;
	v = cm_field_value(hmi[byte_off], mask);
	if ((int)v == want)
		return 0;
	shift = cm_field_shift(mask);
	hmi[byte_off] = (unsigned char)((hmi[byte_off] & (unsigned char)~mask) |
	    (unsigned char)(want << shift));
	return 1;
}

/* 1 when any chosen 0/1 target differs from the current 0/1 or other value. */
static int
cm_choices_needed(const unsigned char *hmi, int n, const int choice[CM_NVALS])
{
	int i;
	unsigned int v;

	if (hmi == 0 || n != CM_HMI_LEN || choice == 0)
		return 0;
	for (i = 0; i < CM_NVALS; i++) {
		if (choice[i] != 0 && choice[i] != 1)
			continue;
		v = cm_value6(hmi, i);
		if ((int)v != choice[i])
			return 1;
	}
	return 0;
}

/* Mixed patch: each chosen field can go on or off. Leave keeps the field.
 * Neighbour ONBOARDCOMPUTER_DATE stays. Returns how many fields changed. */
static int
cm_patch_choices(unsigned char *hmi, const int choice[CM_NVALS])
{
	int i, changed;

	changed = 0;
	if (hmi == 0 || choice == 0)
		return 0;
	for (i = 0; i < CM_NVALS; i++) {
		if (choice[i] != 0 && choice[i] != 1)
			continue;
		changed += cm_set_field6(hmi, i, choice[i]);
	}
	return changed;
}

static const char *
cm_choice_word(const unsigned char *hmi, int i, int choice)
{
	if (choice == 1)
		return "aktiv";
	if (choice == 0)
		return "nicht_aktiv";
	return cm_field_name(cm_name6(i), cm_value6(hmi, i));
}

/* Fill labels for fields whose choice differs from the current value.
 * Each line is "NAME current > chosen". Returns the count. */
static int
cm_fill_changes(const unsigned char *hmi, const int choice[CM_NVALS],
    char labels[CM_NVALS][40])
{
	int i, n;
	char line[40];
	const char *from, *to, *name;

	n = 0;
	if (hmi == 0 || choice == 0 || labels == 0)
		return 0;
	for (i = 0; i < CM_NVALS; i++) {
		if (choice[i] != 0 && choice[i] != 1)
			continue;
		if ((int)cm_value6(hmi, i) == choice[i])
			continue;
		from = cm_field_name(cm_name6(i), cm_value6(hmi, i));
		to = choice[i] ? "aktiv" : "nicht_aktiv";
		name = cm_name6(i);
		line[0] = 0;
		cm_fill_label(line, name, from);
		{
			int k = 0;
			const char *arr = " > ";
			while (line[k] && k < 39)
				k++;
			while (*arr && k < 39)
				line[k++] = *arr++;
			while (*to && k < 39)
				line[k++] = *to++;
			line[k] = 0;
		}
		{
			int k;
			for (k = 0; k < 40; k++)
				labels[n][k] = line[k];
		}
		n++;
	}
	return n;
}

/* After a choices write: each chosen 0/1 field matches, leave fields stay,
 * and neighbour bit 0x80 stays. */
static int
cm_confirm_choices(const unsigned char *before, const unsigned char *after, int n,
    const int choice[CM_NVALS])
{
	int i;
	unsigned int b, a;

	if (before == 0 || after == 0 || n != CM_HMI_LEN || choice == 0)
		return -1;
	for (i = 0; i < CM_NVALS; i++) {
		b = cm_value6(before, i);
		a = cm_value6(after, i);
		if (choice[i] == 0 || choice[i] == 1) {
			if ((int)a != choice[i])
				return -1;
		} else if (a != b) {
			return -1;
		}
	}
	if ((before[CM_SVS_BYTE] & CM_DATE_MASK) != (after[CM_SVS_BYTE] & CM_DATE_MASK))
		return -1;
	return 0;
}

#endif
