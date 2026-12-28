/* codingmenu_id.h: firmware, software, and HU text the coding menu can parse
 * without QNX. Values come from CIC files. This header does not identify
 * chassis, VIN, or an HmiMain build. */
#ifndef CODINGMENU_ID_H
#define CODINGMENU_ID_H

#include <stdio.h>
#include <string.h>

#define CM_ID_N 3
#define CM_ID_LEN 80

static void
cm_id_trim(char *s)
{
	char *p, *e;
	if (!s) return;
	p = s;
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
	if (p != s) memmove(s, p, strlen(p) + 1);
	e = s + strlen(s);
	while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n'))
		e--;
	*e = 0;
}

static void
cm_id_line(char *dst, unsigned n, const char *label, const char *value)
{
	if (!dst || n < 2) return;
	dst[0] = 0;
	if (!label || !value || !value[0]) return;
	snprintf(dst, n, "%s %s", label, value);
}

static int
cm_id_xml_tag(const char *xml, const char *tag, char *out, unsigned n)
{
	char open[40], close[40];
	const char *a, *b;
	unsigned k;
	if (!xml || !tag || !out || n < 2) return -1;
	out[0] = 0;
	if (snprintf(open, sizeof open, "<%s>", tag) >= (int)sizeof open) return -1;
	if (snprintf(close, sizeof close, "</%s>", tag) >= (int)sizeof close) return -1;
	a = strstr(xml, open);
	if (!a) return -1;
	a += strlen(open);
	b = strstr(a, close);
	if (!b || b <= a) return -1;
	k = 0;
	while (a + k < b && k + 1 < n) {
		out[k] = a[k];
		k++;
	}
	out[k] = 0;
	cm_id_trim(out);
	return out[0] ? 0 : -1;
}

#endif
