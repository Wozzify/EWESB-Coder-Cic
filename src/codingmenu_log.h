/* codingmenu_log.h: hex lines for the layout-fail USB log.
 * These helpers only format bytes. They do not read HmiMain and they do not
 * change the layout reader. */
#ifndef CODINGMENU_LOG_H
#define CODINGMENU_LOG_H

#include <stdio.h>

/* Bytes the layout reader reads from each handler. CCS: im_ccs_handler 0x800.
 * EC: im_first_movl_disp 0x60. */
#define CM_LOG_CCS_BYTES 0x800u
#define CM_LOG_EC_BYTES 0x60u
#define CM_LOG_HEX_LINE 16u

/* One dump line: address, then up to 16 bytes. Returns chars written, or 0. */
static int
cm_log_hex_line(char *dst, unsigned n, unsigned addr, const unsigned char *b, unsigned len)
{
	unsigned i, p;
	int w;
	if (!dst || n < 12 || !b || !len) {
		if (dst && n) dst[0] = 0;
		return 0;
	}
	if (len > CM_LOG_HEX_LINE) len = CM_LOG_HEX_LINE;
	w = snprintf(dst, n, "%08x:", addr);
	if (w < 0 || (unsigned)w >= n) {
		dst[0] = 0;
		return 0;
	}
	p = (unsigned)w;
	for (i = 0; i < len; i++) {
		if (p + 4 >= n) {
			dst[0] = 0;
			return 0;
		}
		w = snprintf(dst + p, n - p, " %02x", b[i]);
		if (w < 0) {
			dst[0] = 0;
			return 0;
		}
		p += (unsigned)w;
	}
	return (int)p;
}

#endif
