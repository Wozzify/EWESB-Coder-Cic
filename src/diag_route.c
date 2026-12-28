/*
 * diag_route - series detection for the unified EWESB coder (V2.0.2).
 *
 * diag_route host port timeout_ms outdir
 *
 *   connect HSFZ (see below), READ DID 0x3000 (120 B), then write the
 *   IDENTICAL bytes back with 2E DID 0x3000 and watch the answer:
 *
 *     2E accepted (0x6E)      -> SERIES=e   (e-series diag write route)
 *     refused NRC 0x33        -> SERIES=f   (f-series: coding gated,
 *                                              file route with fresh
 *                                              signature is required)
 *     anything else / no reply-> SERIES=unknown (coding refused on the
 *                                              menu until a route is
 *                                              proven)
 *
 * The written bytes are exactly the bytes just read: the coding cannot
 * change.  This program sends no session unlock and no seed/key.  It
 * does not open, write, or delete /dev/eeprom, flash, fs0, or EFS, and
 * it does not reboot.
 *
 * HSFZ frame: big-endian u32 body length, big-endian u16 control, body.
 * control 1 is a diagnostic message; body byte 0 source, byte 1 target,
 * then UDS.  source 0xF4, target 0x63.
 *
 * C89 for ntosh-gcc-3.3.5.
 */

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define MAX_IO 8192
#define HMI_LEN 120
#define SRC_ADDR 0xF4
#define TGT_ADDR 0x63
#define CTRL_DIAG 1

static FILE *g_log;
static FILE *g_rx;
static FILE *g_tx;
static int g_rxn;
static int g_txn;

static void
hexline(FILE *f, const char *tag, const unsigned char *b, int n)
{
	int i;

	fprintf(f, "%s bytes=%d\n", tag, n);
	for (i = 0; i < n; i++) {
		fprintf(f, "%02x ", b[i]);
		if ((i % 16) == 15 || i == n - 1)
			fprintf(f, "\n");
	}
}

static void
say(const char *fmt, ...)
{
	va_list ap;

	if (g_log == NULL)
		return;
	va_start(ap, fmt);
	vfprintf(g_log, fmt, ap);
	va_end(ap);
	fputc('\n', g_log);
	fflush(g_log);
}

static int
parse_uint(const char *s, unsigned long max, unsigned long *out)
{
	unsigned long v;
	const char *p;

	if (s == NULL || *s == '\0')
		return -1;
	v = 0;
	for (p = s; *p != '\0'; p++) {
		if (*p < '0' || *p > '9')
			return -1;
		v = v * 10UL + (unsigned long)(*p - '0');
		if (v > max)
			return -1;
	}
	*out = v;
	return 0;
}

static int
connect_host(const char *host, int port, int timeout_ms, int *fd_out,
    char *why, int whyn)
{
	struct sockaddr_in sa;
	struct timeval tv;
	int fd, rc;
	fd_set w;
	int r;

	*fd_out = -1;
	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		snprintf(why, whyn, "socket errno %d", errno);
		return -1;
	}
	memset(&sa, 0, sizeof sa);
	sa.sin_family = AF_INET;
	sa.sin_port = htons((unsigned short)port);
	if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) {
		snprintf(why, whyn, "bad host");
		close(fd);
		return -1;
	}
	tv.tv_sec = timeout_ms / 1000;
	tv.tv_usec = (long)(timeout_ms % 1000) * 1000L;
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
	rc = connect(fd, (struct sockaddr *)&sa, sizeof sa);
	if (rc != 0) {
		if (errno == EINPROGRESS) {
			FD_ZERO(&w);
			FD_SET(fd, &w);
			r = select(fd + 1, NULL, &w, NULL, &tv);
			if (r <= 0) {
				snprintf(why, whyn, "connect timeout");
				close(fd);
				return -1;
			}
		} else {
			snprintf(why, whyn, "connect errno %d", errno);
			close(fd);
			return -1;
		}
	}
	*fd_out = fd;
	return 0;
}

static int
write_all(int fd, const unsigned char *buf, int n)
{
	int off = 0;

	while (off < n) {
		int w = (int)send(fd, buf + off, (size_t)(n - off), 0);

		if (w <= 0)
			return -1;
		off += w;
	}
	return 0;
}

/* Read one HSFZ diagnostic frame into body (MAX_IO).  The CIC
 * acknowledges every request with a small control-2 frame that echoes
 * the request (observed on an F07: ctrl=2 len=5, body f4 63 22 30 00).
 * Those ACK frames are logged and skipped; only control-1 diagnostic
 * frames are returned.  Returns body length or -1. */
static int
read_frame(int fd, int timeout_ms, unsigned char *body)
{
	unsigned char hdr[6], fbody[MAX_IO];
	int got, want;
	unsigned int blen;
	unsigned short ctrl;

	for (;;) {
		got = 0;
		while (got < 6) {
			fd_set r;
			struct timeval tv;
			int n;

			FD_ZERO(&r);
			FD_SET(fd, &r);
			tv.tv_sec = timeout_ms / 1000;
			tv.tv_usec = (long)(timeout_ms % 1000) * 1000L;
			n = select(fd + 1, &r, NULL, NULL, &tv);
			if (n <= 0)
				return -1;
			n = (int)recv(fd, hdr + got, (size_t)(6 - got), 0);
			if (n <= 0)
				return -1;
			got += n;
		}
		blen = ((unsigned int)hdr[0] << 24) |
		    ((unsigned int)hdr[1] << 16) |
		    ((unsigned int)hdr[2] << 8) | (unsigned int)hdr[3];
		ctrl = (unsigned short)((hdr[4] << 8) | hdr[5]);
		if (blen < 2 || blen > MAX_IO)
			return -1;
		want = (int)blen;
		got = 0;
		while (got < want) {
			fd_set r;
			struct timeval tv;
			int n;

			FD_ZERO(&r);
			FD_SET(fd, &r);
			tv.tv_sec = timeout_ms / 1000;
			tv.tv_usec = (long)(timeout_ms % 1000) * 1000L;
			n = select(fd + 1, &r, NULL, NULL, &tv);
			if (n <= 0)
				return -1;
			n = (int)recv(fd, fbody + got, (size_t)(want - got), 0);
			if (n <= 0)
				return -1;
			got += n;
		}
		if (g_rx != NULL)
			hexline(g_rx, "FRAME ctrl=%u", fbody, want);
		if (ctrl != CTRL_DIAG) {
			say("ACK skip ctrl=%u len=%d", ctrl, want);
			continue;   /* request echo / ack, not a reply */
		}
		memcpy(body, fbody, (size_t)want);
		return want;
	}
}

static int
send_diag(int fd, int timeout_ms, const unsigned char *uds, int un,
    unsigned char *resp)
{
	unsigned char out[2 + MAX_IO];
	unsigned int blen;
	int n;

	if (2 + un > (int)sizeof out)
		return -1;
	/* header + body in ONE write: some CIC builds drop a frame
	 * that arrives split across two TCP segments (4.6.11 / K10351A
	 * never answered the two-write form; diag_read always sends
	 * whole frames and was answered). */
	blen = (unsigned int)(2 + un);
	out[0] = (unsigned char)((blen >> 24) & 0xff);
	out[1] = (unsigned char)((blen >> 16) & 0xff);
	out[2] = (unsigned char)((blen >> 8) & 0xff);
	out[3] = (unsigned char)(blen & 0xff);
	out[4] = (unsigned char)((CTRL_DIAG >> 8) & 0xff);
	out[5] = (unsigned char)(CTRL_DIAG & 0xff);
	out[6] = SRC_ADDR;
	out[7] = TGT_ADDR;
	memcpy(out + 8, uds, (size_t)un);
	n = 6 + 2 + un;
	if (write_all(fd, out, n) != 0) {
		say("TX_FAIL errno=%d", errno);
		return -2;
	}
	if (g_tx != NULL)
		hexline(g_tx, "TX", uds, un);
	g_txn++;
	return read_frame(fd, timeout_ms, resp);
}

int
main(int argc, char **argv)
{
	const char *host, *outdir;
	unsigned long port_ul, timeout_ul;
	int port, timeout_ms;
	int fd, rc;
	unsigned char resp[MAX_IO], block[HMI_LEN];
	char path[512], why[128];
	unsigned char uds_read[3], uds_write[3 + HMI_LEN];
	int wn, i, pending;
	int attempt;
	const char *series;
	int exit_code;

	signal(SIGPIPE, SIG_IGN);
	if (argc != 5) {
		printf("USAGE diag_route host port timeout_ms outdir\n");
		return 2;
	}
	host = argv[1];
	if (parse_uint(argv[2], 65535UL, &port_ul) != 0 || port_ul < 1UL) {
		printf("USAGE bad_port\n");
		return 2;
	}
	if (parse_uint(argv[3], 60000UL, &timeout_ul) != 0 ||
	    timeout_ul < 1UL) {
		printf("USAGE bad_timeout\n");
		return 2;
	}
	port = (int)port_ul;
	timeout_ms = (int)timeout_ul;
	outdir = argv[4];
#ifndef HOST_TEST
	if (port != 6801) {
		printf("REFUSED port_must_be_6801\n");
		return 2;
	}
#endif

	snprintf(path, sizeof path, "%s/result.txt", outdir);
	g_log = fopen(path, "w");
	if (g_log == NULL) {
		printf("RESULT_OPEN_FAIL\n");
		return 1;
	}
	say("CONNECT_BEGIN host=%s port=%d", host, port);
	say("no_session_unlock=1 no_seed_key=1 no_coding_change=1 "
	    "no_eeprom_write=1 no_flash_write=1 no_reboot=1");

	snprintf(path, sizeof path, "%s/tx.raw", outdir);
	g_tx = fopen(path, "wb");
	snprintf(path, sizeof path, "%s/rx.raw", outdir);
	g_rx = fopen(path, "wb");

	series = "unknown";
	exit_code = 1;
	fd = -1;
	rc = -1;
	memset(resp, 0, sizeof resp);

	/* READ DID 0x3000, with reconnect retries: several CICs accept the
	 * TCP connection but answer nothing when the tester connects
	 * right after the previous connection closed. */
	for (attempt = 0; attempt < 3; attempt++) {
		if (fd >= 0)
			close(fd);
		if (attempt > 0) {
			say("RETRY %d - no reply, reconnecting", attempt);
			sleep(2);
		}
		if (connect_host(host, port, timeout_ms, &fd, why,
		    (int)sizeof why) != 0) {
			say("CONNECT_FAIL %s", why);
			break;
		}
		say("CONNECT_OK attempt=%d", attempt);
		uds_read[0] = 0x22;
		uds_read[1] = 0x30;
		uds_read[2] = 0x00;
		rc = send_diag(fd, timeout_ms, uds_read, 3, resp);
		if (rc >= 5 + HMI_LEN && resp[2] == 0x62 && resp[3] == 0x30)
			break;
		if (rc != -2)
			say("READ_FAIL rc=%d svc=%02x", rc, rc > 2 ? resp[2] : 0);
	}
	/* body = src(63) dst(f4) svc(62) did(30 00) <120 B block> */
	if (rc < 5 + HMI_LEN || resp[2] != 0x62 || resp[3] != 0x30) {
		fprintf(g_log, "SERIES_DETECTED unknown\n");
		fprintf(g_log, "PROBE_RESULT NO_REPLY\n");
		printf("SERIES_DETECTED unknown\n");
		if (fd >= 0)
			close(fd);
		fclose(g_log);
		if (g_tx) fclose(g_tx);
		if (g_rx) fclose(g_rx);
		return 1;
	}
	if (g_rx != NULL) {
		hexline(g_rx, "RX", resp, rc);
		g_rxn++;
	}
	memcpy(block, resp + 5, HMI_LEN);
	say("READ_OK bytes=%d byte19=%02x", HMI_LEN, block[19]);

	/* 2. WRITE the identical bytes back with 2E DID 0x3000. */
	uds_write[0] = 0x2E;
	uds_write[1] = 0x30;
	uds_write[2] = 0x00;
	memcpy(uds_write + 3, block, HMI_LEN);
	wn = 3 + HMI_LEN;
	rc = send_diag(fd, timeout_ms, uds_write, wn, resp);
	if (rc < 1) {
		if (rc != -2)
			say("WRITE_TEST no reply - route unknown");
		fprintf(g_log, "SERIES_DETECTED unknown\n");
		fprintf(g_log, "PROBE_RESULT NO_REPLY\n");
		printf("SERIES_DETECTED unknown\n");
		close(fd);
		fclose(g_log);
		if (g_tx) fclose(g_tx);
		if (g_rx) fclose(g_rx);
		return 1;
	}
	if (g_rx != NULL) {
		hexline(g_rx, "RX", resp, rc);
		g_rxn++;
	}
	i = resp[2];   /* body = src dst svc did [nrc] ... */
	pending = 0;
	while (i == 0x7F && rc >= 5 && resp[4] == 0x78 && pending < 2) {
		/* responsePending: wait once more for the real answer. */
		pending++;
		say("WRITE_TEST pending - waiting");
		rc = read_frame(fd, timeout_ms * 4, resp);
		if (rc < 1)
			break;
		if (g_rx != NULL) {
			hexline(g_rx, "RX", resp, rc);
			g_rxn++;
		}
		/* body = src dst svc did [nrc] ...  Classify from the
		 * later response, not from resp[0] (source address). */
		i = (rc >= 3) ? resp[2] : 0;
	}
	if (rc >= 5 && i == 0x6E && resp[3] == 0x30 && resp[4] == 0x00) {
		series = "e";
		say("WRITE_TEST accepted - e-series diag write route");
		exit_code = 0;
	} else if (rc >= 5 && i == 0x7F && resp[3] == 0x2E) {
		unsigned char nrc = resp[4];

		say("WRITE_TEST refused nrc=%02x", nrc);
		if (nrc == 0x33) {
			series = "f";
			say("series=f - securityAccessDenied: coding is "
			    "gated; the file route with a fresh signature "
			    "is required");
			exit_code = 0;
		} else {
			series = "unknown";
			exit_code = 1;
		}
	} else {
		say("WRITE_TEST unexpected svc=%02x - route unknown", i);
		exit_code = 1;
	}

	say("SERIES_DETECTED %s", series);
	fprintf(g_log, "SERIES_DETECTED %s\n", series);
	fprintf(g_log, "ROUTE %s\n",
	    strcmp(series, "e") == 0 ? "diag (e-series 2E write accepted)" :
	    strcmp(series, "f") == 0 ?
	    "file (f-series 2E gated, fresh-signature file route)" :
	    "none (route unproven - coding refused on the menu)");
	fprintf(g_log, "PROBE_RESULT %s\n",
	    strcmp(series, "unknown") == 0 ? "NO_REPLY" : "ROUTE_OK");
	printf("SERIES_DETECTED %s\n", series);
	close(fd);
	fclose(g_log);
	if (g_tx) fclose(g_tx);
	if (g_rx) fclose(g_rx);
	return exit_code;
}
