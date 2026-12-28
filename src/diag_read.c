/*
 * diag_read - read-only local diagnostic client for CIC QNX 6.3.2.
 *
 * Modes:
 *   diag_read listen host port timeout_ms outdir
 *   diag_read hsfz   host port timeout_ms outdir did_hex [ref_path]
 *
 * listen: connect, send nothing, log every received byte.
 * hsfz:   connect, send one HighSpeed diagnostic READ
 *         (service 0x22, DID from did_hex), log every byte both ways.
 *
 * HighSpeed frame, from CicHighEceUsaSecond:
 *   big-endian u32 body length, big-endian u16 control, then body.
 *   control 1 is a diagnostic message.
 *   body byte 0 is source, byte 1 is target, then the UDS bytes.
 *   source 0xF4 and target 0x63 are the addresses this firmware loads.
 *
 * This program sends no coding write, no session unlock, and no seed/key.
 * It does not write EEPROM, flash, fs0, or EFS.
 *
 * C89 for ntosh-gcc-3.3.5.
 */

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
#define SRC_ADDR 0xF4
#define TGT_ADDR 0x63
#define CTRL_DIAG 1
#define IDLE_MS 250

static long
now_ms(void)
{
	struct timeval tv;

	if (gettimeofday(&tv, NULL) != 0)
		return 0;
	return (long)tv.tv_sec * 1000L + (long)tv.tv_usec / 1000L;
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
parse_hex16(const char *s, unsigned int *out)
{
	unsigned int v;
	int n;
	const char *p;
	int d;

	if (s == NULL)
		return -1;
	v = 0;
	n = 0;
	for (p = s; *p != '\0'; p++) {
		if (*p >= '0' && *p <= '9')
			d = *p - '0';
		else if (*p >= 'a' && *p <= 'f')
			d = *p - 'a' + 10;
		else if (*p >= 'A' && *p <= 'F')
			d = *p - 'A' + 10;
		else
			return -1;
		v = (v << 4) | (unsigned int)d;
		n++;
		if (n > 4)
			return -1;
	}
	if (n < 1)
		return -1;
	*out = v;
	return 0;
}

static int
set_nonblock(int fd)
{
	int fl;

	fl = fcntl(fd, F_GETFL, 0);
	if (fl < 0)
		return -1;
	if (fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0)
		return -1;
	return 0;
}

static int
write_all(int fd, const unsigned char *buf, int n)
{
	int off;
	int w;

	off = 0;
	while (off < n) {
		w = (int)write(fd, buf + off, (size_t)(n - off));
		if (w < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (w == 0)
			return -1;
		off += w;
	}
	return 0;
}

static int
save_bytes(const char *path, const unsigned char *buf, int n)
{
	int fd;

	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0)
		return -1;
	if (n > 0 && write_all(fd, buf, n) != 0) {
		close(fd);
		return -1;
	}
	if (close(fd) != 0)
		return -1;
	return 0;
}

static void
hex_line(FILE *fp, const char *tag, const unsigned char *buf, int n)
{
	static const char hexd[] = "0123456789abcdef";
	int i;

	fprintf(fp, "%s bytes=%d\n", tag, n);
	for (i = 0; i < n; i++) {
		if (i > 0 && (i % 16) == 0)
			fputc('\n', fp);
		else if (i > 0)
			fputc(' ', fp);
		fputc(hexd[(buf[i] >> 4) & 0x0f], fp);
		fputc(hexd[buf[i] & 0x0f], fp);
	}
	if (n > 0)
		fputc('\n', fp);
	else
		fputs("empty\n", fp);
}

static int
wait_fd(int fd, int want_write, long deadline_ms)
{
	fd_set rfds;
	fd_set wfds;
	struct timeval tv;
	long left;
	int rc;

	for (;;) {
		left = deadline_ms - now_ms();
		if (left <= 0)
			return 0;
		FD_ZERO(&rfds);
		FD_ZERO(&wfds);
		if (want_write)
			FD_SET(fd, &wfds);
		else
			FD_SET(fd, &rfds);
		tv.tv_sec = (time_t)(left / 1000L);
		tv.tv_usec = (long)((left % 1000L) * 1000L);
		if (want_write)
			rc = select(fd + 1, NULL, &wfds, NULL, &tv);
		else
			rc = select(fd + 1, &rfds, NULL, NULL, &tv);
		if (rc < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		return rc;
	}
}

static int
connect_host(const char *host, int port, int timeout_ms, int *fdp, const char **why)
{
	int fd;
	int rc;
	int err;
	int soerr;
	socklen_t solen;
	struct sockaddr_in addr;
	long deadline;

	*why = "connect";
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_port = htons((unsigned short)port);
	addr.sin_addr.s_addr = inet_addr(host);
	if (addr.sin_addr.s_addr == INADDR_NONE && strcmp(host, "255.255.255.255") != 0) {
		*why = "bad_host";
		return -1;
	}
	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		*why = "socket";
		return -1;
	}
	if (set_nonblock(fd) != 0) {
		close(fd);
		*why = "nonblock";
		return -1;
	}
	deadline = now_ms() + (long)timeout_ms;
	rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
	if (rc < 0 && errno != EINPROGRESS && errno != EINTR && errno != EALREADY) {
		err = errno;
		close(fd);
		*why = strerror(err);
		return -1;
	}
	if (rc < 0) {
		rc = wait_fd(fd, 1, deadline);
		if (rc == 0) {
			close(fd);
			*why = "connect_timeout";
			return -2;
		}
		if (rc < 0) {
			close(fd);
			*why = "select";
			return -1;
		}
		soerr = 0;
		solen = (socklen_t)sizeof(soerr);
		if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &solen) != 0)
			soerr = errno;
		if (soerr != 0) {
			close(fd);
			*why = strerror(soerr);
			return -1;
		}
	}
	*fdp = fd;
	return 0;
}

static int
send_all_sock(int fd, const unsigned char *buf, int n, long deadline)
{
	int off;
	int w;
	int rc;

	off = 0;
	while (off < n) {
		rc = wait_fd(fd, 1, deadline);
		if (rc <= 0)
			return -1;
		w = (int)send(fd, buf + off, (size_t)(n - off), 0);
		if (w < 0) {
			if (errno == EINTR)
				continue;
			if (errno == EAGAIN
#ifdef EWOULDBLOCK
			    || errno == EWOULDBLOCK
#endif
			    )
				continue;
			return -1;
		}
		if (w == 0)
			return -1;
		off += w;
	}
	return 0;
}

static int
recv_until(int fd, unsigned char *buf, int max, int timeout_ms, int *nread)
{
	long deadline;
	long idle;
	int rc;
	int got;
	int n;

	n = 0;
	deadline = now_ms() + (long)timeout_ms;
	idle = 0;
	while (n < max) {
		long until;

		if (n > 0 && idle > 0)
			until = idle;
		else
			until = deadline;
		rc = wait_fd(fd, 0, until);
		if (rc == 0)
			break;
		if (rc < 0)
			break;
		got = (int)recv(fd, buf + n, (size_t)(max - n), 0);
		if (got < 0) {
			if (errno == EINTR)
				continue;
			if (errno == EAGAIN
#ifdef EWOULDBLOCK
			    || errno == EWOULDBLOCK
#endif
			    )
				continue;
			break;
		}
		if (got == 0)
			break;
		n += got;
		idle = now_ms() + (long)IDLE_MS;
		if (idle > deadline)
			idle = deadline;
	}
	*nread = n;
	return 0;
}

static unsigned long
be32(const unsigned char *p)
{
	return ((unsigned long)p[0] << 24) | ((unsigned long)p[1] << 16) |
	    ((unsigned long)p[2] << 8) | (unsigned long)p[3];
}

static unsigned int
be16(const unsigned char *p)
{
	return ((unsigned int)p[0] << 8) | (unsigned int)p[1];
}

static int
load_ref(const char *path, unsigned char *buf, int max, int *n)
{
	FILE *fp;
	int got;

	*n = 0;
	if (path == NULL || path[0] == '\0')
		return 0;
	fp = fopen(path, "rb");
	if (fp == NULL)
		return -1;
	got = (int)fread(buf, 1, (size_t)max, fp);
	fclose(fp);
	*n = got;
	return 0;
}

static int
same_bytes(const unsigned char *a, int na, const unsigned char *b, int nb)
{
	if (na != nb)
		return 0;
	if (na <= 0)
		return 0;
	return memcmp(a, b, (size_t)na) == 0;
}

static int
contains_bytes(const unsigned char *hay, int nh, const unsigned char *nee, int nn)
{
	int i;

	if (nn <= 0 || nh < nn)
		return 0;
	for (i = 0; i <= nh - nn; i++) {
		if (memcmp(hay + i, nee, (size_t)nn) == 0)
			return 1;
	}
	return 0;
}

int
main(int argc, char **argv)
{
	const char *mode;
	const char *host;
	const char *outdir;
	const char *ref_path;
	const char *why;
	unsigned long port_ul;
	unsigned long timeout_ul;
	unsigned int did;
	int port;
	int timeout_ms;
	int fd;
	int rc;
	int nrx;
	int ntx;
	int off;
	int frames;
	int got_diag;
	int stop;
	int ref_n;
	unsigned char tx[64];
	unsigned char rx[MAX_IO];
	unsigned char ref[512];
	unsigned char coding[512];
	int coding_n;
	char path[512];
	FILE *log;
	FILE *framesfp;

	signal(SIGPIPE, SIG_IGN);
	ref_path = NULL;
	did = 0;
	coding_n = 0;
	got_diag = 0;
	stop = 0;
	ntx = 0;
	nrx = 0;

	if (argc < 6) {
		printf("USAGE diag_read listen|hsfz host port timeout_ms outdir [did [ref]]\n");
		return 2;
	}
	mode = argv[1];
	host = argv[2];
	if (parse_uint(argv[3], 65535UL, &port_ul) != 0 || port_ul < 1UL) {
		printf("USAGE bad_port\n");
		return 2;
	}
	if (parse_uint(argv[4], 60000UL, &timeout_ul) != 0 || timeout_ul < 1UL) {
		printf("USAGE bad_timeout\n");
		return 2;
	}
	port = (int)port_ul;
	timeout_ms = (int)timeout_ul;
	outdir = argv[5];
	if (strcmp(mode, "listen") != 0 && strcmp(mode, "hsfz") != 0) {
		printf("USAGE bad_mode\n");
		return 2;
	}
	if (strcmp(mode, "hsfz") == 0) {
		if (argc < 7 || parse_hex16(argv[6], &did) != 0) {
			printf("USAGE bad_did\n");
			return 2;
		}
		if (argc >= 8)
			ref_path = argv[7];
	}

	rc = connect_host(host, port, timeout_ms, &fd, &why);
	sprintf(path, "%s/result.txt", outdir);
	log = fopen(path, "w");
	if (log == NULL) {
		printf("CONNECT_FAIL host=%s port=%d reason=result_open\n", host, port);
		return 1;
	}
	if (rc != 0) {
		fprintf(log, "CONNECT_FAIL host=%s port=%d reason=%s\n", host, port, why);
		fprintf(log, "mode=%s send=0\n", mode);
		fclose(log);
		printf("CONNECT_FAIL host=%s port=%d reason=%s\n", host, port, why);
		return rc == -2 ? 2 : 1;
	}

	fprintf(log, "CONNECT_OK host=%s port=%d mode=%s\n", host, port, mode);
	fprintf(log, "no_coding_write=1 no_eeprom_write=1 no_flash_write=1 no_reboot=1\n");
	fprintf(log, "no_session_unlock=1 no_seed_key=1\n");

	/* Listen mode records the whole timeout. A diagnostic read first
	 * records any greeting, then sends the one read. */
	if (strcmp(mode, "listen") == 0)
		recv_until(fd, rx, MAX_IO, timeout_ms, &nrx);
	else
		recv_until(fd, rx, MAX_IO, timeout_ms > 1000 ? 1000 : timeout_ms, &nrx);
	fprintf(log, "pre_read_rx_bytes=%d\n", nrx);

	if (strcmp(mode, "hsfz") == 0) {
		/* body: source, target, 0x22, DID hi, DID lo. length = 5. */
		tx[0] = 0x00;
		tx[1] = 0x00;
		tx[2] = 0x00;
		tx[3] = 0x05;
		tx[4] = 0x00;
		tx[5] = 0x01;
		tx[6] = (unsigned char)SRC_ADDR;
		tx[7] = (unsigned char)TGT_ADDR;
		tx[8] = 0x22;
		tx[9] = (unsigned char)((did >> 8) & 0xff);
		tx[10] = (unsigned char)(did & 0xff);
		ntx = 11;
		fprintf(log, "send=coding_read service=22 did=%04x source=%02x target=%02x\n",
		    did, SRC_ADDR, TGT_ADDR);
		if (send_all_sock(fd, tx, ntx, now_ms() + (long)timeout_ms) != 0) {
			fprintf(log, "SEND_FAIL\n");
			fclose(log);
			close(fd);
			printf("SEND_FAIL host=%s port=%d\n", host, port);
			return 1;
		}
		{
			int extra;
			int room;

			room = MAX_IO - nrx;
			extra = 0;
			if (room > 0)
				recv_until(fd, rx + nrx, room, timeout_ms, &extra);
			nrx += extra;
		}
	} else {
		fprintf(log, "send=0\n");
	}

	close(fd);

	sprintf(path, "%s/tx.raw", outdir);
	save_bytes(path, tx, ntx);
	sprintf(path, "%s/rx.raw", outdir);
	save_bytes(path, rx, nrx);
	sprintf(path, "%s/bytes.txt", outdir);
	{
		FILE *hx = fopen(path, "w");
		if (hx != NULL) {
			hex_line(hx, "TX", tx, ntx);
			hex_line(hx, "RX", rx, nrx);
			fclose(hx);
		}
	}

	fprintf(log, "tx_bytes=%d rx_bytes=%d\n", ntx, nrx);

	sprintf(path, "%s/frames.txt", outdir);
	framesfp = fopen(path, "w");
	frames = 0;
	off = 0;
	while (framesfp != NULL && off + 6 <= nrx) {
		unsigned long blen;
		unsigned int ctrl;
		int body;
		int uds_off;

		blen = be32(rx + off);
		ctrl = be16(rx + off + 4);
		if (blen > (unsigned long)(nrx - off - 6)) {
			fprintf(framesfp, "FRAME_TRUNC offset=%d length=%lu control=%u\n",
			    off, blen, ctrl);
			break;
		}
		body = (int)blen;
		fprintf(framesfp, "FRAME offset=%d length=%d control=%u", off, body, ctrl);
		if (body >= 2)
			fprintf(framesfp, " source=%02x target=%02x", rx[off + 6], rx[off + 7]);
		fprintf(framesfp, "\n");
		uds_off = off + 8;
		if (ctrl == CTRL_DIAG && body >= 3) {
			unsigned char svc = rx[uds_off];
			fprintf(framesfp, "UDS service=%02x\n", svc);
			if (svc == 0x62 && body >= 5) {
				unsigned int rd = ((unsigned int)rx[uds_off + 1] << 8) |
				    (unsigned int)rx[uds_off + 2];
				int dn = body - 5;
				fprintf(framesfp, "POSITIVE_READ did=%04x data_bytes=%d\n", rd, dn);
				if (dn > 0 && dn <= (int)sizeof(coding)) {
					memcpy(coding, rx + uds_off + 3, (size_t)dn);
					coding_n = dn;
					got_diag = 1;
				}
			} else if (svc == 0x7f && body >= 5) {
				unsigned char nrc = rx[uds_off + 2];
				fprintf(framesfp, "NEGATIVE service=%02x nrc=%02x\n",
				    rx[uds_off + 1], nrc);
				got_diag = 1;
				if (nrc == 0x33 || nrc == 0x22 || nrc == 0x7f || nrc == 0x12 || nrc == 0x11)
					stop = 1;
				if (nrc == 0x78)
					stop = 0;
			}
		}
		off += 6 + body;
		frames++;
	}
	if (framesfp != NULL) {
		fprintf(framesfp, "frames=%d leftover=%d\n", frames, nrx - off);
		fclose(framesfp);
	}
	fprintf(log, "frames=%d coding_bytes=%d stop=%d\n", frames, coding_n, stop);

	if (coding_n > 0) {
		sprintf(path, "%s/coding.raw", outdir);
		save_bytes(path, coding, coding_n);
	}

	ref_n = 0;
	if (ref_path != NULL && load_ref(ref_path, ref, (int)sizeof(ref), &ref_n) != 0)
		ref_n = -1;
	if (coding_n > 0 && ref_n > 0) {
		if (same_bytes(coding, coding_n, ref, ref_n))
			fprintf(log, "COMPARE match_exact ref_bytes=%d\n", ref_n);
		else if (contains_bytes(coding, coding_n, ref, ref_n))
			fprintf(log, "COMPARE match_contained ref_bytes=%d\n", ref_n);
		else if (contains_bytes(ref, ref_n, coding, coding_n))
			fprintf(log, "COMPARE reply_contained_in_ref reply_bytes=%d ref_bytes=%d\n",
			    coding_n, ref_n);
		else
			fprintf(log, "COMPARE mismatch reply_bytes=%d ref_bytes=%d\n",
			    coding_n, ref_n);
	} else if (ref_path != NULL && ref_n < 0) {
		fprintf(log, "COMPARE ref_missing\n");
	} else if (coding_n > 0) {
		fprintf(log, "COMPARE no_ref reply_bytes=%d\n", coding_n);
	} else {
		fprintf(log, "COMPARE no_coding_reply\n");
	}
	if (stop)
		fprintf(log, "STOP nrc_or_session\n");
	if (!got_diag && strcmp(mode, "hsfz") == 0)
		fprintf(log, "NO_DIAG_REPLY\n");

	fclose(log);
	printf("CONNECT_OK host=%s port=%d mode=%s tx=%d rx=%d frames=%d coding=%d stop=%d\n",
	    host, port, mode, ntx, nrx, frames, coding_n, stop);
	return 0;
}
