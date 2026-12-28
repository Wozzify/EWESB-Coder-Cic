/*
 * diag_write - local TCP 6801 coding aktiv client for CIC QNX 6.3.2.
 *
 * Usage:
 *   diag_write host port timeout_ms outdir [confirmed_raw [svs [choices]]]
 *
 * Talks only to the host and port given on the command line.
 * The stick script passes 127.0.0.1 and 6801.
 * confirmed_raw, when given, is the 120-byte block from the READ the user
 * already confirmed. That block decides which fields to change. A later
 * diagnostic read is not used to skip the write.
 * svs is leave or aktiv. Missing svs means leave. Leave keeps SVS.
 * aktiv sets SVS aktiv only when the decision block showed SVS nicht_aktiv.
 * choices, when given, is six characters 0, 1, or x for REMOTE_HMI, A4A,
 * A4A_REMOTE_APPS, TERMINAL_UI, CONNECTED_DRIVE, SVS. That mixed choice
 * write replaces the bulk aktiv patch. x leaves that field unchanged.
 *
 * Sequence:
 *   1. Load the confirmed READ block, or read HMI coding with service 0x22,
 *      DID 0x3000, when no confirmed block is given.
 *   2. Decode REMOTE_HMI, A4A, A4A_REMOTE_APPS, TERMINAL_UI, CONNECTED_DRIVE,
 *      and SVS.
 *   3. Write the same 120-byte block back with only the currently nicht_aktiv
 *      fields set to aktiv, using service 0x2E, DID 0x3000. Fields already
 *      aktiv, and any other value, stay as they are. SVS is set aktiv only
 *      when svs is aktiv and SVS is nicht_aktiv. If every five-keyword field
 *      in the decision block is already aktiv and SVS does not need that
 *      change, the write is skipped.
 *   4. If the CIC refuses the write, log the refusal and stop.
 *   5. If the write is accepted, read DID 0x3000 again and log the five fields.
 *   6. Start CICR routine 0x31 0x62 (STEUERN_CODIERUNG_MASTER_BEREICH).
 *   7. Start CICR routine 0x31 0x63 (STEUERN_CODIERUNG_REFERENZ_CRC).
 *   8. Read DID 0x3000 again. Read-only copy Cod_Master/HMI, Cod_Backup/HMI,
 *      and Signature for the log. Do not write those files.
 *
 * HighSpeed frame:
 *   big-endian u32 body length, big-endian u16 control, then body.
 *   control 1 is a diagnostic message.
 *   body byte 0 is source 0xF4, byte 1 is target 0x63, then the UDS bytes.
 *
 * Keyword bits come from codingtool.bin records for gHMI, block length 120:
 *   REMOTE_HMI        byte 19 mask 0x38
 *   A4A               byte 19 mask 0x80
 *   TERMINAL_UI       byte 49 mask 0x08
 *   A4A_REMOTE_APPS   byte 56 mask 0x04
 *   CONNECTED_DRIVE   byte 56 mask 0x40
 *   SVS               byte  3 mask 0x40
 * Neighbour ONBOARDCOMPUTER_DATE is byte 3 mask 0x80 and stays unchanged
 * when SVS is patched.
 * aktiv sets a field to 1. Only fields whose decision value is 0 (nicht_aktiv)
 * are changed. Other bits stay as the decision block. Leave does not change SVS.
 *
 * WriteCoding3000 expects DID 0x3000 and exactly 120 data bytes.
 * A failed precheck returns NRC 0x33. This program sends no session unlock
 * and no seed/key. It does not open /dev/eeprom, flash, fs0, or EFS.
 * It does not reboot.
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
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "codingmenu_kw.h"

#define MAX_IO 8192
#define HMI_LEN 120
#define SRC_ADDR 0xF4
#define TGT_ADDR 0x63
#define CTRL_DIAG 1
#define IDLE_MS 250
#define DID_HMI 0x3000
#define RID_MASTER_BEREICH 0x62
#define RID_REFERENZ_CRC 0x63
#define SVS_BYTE 3
#define SVS_MASK 0x40
#define DATE_MASK 0x80

struct keyword {
	const char *name;
	int byte_off;
	unsigned char mask;
};

static const struct keyword KEYS[5] = {
	{ "REMOTE_HMI", 19, 0x38 },
	{ "A4A", 19, 0x80 },
	{ "A4A_REMOTE_APPS", 56, 0x04 },
	{ "TERMINAL_UI", 49, 0x08 },
	{ "CONNECTED_DRIVE", 56, 0x40 }
};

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

static int
load_bytes(const char *path, unsigned char *buf, int n)
{
	int fd;
	int got;
	int off;
	unsigned char extra;

	fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;
	off = 0;
	while (off < n) {
		got = (int)read(fd, buf + off, (size_t)(n - off));
		if (got < 0) {
			if (errno == EINTR)
				continue;
			close(fd);
			return -1;
		}
		if (got == 0) {
			close(fd);
			return -1;
		}
		off += got;
	}
	got = (int)read(fd, &extra, 1);
	if (got != 0) {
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
field_shift(unsigned char mask)
{
	int shift;

	shift = 0;
	while (shift < 8 && ((mask >> shift) & 1) == 0)
		shift++;
	return shift;
}

static unsigned int
field_value(unsigned char byte, unsigned char mask)
{
	int shift;

	shift = field_shift(mask);
	return (unsigned int)((byte & mask) >> shift);
}

static const char *
field_name(const char *key, unsigned int value)
{
	if (value == 0)
		return "NICHT_AKTIV";
	if (value == 1)
		return "AKTIV";
	if (value == 2 && strcmp(key, "REMOTE_HMI") == 0)
		return "RESTRICTED";
	return "OTHER";
}

static void
log_keywords(FILE *log, const char *when, const unsigned char *hmi, int n)
{
	int i;

	if (n != HMI_LEN) {
		fprintf(log, "KEYWORDS %s unavailable bytes=%d\n", when, n);
		return;
	}
	for (i = 0; i < 5; i++) {
		unsigned int v;

		v = field_value(hmi[KEYS[i].byte_off], KEYS[i].mask);
		fprintf(log, "KEYWORD %s %s byte=%d mask=%02x value=%u name=%s\n",
		    when, KEYS[i].name, KEYS[i].byte_off, KEYS[i].mask, v,
		    field_name(KEYS[i].name, v));
	}
	{
		unsigned int v;

		v = field_value(hmi[SVS_BYTE], SVS_MASK);
		fprintf(log, "KEYWORD %s SVS byte=%d mask=%02x value=%u name=%s\n",
		    when, SVS_BYTE, SVS_MASK, v, field_name("SVS", v));
	}
}

static int
keywords_aktiv(const unsigned char *hmi, int n)
{
	int i;

	if (n != HMI_LEN)
		return 0;
	for (i = 0; i < 5; i++) {
		if (field_value(hmi[KEYS[i].byte_off], KEYS[i].mask) != 1)
			return 0;
	}
	return 1;
}

static int
keywords_any_nicht_aktiv(const unsigned char *hmi, int n)
{
	int i;

	if (n != HMI_LEN)
		return 0;
	for (i = 0; i < 5; i++) {
		if (field_value(hmi[KEYS[i].byte_off], KEYS[i].mask) == 0)
			return 1;
	}
	return 0;
}

/* Set only currently nicht_aktiv fields to aktiv. Fields already aktiv, and
 * any other value, stay as they are. Returns how many fields were changed. */
static int
patch_aktiv(unsigned char *hmi)
{
	int i;
	int shift;
	int changed;
	unsigned char mask;
	unsigned int v;

	changed = 0;
	for (i = 0; i < 5; i++) {
		mask = KEYS[i].mask;
		v = field_value(hmi[KEYS[i].byte_off], mask);
		if (v != 0)
			continue;
		shift = field_shift(mask);
		hmi[KEYS[i].byte_off] = (unsigned char)((hmi[KEYS[i].byte_off] &
		    (unsigned char)~mask) | (unsigned char)(1 << shift));
		changed++;
	}
	return changed;
}

static unsigned int
svs_value(const unsigned char *hmi, int n)
{
	if (hmi == 0 || n != HMI_LEN)
		return 0xffffffffu;
	return field_value(hmi[SVS_BYTE], SVS_MASK);
}

/* WRITE AKTIV needs a write when any of the five is nicht_aktiv, or when
 * the SVS toggle is aktiv and SVS is nicht_aktiv. Leave does not force SVS. */
static int
write_needed(const unsigned char *hmi, int n, int svs_want_aktiv)
{
	if (keywords_any_nicht_aktiv(hmi, n))
		return 1;
	if (svs_want_aktiv && svs_value(hmi, n) == 0)
		return 1;
	return 0;
}

/* Patch only SVS mask 0x40. Neighbour bit 0x80 stays as it is. */
static int
patch_svs_aktiv(unsigned char *hmi)
{
	if (hmi == 0)
		return 0;
	if (field_value(hmi[SVS_BYTE], SVS_MASK) != 0)
		return 0;
	hmi[SVS_BYTE] = (unsigned char)(hmi[SVS_BYTE] | SVS_MASK);
	return 1;
}

/* Leave keeps SVS. aktiv toggle requires SVS aktiv after the write when
 * the decision block had a 0/1 SVS value. Neighbour bit 0x80 stays. */
static int
confirm_svs_write(const unsigned char *before, const unsigned char *after, int n, int svs_want_aktiv)
{
	unsigned int b, a;

	if (before == 0 || after == 0 || n != HMI_LEN)
		return -1;
	b = svs_value(before, n);
	a = svs_value(after, n);
	if (!svs_want_aktiv) {
		if (a != b)
			return -1;
		if ((before[SVS_BYTE] & DATE_MASK) != (after[SVS_BYTE] & DATE_MASK))
			return -1;
		return 0;
	}
	if (b == 0 && a != 1)
		return -1;
	if (b == 1 && a != 1)
		return -1;
	if (b != 0 && b != 1 && a != b)
		return -1;
	if ((before[SVS_BYTE] & DATE_MASK) != (after[SVS_BYTE] & DATE_MASK))
		return -1;
	return 0;
}

/*
 * Parse HighSpeed frames. Fills coding[] from a positive 0x62 read of DID 0x3000.
 * Sets *nrc when a negative response is present. *pending is set for NRC 0x78.
 * *wrote is set for a positive 0x6E of DID 0x3000, or a positive 0x71 routine.
 */
static void
parse_rx(FILE *framesfp, const unsigned char *rx, int nrx,
    unsigned char *coding, int *coding_n, int *nrc, int *pending, int *wrote,
    int *got_diag)
{
	int off;
	int frames;

	off = 0;
	frames = 0;
	*coding_n = 0;
	*nrc = -1;
	*pending = 0;
	*wrote = 0;
	*got_diag = 0;
	while (off + 6 <= nrx) {
		unsigned long blen;
		unsigned int ctrl;
		int body;
		int uds_off;

		blen = be32(rx + off);
		ctrl = be16(rx + off + 4);
		if (blen > (unsigned long)(nrx - off - 6)) {
			if (framesfp != NULL)
				fprintf(framesfp, "FRAME_TRUNC offset=%d length=%lu control=%u\n",
				    off, blen, ctrl);
			break;
		}
		body = (int)blen;
		if (framesfp != NULL) {
			fprintf(framesfp, "FRAME offset=%d length=%d control=%u", off, body, ctrl);
			if (body >= 2)
				fprintf(framesfp, " source=%02x target=%02x",
				    rx[off + 6], rx[off + 7]);
			fputc('\n', framesfp);
		}
		uds_off = off + 8;
		if (ctrl == CTRL_DIAG && body >= 3) {
			unsigned char svc = rx[uds_off];

			if (framesfp != NULL)
				fprintf(framesfp, "UDS service=%02x\n", svc);
			if (svc == 0x62 && body >= 5) {
				unsigned int rd = ((unsigned int)rx[uds_off + 1] << 8) |
				    (unsigned int)rx[uds_off + 2];
				int dn = body - 5;

				if (framesfp != NULL)
					fprintf(framesfp, "POSITIVE_READ did=%04x data_bytes=%d\n",
					    rd, dn);
				if (rd == DID_HMI && dn > 0 && dn <= HMI_LEN) {
					memcpy(coding, rx + uds_off + 3, (size_t)dn);
					*coding_n = dn;
					*got_diag = 1;
				}
			} else if (svc == 0x6e && body >= 5) {
				unsigned int rd = ((unsigned int)rx[uds_off + 1] << 8) |
				    (unsigned int)rx[uds_off + 2];

				if (framesfp != NULL)
					fprintf(framesfp, "POSITIVE_WRITE did=%04x\n", rd);
				if (rd == DID_HMI) {
					*wrote = 1;
					*got_diag = 1;
				}
			} else if (svc == 0x71 && body >= 4) {
				if (framesfp != NULL)
					fprintf(framesfp, "POSITIVE_ROUTINE id=%02x\n",
					    rx[uds_off + 1]);
				*wrote = 1;
				*got_diag = 1;
			} else if (svc == 0x7f && body >= 5) {
				unsigned char nsvc = rx[uds_off + 1];
				unsigned char code = rx[uds_off + 2];

				if (framesfp != NULL)
					fprintf(framesfp, "NEGATIVE service=%02x nrc=%02x\n",
					    nsvc, code);
				*got_diag = 1;
				if (code == 0x78)
					*pending = 1;
				else
					*nrc = (int)code;
			}
		}
		off += 6 + body;
		frames++;
	}
	if (framesfp != NULL)
		fprintf(framesfp, "frames=%d leftover=%d\n", frames, nrx - off);
}

static int
exchange(const char *host, int port, int timeout_ms, const char *outdir,
    const char *step, const unsigned char *uds, int uds_n,
    unsigned char *coding, int *coding_n, int *nrc, int *wrote, FILE *sum)
{
	int fd;
	int rc;
	int nrx;
	int ntx;
	int pre;
	int extra;
	int pending;
	int got_diag;
	int rounds;
	const char *why;
	unsigned char tx[256];
	unsigned char rx[MAX_IO];
	char path[512];
	FILE *log;
	FILE *framesfp;
	FILE *hx;
	int body_n;

	*coding_n = 0;
	*nrc = -1;
	*wrote = 0;
	ntx = 0;
	nrx = 0;
	pre = 0;

	sprintf(path, "%s/%s", outdir, step);
	/* outdir/step is created by the caller */

	rc = connect_host(host, port, timeout_ms, &fd, &why);
	sprintf(path, "%s/%s/result.txt", outdir, step);
	log = fopen(path, "w");
	if (log == NULL) {
		fprintf(sum, "STEP %s RESULT_OPEN_FAIL\n", step);
		return 1;
	}
	if (rc != 0) {
		fprintf(log, "CONNECT_FAIL host=%s port=%d reason=%s\n", host, port, why);
		fclose(log);
		fprintf(sum, "STEP %s CONNECT_FAIL reason=%s\n", step, why);
		return 1;
	}
	fprintf(log, "CONNECT_OK host=%s port=%d step=%s\n", host, port, step);
	fprintf(log, "no_eeprom_write=1 no_flash_write=1 no_reboot=1\n");
	fprintf(log, "no_session_unlock=1 no_seed_key=1\n");

	recv_until(fd, rx, MAX_IO, timeout_ms > 1000 ? 1000 : timeout_ms, &pre);
	nrx = pre;
	fprintf(log, "pre_rx_bytes=%d\n", pre);

	body_n = 2 + uds_n;
	tx[0] = 0x00;
	tx[1] = 0x00;
	tx[2] = (unsigned char)((body_n >> 8) & 0xff);
	tx[3] = (unsigned char)(body_n & 0xff);
	tx[4] = 0x00;
	tx[5] = 0x01;
	tx[6] = (unsigned char)SRC_ADDR;
	tx[7] = (unsigned char)TGT_ADDR;
	memcpy(tx + 8, uds, (size_t)uds_n);
	ntx = 8 + uds_n;
	fprintf(log, "send service=%02x uds_bytes=%d source=%02x target=%02x\n",
	    uds[0], uds_n, SRC_ADDR, TGT_ADDR);
	if (send_all_sock(fd, tx, ntx, now_ms() + (long)timeout_ms) != 0) {
		fprintf(log, "SEND_FAIL\n");
		fclose(log);
		close(fd);
		fprintf(sum, "STEP %s SEND_FAIL\n", step);
		return 1;
	}

	extra = 0;
	if (MAX_IO - nrx > 0)
		recv_until(fd, rx + nrx, MAX_IO - nrx, timeout_ms, &extra);
	nrx += extra;

	/* NRC 0x78 means the CIC asked for more time. Keep the same socket. */
	rounds = 0;
	pending = 0;
	got_diag = 0;
	sprintf(path, "%s/%s/frames.txt", outdir, step);
	framesfp = fopen(path, "w");
	parse_rx(framesfp, rx, nrx, coding, coding_n, nrc, &pending, wrote, &got_diag);
	while (pending && *nrc < 0 && !*wrote && *coding_n == 0 && rounds < 4) {
		extra = 0;
		if (MAX_IO - nrx > 0)
			recv_until(fd, rx + nrx, MAX_IO - nrx, timeout_ms, &extra);
		if (extra <= 0)
			break;
		nrx += extra;
		rounds++;
		if (framesfp != NULL) {
			fclose(framesfp);
			framesfp = fopen(path, "w");
		}
		parse_rx(framesfp, rx, nrx, coding, coding_n, nrc, &pending, wrote, &got_diag);
	}
	if (framesfp != NULL)
		fclose(framesfp);
	close(fd);

	sprintf(path, "%s/%s/tx.raw", outdir, step);
	save_bytes(path, tx, ntx);
	sprintf(path, "%s/%s/rx.raw", outdir, step);
	save_bytes(path, rx, nrx);
	sprintf(path, "%s/%s/bytes.txt", outdir, step);
	hx = fopen(path, "w");
	if (hx != NULL) {
		hex_line(hx, "TX", tx, ntx);
		hex_line(hx, "RX", rx, nrx);
		fclose(hx);
	}
	if (*coding_n > 0) {
		sprintf(path, "%s/%s/coding.raw", outdir, step);
		save_bytes(path, coding, *coding_n);
	}

	fprintf(log, "tx_bytes=%d rx_bytes=%d\n", ntx, nrx);
	fprintf(log, "coding_bytes=%d nrc=%d wrote=%d pending=%d\n",
	    *coding_n, *nrc, *wrote, pending);
	if (!got_diag)
		fprintf(log, "NO_DIAG_REPLY\n");
	if (*nrc >= 0)
		fprintf(log, "REFUSED nrc=%02x\n", *nrc);
	fclose(log);

	fflush(log);
	fprintf(sum, "STEP %s tx=%d rx=%d coding=%d nrc=%d wrote=%d\n",
	    step, ntx, nrx, *coding_n, *nrc, *wrote);
	fflush(sum);
	sprintf(path, "%s/%s/bytes.txt", outdir, step);
	hx = fopen(path, "r");
	if (hx != NULL) {
		char line[256];

		while (fgets(line, (int)sizeof(line), hx) != NULL)
			fputs(line, sum);
		fclose(hx);
	}
	return 0;
}

static int
mkdir_step(const char *outdir, const char *step)
{
	char path[512];

	sprintf(path, "%s/%s", outdir, step);
	if (mkdir(path, 0755) != 0 && errno != EEXIST)
		return -1;
	return 0;
}

static int
copy_ro_file(const char *src, const char *dst, int *out_n)
{
	int in;
	int out;
	int n;
	int total;
	unsigned char buf[256];

	*out_n = 0;
	in = open(src, O_RDONLY);
	if (in < 0)
		return -1;
	out = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (out < 0) {
		close(in);
		return -1;
	}
	total = 0;
	for (;;) {
		n = (int)read(in, buf, sizeof(buf));
		if (n < 0) {
			if (errno == EINTR)
				continue;
			close(in);
			close(out);
			return -1;
		}
		if (n == 0)
			break;
		if (write_all(out, buf, n) != 0) {
			close(in);
			close(out);
			return -1;
		}
		total += n;
		if (total > 4096) {
			close(in);
			close(out);
			return -1;
		}
	}
	close(in);
	if (close(out) != 0)
		return -1;
	*out_n = total;
	return 0;
}

static int
run_routine(const char *host, int port, int timeout_ms, const char *outdir,
    const char *step, unsigned char rid, FILE *sum)
{
	unsigned char uds[2];
	unsigned char coding[HMI_LEN];
	int coding_n;
	int nrc;
	int wrote;
	int rc;

	if (mkdir_step(outdir, step) != 0) {
		fprintf(sum, "STOP mkdir_%s\n", step);
		fflush(sum);
		return -1;
	}
	uds[0] = 0x31;
	uds[1] = rid;
	coding_n = 0;
	rc = exchange(host, port, timeout_ms, outdir, step, uds, 2,
	    coding, &coding_n, &nrc, &wrote, sum);
	if (rc != 0) {
		fprintf(sum, "STOP %s_transport_failed\n", step);
		fflush(sum);
		return -1;
	}
	if (!wrote) {
		if (nrc >= 0)
			fprintf(sum, "ROUTINE_REFUSED step=%s nrc=%02x\n", step, nrc);
		else
			fprintf(sum, "ROUTINE_REFUSED step=%s no_positive_reply\n", step);
		fflush(sum);
		return -1;
	}
	fprintf(sum, "ROUTINE_ACCEPTED step=%s rid=%02x\n", step, rid);
	fflush(sum);
	return 0;
}

int
main(int argc, char **argv)
{
	const char *host;
	const char *outdir;
	const char *confirmed_path;
	const char *svs_arg;
	const char *choices_arg;
	unsigned long port_ul;
	unsigned long timeout_ul;
	int port;
	int timeout_ms;
	int coding_n;
	int nrc;
	int wrote;
	int rc;
	int use_confirmed;
	int svs_want_aktiv;
	int use_choices;
	int choice[CM_NVALS];
	unsigned char before[HMI_LEN];
	unsigned char payload[HMI_LEN];
	unsigned char after[HMI_LEN];
	unsigned char uds[3 + HMI_LEN];
	char path[512];
	FILE *sum;

	signal(SIGPIPE, SIG_IGN);
	if (argc != 5 && argc != 6 && argc != 7 && argc != 8) {
		printf("USAGE diag_write host port timeout_ms outdir [confirmed_raw [svs [choices]]]\n");
		return 2;
	}
	host = argv[1];
	if (parse_uint(argv[2], 65535UL, &port_ul) != 0 || port_ul < 1UL) {
		printf("USAGE bad_port\n");
		return 2;
	}
	if (parse_uint(argv[3], 60000UL, &timeout_ul) != 0 || timeout_ul < 1UL) {
		printf("USAGE bad_timeout\n");
		return 2;
	}
	port = (int)port_ul;
	timeout_ms = (int)timeout_ul;
	outdir = argv[4];
	confirmed_path = (argc >= 6) ? argv[5] : NULL;
	use_confirmed = (confirmed_path != NULL && confirmed_path[0] != '\0');
	svs_arg = (argc >= 7) ? argv[6] : "leave";
	if (strcmp(svs_arg, "aktiv") == 0)
		svs_want_aktiv = 1;
	else if (strcmp(svs_arg, "leave") == 0)
		svs_want_aktiv = 0;
	else {
		printf("USAGE svs_must_be_leave_or_aktiv\n");
		return 2;
	}
	choices_arg = (argc == 8) ? argv[7] : NULL;
	use_choices = (choices_arg != NULL && choices_arg[0] != '\0');
	memset(choice, 0, sizeof choice);
	if (use_choices && cm_parse_choices(choices_arg, choice) != 0) {
		printf("USAGE choices_must_be_six_01x\n");
		return 2;
	}
#ifndef HOST_TEST
	if (port != 6801) {
		printf("REFUSED port_must_be_6801\n");
		return 2;
	}
#endif

	sprintf(path, "%s/result.txt", outdir);
	sum = fopen(path, "w");
	if (sum == NULL) {
		printf("RESULT_OPEN_FAIL\n");
		return 1;
	}
	fprintf(sum, "diag_write host=%s port=%d\n", host, port);
	fprintf(sum, "port_only=6801 expected_by_stick\n");
	fprintf(sum, "no_eeprom_write=1 no_flash_write=1 no_reboot=1\n");
	fprintf(sum, "no_session_unlock=1 no_seed_key=1\n");
	fprintf(sum, "keywords=REMOTE_HMI,A4A,A4A_REMOTE_APPS,TERMINAL_UI,CONNECTED_DRIVE\n");
	fprintf(sum, "svs=%s\n", svs_want_aktiv ? "aktiv" : "leave");
	fprintf(sum, "target_value=AKTIV\n");
	fprintf(sum, "write_only_nicht_aktiv=1\n");
	fprintf(sum, "use_confirmed_read=%d\n", use_confirmed);
	fprintf(sum, "use_choices=%d\n", use_choices);
	if (use_choices)
		fprintf(sum, "choices=%s\n", choices_arg);

	if (use_confirmed) {
		if (load_bytes(confirmed_path, before, HMI_LEN) != 0) {
			fprintf(sum, "STOP confirmed_read_failed\n");
			fclose(sum);
			printf("STOP confirmed_read\n");
			return 1;
		}
		coding_n = HMI_LEN;
		fprintf(sum, "CONFIRMED_READ path=%s bytes=%d\n", confirmed_path, coding_n);
		log_keywords(sum, "BEFORE", before, coding_n);
		sprintf(path, "%s/before.raw", outdir);
		save_bytes(path, before, HMI_LEN);
		sprintf(path, "%s/confirmed.raw", outdir);
		save_bytes(path, before, HMI_LEN);
	} else {
		if (mkdir_step(outdir, "read-before") != 0) {
			fprintf(sum, "STOP mkdir_read_before\n");
			fclose(sum);
			return 1;
		}
		uds[0] = 0x22;
		uds[1] = 0x30;
		uds[2] = 0x00;
		rc = exchange(host, port, timeout_ms, outdir, "read-before", uds, 3,
		    before, &coding_n, &nrc, &wrote, sum);
		if (rc != 0 || coding_n != HMI_LEN) {
			fprintf(sum, "STOP read_before_failed coding_bytes=%d nrc=%d\n",
			    coding_n, nrc);
			fclose(sum);
			printf("STOP read_before\n");
			return 1;
		}
		log_keywords(sum, "BEFORE", before, coding_n);
		sprintf(path, "%s/before.raw", outdir);
		save_bytes(path, before, HMI_LEN);
	}

	if (use_choices ? !cm_choices_needed(before, coding_n, choice) :
	    !write_needed(before, coding_n, svs_want_aktiv)) {
		fprintf(sum, "WRITE_SKIPPED already_aktiv\n");
		sprintf(path, "%s/after.raw", outdir);
		save_bytes(path, before, HMI_LEN);
		log_keywords(sum, "AFTER", before, coding_n);
		if (use_choices)
			fprintf(sum, "VERIFY choices_ok\n");
		else {
			if (keywords_aktiv(before, coding_n))
				fprintf(sum, "VERIFY five_keywords_aktiv\n");
			if (svs_want_aktiv) {
				if (svs_value(before, coding_n) == 1)
					fprintf(sum, "VERIFY svs_aktiv\n");
			} else {
				fprintf(sum, "VERIFY svs_unchanged\n");
			}
		}
		fprintf(sum, "DONE\n");
		fclose(sum);
		printf("DONE already_aktiv\n");
		return 0;
	}

	memcpy(payload, before, HMI_LEN);
	if (use_choices)
		cm_patch_choices(payload, choice);
	else {
		patch_aktiv(payload);
		if (svs_want_aktiv)
			patch_svs_aktiv(payload);
	}
	sprintf(path, "%s/write-payload.raw", outdir);
	save_bytes(path, payload, HMI_LEN);
	log_keywords(sum, "WRITE_PAYLOAD", payload, HMI_LEN);

	if (mkdir_step(outdir, "write") != 0) {
		fprintf(sum, "STOP mkdir_write\n");
		fclose(sum);
		return 1;
	}
	uds[0] = 0x2e;
	uds[1] = 0x30;
	uds[2] = 0x00;
	memcpy(uds + 3, payload, HMI_LEN);
	coding_n = 0;
	rc = exchange(host, port, timeout_ms, outdir, "write", uds, 3 + HMI_LEN,
	    after, &coding_n, &nrc, &wrote, sum);
	if (rc != 0) {
		fprintf(sum, "STOP write_transport_failed\n");
		fclose(sum);
		printf("STOP write_transport\n");
		return 1;
	}
	if (!wrote) {
		if (nrc >= 0)
			fprintf(sum, "WRITE_REFUSED nrc=%02x\n", nrc);
		else
			fprintf(sum, "WRITE_REFUSED no_positive_reply\n");
		fprintf(sum, "STOP no_readback\n");
		fclose(sum);
		printf("WRITE_REFUSED\n");
		return 3;
	}
	fprintf(sum, "WRITE_ACCEPTED\n");

	if (mkdir_step(outdir, "read-after") != 0) {
		fprintf(sum, "STOP mkdir_read_after\n");
		fclose(sum);
		return 1;
	}
	uds[0] = 0x22;
	uds[1] = 0x30;
	uds[2] = 0x00;
	coding_n = 0;
	rc = exchange(host, port, timeout_ms, outdir, "read-after", uds, 3,
	    after, &coding_n, &nrc, &wrote, sum);
	if (rc != 0 || coding_n != HMI_LEN) {
		fprintf(sum, "STOP read_after_failed coding_bytes=%d nrc=%d\n", coding_n, nrc);
		fclose(sum);
		printf("STOP read_after\n");
		return 1;
	}
	sprintf(path, "%s/after.raw", outdir);
	save_bytes(path, after, HMI_LEN);
	log_keywords(sum, "AFTER", after, coding_n);
	fflush(sum);
	if (use_choices) {
		if (cm_confirm_choices(before, after, coding_n, choice) != 0) {
			fprintf(sum, "VERIFY mismatch\n");
			fprintf(sum, "STOP no_master_copy\n");
			fflush(sum);
			fclose(sum);
			printf("STOP verify_after_write\n");
			return 1;
		}
	} else if (!keywords_aktiv(after, coding_n) ||
	    confirm_svs_write(before, after, coding_n, svs_want_aktiv) != 0) {
		fprintf(sum, "VERIFY mismatch\n");
		fprintf(sum, "STOP no_master_copy\n");
		fflush(sum);
		fclose(sum);
		printf("STOP verify_after_write\n");
		return 1;
	}
	if (use_choices)
		fprintf(sum, "VERIFY choices_ok\n");
	else {
		fprintf(sum, "VERIFY five_keywords_aktiv\n");
		if (svs_want_aktiv)
			fprintf(sum, "VERIFY svs_aktiv\n");
		else
			fprintf(sum, "VERIFY svs_unchanged\n");
	}
	fprintf(sum, "MASTER_WRITE_ACCEPTED\n");
	fflush(sum);

	if (run_routine(host, port, timeout_ms, outdir, "master-copy",
	    RID_MASTER_BEREICH, sum) != 0) {
		fprintf(sum, "MASTER_COPY_REFUSED\n");
		fprintf(sum, "STOP no_reboot\n");
		fflush(sum);
		fclose(sum);
		printf("STOP master_copy\n");
		return 1;
	}
	fprintf(sum, "MASTER_COPY_ACCEPTED\n");
	fflush(sum);

	if (run_routine(host, port, timeout_ms, outdir, "referenz-crc",
	    RID_REFERENZ_CRC, sum) != 0) {
		fprintf(sum, "CRC_STORE_REFUSED\n");
		fprintf(sum, "STOP no_reboot\n");
		fflush(sum);
		fclose(sum);
		printf("STOP referenz_crc\n");
		return 1;
	}
	fprintf(sum, "CRC_STORE_ACCEPTED\n");
	fflush(sum);

	if (mkdir_step(outdir, "read-final") != 0) {
		fprintf(sum, "STOP mkdir_read_final\n");
		fclose(sum);
		return 1;
	}
	uds[0] = 0x22;
	uds[1] = 0x30;
	uds[2] = 0x00;
	coding_n = 0;
	rc = exchange(host, port, timeout_ms, outdir, "read-final", uds, 3,
	    after, &coding_n, &nrc, &wrote, sum);
	if (rc != 0 || coding_n != HMI_LEN) {
		fprintf(sum, "STOP read_final_failed coding_bytes=%d nrc=%d\n",
		    coding_n, nrc);
		fflush(sum);
		fclose(sum);
		printf("STOP read_final\n");
		return 1;
	}
	sprintf(path, "%s/after.raw", outdir);
	save_bytes(path, after, HMI_LEN);
	log_keywords(sum, "FINAL", after, coding_n);
	if ((use_choices ? cm_confirm_choices(before, after, coding_n, choice) != 0 :
	    (!keywords_aktiv(after, coding_n) ||
	    confirm_svs_write(before, after, coding_n, svs_want_aktiv) != 0)) ||
	    memcmp(after, payload, HMI_LEN) != 0) {
		fprintf(sum, "VERIFY mismatch\n");
		fprintf(sum, "STOP final_readback\n");
		fflush(sum);
		fclose(sum);
		printf("STOP final_readback\n");
		return 1;
	}

	{
		int nmaster;
		int nbackup;
		int nsig;
		unsigned char master_file[HMI_LEN];

		sprintf(path, "%s/Cod_Master_HMI.raw", outdir);
		if (copy_ro_file("/dev/eeprom/Coding/Cod_Master/HMI", path, &nmaster) == 0)
			fprintf(sum, "READBACK_MASTER bytes=%d\n", nmaster);
		else
			fprintf(sum, "READBACK_MASTER failed\n");
		sprintf(path, "%s/Cod_Backup_HMI.raw", outdir);
		if (copy_ro_file("/dev/eeprom/Coding/Cod_Backup/HMI", path, &nbackup) == 0)
			fprintf(sum, "READBACK_BACKUP bytes=%d\n", nbackup);
		else
			fprintf(sum, "READBACK_BACKUP failed\n");
		sprintf(path, "%s/Signature.raw", outdir);
		if (copy_ro_file("/dev/eeprom/Coding/Signature", path, &nsig) == 0)
			fprintf(sum, "READBACK_SIGNATURE bytes=%d\n", nsig);
		else
			fprintf(sum, "READBACK_SIGNATURE failed\n");
		fflush(sum);
		if (nmaster == HMI_LEN) {
			sprintf(path, "%s/Cod_Master_HMI.raw", outdir);
			if (load_bytes(path, master_file, HMI_LEN) == 0 &&
			    memcmp(master_file, payload, HMI_LEN) != 0) {
				fprintf(sum, "VERIFY master_file_mismatch\n");
				fprintf(sum, "STOP master_file\n");
				fflush(sum);
				fclose(sum);
				printf("STOP master_file\n");
				return 1;
			}
		}
	}

	fprintf(sum, "VERIFY full_write_ok\n");
	fprintf(sum, "DONE\n");
	fflush(sum);
	fclose(sum);
	printf("DONE write_accepted\n");
	return 0;
}
