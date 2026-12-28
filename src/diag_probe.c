/*
 * diag_probe - F-series CIC SecurityAccess probe + unlock + write test.
 *
 * Usage:
 *   diag_probe host port timeout_ms outdir
 *
 * Talks only to the host and port given on the command line.
 * The stick script passes 127.0.0.1 and 6801.  Port must be 6801
 * unless HOST_TEST is defined.
 *
 * The E-series writer needs no session and no seed/key, but F-series
 * CIC refuses 0x2E with NRC 0x33 (securityAccessDenied) until the
 * coding SecurityAccess handshake is done.  v2.1 mirrors the E-Sys
 * FDL order: FA read/activate (vehicle level, E-Sys step 2) comes
 * before the per-ECU coding session.  The decompiled PSDZ_JOBS
 * MCD3_PrepareECUforCoding requests sessions by name; codingSession
 * resolves through the ODX compu table (row DSC_CODS_41) to 0x41:
 *
 *   (default session, no session needed - reads first, like E-Sys:)
 *   22 F1 00  activeSessionState         (session, lock state, energy)
 *   22 F1 01  read SVK, scan for the bootloader (BTLD) id
 *   22 37 FE  CPS (Codierpruefstempel), before the blocks (E-Sys order)
 *   22 30 00  read the current coding block (NCD block, write source)
 *   22 30 01..05, 22 34 00, 22 34 01
 *             remaining NCD blocks (640 B total), CAF_ID, stored
 *             coding Signature - the full E-Sys Read-Coding-Data set
 *   SIGDIAG   verify the stored Signature: s^3 mod n == MD5_LE(640+8 B)
 *             with the recovered NCD key for the detected BTLD
 *   22 F1 86  activeDiagnosticSession (E-Sys ping DID, evidence)
 *   22 25 04  flashTimingParameter    (E-Sys authenticate read)
 *   22 3F 06  read FA from the VCM/gateway (tgt 0x10, best effort;
 *             a coding write needs NO FA write per the SUCCESSWRITE
 *             trace - evidence only)
 *   (the burst, same persistent socket, seconds apart:)
 *   10 03     extendedSession            (accepted on all test cars)
 *   10 41     codingSession              (10 06 only as evidence if 41
 *                                        is refused; 06 answered 0x12
 *                                        subFunctionNotSupported)
 *   22 F1 00  activeSessionState again (session + lock state)
 *   27 LL [testerId]  ->  67 LL <seed>   (LL = 01, 03 or 05;
 *             testerId record ff ff ff ff first, the E-Sys value)
 *   block   = testerId(4 BE) || BTLD(4 BE) || seed
 *   m       = MD5(block) as little-endian integer
 *   s       = m^d mod n            (raw RSA, e = 3, recovered PSdZ key)
 *   payload = BE32(modlen/4) || wordswap(s little-endian)
 *   27 LL+1 <payload> ->  67 LL+1        (02, 04 or 06)
 *   2E 30 00  write the identical block back (no coding change)
 *   22 30 00  read back and compare
 *   31 01 0F01 CheckCodingSignature (after an accepted write)
 *   10 01     back to defaultSession
 *
 * Every request/response is logged to its own step directory
 * (result.txt, frames.txt, tx.raw, rx.raw, bytes.txt) in the same
 * format the E-series writers use, so the first F-series run is
 * evidence, not guesswork.  The final verdict is the PROBE_RESULT
 * line in outdir/result.txt:
 *
 *   NO_REPLY                 transport dead on the first step
 *   NO_SESSION               no session request accepted
 *   NO_SEED                  no 27 xx request ever returned a seed
 *   LOCKED                   seeds arrived but no 27 02 was accepted
 *   UNLOCKED_NOBLOCK         unlocked, but DID 0x3000 could not be read
 *   UNLOCKED_WRITE_REFUSED   unlocked, 2E still refused (NRC logged)
 *   UNLOCKED_VERIFY_MISMATCH read-back differs from the written block
 *   UNLOCKED_WRITE_OK        unlocked, identical write accepted and verified
 *
 * v2.7b (five HMI keywords): optional argv[5] mode.  "read" (the
 * Settings > FS PROBE invocation) = information gathering only:
 * full read set, SIGDIAG key proof, CONTAIN, keyword decode, eeprom
 * walk and file dumps.  Read mode skips SA unlock, the identical
 * 2E write-3000, FA activate, and the identical-byte ladder.
 * The coding-write paths are "aktiv" (set the aktiv bit of
 * every nicht_aktiv keyword, field value 0), "revert" (clear
 * the mask bits of every AKTIV keyword, field value 1; non-0/1
 * values untouched, E-series parity), and "set" (apply six
 * independent 0/1/x choices, including SVS) - the menu passes
 * those for WRITE AKTIV / Revert / WRITE CHOICES.  Optional
 * argv[6] is a comma-separated keyword restrict list for aktiv
 * and revert, or the six-character choices string for set.
 * The whole 648 B blob is re-signed once per write run;
 * already-correct keywords pass through byte-identical.  Log
 * tokens: FSRESULT (writes=none), WRITETEST, FLIP_STATES,
 * FLIP_PARAM, FLIP_RESULT mode=..., REVERT_RESULT.
 *
 * No EEPROM, flash, fs0, or EFS writes.  No reboot.  The only coding
 * write is the identical block that was just read.
 *
 * v2.2 (codingtool recon): two car runs (Bozzma, n3meh) proved the SA
 * door is 0x22/0x12-gated in every reachable session and the VCM is
 * unreachable from the local socket, so the sweep is now a one-seed
 * probe only (a granted seed still runs the full unlock + identical-
 * write path).  New read-only recon instead: /dev listing, /dev/eeprom
 * walk (the CIC codingtool storage: Cod_Master/Cod_Backup/Signature/
 * CPS per the E-series RE), name-matched /fs and /mnt scan, /proc
 * process names, the 120-byte coding block searched inside every
 * dumped file (is Cod_Master the live coding source?), and a
 * zero-write RSA self-check: every 132-byte Signature candidate is
 * verified (s^e mod n, e = 3) against MD5 windows of the dumped files
 * using the recovered NCD + L3/L4 keys.  Roots are overridable via
 * FSPROBE_EEPROM / FSPROBE_FSROOTS / FSPROBE_PROC for host tests.
 *
 * v2.3 (E-Sys-shaped read + proven security + persistent link): the
 * SUCCESSWRITE E-Sys trace (same car as the Bozzma probe runs, CPS
 * DV01728) captured the complete working coding access on the wire and
 * settled the open questions.  E-Sys holds ONE TCP connection and:
 * reads SVK, CPS, blocks 0x3000..0x3005 (120/120/120/80/100/100 B),
 * CAF_ID 0x3400 (8 B) and the stored coding Signature 0x3401 (132 B)
 * in the DEFAULT session (no session active); then, on the same
 * socket, 10 03 -> 10 41 (22 ms apart) -> 27 01 ff ff ff ff ->
 * 27 02 -> the 2E writes within ~2 s.  The wire sendKey payload
 * verified byte-exactly against our recovered L3 key for BTLD 000003FC,
 * and the stored Signature verifies against our recovered NCD key:
 * sig = 00 00 00 20 || wordswap(s LE),
 * s^3 mod n == MD5_LE(blocks concat 640 B || CAF_ID 8 B).
 *
 * v2.3 changes, each tied to a finding:
 *  - PERSISTENT CONNECTION (persist=1): every earlier probe version
 *    reconnected per step, and UDS drops to defaultSession on link
 *    loss - so 10 41 / 27 01 were always evaluated in the default
 *    session (all old dumps: 0x22/0x7F at the door).  The socket is
 *    now reused across exchanges; reconnect only when the peer closes
 *    it or a send fails.
 *  - READS FIRST (E-Sys order, default session, no session needed):
 *    SVK, CPS before the blocks, blocks 3000..3005, CAF_ID 3400,
 *    Signature 3401 (the three DIDs 3005/3400/3401 were never
 *    requested before v2.3), plus E-Sys evidence reads F1 86
 *    (activeDiagnosticSession) and 25 04 (flashTimingParameter).
 *  - SESSION BURST AT THE END: 10 03 -> 10 41 back-to-back on the
 *    same socket, sessstate, then 27 01 ffffffff FIRST (the E-Sys
 *    testerId record; the old variant list lacked it), then - only if
 *    a seed is granted - the unlock + identical-block write +
 *    read-back + 31 01 0F01 path (unchanged).
 *  - SIGDIAG: verifies the stored Signature over diag with the NCD key
 *    (e = 3 cube via fs_modexp d=3) BEFORE any SecurityAccess attempt,
 *    so the key proof does not depend on the session door.
 *  - recon fixes from the v2.2 car run: dump slots 16 -> 32, 1-byte
 *    Resv markers no longer consume slots, /dev/eeprom/Coding and the
 *    tail region (reserved, END) are dumped before the general walk,
 *    umass* mounts are skipped like usb*, the seen-cap prints the
 *    remaining entries of the current directory, /proc names fall back
 *    to readlink(exefl), and the stored Signature is searched inside
 *    every dumped file (CONTAIN sig).
 *
 * v2.4b (file-write ladder, WRITE DEFAULT with opt-out): the v2.4a
 * ladder, now running by default, upgraded per the gap analysis:
 *
 *   MARKER   write mode is the DEFAULT.  Read-only runs require the
 *            opt-out <stick>/CFW/fsprobe_readonly.marker (FSPROBE_
 *            READONLY env overrides for host tests).  Field lesson
 *            v2.4a x3: an opt-IN marker was forgotten, ladder never ran.
 *   GATE 0   SIGDIAG must have HIT (key proof) - refuse to write
 *            otherwise.
 *   GATE 1   /dev/eeprom/Coding/Cod_Master/HMI must read 120 bytes.
 *   W0       backups (O_EXCL, never-overwrite, read-back verified) of
 *            FOUR files to the stick: Cod_Master/HMI (120 B),
 *            Coding/Signature (132 B), Coding/CPS (7 B),
 *            Cod_Master/CAF_ID (8 B).  Full-v2.4 restore material -
 *            without a Signature backup there is no revert path.
 *   W1       identical-byte write of HMI (O_RDWR, fallback O_WRONLY,
 *            NEVER create/truncate - refuse-on-missing), then verify
 *            via a FRESH open (write-through check).
 *   W2       second fresh-open read (persistence probe).
 *   W3       identical write again + devctl(0xc0050504) flush attempt
 *            (result logged, failure is evidence not an error), then
 *            fresh-open verify again.
 *   FINAL    consistency verdict: fresh re-read of HMI + Signature
 *            byte-compared against pre-run values
 *            (FILEWRITE_CONSISTENCY ok|divergent) - closes the drift
 *            hole per-step verifies leave (storage car diverged).
 *   On any verify failure after a write: automatic restore of HMI from
 *   the backup + verify.  Verdict lines: FILEWRITE_RESULT
 *   code=0 skipped | 1 ok | 2 refused_open | 3 verify_fail_restored |
 *   4 aborted_* | 5 verify_fail.
 *
 *   PACING: reused-socket pre-read raised 150 -> 250 ms.  One field
 *   blackout occurred during a v2.4a burst; pacing keeps exchanges
 *   gentle on the diag service HmiMain shares (burst 10 03 -> 10 41
 *   stays well inside any S3 window).
 *
 * C89 for ntosh-gcc-3.3.5 (QNX 6.3.2, SH-4).  Links fs_rsa.c.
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
#include <dirent.h>

#ifndef HOST_TEST
#include <devctl.h>             /* QNX: devctl() for the vdev flush probe */
#endif

#include "fs_keys.h"
#include "fs_ncdkeys.h"
#include "codingmenu_kw.h"		/* v2.6: the five HMI keywords */

#define MAX_IO 8192
#define RESP_MAX 600
#define BLOCK_MAX 160
#define SRC_ADDR 0xF4
#define TGT_ADDR 0x63
#define VCM_ADDR 0x10
#define CTRL_DIAG 1
#define IDLE_MS 250
#define DID_HMI 0x3000
#define DID_CPS 0x37FE
#define DID_FA 0x3F06
#define SA_MAX_SEEDS 30
#define SA_MAX_35 3
/* consecutive refused seed requests, counted across ALL negative NRCs
 * (0x22 conditions, 0x12 unknown level, ...); reset only by a granted
 * seed.  0x22/0x12 are free on the ECU, so this is a cheap stop. */
#define SA_MAX_22 12

/* v2.2 recon bounds.  All read-only; caps keep a car run short even if
 * a filesystem is bigger or stranger than expected. */
#define RECON_BLOBS 32          /* dumped files kept for analysis */
#define RECON_BLOBMAX 4096      /* bytes kept per file */
#define RECON_NAMELEN 128
#define RECON_PATHLEN 512
#define RECON_DEPTH 5           /* max directory depth */
#define RECON_DIRCAP 256        /* entries per directory */
#define RECON_WALKCAP 4096      /* entries visited per walk */
#define RECON_PROCS 128         /* process entries inspected */
#define RECON_WINDOWS 2048      /* digest windows for the self-check */
#define RECON_ROOTS 4           /* name-scan roots */

struct presp {
	int svc;                        /* positive response service id, 0 if none */
	unsigned char data[RESP_MAX];   /* bytes after the service id */
	int n;
	int nrc;                        /* last negative response code, -1 if none */
	int pending;                    /* NRC 0x78 seen */
	int got;                        /* any diagnostic reply seen */
};

struct tid_v {
	const char *name;
	int len;
	unsigned char b[4];
};

/* v2.3: ff ff ff ff first - the record E-Sys actually sends (the
 * SUCCESSWRITE trace shows 27 01 ff ff ff ff; Esys.properties
 * Testereinsatzkennung=FF).  The MD5 hash block is testerId || btld ||
 * seed, so a wrong testerId means a wrong key even with an open door. */
#define TIDS_N 5
static const struct tid_v TIDS[TIDS_N] = {
	{ "ffffffff", 4, { 0xFF, 0xFF, 0xFF, 0xFF } },
	{ "zeros", 4, { 0x00, 0x00, 0x00, 0x00 } },
	{ "absent", 0, { 0x00, 0x00, 0x00, 0x00 } },
	{ "f4first", 4, { 0xF4, 0x00, 0x00, 0x00 } },
	{ "f4last", 4, { 0x00, 0x00, 0x00, 0xF4 } }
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
connect_host(const char *host, int port, int timeout_ms, int *fdp,
    const char **why)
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
	if (addr.sin_addr.s_addr == INADDR_NONE &&
	    strcmp(host, "255.255.255.255") != 0) {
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
	if (rc < 0 && errno != EINPROGRESS && errno != EINTR &&
	    errno != EALREADY) {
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
recv_until(int fd, unsigned char *buf, int max, int timeout_ms, int *nread,
    int *eofp)
{
	long deadline;
	long idle;
	int rc;
	int got;
	int n;

	n = 0;
	if (eofp != NULL)
		*eofp = 0;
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
		if (got == 0) {
			if (eofp != NULL)
				*eofp = 1;
			break;
		}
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

/*
 * Parse HighSpeed frames.  Keeps the LAST positive response whose
 * service id matches want_svc (0 = keep any positive), and the last
 * negative response code.  resp->data holds the bytes after the
 * service id (subfunction / DID echo included).
 */
static void
parse_rx(FILE *framesfp, const unsigned char *rx, int nrx, int want_svc,
    struct presp *rp)
{
	int off;
	int frames;

	off = 0;
	frames = 0;
	while (off + 6 <= nrx) {
		unsigned long blen;
		unsigned int ctrl;
		int body;
		int uds_off;

		blen = be32(rx + off);
		ctrl = be16(rx + off + 4);
		if (blen > (unsigned long)(nrx - off - 6)) {
			if (framesfp != NULL)
				fprintf(framesfp,
				    "FRAME_TRUNC offset=%d length=%lu control=%u\n",
				    off, blen, ctrl);
			break;
		}
		body = (int)blen;
		if (framesfp != NULL) {
			fprintf(framesfp, "FRAME offset=%d length=%d control=%u",
			    off, body, ctrl);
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
			if ((svc & 0x40) != 0 &&
			    (want_svc == 0 || svc == want_svc)) {
				/* body counts src+tgt too: uds_n = body - 2,
				 * response data after the service id is
				 * uds_n - 1 = body - 3 bytes. */
				int dn = body - 3;

				if (dn > RESP_MAX)
					dn = RESP_MAX;
				memcpy(rp->data, rx + uds_off + 1, (size_t)dn);
				rp->svc = svc;
				rp->n = dn;
				rp->got = 1;
				if (framesfp != NULL)
					fprintf(framesfp,
					    "POSITIVE service=%02x data_bytes=%d\n",
					    svc, dn);
			} else if (svc == 0x7f && body >= 5) {
				unsigned char nsvc = rx[uds_off + 1];
				unsigned char code = rx[uds_off + 2];

				if (framesfp != NULL)
					fprintf(framesfp,
					    "NEGATIVE service=%02x nrc=%02x\n",
					    nsvc, code);
				rp->got = 1;
				if (code == 0x78)
					rp->pending = 1;
				else
					rp->nrc = (int)code;
			}
		}
		off += 6 + body;
		frames++;
	}
	if (framesfp != NULL)
		fprintf(framesfp, "frames=%d leftover=%d\n", frames, nrx - off);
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

/*
 * One request/response exchange.  Creates outdir/step and writes
 * result.txt, frames.txt, tx.raw, rx.raw, bytes.txt there, appends the
 * TX/RX hex to the summary, and fills rp.  Returns 0, or -1 on
 * transport failure (rp->got tells whether any reply arrived).
 */
/* Target address for the next exchange.  Defaults to the local CIC
 * (0x63); the FA steps set it to the VCM/gateway (0x10). */
static int g_tgt = TGT_ADDR;

/* v2.3 persistent connection.  E-Sys holds ONE TCP connection to the
 * diag server for the whole session (SUCCESSWRITE trace: 10 03 and
 * 10 41 are 22 ms apart on the same socket).  Every probe version so
 * far reconnected per step, and standard UDS behaviour drops to
 * defaultSession on link loss - so the probe's 10 41 / 27 01 were
 * always evaluated in the default session, which explains every 0x22/
 * 0x7F refusal in every dump.  The socket is now reused across
 * exchanges (persist=1) and reconnected only when the peer closes it
 * or a send fails. */
static int g_sock = -1;

static int exchange(const char *host, int port, int timeout_ms,
    const char *outdir, const char *step, const unsigned char *uds,
    int uds_n, int want_svc, struct presp *rp, FILE *sum);

/* exchange with an explicit target address (VCM/gateway steps). */
static int
exchange_tgt(const char *host, int port, int timeout_ms, const char *outdir,
    const char *step, const unsigned char *uds, int uds_n, int want_svc,
    struct presp *rp, FILE *sum, int tgt)
{
	int saved = g_tgt;
	int rc;

	g_tgt = tgt;
	rc = exchange(host, port, timeout_ms, outdir, step, uds, uds_n,
	    want_svc, rp, sum);
	g_tgt = saved;
	return rc;
}

static int
exchange(const char *host, int port, int timeout_ms, const char *outdir,
    const char *step, const unsigned char *uds, int uds_n, int want_svc,
    struct presp *rp, FILE *sum)
{
	int fd;
	int rc;
	int nrx;
	int ntx;
	int pre;
	int extra;
	int rounds;
	int pre_eof;
	int recv_eof;
	int pend_eof;
	const char *why;
	unsigned char tx[640];
	unsigned char rx[MAX_IO];
	char path[512];
	FILE *log;
	FILE *framesfp;
	FILE *hx;
	int body_n;

	memset(rp, 0, sizeof(*rp));
	rp->nrc = -1;
	ntx = 0;
	nrx = 0;
	pre = 0;
	pre_eof = 0;
	recv_eof = 0;
	pend_eof = 0;

	sprintf(path, "%s/%s", outdir, step);

	/* v2.3: reuse the persistent socket; connect only when there is
	 * none (first step, or the peer closed it after the last
	 * exchange). */
	if (g_sock < 0) {
		rc = connect_host(host, port, timeout_ms, &g_sock, &why);
		fd = g_sock;
		sprintf(path, "%s/%s/result.txt", outdir, step);
		log = fopen(path, "w");
		if (log == NULL) {
			fprintf(sum, "STEP %s RESULT_OPEN_FAIL\n", step);
			return -1;
		}
		if (rc != 0) {
			g_sock = -1;
			fprintf(log, "CONNECT_FAIL host=%s port=%d reason=%s\n",
			    host, port, why);
			fclose(log);
			fprintf(sum, "STEP %s CONNECT_FAIL reason=%s\n", step,
			    why);
			return -1;
		}
		fprintf(log, "CONNECT_OK host=%s port=%d step=%s\n", host,
		    port, step);
	} else {
		fd = g_sock;
		sprintf(path, "%s/%s/result.txt", outdir, step);
		log = fopen(path, "w");
		if (log == NULL) {
			fprintf(sum, "STEP %s RESULT_OPEN_FAIL\n", step);
			return -1;
		}
		fprintf(log, "CONNECT_OK host=%s port=%d step=%s reuse=1\n",
		    host, port, step);
	}
	fprintf(log, "no_eeprom_write=1 no_flash_write=1 no_reboot=1\n");

	/* The pre-read drains stray frames before our request, and on a
	 * reused socket doubles as PACING (v2.4b: one field blackout
	 * occurred during a v2.4a burst; 250 ms between exchanges keeps
	 * the diag service gentle while the session burst 10 03 -> 10 41
	 * stays well inside any S3 window). */
	recv_until(fd, rx, MAX_IO, 250, &pre, &pre_eof);
	nrx = pre;
	fprintf(log, "pre_rx_bytes=%d\n", pre);
	if (pre_eof) {
		/* peer closed after the previous exchange - refresh */
		close(fd);
		g_sock = -1;
		rc = connect_host(host, port, timeout_ms, &g_sock, &why);
		if (rc != 0) {
			g_sock = -1;
			fprintf(log, "RECONNECT_FAIL reason=%s\n", why);
			fclose(log);
			fprintf(sum, "STEP %s CONNECT_FAIL reason=%s\n", step,
			    why);
			return -1;
		}
		fd = g_sock;
		nrx = 0;
		pre = 0;
		fprintf(log, "RECONNECT_OK stale=1\n");
	}

	body_n = 2 + uds_n;
	tx[0] = 0x00;
	tx[1] = 0x00;
	tx[2] = (unsigned char)((body_n >> 8) & 0xff);
	tx[3] = (unsigned char)(body_n & 0xff);
	tx[4] = 0x00;
	tx[5] = 0x01;
	tx[6] = (unsigned char)SRC_ADDR;
	tx[7] = (unsigned char)g_tgt;
	memcpy(tx + 8, uds, (size_t)uds_n);
	ntx = 8 + uds_n;
	fprintf(log, "send service=%02x uds_bytes=%d source=%02x target=%02x\n",
	    uds[0], uds_n, SRC_ADDR, g_tgt);
	if (send_all_sock(fd, tx, ntx, now_ms() + (long)timeout_ms) != 0) {
		/* The reused socket may have died since the last step
		 * (peer closed without us seeing EOF).  One reconnect +
		 * retry, then give up. */
		close(fd);
		g_sock = -1;
		rc = connect_host(host, port, timeout_ms, &g_sock, &why);
		if (rc != 0) {
			g_sock = -1;
			fprintf(log, "RECONNECT_FAIL reason=%s\n", why);
			fclose(log);
			fprintf(sum, "STEP %s SEND_FAIL\n", step);
			return -1;
		}
		fd = g_sock;
		fprintf(log, "RECONNECT_OK retry_send=1\n");
		if (send_all_sock(fd, tx, ntx,
		    now_ms() + (long)timeout_ms) != 0) {
			fprintf(log, "SEND_FAIL\n");
			fclose(log);
			close(fd);
			g_sock = -1;
			fprintf(sum, "STEP %s SEND_FAIL\n", step);
			return -1;
		}
	}

	extra = 0;
	pend_eof = 0;
	if (MAX_IO - nrx > 0)
		recv_until(fd, rx + nrx, MAX_IO - nrx, timeout_ms, &extra,
		    &recv_eof);
	nrx += extra;

	/* NRC 0x78: the ECU asked for more time.  Keep the same socket. */
	rounds = 0;
	sprintf(path, "%s/%s/frames.txt", outdir, step);
	framesfp = fopen(path, "w");
	parse_rx(framesfp, rx, nrx, want_svc, rp);
	while (rp->pending && rp->nrc < 0 && rp->svc == 0 && rounds < 4) {
		extra = 0;
		if (MAX_IO - nrx > 0)
			recv_until(fd, rx + nrx, MAX_IO - nrx, timeout_ms,
			    &extra, &pend_eof);
		if (extra <= 0)
			break;
		nrx += extra;
		rounds++;
		rp->pending = 0;
		if (framesfp != NULL) {
			fclose(framesfp);
			framesfp = fopen(path, "w");
		}
		parse_rx(framesfp, rx, nrx, want_svc, rp);
	}
	if (framesfp != NULL)
		fclose(framesfp);
	/* v2.3: keep the socket open for the next step.  Drop it only
	 * when the peer closed it - the next exchange then reconnects
	 * (identical to the old per-step behaviour on such servers). */
	if (recv_eof || pend_eof) {
		close(fd);
		g_sock = -1;
		fprintf(log, "PEER_CLOSED reconnect_next_step=1\n");
	}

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

	fprintf(log, "tx_bytes=%d rx_bytes=%d\n", ntx, nrx);
	fprintf(log, "pos_service=%02x pos_bytes=%d nrc=%d pending=%d\n",
	    rp->svc, rp->n, rp->nrc, rp->pending);
	if (!rp->got)
		fprintf(log, "NO_DIAG_REPLY\n");
	if (rp->nrc >= 0)
		fprintf(log, "REFUSED nrc=%02x\n", rp->nrc);
	fclose(log);

	fprintf(sum, "STEP %s tx=%d rx=%d pos=%02x pos_bytes=%d nrc=%d\n",
	    step, ntx, nrx, rp->svc, rp->n, rp->nrc);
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

/* Parse "000003FC" hex text into a 32-bit BTLD id. */
static unsigned long
btld_val(const char *btld)
{
	unsigned long v = 0;
	const char *p;

	for (p = btld; *p != '\0'; p++) {
		char c = *p;
		int d;

		if (c >= '0' && c <= '9') d = c - '0';
		else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
		else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
		else break;
		v = (v << 4) | (unsigned long)d;
	}
	return v;
}

/* Find a key row by BTLD hex text in a table. */
static const struct fs_key *
key_for(const struct fs_key *table, int count, const char *btld)
{
	int i;

	for (i = 0; i < count; i++)
		if (strcmp(table[i].btld, btld) == 0)
			return &table[i];
	return NULL;
}

/* Scan a response buffer for any known BTLD id (big-endian 4 bytes). */
static const char *
detect_btld(const unsigned char *buf, int n, FILE *sum)
{
	const char *found = NULL;
	int i;
	int j;

	for (i = 0; i < FS_KEYS_COUNT && found == NULL; i++) {
		unsigned char pat[4];
		const char *hx = FS_KEYS[i].btld;
		int hit = 0;

		for (j = 0; j < 4; j++) {
			char byte[3];
			unsigned long v;

			byte[0] = hx[j * 2];
			byte[1] = hx[j * 2 + 1];
			byte[2] = '\0';
			v = strtoul(byte, NULL, 16);
			pat[j] = (unsigned char)v;
		}
		for (j = 0; j + 4 <= n; j++) {
			if (buf[j] == pat[0] && buf[j + 1] == pat[1] &&
			    buf[j + 2] == pat[2] && buf[j + 3] == pat[3]) {
				hit = 1;
				break;
			}
		}
		if (hit) {
			fprintf(sum, "BTLD_SEEN %s offset=%d\n", hx, j);
			if (found == NULL)
				found = FS_KEYS[i].btld;
		}
	}
	return found;
}

/* ----- v2.2 codingtool recon (all read-only) ----- */

static unsigned char g_blob[RECON_BLOBS][RECON_BLOBMAX];
static int g_bloblen[RECON_BLOBS];
static char g_blobname[RECON_BLOBS][RECON_NAMELEN];
static char g_blobpath[RECON_BLOBS][RECON_PATHLEN];
static int g_blobs_n = 0;
static long g_seen = 0;         /* entries visited across all walks */
static const char *g_eeprom_root = "/dev/eeprom";
static const char *g_proc_root = "/proc";

static char
ci_lower(char c)
{
	return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

/* Case-insensitive prefix test; pat must be lowercase. */
static int
ci_prefix(const char *base, const char *pat)
{
	int i;

	for (i = 0; pat[i] != '\0'; i++) {
		if (base[i] == '\0')
			return 0;
		if (ci_lower(base[i]) != pat[i])
			return 0;
	}
	return 1;
}

static int
ci_contains(const char *hay, const char *ned)
{
	int hl = (int)strlen(hay);
	int nl = (int)strlen(ned);
	int i;
	int j;

	if (nl == 0 || hl < nl)
		return 0;
	for (i = 0; i + nl <= hl; i++) {
		for (j = 0; j < nl; j++)
			if (ci_lower(hay[i + j]) != ci_lower(ned[j]))
				break;
		if (j == nl)
			return 1;
	}
	return 0;
}

static int
is_cod_name(const char *base)
{
	return ci_prefix(base, "cod_master") || ci_prefix(base, "cod_backup") ||
	    ci_prefix(base, "signature") || ci_prefix(base, "cps");
}

/* First offset of ned in hay, or -1. */
static int
blob_search(const unsigned char *hay, int hlen, const unsigned char *ned,
    int nlen)
{
	int i;
	int j;

	if (nlen <= 0 || hlen < nlen)
		return -1;
	for (i = 0; i <= hlen - nlen; i++) {
		if (hay[i] != ned[0])
			continue;
		for (j = 1; j < nlen && hay[i + j] == ned[j]; j++)
			;
		if (j == nlen)
			return i;
	}
	return -1;
}

/* Read one file (first RECON_BLOBMAX bytes), keep it for the offline
 * analysis, dump it to outdir/codfind/NN_path and log the line. */
static void
store_blob(FILE *sum, const char *outdir, const char *path)
{
	unsigned char buf[RECON_BLOBMAX];
	char name[RECON_NAMELEN];
	char outpath[RECON_PATHLEN];
	ssize_t got;
	ssize_t rd;
	int fd;
	int len;
	int i;

	if (g_blobs_n >= RECON_BLOBS ||
	    (int)strlen(path) >= (int)sizeof(outpath) - 24)
		return;
	/* v2.3: the priority dumps (Coding/, reserved, END) can be reached
	 * again by the general walk - store each path once. */
	for (i = 0; i < g_blobs_n; i++)
		if (strcmp(g_blobpath[i], path) == 0)
			return;
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return;
	got = 0;
	while (got < (ssize_t)sizeof(buf)) {
		rd = read(fd, buf + got, sizeof(buf) - (size_t)got);
		if (rd <= 0)
			break;
		got += rd;
	}
	close(fd);
	if (got <= 0)
		return;
	len = (int)got;

	for (i = 0; path[i] != '\0' && i < RECON_NAMELEN - 12; i++)
		name[i] = (path[i] == '/') ? '_' : path[i];
	name[i] = '\0';
	if ((int)(strlen(outdir) + strlen(name) + 20) >= (int)sizeof(outpath))
		return;
	sprintf(outpath, "%s/codfind/%02d_%s", outdir, g_blobs_n, name);
	fd = open(outpath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd >= 0) {
		(void)write(fd, buf, (size_t)len);
		close(fd);
	}
	memcpy(g_blob[g_blobs_n], buf, (size_t)len);
	g_bloblen[g_blobs_n] = len;
	strncpy(g_blobname[g_blobs_n], name, (size_t)RECON_NAMELEN - 1);
	g_blobname[g_blobs_n][RECON_NAMELEN - 1] = '\0';
	strncpy(g_blobpath[g_blobs_n], path, (size_t)RECON_PATHLEN - 1);
	g_blobpath[g_blobs_n][RECON_PATHLEN - 1] = '\0';
	fprintf(sum, "CODFIND dump=%s path=%s bytes=%d\n",
	    g_blobname[g_blobs_n], path, len);
	g_blobs_n++;
}

/* Depth-limited directory walk.  mode: 0 log only, 1 store every
 * file, 2 store only Cod_Master, Cod_Backup, Signature and CPS files.
 * Tree lines go to tree (may be sum). */
static void
walk_tree(FILE *sum, FILE *tree, const char *outdir, const char *path,
    int depth, int mode)
{
	DIR *d;
	struct dirent *e;
	struct stat st;
	char sub[RECON_PATHLEN];
	int nent = 0;

	if (depth > RECON_DEPTH || g_seen >= RECON_WALKCAP)
		return;
	d = opendir(path);
	if (d == NULL) {
		fprintf(sum, "REWALK opendir_fail dir=%s\n", path);
		return;
	}
	while ((e = readdir(d)) != NULL && nent < RECON_DIRCAP &&
	    g_seen < RECON_WALKCAP) {
		if (e->d_name[0] == '.')
			continue;
		g_seen++;
		nent++;
		if ((int)(strlen(path) + strlen(e->d_name) + 2) >=
		    (int)sizeof(sub))
			continue;
		sprintf(sub, "%s/%s", path, e->d_name);
		if (stat(sub, &st) != 0) {
			if (tree != NULL)
				fprintf(tree, "stat_fail %s\n", sub);
			continue;
		}
		if (S_ISDIR(st.st_mode)) {
			if (tree != NULL)
				fprintf(tree, "dir %s/\n", sub);
			walk_tree(sum, tree, outdir, sub, depth + 1, mode);
		} else {
			if (tree != NULL)
				fprintf(tree, "file %s %ld bytes\n", sub,
				    (long)st.st_size);
			if (mode == 1 && st.st_size <= 1)
				;   /* 1-byte Resv markers: list only, do
				     * not burn dump slots (v2.2 run burned
				     * all 16 slots on DevBlock Resv files) */
			else if (mode == 1 ||
			    (mode == 2 && is_cod_name(e->d_name)))
				store_blob(sum, outdir, sub);
		}
	}
	/* v2.3: when a cap stopped the descent, list what this directory
	 * still hides (the v2.2 run hit the seen-cap inside /mnt/IBASWE1
	 * and never learned what /mnt holds beyond it). */
	if (nent >= RECON_DIRCAP || g_seen >= RECON_WALKCAP) {
		while ((e = readdir(d)) != NULL && nent < 2 * RECON_DIRCAP) {
			nent++;
			if (tree != NULL)
				fprintf(tree, "cap_remain %s\n", e->d_name);
		}
	}
	closedir(d);
}

/* Name-scan of one mount root: skip the usb stick and dot entries,
 * walk each child depth-limited, collect only cod-named files. */
static void
walk_fs(FILE *sum, FILE *tree, const char *outdir, const char *root)
{
	DIR *d;
	struct dirent *e;
	char sub[RECON_PATHLEN];

	d = opendir(root);
	if (d == NULL) {
		fprintf(sum, "FSWALK opendir_fail dir=%s\n", root);
		return;
	}
	while ((e = readdir(d)) != NULL && g_seen < RECON_WALKCAP) {
		if (e->d_name[0] == '.')
			continue;
		g_seen++;
		/* skip the stick itself: both naming schemes seen on the
		 * cars (usb*, umass20100t11 in the v2.2 run) */
		if (ci_prefix(e->d_name, "usb") || ci_prefix(e->d_name, "umass"))
			continue;
		if ((int)(strlen(root) + strlen(e->d_name) + 2) >=
		    (int)sizeof(sub))
			continue;
		sprintf(sub, "%s/%s", root, e->d_name);
		walk_tree(sum, tree, outdir, sub, 1, 2);
	}
	closedir(d);
}

/* One-level name listing of a directory into an open listing file.
 * Returns the entry count, or -1 when the directory cannot be read. */
static int
list_dir(FILE *lg, const char *path)
{
	DIR *d;
	struct dirent *e;
	int n = 0;

	d = opendir(path);
	if (d == NULL) {
		fprintf(lg, "opendir_fail %s\n", path);
		return -1;
	}
	while ((e = readdir(d)) != NULL && n < RECON_DIRCAP) {
		if (e->d_name[0] == '.')
			continue;
		n++;
		fprintf(lg, "%s\n", e->d_name);
	}
	closedir(d);
	return n;
}

/* Best-effort process name list: /proc/<pid>/cmdline, falling back
 * to /proc/<pid>/status, pid-only when neither exists. */
static void
proc_listing(FILE *sum, const char *outdir, const char *proc_root)
{
	DIR *d;
	struct dirent *e;
	FILE *lg;
	char pbuf[RECON_PATHLEN];
	char sub[RECON_PATHLEN];
	char cmd[256];
	ssize_t rd;
	int fd;
	int n = 0;
	int named = 0;
	int i;
	int j;
	int numeric;

	if (mkdir_step(outdir, "proc-list") != 0)
		return;
	sprintf(pbuf, "%s/proc-list/procs.txt", outdir);
	lg = fopen(pbuf, "w");
	d = opendir(proc_root);
	if (d == NULL) {
		fprintf(sum, "PROCLIST opendir_fail dir=%s\n", proc_root);
		if (lg != NULL)
			fclose(lg);
		return;
	}
	while ((e = readdir(d)) != NULL && n < RECON_PROCS) {
		numeric = e->d_name[0] != '\0';
		for (i = 0; numeric && e->d_name[i] != '\0'; i++)
			if (e->d_name[i] < '0' || e->d_name[i] > '9')
				numeric = 0;
		if (!numeric)
			continue;
		n++;
		cmd[0] = '\0';
		rd = -1;
		if ((int)(strlen(proc_root) + strlen(e->d_name) + 16) <
		    (int)sizeof(sub)) {
			sprintf(sub, "%s/%s/cmdline", proc_root, e->d_name);
			fd = open(sub, O_RDONLY);
			if (fd < 0) {
				sprintf(sub, "%s/%s/status", proc_root,
				    e->d_name);
				fd = open(sub, O_RDONLY);
			}
			if (fd >= 0) {
				rd = read(fd, cmd, sizeof(cmd) - 1);
				close(fd);
				if (rd > 0) {
					cmd[rd] = '\0';
					for (j = 0; j < (int)rd; j++)
						if (cmd[j] == '\0' ||
						    cmd[j] == '\n')
							cmd[j] = ' ';
					named++;
				} else {
					cmd[0] = '\0';
					rd = -1;
				}
			}
			if (rd <= 0) {
				/* QNX 6.3.2 procnto answered neither
				 * cmdline nor status on the v2.2 run
				 * (57 pids, 0 named); try the exe link. */
				sprintf(sub, "%s/%s/exefl", proc_root,
				    e->d_name);
				rd = readlink(sub, cmd, sizeof(cmd) - 1);
				if (rd > 0) {
					cmd[rd] = '\0';
					named++;
				} else {
					cmd[0] = '\0';
				}
			}
		}
		if (lg != NULL)
			fprintf(lg, "%s %s\n", e->d_name, cmd);
	}
	closedir(d);
	if (lg != NULL)
		fclose(lg);
	fprintf(sum, "PROCLIST root=%s pids=%d named=%d\n", proc_root, n,
	    named);
}

/* Extract the 128-byte big-endian signature integer from a stored
 * Signature blob.  Modes:
 *   0 wire_after_hdr: 4-byte header + per-4-byte-group wordswap (the
 *     container used by 27 02 sendKey payloads)
 *   1 plain BE at 4   2 plain LE at 4
 *   3 plain BE at 0   4 plain LE at 0
 * Returns 0, or -1 when the blob is too short. */
static int
sig_parse(const unsigned char *sig, int siglen, int mode,
    unsigned char *s_be)
{
	unsigned char tmp[FS_MAXMOD];
	int i;

	if (mode == 0 || mode == 1 || mode == 2) {
		if (siglen < 132)
			return -1;
		if (mode == 1) {
			memcpy(s_be, sig + 4, 128);
			return 0;
		}
		for (i = 0; i < 128; i++)
			tmp[i] = sig[4 + (i & ~3) + (3 - (i & 3))];
		for (i = 0; i < 128; i++)
			s_be[i] = tmp[127 - i];
		return 0;
	}
	if (mode == 3) {
		if (siglen < 128)
			return -1;
		memcpy(s_be, sig, 128);
		return 0;
	}
	if (siglen < 128)
		return -1;
	for (i = 0; i < 128; i++)
		s_be[i] = sig[127 - i];
	return 0;
}

/* Zero-write RSA self-check: verify every 132-byte Signature-like
 * blob against MD5 windows (whole blob + sliding 120/648) of the
 * dumped files, using the recovered keys (NCD first for the detected
 * BTLD, then L3, then L4, then everything).  Verify side only:
 * s^e mod n with e = 3, so a full sweep costs almost nothing. */
static void
selfcheck(FILE *sum, const char *detected, int *sig_cand, int *hit_out,
    int *tried_out)
{
	static unsigned char wle[RECON_WINDOWS][16];
	static unsigned char wbe[RECON_WINDOWS][16];
	static int woff[RECON_WINDOWS];
	static int wlen[RECON_WINDOWS];
	static int wsrc[RECON_WINDOWS];
	const struct fs_key *order[FS_NCDKEYS_COUNT + FS_KEYS_COUNT +
	    FS_KEYS_L4_COUNT];
	const struct fs_key *kp;
	unsigned char nb[FS_MAXMOD];
	unsigned char out[FS_MAXMOD];
	unsigned char s_be[FS_MAXMOD];
	unsigned char dbe[1];
	unsigned char dg[16];
	int order_n = 0;
	int wn = 0;
	int tried = 0;
	int cand = 0;
	int hit = 0;
	int i;
	int j;
	int k;
	int w;
	int mode;

	dbe[0] = 3;

	/* 1. digest windows over every dumped blob */
	for (i = 0; i < g_blobs_n; i++) {
		if (g_bloblen[i] < 16)
			continue;
		if (wn < RECON_WINDOWS) {
			fs_md5(g_blob[i], g_bloblen[i], dg);
			memcpy(wle[wn], dg, 16);
			for (j = 0; j < 16; j++)
				wbe[wn][j] = dg[15 - j];
			woff[wn] = 0;
			wlen[wn] = g_bloblen[i];
			wsrc[wn] = i;
			wn++;
		}
		for (w = 120; wn < RECON_WINDOWS; w = 648) {
			if (w > g_bloblen[i])
				break;
			for (k = 0; k + w <= g_bloblen[i] &&
			    wn < RECON_WINDOWS; k += 8) {
				fs_md5(g_blob[i] + k, w, dg);
				memcpy(wle[wn], dg, 16);
				for (j = 0; j < 16; j++)
					wbe[wn][j] = dg[15 - j];
				woff[wn] = k;
				wlen[wn] = w;
				wsrc[wn] = i;
				wn++;
			}
			if (w == 648)
				break;
		}
	}

	/* 2. key order: detected BTLD first, then every recovered key */
	if (detected != NULL) {
		kp = key_for(FS_NCDKEYS, FS_NCDKEYS_COUNT, detected);
		if (kp != NULL)
			order[order_n++] = kp;
		kp = key_for(FS_KEYS, FS_KEYS_COUNT, detected);
		if (kp != NULL)
			order[order_n++] = kp;
		kp = key_for(FS_KEYS_L4, FS_KEYS_L4_COUNT, detected);
		if (kp != NULL)
			order[order_n++] = kp;
	}
	for (i = 0; i < FS_NCDKEYS_COUNT; i++)
		order[order_n++] = &FS_NCDKEYS[i];
	for (i = 0; i < FS_KEYS_COUNT; i++)
		order[order_n++] = &FS_KEYS[i];
	for (i = 0; i < FS_KEYS_L4_COUNT; i++)
		order[order_n++] = &FS_KEYS_L4[i];
	for (i = 1; i < order_n; i++) {
		for (j = 0; j < i; j++) {
			if (order[j] == order[i]) {
				order_n--;
				for (k = i; k < order_n; k++)
					order[k] = order[k + 1];
				i--;
				break;
			}
		}
	}

	/* 3. signature candidates and the verify sweep */
	for (i = 0; i < g_blobs_n && !hit; i++) {
		int is_sig;

		is_sig = (g_bloblen[i] >= 128 && g_bloblen[i] <= 136) ||
		    ci_contains(g_blobname[i], "signatur");
		if (!is_sig)
			continue;
		cand++;
		for (mode = 0; mode < 5 && !hit; mode++) {
			if (sig_parse(g_blob[i], g_bloblen[i], mode,
			    s_be) != 0)
				continue;
			for (k = 0; k < order_n && !hit; k++) {
				if (fs_hex_to_bytes(order[k]->n, nb,
				    order[k]->nbytes) != 0)
					continue;
				tried++;
				if (fs_modexp(nb, order[k]->nbytes, dbe, 1,
				    s_be, order[k]->nbytes, out,
				    order[k]->nbytes) != 0)
					continue;
				if (out[0] == 0x00 && out[1] == 0x01 &&
				    out[2] == 0xff)
					fprintf(sum,
					    "SELFCHK shape blob=%s parse=%d key=%s\n",
					    g_blobname[i], mode,
					    order[k]->btld);
				for (w = 0; w < wn; w++) {
					int le_hit = 0;

					/* out is the recovered m as a
					 * big-endian integer.  If its
					 * low bytes equal the digest
					 * byte-swapped, the signer
					 * read the digest as a
					 * little-endian integer (the
					 * L3 scheme) - label md5le. */
					if (memcmp(out +
					    order[k]->nbytes - 16, wle[w],
					    16) != 0) {
						if (memcmp(out +
						    order[k]->nbytes - 16,
						    wbe[w], 16) != 0)
							continue;
						le_hit = 1;
					}
					hit = 1;
					fprintf(sum,
					    "SELFCHK HIT blob=%s parse=%d key=%s scheme=md5%s win=%s@%d+%d\n",
					    g_blobname[i], mode,
					    order[k]->btld,
					    le_hit ? "le" : "be",
					    g_blobname[wsrc[w]],
					    woff[w], wlen[w]);
					break;
				}
			}
		}
		if (!hit)
			fprintf(sum, "SELFCHK blob=%s miss\n", g_blobname[i]);
	}

	*sig_cand = cand;
	*hit_out = hit;
	*tried_out = tried;
	if (wn >= RECON_WINDOWS)
		fprintf(sum, "SELFCHK window_cap_reached windows=%d\n", wn);
}

/*
 * v2.3 SIGDIAG: verify the stored coding Signature (DID 0x3401) against
 * the coding data read over diag (DIDs 0x3000..0x3005 concatenated
 * (640 B) + CAF_ID 0x3400 (8 B)), using the exact model proven from the
 * SUCCESSWRITE E-Sys trace (both Finished TALs verify byte-exactly):
 *
 *   sig(132 B) = 00 00 00 20 || wordswap(s little-endian, 128 B)
 *   s^3 mod n  == MD5_LE(640 B blocks || 8 B CAF_ID)
 *
 * Verify side only: fs_modexp with exponent 3 (cube), so a full sweep
 * costs almost nothing.  NCD key for the detected BTLD first, then the
 * remaining NCD keys as fallback evidence.  Runs BEFORE the
 * SecurityAccess attempt, so the key proof does not depend on the
 * session door.  Read-only.
 */
static void
sigdiag(FILE *sum, const char *detected, const unsigned char *blob,
    int blob_n, const unsigned char *sig, int sig_n, int *hit_out,
    int *tried_out, const char **key_out)
{
	const struct fs_key *order[FS_NCDKEYS_COUNT + 1];
	unsigned char nb[FS_MAXMOD];
	unsigned char s_be[FS_MAXMOD];
	unsigned char out[FS_MAXMOD];
	unsigned char dbe[1];
	unsigned char dg[16];
	unsigned char wle[16];
	const struct fs_key *kp;
	int order_n = 0;
	int tried = 0;
	int hit = 0;
	int i;
	int j;
	int k;

	*hit_out = 0;
	*tried_out = 0;
	*key_out = "none";
	if (detected != NULL) {
		kp = key_for(FS_NCDKEYS, FS_NCDKEYS_COUNT, detected);
		if (kp != NULL)
			order[order_n++] = kp;
	}
	for (i = 0; i < FS_NCDKEYS_COUNT; i++)
		order[order_n++] = &FS_NCDKEYS[i];
	for (i = 1; i < order_n; i++) {
		for (j = 0; j < i; j++) {
			if (order[j] == order[i]) {
				order_n--;
				for (k = i; k < order_n; k++)
					order[k] = order[k + 1];
				i--;
				break;
			}
		}
	}
	if (blob_n != 648 || sig_n < 132) {
		fprintf(sum, "SIGDIAG skip blob=%d sig=%d (need 648+132)\n",
		    blob_n, sig_n);
		return;
	}
	fs_md5(blob, blob_n, dg);
	for (i = 0; i < 16; i++)
		wle[i] = dg[15 - i];    /* digest as a little-endian int */
	dbe[0] = 3;
	fprintf(sum, "SIGDIAG md5=");
	for (i = 0; i < 16; i++)
		fprintf(sum, "%02x", dg[i]);
	fprintf(sum, " stored=");
	for (i = 0; i < 8; i++)
		fprintf(sum, "%02x", sig[i]);
	fprintf(sum, "\n");
	for (k = 0; k < order_n && !hit; k++) {
		if (fs_hex_to_bytes(order[k]->n, nb, order[k]->nbytes) != 0)
			continue;
		if (sig_parse(sig, sig_n, 0, s_be) != 0)
			continue;
		tried++;
		if (fs_modexp(nb, order[k]->nbytes, dbe, 1, s_be,
		    order[k]->nbytes, out, order[k]->nbytes) != 0)
			continue;
		if (memcmp(out + order[k]->nbytes - 16, wle, 16) == 0) {
			hit = 1;
			*key_out = order[k]->btld;
			fprintf(sum,
			    "SIGDIAG HIT key=%s scheme=md5le parse=wire_after_hdr\n",
			    order[k]->btld);
		} else {
			fprintf(sum, "SIGDIAG miss key=%s\n", order[k]->btld);
		}
	}
	*hit_out = hit;
	*tried_out = tried;
}

/* ----- v2.4a file-write ladder (marker-gated, identical bytes only) ----- */

/* v2.4a flush probe: the FSERIESBMWCIC scheme names devctl command
 * 0xc0050504 against the eeprom vdev as cache-invalidate.  Failure is
 * evidence, not an error - the ladder verifies content either way. */
static int
flush_devctl(int fd)
{
#ifndef HOST_TEST
	return devctl(fd, (int)0xc0050504U, NULL, 0, NULL) == 0 ? 0 : -1;
#else
	(void)fd;
	return -1;              /* devctl not available on host builds */
#endif
}

/* v2.4b: write mode is the DEFAULT (field lesson: the opt-in marker was
 * forgotten three runs straight).  A read-only run requires the opt-out
 * <stick>/CFW/fsprobe_readonly.marker (FSPROBE_READONLY env overrides
 * for host tests).  Returns the opt-out path if present, else NULL. */
static const char *
find_readonly_marker(const char *outdir, char *buf, int buflen)
{
	const char *env;
	const char *cut;
	int n;

	env = getenv("FSPROBE_READONLY");
	if (env != NULL && env[0] == '1' && access(env, F_OK) == 0)
		return env;
	if (env != NULL && strcmp(env, "1") == 0)
		return "env:FSPROBE_READONLY=1";
	cut = strstr(outdir, "/CODINGMENU");
	if (cut != NULL) {
		n = (int)(cut - outdir);
		if (n > 0 && n + 28 < buflen) {
			memcpy(buf, outdir, (size_t)n);
			sprintf(buf + n, "/CFW/fsprobe_readonly.marker");
			if (access(buf, F_OK) == 0)
				return buf;
		}
	}
	if (access("/fs/usb0/CFW/fsprobe_readonly.marker", F_OK) == 0)
		return "/fs/usb0/CFW/fsprobe_readonly.marker";
	(void)buflen;
	return NULL;
}

/* fresh-open read of the HMI file: every verification uses a new fd so
 * the vdev serves the bytes from its store, not from any cache. */
static int
hmi_read(const char *path, unsigned char *buf, int max)
{
	int fd;
	int n;

	fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;
	n = (int)read(fd, buf, (size_t)max);
	close(fd);
	return n;
}

/* v2.5 flip-write helper: write expected bytes to path (NO create, NO
 * truncate - O_WRONLY/O_RDWR only, refuses ENOENT), then fresh-open
 * read-back verify.  Returns 0 ok, -1 refused (open fail), -2 write
 * fail, -3 verify fail. */
static int
write_verify(FILE *sum, const char *path, const unsigned char *data,
    int len)
{
	int fd;
	int rc;
	int rd_n;
	unsigned char back[BLOCK_MAX];

	fd = open(path, O_WRONLY);
	if (fd < 0)
		fd = open(path, O_RDWR);
	if (fd < 0) {
		fprintf(sum, "FLIP_WRITE refused path=%s errno=%d%s\n", path,
		    errno, errno == ENOENT ? " (missing)" : "");
		return -1;
	}
	rc = write_all(fd, data, len);
	close(fd);
	if (rc != 0) {
		fprintf(sum, "FLIP_WRITE fail path=%s errno=%d\n", path, errno);
		return -2;
	}
	rd_n = hmi_read(path, back, (int)sizeof(back));
	if (rd_n != len || memcmp(back, data, (size_t)len) != 0) {
		fprintf(sum, "FLIP_WRITE verify_fail path=%s bytes=%d want=%d\n",
		    path, rd_n, len);
		return -3;
	}
	fprintf(sum, "FLIP_WRITE verified path=%s bytes=%d\n", path, len);
	return 0;
}

/* v2.4b backup helper: read one eeprom file, then O_EXCL-backup it to
 * the stick with read-back verify.  An existing backup is NEVER
 * overwritten - if one exists and differs from the current file, return
 * -2 (abort; the old backup is the true original).  Returns the byte
 * length, -1 on read/backup failure (reason logged), -2 on mismatch. */
static int
backup_one(FILE *sum, const char *outdir, const char *dev_path,
    const char *name, unsigned char *store, int storemax)
{
	char bpath[RECON_PATHLEN];
	unsigned char back[BLOCK_MAX];
	int fd;
	int n;
	int rd_n;

	n = hmi_read(dev_path, store, storemax);
	if (n <= 0) {
		fprintf(sum, "FILEWRITE_ABORTED gate=read path=%s errno=%d%s\n",
		    dev_path, errno,
		    errno == ENOENT ? " (not present on this unit)" : "");
		return -1;
	}
	if ((int)strlen(outdir) + 48 >= (int)sizeof(bpath)) {
		fprintf(sum, "FILEWRITE_ABORTED gate=backup_path_too_long\n");
		return -1;
	}
	sprintf(bpath, "%s/filewrite/backup_%s.bin", outdir, name);
	fd = open(bpath, O_WRONLY | O_CREAT | O_EXCL, 0644);
	if (fd >= 0) {
		if (write_all(fd, store, n) != 0 || close(fd) != 0) {
			fprintf(sum, "FILEWRITE_ABORTED gate=backup_write %s errno=%d\n",
			    name, errno);
			return -1;
		}
		rd_n = hmi_read(bpath, back, (int)sizeof(back));
		if (rd_n != n || memcmp(back, store, (size_t)n) != 0) {
			fprintf(sum, "FILEWRITE_ABORTED gate=backup_verify %s\n", name);
			return -1;
		}
		fprintf(sum, "FILEWRITE W0 backup %s bytes=%d\n", name, n);
		return n;
	}
	if (errno == EEXIST) {
		rd_n = hmi_read(bpath, back, (int)sizeof(back));
		if (rd_n != n || memcmp(back, store, (size_t)n) != 0) {
			fprintf(sum,
			    "FILEWRITE_ABORTED gate=backup_exists_mismatch %s bytes=%d\n",
			    name, rd_n);
			return -2;
		}
		fprintf(sum, "FILEWRITE W0 backup %s reused (matches current)\n", name);
		return n;
	}
	fprintf(sum, "FILEWRITE_ABORTED gate=backup_open %s errno=%d\n", name,
	    errno);
	return -1;
}

/*
 * v2.4b rungs 1-2.  Identical bytes only: no signature write, no coding
 * change, Cod_Backup untouched.  Gates: SIGDIAG HIT, file sizes, and a
 * four-file never-overwrite stick backup (Cod_Master/HMI + Signature +
 * CPS + CAF_ID - the full-v2.4 restore material).  W1 identical write +
 * fresh verify; W2 second fresh read; W3 identical write + devctl
 * flush + fresh verify; FINAL consistency re-read of HMI + Signature
 * byte-compared against pre-run values (the storage car showed file vs
 * diag can diverge).  Any verify failure after a write triggers an
 * automatic restore of HMI from the backup + verify.
 */
/* v2.6: restrict flip targets to a comma-separated keyword-name list
 * (e.g. "REMOTE_HMI,TERMINAL_UI").  Unknown names are warned about and
 * ignored.  Returns the number of remaining targets. */
static int
kw_restrict(const char *spec, int *kw_target, FILE *sum)
{
	char buf[128];
	char *tok;
	int ki;
	int n = 0;
	int seen[CM_NKEYS];
	int any;

	for (ki = 0; ki < CM_NKEYS; ki++)
		seen[ki] = 0;
	strncpy(buf, spec, sizeof(buf) - 1);
	buf[sizeof(buf) - 1] = '\0';
	tok = strtok(buf, ",");
	while (tok != NULL) {
		any = 0;
		for (ki = 0; ki < CM_NKEYS; ki++) {
			if (strcmp(tok, CM_KEYS[ki].name) == 0) {
				seen[ki] = 1;
				any = 1;
				break;
			}
		}
		if (any == 0)
			fprintf(sum,
			    "FLIP_WARN restrict unknown keyword %s (ignored)\n",
			    tok);
		tok = strtok(NULL, ",");
	}
	for (ki = 0; ki < CM_NKEYS; ki++) {
		if (seen[ki] == 0)
			kw_target[ki] = 0;
		if (kw_target[ki] != 0)
			n++;
	}
	return n;
}

static int                              /* verdict code, see FILEWRITE_RESULT */
file_write_ladder(FILE *sum, const char *outdir, const char *ro_marker,
    const char *eeprom_root, int sigdiag_hit, const char *detected,
    const char *host, int port, int timeout_ms,
    const char *flip_mode, const char *flip_restrict)
{
	char hpath[RECON_PATHLEN];
	char spath[RECON_PATHLEN];
	char dpath[RECON_PATHLEN];
	unsigned char bk_store[5][BLOCK_MAX];
	unsigned char back[BLOCK_MAX];
	int bk_len[5];
	static const char *bk_dev[5] = {
		"Coding/Cod_Master/HMI", "Coding/Signature",
		"Coding/CPS", "Coding/Cod_Master/CAF_ID",
		"Coding/Cod_Backup/HMI"
	};
	static const char *bk_name[5] = {
		"Cod_Master_HMI", "Signature", "CPS", "CAF_ID",
		"Cod_Backup_HMI"
	};
	int fd;
	int n;
	int rc;
	int rd_n;
	int wrote = 0;
	int step_fail = 0;
	int restored = 0;
	int flush_rc = -2;
	int hmi_ok = 0;
	int sig_ok = 0;
	int sig_known = 0;
	int flip_code = -1;
	int flip_wrote = 0;
	int flip_restored = 0;
		int flip_consumed = -1;
		int flush2 = -2;
		int newlen = 0;
		int verdict = 4;

	if (mkdir_step(outdir, "filewrite") != 0)
		return 4;
	if (strcmp(flip_mode, "read") == 0) {
		fprintf(sum,
		    "PROBE_MODE read-only - reads, eeprom walk, dumps; "
		    "no SA, no 2E, no ladder\n");
		fprintf(sum,
		    "FSRESULT READ_OK btld=%s sigdiag=%s writes=none\n",
		    detected != NULL ? detected : "none",
		    sigdiag_hit ? "HIT" : "miss");
		fprintf(sum, "FILEWRITE_RESULT code=0 skipped_readonly\n");
		return 0;
	}
	if (ro_marker != NULL) {
		fprintf(sum, "MARKER read-only opt-out %s - ladder skipped\n",
		    ro_marker);
		if (strcmp(flip_mode, "read") == 0)
			fprintf(sum,
			    "FSRESULT READ_OK btld=%s sigdiag=%s "
			    "writes=none\n",
			    detected != NULL ? detected : "none",
			    sigdiag_hit ? "HIT" : "miss");
		fprintf(sum, "FILEWRITE_RESULT code=0 skipped\n");
		return 0;
	}
	fprintf(sum, "MARKER none - write ladder ENABLED (default)\n");
	if (!sigdiag_hit) {
		if (strcmp(flip_mode, "read") == 0) {
			fprintf(sum,
			    "FSRESULT READ_OK btld=%s sigdiag=miss "
			    "writes=none\n",
			    detected != NULL ? detected : "none");
			fprintf(sum,
			    "FILEWRITE_RESULT code=0 skipped_readonly_nokee\n");
			return 0;
		}
		fprintf(sum,
		    "FILEWRITE_ABORTED gate=sigdiag (no key proof - refusing to write)\n");
		fprintf(sum, "FILEWRITE_RESULT code=4 aborted_sigdiag\n");
		return 4;
	}
	if (strcmp(flip_mode, "read") == 0)
		fprintf(sum,
		    "PROBE_MODE read+test - reads + identical-byte write "
		    "test, no coding change\n");
	if ((int)strlen(eeprom_root) + 40 >= (int)sizeof(hpath)) {
		fprintf(sum, "FILEWRITE_ABORTED gate=path_too_long\n");
		fprintf(sum, "FILEWRITE_RESULT code=4 aborted_path\n");
		return 4;
	}
	sprintf(hpath, "%s/Coding/Cod_Master/HMI", eeprom_root);
	sprintf(spath, "%s/Coding/Signature", eeprom_root);

	/* W0: five-file backup (v2.5 adds Cod_Backup/HMI - it is written
	 * in the flip and needs its own restore material).  Read each
	 * target first (gates), then O_EXCL to the stick with read-back
	 * verify. */
	for (n = 0; n < 5; n++) {
		if ((int)strlen(eeprom_root) + (int)strlen(bk_dev[n]) + 2 >=
		    (int)sizeof(dpath)) {
			fprintf(sum, "FILEWRITE_ABORTED gate=path_too_long\n");
			fprintf(sum, "FILEWRITE_RESULT code=4 aborted_path\n");
			return 4;
		}
		sprintf(dpath, "%s/%s", eeprom_root, bk_dev[n]);
		bk_len[n] = backup_one(sum, outdir, dpath, bk_name[n],
		    bk_store[n], (int)sizeof(bk_store[n]));
		if (bk_len[n] < 0) {
			fprintf(sum, "FILEWRITE_RESULT code=4 aborted_backup\n");
			return 4;
		}
	}
	if (bk_len[0] != 120 || bk_len[4] != 120) {
		fprintf(sum, "FILEWRITE_ABORTED gate=size hmi=%d backup_hmi=%d "
		    "want=120/120\n", bk_len[0], bk_len[4]);
		fprintf(sum, "FILEWRITE_RESULT code=4 aborted_size\n");
		return 4;
	}
	if (bk_len[1] != 132)
		fprintf(sum,
		    "FILEWRITE_WARN sig_len=%d (want 132) - consistency check limited\n",
		    bk_len[1]);
	else
		sig_known = 1;
	fprintf(sum, "FILEWRITE target=%s bytes=%d head=%02x%02x%02x "
	    "identical_only=1 no_signature_write=1\n", hpath, bk_len[0],
	    bk_store[0][0], bk_store[0][1], bk_store[0][2]);

	/* W1: identical-byte write, verify via fresh open. */
	fd = open(hpath, O_RDWR);
	if (fd < 0)
		fd = open(hpath, O_WRONLY);
	if (fd < 0) {
		fprintf(sum, "FILEWRITE_REFUSED gate=open_wr path=%s errno=%d%s\n",
		    hpath, errno, errno == ENOENT ? " (missing)" : "");
		fprintf(sum, "FILEWRITE_RESULT code=2 refused_open\n");
		return 2;
	}
	rc = write_all(fd, bk_store[0], bk_len[0]);
	close(fd);
	if (rc != 0) {
		fprintf(sum, "FILEWRITE_VERIFY_FAIL step=W1 write errno=%d\n", errno);
		step_fail = 1;
	} else {
		wrote++;
		rd_n = hmi_read(hpath, back, (int)sizeof(back));
		if (rd_n != bk_len[0] || memcmp(back, bk_store[0],
		    (size_t)bk_len[0]) != 0) {
			fprintf(sum, "FILEWRITE_VERIFY_FAIL step=W1 bytes=%d want=%d\n",
			    rd_n, bk_len[0]);
			step_fail = 1;
		} else {
			fprintf(sum, "FILEWRITE W1 identical write verified "
			    "bytes=%d changed=0\n", bk_len[0]);
		}
	}

	/* W2: persistence probe - another fresh-open read. */
	if (!step_fail) {
		rd_n = hmi_read(hpath, back, (int)sizeof(back));
		if (rd_n != bk_len[0] || memcmp(back, bk_store[0],
		    (size_t)bk_len[0]) != 0) {
			fprintf(sum, "FILEWRITE_VERIFY_FAIL step=W2 bytes=%d want=%d\n",
			    rd_n, bk_len[0]);
			step_fail = 1;
		} else {
			fprintf(sum, "FILEWRITE W2 persistence verified bytes=%d\n",
			    bk_len[0]);
		}
	}

	/* W3: identical write again + devctl flush attempt + verify. */
	if (!step_fail) {
		fd = open(hpath, O_RDWR);
		if (fd < 0)
			fd = open(hpath, O_WRONLY);
		if (fd < 0) {
			fprintf(sum, "FILEWRITE_VERIFY_FAIL step=W3 open errno=%d\n",
			    errno);
			step_fail = 1;
		} else {
			rc = write_all(fd, bk_store[0], bk_len[0]);
			if (rc == 0)
				flush_rc = flush_devctl(fd);
			close(fd);
			if (rc != 0) {
				fprintf(sum, "FILEWRITE_VERIFY_FAIL step=W3 write errno=%d\n",
				    errno);
				step_fail = 1;
			} else {
				wrote++;
				fprintf(sum, "FILEWRITE W3 flush devctl=0xc0050504 rc=%d "
				    "(%s)\n", flush_rc,
				    flush_rc == 0 ? "ok" : "failed/unavailable");
				rd_n = hmi_read(hpath, back, (int)sizeof(back));
				if (rd_n != bk_len[0] || memcmp(back, bk_store[0],
				    (size_t)bk_len[0]) != 0) {
					fprintf(sum,
					    "FILEWRITE_VERIFY_FAIL step=W3 bytes=%d want=%d\n",
					    rd_n, bk_len[0]);
					step_fail = 1;
				} else {
					fprintf(sum,
					    "FILEWRITE W3 identical write + flush verified bytes=%d\n",
					    bk_len[0]);
				}
			}
		}
	}

	/* FINAL consistency: fresh re-read of HMI and Signature against
	 * the pre-run bytes.  A divergent Signature after an
	 * identical-byte run means something else is writing the store -
	 * decisive evidence for the full-v2.4 gate. */
	if (!step_fail) {
		rd_n = hmi_read(hpath, back, (int)sizeof(back));
		hmi_ok = (rd_n == bk_len[0] && memcmp(back, bk_store[0],
		    (size_t)bk_len[0]) == 0);
		if (sig_known) {
			unsigned char scur[BLOCK_MAX];

			rd_n = hmi_read(spath, scur, (int)sizeof(scur));
			sig_ok = (rd_n == 132 && memcmp(scur, bk_store[1],
			    (size_t)bk_len[1]) == 0);
		}
		fprintf(sum, "FILEWRITE_CONSISTENCY hmi=%s sig=%s\n",
		    hmi_ok ? "ok" : "divergent",
		    sig_known ? (sig_ok ? "ok" : "divergent") : "unchecked");
		if (!hmi_ok) {
			fprintf(sum, "FILEWRITE_VERIFY_FAIL step=FINAL hmi divergent\n");
			step_fail = 1;
		}
	}

	/*
	 * v2.6 FLIP: the five HMI keywords, mode aktiv or revert.  Runs
	 * only if the identical-byte ladder fully passed (write mechanics
	 * proven THIS run), the Signature file is the standard 132 B
	 * container and matched its backup (no divergence).
	 * mode=aktiv: every keyword currently nicht_aktiv (field value 0)
	 * gains its aktiv bit (1 << cm_field_shift(mask) - for REMOTE_HMI
	 * exactly the SUCCESSWRITE-proven 0x08 delta, 0x44 <-> 0x4c).
	 * mode=revert: every keyword with field value 1 (aktiv) has its
	 * mask bits cleared (back to nicht_aktiv); restricted/other
	 * values stay untouched (E-series cm_confirm_nicht_write parity).
	 * Already-correct keywords pass through byte-identical; the CIC
	 * sees one coding session either way (E-Sys writes the whole
	 * block the same way).
	 * The new 648 B blob (patched HMI + the other five block files +
	 * CAF_ID, in diag order) is signed with the detected NCD key and
	 * PRE-VERIFIED (s^3 mod n == MD5) before anything is written.
	 * Writes follow the FSERIESBMWCIC order: Cod_Backup/HMI ->
	 * Signature -> Cod_Master/HMI, each fresh-verified,
	 * devctl(0xc0050504) once, then diag read-back evidence.  Any
	 * verify failure restores every written file from the stick
	 * backups + verifies.
	 */
	{
	int flip_code = -1;
	int flip_wrote = 0;
	int flip_restored = 0;
	int flip_consumed = -1;
		int flush2 = -2;
		int i2;
		unsigned char newblk[BLOCK_MAX];
		unsigned char new648[648];
		unsigned char newsig[BLOCK_MAX];
		unsigned char vout[BLOCK_MAX];
		unsigned char vmd5[FS_MD5_LEN];
		unsigned char vr[FS_MD5_LEN];
		unsigned char vexp[BLOCK_MAX];
		unsigned char nb[FS_MAXMOD];
		unsigned char fx[BLOCK_MAX];
		unsigned char dbe[1];
		unsigned char fuds[8];
		char cpath[RECON_PATHLEN];
		const struct fs_key *nk;
		struct presp resp;
		static const char *fx_dev[5] = {
			"Coding/Cod_Master/ExBox",
			"Coding/Cod_Master/Audio_System",
			"Coding/Cod_Master/Telefon_Telematik_Online",
			"Coding/Cod_Master/System_Adjustment",
			"Coding/Cod_Master/APIX"
		};
		static const int fx_len[5] = { 120, 120, 80, 100, 100 };
		int newpos = 0;
		int bi;
		int is_revert;
		int ki;
		int ntargets = 0;
		int nparams = 0;
		int kw_state[CM_NKEYS];
		int kw_target[CM_NKEYS];
		unsigned int kw_raw[CM_NKEYS];

		if (step_fail || !hmi_ok) {
			fprintf(sum, "FLIP_RESULT code=4 ladder_failed\n");
			flip_code = 4;
		} else if (!sig_known || !sig_ok) {
			fprintf(sum, "FLIP_RESULT code=4 consistency_gate\n");
			flip_code = 4;
		} else if (strcmp(flip_mode, "read") == 0) {
			/* v2.7b: FS PROBE = reads + identical-byte write
			 * test.  The ladder proved the write path; the
			 * coding flip runs only in aktiv/revert modes. */
			fprintf(sum,
			    "WRITETEST ok - identical-byte writes verified, "
			    "no coding change\n");
			fprintf(sum,
			    "FSRESULT READ_OK btld=%s sigdiag=HIT "
			    "writes=identical_only\n",
			    detected != NULL ? detected : "none");
			flip_code = 0;
		} else {
			unsigned int kv;
			int choice[CM_NVALS];
			int is_set;

			is_set = strcmp(flip_mode, "set") == 0;
			is_revert = strcmp(flip_mode, "revert") == 0;
			ntargets = 0;
			memset(choice, 0, sizeof choice);
			if (is_set) {
				if (flip_restrict == NULL ||
				    cm_parse_choices(flip_restrict, choice) != 0) {
					fprintf(sum,
					    "FLIP_ABORTED gate=choices\n");
					flip_code = 4;
				} else if (cm_choices_needed(bk_store[0],
				    bk_len[0], choice))
					ntargets = 1;
			} else {
				for (ki = 0; ki < CM_NKEYS; ki++) {
					kv = cm_field_value(
					    bk_store[0][CM_KEYS[ki].byte_off],
					    CM_KEYS[ki].mask);
					kw_state[ki] = (kv != 0) ? 1 : 0;
					kw_raw[ki] = kv;
					kw_target[ki] =
					    (is_revert ? kv == 1 : kv == 0) ? 1 : 0;
					if (kw_target[ki] != 0)
						ntargets++;
				}
				if (flip_restrict != NULL && ntargets != 0)
					ntargets = kw_restrict(flip_restrict,
					    kw_target, sum);
			}
			if (flip_code < 0) {
			fprintf(sum, "FLIP_STATES mode=%s", flip_mode);
			if (is_set) {
				for (ki = 0; ki < CM_NVALS; ki++)
					fprintf(sum, " %s=%s", cm_name6(ki),
					    cm_field_name(cm_name6(ki),
					    cm_value6(bk_store[0], ki)));
			} else {
				for (ki = 0; ki < CM_NKEYS; ki++)
					fprintf(sum, " %s=%s", CM_KEYS[ki].name,
					    cm_field_name(CM_KEYS[ki].name,
					    kw_raw[ki]));
			}
			fprintf(sum, "\n");
			nk = (detected != NULL) ? key_for(FS_NCDKEYS,
			    FS_NCDKEYS_COUNT, detected) : NULL;
			fprintf(sum,
			    "FLIP mode=%s btld=%s targets=%d\n", flip_mode,
			    detected != NULL ? detected : "none", ntargets);
			if (ntargets == 0) {
				flip_code = 6;
				fprintf(sum,
				    "FLIP_RESULT code=6 skipped %s "
				    "(nothing written)\n",
				    is_set ? "choices_match" :
				    (is_revert ? "nothing_activ" :
				    "already_aktiv"));
			} else if (nk == NULL) {
				fprintf(sum, "FLIP_ABORTED gate=key btld=%s\n",
				    detected != NULL ? detected : "none");
				flip_code = 4;
			} else if (bk_len[1] != 132) {
				fprintf(sum, "FLIP_ABORTED gate=sig_len %d\n",
				    bk_len[1]);
				flip_code = 4;
			} else {
				/* new 648 B: flipped HMI + the other five
				 * blocks (from FILES, proven == diag) in
				 * diag order. */
				memcpy(newblk, bk_store[0], (size_t)bk_len[0]);
				nparams = 0;
				if (is_set) {
					unsigned char before_set[BLOCK_MAX];

					memcpy(before_set, newblk,
					    (size_t)bk_len[0]);
					nparams = cm_patch_choices(newblk,
					    choice);
					for (ki = 0; ki < CM_NVALS; ki++) {
						int off = cm_byte6(ki);
						if (choice[ki] != 0 &&
						    choice[ki] != 1)
							continue;
						if (before_set[off] ==
						    newblk[off])
							continue;
						fprintf(sum,
						    "FLIP_PARAM %s byte%d %02x->%02x\n",
						    cm_name6(ki), off,
						    before_set[off],
						    newblk[off]);
					}
				} else {
				for (ki = 0; ki < CM_NKEYS; ki++) {
					unsigned char oldb, newb;
					if (kw_target[ki] == 0)
						continue;
					oldb = newblk[CM_KEYS[ki].byte_off];
					if (is_revert)
						newb = (unsigned char)(oldb &
						    ~CM_KEYS[ki].mask);
					else
						newb = (unsigned char)(oldb |
						    (1u << cm_field_shift(
						    CM_KEYS[ki].mask)));
					newblk[CM_KEYS[ki].byte_off] = newb;
					fprintf(sum,
					    "FLIP_PARAM %s byte%d %02x->%02x\n",
					    CM_KEYS[ki].name,
					    CM_KEYS[ki].byte_off, oldb, newb);
					nparams++;
				}
				}
				memcpy(new648, newblk, (size_t)bk_len[0]);
				newpos = bk_len[0];
				for (bi = 0; bi < 5 && flip_code < 0; bi++) {
					if ((int)strlen(eeprom_root) +
					    (int)strlen(fx_dev[bi]) + 2 >=
					    (int)sizeof(dpath)) {
						fprintf(sum,
						    "FLIP_ABORTED gate=path_too_long\n");
						flip_code = 4;
						break;
					}
					sprintf(dpath, "%s/%s", eeprom_root,
					    fx_dev[bi]);
					rd_n = hmi_read(dpath, fx,
					    (int)sizeof(fx));
					if (rd_n != fx_len[bi]) {
						fprintf(sum,
						    "FLIP_ABORTED gate=filelen %s bytes=%d want=%d\n",
						    fx_dev[bi], rd_n, fx_len[bi]);
						flip_code = 4;
						break;
					}
					if (newpos + rd_n > (int)sizeof(new648)) {
						fprintf(sum,
						    "FLIP_ABORTED gate=blob_overflow\n");
						flip_code = 4;
						break;
					}
					memcpy(new648 + newpos, fx, (size_t)rd_n);
					newpos += rd_n;
				}
				if (flip_code < 0) {
					/* append CAF_ID (bk_store[3],
					 * bk_len[3] bytes) after the five
					 * blocks to complete the 648 B
					 * signature input. */
					if (newpos + bk_len[3] >
					    (int)sizeof(new648)) {
						fprintf(sum,
						    "FLIP_ABORTED gate=blob_overflow\n");
						flip_code = 4;
					} else {
						memcpy(new648 + newpos,
						    bk_store[3],
						    (size_t)bk_len[3]);
						newpos += bk_len[3];
					}
				}
				if (flip_code < 0 && newpos != 648) {
					fprintf(sum,
					    "FLIP_ABORTED gate=blob bytes=%d want=648\n",
					    newpos);
					flip_code = 4;
				}
				if (flip_code < 0) {
					fs_md5(new648, 648, vmd5);
					fprintf(sum,
					    "FLIPDBG md5(new648) = "
					    "%02x%02x%02x%02x%02x%02x%02x%02x"
					    "%02x%02x%02x%02x%02x%02x%02x%02x\n",
					    vmd5[0], vmd5[1], vmd5[2], vmd5[3],
					    vmd5[4], vmd5[5], vmd5[6], vmd5[7],
					    vmd5[8], vmd5[9], vmd5[10],
					    vmd5[11], vmd5[12], vmd5[13],
					    vmd5[14], vmd5[15]);
					rc = fs_ncd_sign(nk, new648, 648,
					    newsig, &newlen);
					if (rc != 0 || newlen != 132) {
						fprintf(sum,
						    "FLIP_ABORTED gate=sign rc=%d len=%d\n",
						    rc, newlen);
						flip_code = 4;
					}
				}
				if (flip_code < 0) {
					fprintf(sum,
					    "FLIPDBG newsig header = "
					    "%02x%02x%02x%02x data[0..7]="
					    "%02x%02x%02x%02x%02x%02x%02x%02x\n",
					    newsig[0], newsig[1], newsig[2],
					    newsig[3], newsig[4], newsig[5],
					    newsig[6], newsig[7], newsig[8],
					    newsig[9], newsig[10], newsig[11]);
				}
				if (flip_code < 0 &&
				    fs_hex_to_bytes(nk->n, nb, nk->nbytes) != 0) {
					fprintf(sum, "FLIP_ABORTED gate=key_hex\n");
					flip_code = 4;
				}
				if (flip_code < 0) {
					for (i2 = 0; i2 < 16; i2++)
						vr[i2] = vmd5[15 - i2];
					if (sig_parse(newsig, newlen, 0,
					    vout) != 0) {
						fprintf(sum,
						    "FLIP_ABORTED gate=newsig_parse\n");
						flip_code = 4;
					} else {
						fprintf(sum,
						    "FLIPDBG sig_parse ok s_be[0..7]="
						    "%02x%02x%02x%02x%02x%02x%02x%02x\n",
						    vout[0], vout[1], vout[2],
						    vout[3], vout[4], vout[5],
						    vout[6], vout[7]);
					}
				}
				if (flip_code < 0) {
					dbe[0] = 3;
					rc = fs_modexp(nb, nk->nbytes,
					    dbe, 1, vout, nk->nbytes, vexp,
					    nk->nbytes);
					if (rc != 0) {
						fprintf(sum,
						    "FLIP_ABORTED gate=preverify_modexp rc=%d\n",
						    rc);
						flip_code = 4;
					} else {
						fprintf(sum,
						    "FLIPDBG modexp ok vexp[112..127]="
						    "%02x%02x%02x%02x%02x%02x%02x%02x"
						    "%02x%02x%02x%02x%02x%02x%02x%02x\n",
						    vexp[nk->nbytes - 16],
						    vexp[nk->nbytes - 15],
						    vexp[nk->nbytes - 14],
						    vexp[nk->nbytes - 13],
						    vexp[nk->nbytes - 12],
						    vexp[nk->nbytes - 11],
						    vexp[nk->nbytes - 10],
						    vexp[nk->nbytes - 9],
						    vexp[nk->nbytes - 8],
						    vexp[nk->nbytes - 7],
						    vexp[nk->nbytes - 6],
						    vexp[nk->nbytes - 5],
						    vexp[nk->nbytes - 4],
						    vexp[nk->nbytes - 3],
						    vexp[nk->nbytes - 2],
						    vexp[nk->nbytes - 1]);
					}
				}
				if (flip_code < 0) {
					fprintf(sum,
					    "FLIPDBG memcmp vexp[n-16..n-1] vs vr: "
					    "vexp=");
					    { int ci; for (ci = nk->nbytes - 16;
					    ci < nk->nbytes; ci++)
					    fprintf(sum, "%02x", vexp[ci]);
					    fprintf(sum, " vr=");
					    for (ci = 0; ci < 16; ci++)
					    fprintf(sum, "%02x", vr[ci]);
					    fprintf(sum, "\n"); }
				}
				if (flip_code < 0) {
					if (memcmp(vexp + nk->nbytes - 16,
					    vr, 16) != 0) {
						fprintf(sum,
						    "FLIP_ABORTED gate=preverify_mismatch\n");
						flip_code = 4;
					} else {
						fprintf(sum,
						    "FLIP newsig pre-verified (%d B; e=3 self-check + s^3==MD5) - writes begin\n",
						    newlen);
					}
				}
				/* writes: Cod_Backup/HMI -> Signature ->
				 * Cod_Master/HMI (FSERIESBMWCIC order),
				 * each fresh-verified via a new open. */
				if (flip_code < 0) {
					if ((int)strlen(eeprom_root) + 40 >=
					    (int)sizeof(cpath)) {
						fprintf(sum,
						    "FLIP_ABORTED gate=cpath_too_long\n");
						flip_code = 4;
					} else {
						sprintf(cpath,
						    "%s/Coding/Cod_Backup/HMI",
						    eeprom_root);
					}
				}
				if (flip_code < 0) {
					rc = write_verify(sum, cpath, newblk,
					    bk_len[0]);
					if (rc == 0) {
						flip_wrote++;
						rc = write_verify(sum, spath,
						    newsig, 132);
						if (rc == 0) {
							flip_wrote++;
							rc = write_verify(sum,
							    hpath, newblk,
							    bk_len[0]);
							if (rc == 0)
								flip_wrote++;
						}
					}
					if (rc != 0) {
						flip_code = (rc == -1) ? 2 : 5;
					}
				}
				if (flip_code < 0) {
					/* devctl flush on the master fd. */
					fd = open(hpath, O_WRONLY);
					if (fd < 0)
						fd = open(hpath, O_RDWR);
					if (fd >= 0) {
						flush2 = flush_devctl(fd);
						close(fd);
					}
					fprintf(sum,
					    "FLIP flush devctl=0xc0050504 rc=%d (%s)\n",
					    flush2,
					    flush2 == 0 ? "ok" :
					    "failed/unavailable");
					rd_n = hmi_read(hpath, back,
					    (int)sizeof(back));
					if (rd_n != bk_len[0] ||
					    memcmp(back, newblk,
					    (size_t)bk_len[0]) != 0)
						flip_code = 5;
					rd_n = hmi_read(spath, back,
					    (int)sizeof(back));
					if (rd_n != 132 || memcmp(back,
					    newsig, 132) != 0)
						flip_code = 5;
					rd_n = hmi_read(cpath, back,
					    (int)sizeof(back));
					if (rd_n != bk_len[0] ||
					    memcmp(back, newblk,
					    (size_t)bk_len[0]) != 0)
						flip_code = 5;
				}
				if (flip_code < 0) {
					/* diag read-back: does the live diag
					 * view show the flip immediately,
					 * or does the unit need the reboot
					 * to consume it?  Evidence either
					 * way. */
					fuds[0] = 0x22;
					fuds[1] = 0x30;
					fuds[2] = 0x00;
					if (mkdir_step(outdir,
					    "flip-3000") == 0) {
						rc = exchange(host, port,
						    timeout_ms, outdir,
						    "flip-3000", fuds, 3, 0x62,
						    &resp, sum);
					if (rc == 0 && resp.svc == 0x62 &&
					    resp.n >= 2 + bk_len[0]) {
						int diff = -1;
						int cb;
						for (cb = 0; cb < bk_len[0];
						    cb++)
							if (resp.data[2 + cb] !=
							    newblk[cb]) {
								diff = cb;
								break;
							}
						flip_consumed =
						    (diff < 0) ? 1 : 0;
						if (diff < 0)
							fprintf(sum,
							    "FLIP diag_readback bytes=%d consumed=yes\n",
							    bk_len[0]);
						else
							fprintf(sum,
							    "FLIP diag_readback bytes=%d consumed=no first_diff=byte%d got=%02x want=%02x\n",
							    bk_len[0], diff,
							    resp.data[2 + diff],
							    newblk[diff]);
					} else {
							fprintf(sum,
							    "FLIP diag_readback nrc=%d (no reply - evidence only)\n",
							    resp.nrc);
						}
					}
					/* 31 01 0F 01 CheckCodingSignature:
					 * E-Sys runs it inside the coding
					 * session; from default it may
					 * refuse.  Evidence only. */
					if (mkdir_step(outdir,
					    "flip-sigcheck") == 0) {
						fuds[0] = 0x31;
						fuds[1] = 0x01;
						fuds[2] = 0x0F;
						fuds[3] = 0x01;
						rc = exchange(host, port,
						    timeout_ms, outdir,
						    "flip-sigcheck", fuds, 4,
						    0x71, &resp, sum);
						fprintf(sum,
						    "FLIP sigcheck svc=%02x nrc=%d (evidence only)\n",
						    resp.svc, resp.nrc);
					}
				}
				if (flip_code < 0) {
					flip_code = 1;
					if (is_revert)
						fprintf(sum,
						    "REVERT_RESULT code=1 revert_ok params=%d consumed=%s\n",
						    nparams,
						    flip_consumed == 1 ? "yes" :
						    (flip_consumed == 0 ? "no" :
						    "unread"));
					else
						fprintf(sum,
						    "FLIP_RESULT code=1 flip_ok mode=%s params=%d consumed=%s\n",
						    is_set ? "set" : "aktiv",
						    nparams,
						    flip_consumed == 1 ? "yes" :
						    (flip_consumed == 0 ? "no" :
						    "unread"));
					/* arm the apply: the launcher
					 * reboots the CIC after menu exit
					 * (unmounts the stick first) - the
					 * proven apply step. */
					fd = open("/tmp/codingmenu.reboot",
					    O_WRONLY | O_CREAT | O_TRUNC,
					    0644);
					if (fd >= 0) {
						const char *armmsg =
						    is_revert ?
						    "REVERT_OK\n" :
						    (is_set ? "FLIP_OK set\n" :
						    "FLIP_OK aktiv\n");
						if (write_all(fd,
						    (const unsigned char *)
						    armmsg,
						    (int)strlen(armmsg)) != 0)
							fprintf(sum,
							    "REBOOT_ARM write failed\n");
						close(fd);
						fprintf(sum,
						    "REBOOT_ARMED /tmp/codingmenu.reboot - CIC reboots after menu exit to apply\n");
					} else {
						fprintf(sum,
						    "REBOOT_ARM_FAILED errno=%d - apply manually via ignition cycle\n",
						    errno);
					}
				}
			}
			}
		}
		/* Flip restore: any refused/failed write after the first
		 * successful one must be rolled back to the pre-run state
		 * (Cod_Backup/HMI + Signature + Cod_Master/HMI), then
		 * verified, then flushed. */
		if (flip_code == 2 || flip_code == 3 || flip_code == 5) {
			fprintf(sum, "FLIP_RESTORE begin (wrote=%d)\n",
			    flip_wrote);
			fd = open(cpath, O_WRONLY);
			if (fd >= 0) {
				rc = write_all(fd, bk_store[4], bk_len[4]);
				close(fd);
				rd_n = hmi_read(cpath, back,
				    (int)sizeof(back));
				if (rd_n == bk_len[4] && memcmp(back,
				    bk_store[4], (size_t)bk_len[4]) == 0)
					fprintf(sum,
					    "FLIP_RESTORE Cod_Backup/HMI ok\n");
				else {
					fprintf(sum,
					    "FLIP_RESTORE Cod_Backup/HMI FAILED\n");
					flip_restored = -1;
				}
			} else {
				fprintf(sum, "FLIP_RESTORE open %s errno=%d\n",
				    cpath, errno);
				flip_restored = -1;
			}
			fd = open(spath, O_WRONLY);
			if (fd >= 0) {
				rc = write_all(fd, bk_store[1], 132);
				close(fd);
				rd_n = hmi_read(spath, back, (int)sizeof(back));
				if (rd_n == 132 && memcmp(back, bk_store[1],
				    132) == 0)
					fprintf(sum, "FLIP_RESTORE Signature ok\n");
				else {
					fprintf(sum, "FLIP_RESTORE Signature FAILED\n");
					flip_restored = -1;
				}
			} else {
				fprintf(sum, "FLIP_RESTORE open %s errno=%d\n",
				    spath, errno);
				flip_restored = -1;
			}
			fd = open(hpath, O_WRONLY);
			if (fd >= 0) {
				rc = write_all(fd, bk_store[0], bk_len[0]);
				close(fd);
				rd_n = hmi_read(hpath, back, (int)sizeof(back));
				if (rd_n == bk_len[0] && memcmp(back,
				    bk_store[0], (size_t)bk_len[0]) == 0)
					fprintf(sum, "FLIP_RESTORE Cod_Master/HMI ok\n");
				else {
					fprintf(sum, "FLIP_RESTORE Cod_Master/HMI FAILED\n");
					flip_restored = -1;
				}
			} else {
				fprintf(sum, "FLIP_RESTORE open %s errno=%d\n",
				    hpath, errno);
				flip_restored = -1;
			}
			flush2 = -2;
			fd = open(hpath, O_RDONLY);
			if (fd >= 0) {
				flush2 = flush_devctl(fd);
				close(fd);
			}
			fprintf(sum, "FLIP_RESTORE done restored=%s flush=%d\n",
			    flip_restored == 0 ? "yes" : "NO", flush2);
			flip_code = (flip_restored == 0) ? 3 : 5;
		}
	}


	/* Restore on any verify failure after a successful write. */
	if (step_fail && wrote > 0) {
		fd = open(hpath, O_WRONLY);
		if (fd >= 0) {
			rc = write_all(fd, bk_store[0], bk_len[0]);
			close(fd);
			rd_n = hmi_read(hpath, back, (int)sizeof(back));
			restored = (rc == 0 && rd_n == bk_len[0] &&
			    memcmp(back, bk_store[0], (size_t)bk_len[0]) == 0);
			fprintf(sum, "FILEWRITE restore %s bytes=%d\n",
			    restored ? "verified" : "FAILED", bk_len[0]);
		} else {
			fprintf(sum, "FILEWRITE restore FAILED open errno=%d\n", errno);
		}
	}

	if (step_fail) {
		verdict = restored ? 3 : 5;
		fprintf(sum, "FILEWRITE_RESULT code=%d %s\n", verdict,
		    restored ? "verify_fail_restored" : "verify_fail");
	} else {
		verdict = 1;
		fprintf(sum,
		    "FILEWRITE_RESULT code=1 ok writes=%d changed=0 flush=%s "
		    "consistency=%s\n", wrote,
		    flush_rc == 0 ? "ok" : "unavailable",
		    hmi_ok ? (sig_known ? (sig_ok ? "ok" : "DIVERGENT") :
		    "sig_unchecked") : "HMI_DIVERGENT");
	}
	return verdict;
}

int
main(int argc, char **argv)
{
	const char *host;
	const char *outdir;
	const char *verdict = "ERROR";
	const char *detected = NULL;
	const char *unlocked_key = NULL;
	const char *unlocked_tid = NULL;
	unsigned long port_ul;
	unsigned long timeout_ul;
	int port;
	int timeout_ms;
	int rc;
	int session = 0;                /* 0 none, 3 extended, 6 coding, 41 legacy */
	int sa_attempts = 0;
	int seeds_ok = 0;
	int consec35 = 0;
	int consec22 = 0;
	int sa_stop = 0;
	int fa_n = 0;
	int fa_nrc = -1;
	unsigned char fa_rec[600];
	int nrc41 = -1;
	int nrc03 = -1;
	int nrc06 = -1;
	int pos06 = 0;
	int unlocked_lev = 0;
	int nrc_sa_last = -1;
	int block_n = 0;
	int unlocked = 0;
	int wrote = 0;
	unsigned char block[BLOCK_MAX];
	unsigned char uds[640];
	unsigned char payload[FS_MAXMOD + 4];
	unsigned char after[BLOCK_MAX];
	int after_n = 0;
	unsigned char ncd640[648];      /* 0x3000..0x3005 concat (640 B) */
	int ncd640_n = 0;
	unsigned char cafid[16];        /* CAF_ID, DID 0x3400 */
	int cafid_n = 0;
	unsigned char sig132[136];      /* stored Signature, DID 0x3401 */
	int sig132_n = 0;
	int sigdiag_hit = 0;
	int sigdiag_tried = 0;
	const char *sigdiag_key = "none";
	int fw_verdict = 0;
	int recon_hits = 0;
	int recon_sig = 0;
	int recon_hit = 0;
	int recon_tried = 0;
	struct presp resp;
	char path[512];
	const char *flip_mode;
	const char *flip_restrict;
	FILE *sum;

	signal(SIGPIPE, SIG_IGN);
	if (argc != 5 && argc != 6 && argc != 7) {
		printf("USAGE diag_probe host port timeout_ms outdir "
		    "[mode] [keywords]\n");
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
	/* Optional flip mode.  Missing argv[5] or "read" is FS PROBE:
	 * reads, eeprom walk, dumps.  SA, identical 2E, and the ladder
	 * run only in "aktiv", "revert", and "set".  Optional argv[6]
	 * is a keyword restrict list, or the set choices string. */
	flip_mode = "read";
	flip_restrict = NULL;
	if (argc >= 6)
		flip_mode = argv[5];
	if (argc >= 7)
		flip_restrict = argv[6];
	if (strcmp(flip_mode, "aktiv") != 0 &&
	    strcmp(flip_mode, "revert") != 0 &&
	    strcmp(flip_mode, "set") != 0 &&
	    strcmp(flip_mode, "read") != 0) {
		printf("USAGE bad_mode (read|aktiv|revert|set)\n");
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
	fprintf(sum, "diag_probe host=%s port=%d\n", host, port);
	fprintf(sum, "probe_version=2.7b esysread=1 sigdiag=1 persist=1 "
	    "recon=1 selfcheck=1 filewrite=1 marker=optout flip=multi_param "
	    "revert=1 fsprobe=read_only debug=1 fa_tgt=%02x "
	    "fa_did=%04x\n", VCM_ADDR, DID_FA);
	fprintf(sum, "port_only=6801 expected_by_stick\n");
	fprintf(sum, "no_eeprom_write=1 no_flash_write=1 no_reboot=1\n");
	fprintf(sum, "write_identical_block=%d\n",
	    strcmp(flip_mode, "read") != 0);
	fprintf(sum, "keys_l3=%d keys_l4=%d\n", FS_KEYS_COUNT, FS_KEYS_L4_COUNT);

	/*
	 * v2.3 flow = the E-Sys shape from the SUCCESSWRITE trace:
	 * READS FIRST, in the default session (E-Sys read SVK/CPS/blocks
	 * at 20:14 with no session active - reads need no session), then
	 * the tight session+security burst at the END on the SAME
	 * persistent socket (E-Sys: 10 03 -> 10 41 -> 27 01 -> writes all
	 * within ~2 s on one TCP connection; every probe version before
	 * v2.3 reconnected per step, so the 10 03 session was already
	 * lost when 10 41 was sent - link loss drops UDS to the default
	 * session, which explains every 0x22/0x7F refusal in the old
	 * dumps).
	 */

	/* 1. activeSessionState: session, lock state, energy mode, in the
	 * default session before anything else. */
	if (mkdir_step(outdir, "id-sessstate") == 0) {
		uds[0] = 0x22;
		uds[1] = 0xF1;
		uds[2] = 0x00;
		rc = exchange(host, port, timeout_ms, outdir, "id-sessstate",
		    uds, 3, 0x62, &resp, sum);
		if (rc == 0 && resp.svc == 0x62 && resp.n >= 1) {
			int k;
			int m = resp.n < 8 ? resp.n : 8;

			fprintf(sum, "SESSSTATE before=");
			for (k = 0; k < m; k++)
				fprintf(sum, "%02x", resp.data[k]);
			fprintf(sum, "\n");
		} else {
			fprintf(sum, "SESSSTATE before nrc=%d\n", resp.nrc);
		}
	}

	/* 2. SVK read: raw evidence + BTLD scan. */
	if (mkdir_step(outdir, "id-svk") != 0) {
		fprintf(sum, "STOP mkdir_id_svk\n");
		fclose(sum);
		return 1;
	}
	uds[0] = 0x22;
	uds[1] = 0xF1;
	uds[2] = 0x01;
	rc = exchange(host, port, timeout_ms, outdir, "id-svk", uds, 3, 0x62,
	    &resp, sum);
	if (rc == 0 && resp.svc == 0x62 && resp.n >= 2)
		detected = detect_btld(resp.data, resp.n, sum);
	fprintf(sum, "SVK bytes=%d detected=%s\n",
	    (rc == 0 && resp.svc == 0x62) ? resp.n : 0,
	    detected != NULL ? detected : "none");

	/* 6b. CPS before the blocks - the E-Sys Read-Coding-Data order
	 * (SUCCESSWRITE trace: 22 F1 01, 22 37 FE, then 30 00..05,
	 * 34 00, 34 01). */
	if (mkdir_step(outdir, "read-cps") == 0) {
		uds[0] = 0x22;
		uds[1] = (unsigned char)((DID_CPS >> 8) & 0xff);
		uds[2] = (unsigned char)(DID_CPS & 0xff);
		rc = exchange(host, port, timeout_ms, outdir, "read-cps", uds,
		    3, 0x62, &resp, sum);
		fprintf(sum, "READCPS bytes=%d nrc=%d\n",
		    (rc == 0 && resp.svc == 0x62) ? resp.n - 2 : 0, resp.nrc);
	}

	/* 7. Read the current coding block (also the write-test source). */
	if (mkdir_step(outdir, "read-3000") != 0) {
		fprintf(sum, "STOP mkdir_read_3000\n");
		fclose(sum);
		return 1;
	}
	uds[0] = 0x22;
	uds[1] = 0x30;
	uds[2] = 0x00;
	rc = exchange(host, port, timeout_ms, outdir, "read-3000", uds, 3,
	    0x62, &resp, sum);
	if (rc == 0 && resp.svc == 0x62 && resp.n >= 2) {
		block_n = resp.n - 2;
		if (block_n > BLOCK_MAX)
			block_n = BLOCK_MAX;
		memcpy(block, resp.data + 2, (size_t)block_n);
	}
	fprintf(sum, "READ3000 bytes=%d nrc=%d\n", block_n, resp.nrc);
	if (block_n > 0 && block_n <= (int)sizeof(ncd640)) {
		memcpy(ncd640, block, (size_t)block_n);
		ncd640_n = block_n;
	}

	/*
	 * 8. The rest of the E-Sys coding-data read: neighbouring NCD
	 * blocks (the codingData DID range is 0x3000-0x37FD per the ODX
	 * CD_DOP; the NCD set per the SUCCESSWRITE trace is
	 * 3000..3005 = 640 B), the CAF_ID (0x3400, part of the signed
	 * blob) and the stored coding Signature (0x3401, 132 B).  All
	 * captured for SIGDIAG.  Best effort only.
	 */
	{
		int extra_did[7] = { 0x3001, 0x3002, 0x3003, 0x3004, 0x3005,
		    0x3400, 0x3401 };
		const char *extra_name[7] = { "read-3001", "read-3002",
		    "read-3003", "read-3004", "read-3005", "read-3400",
		    "read-3401" };
		int i;
		int rn;

		for (i = 0; i < 7; i++) {
			if (mkdir_step(outdir, extra_name[i]) != 0)
				continue;
			uds[0] = 0x22;
			uds[1] = (unsigned char)(extra_did[i] >> 8);
			uds[2] = (unsigned char)(extra_did[i] & 0xff);
			rc = exchange(host, port, timeout_ms, outdir,
			    extra_name[i], uds, 3, 0x62, &resp, sum);
			rn = (rc == 0 && resp.svc == 0x62) ? resp.n - 2 : 0;
			fprintf(sum, "READXTRA did=%04x bytes=%d nrc=%d\n",
			    extra_did[i], rn, resp.nrc);
			if (rn <= 0)
				continue;
			if (extra_did[i] >= 0x3001 && extra_did[i] <= 0x3005 &&
			    ncd640_n + rn <= (int)sizeof(ncd640)) {
				memcpy(ncd640 + ncd640_n, resp.data + 2,
				    (size_t)rn);
				ncd640_n += rn;
			} else if (extra_did[i] == 0x3400 &&
			    rn <= (int)sizeof(cafid)) {
				memcpy(cafid, resp.data + 2, (size_t)rn);
				cafid_n = rn;
			} else if (extra_did[i] == 0x3401 &&
			    rn <= (int)sizeof(sig132)) {
				memcpy(sig132, resp.data + 2, (size_t)rn);
				sig132_n = rn;
			}
		}
	}

	/*
	 * 8b. SIGDIAG: zero-write key proof over diag.  Verifies the
	 * stored Signature against the coding data just read, using the
	 * recovered NCD key for the detected BTLD.  A HIT proves the key
	 * provenance end-to-end on the car without SecurityAccess and
	 * without writing anything; it also proves the reads captured a
	 * consistent coding set.
	 */
	{
		unsigned char blob648[648];
		int blob_n = 0;

		if (ncd640_n == 640 && cafid_n > 0 &&
		    cafid_n <= (int)sizeof(cafid)) {
			memcpy(blob648, ncd640, (size_t)ncd640_n);
			memcpy(blob648 + ncd640_n, cafid, (size_t)cafid_n);
			blob_n = ncd640_n + cafid_n;
		}
		sigdiag(sum, detected, blob648, blob_n, sig132, sig132_n,
		    &sigdiag_hit, &sigdiag_tried, &sigdiag_key);
		fprintf(sum, "SIGDIAG result=%s key=%s tried=%d\n",
		    sigdiag_hit ? "HIT" : (blob_n == 648 && sig132_n >= 132 ?
		    "miss" : "incomplete"), sigdiag_key, sigdiag_tried);
	}

	/* 8c. Two more E-Sys evidence reads (both answered on the car in
	 * the SUCCESSWRITE trace): F1 86 activeDiagnosticSession (E-Sys's
	 * post-reset ping DID - shows which session the ECU thinks it is
	 * in) and 25 04 flashTimingParameter (E-Sys's authenticate read). */
	if (mkdir_step(outdir, "read-f186") == 0) {
		uds[0] = 0x22;
		uds[1] = 0xF1;
		uds[2] = 0x86;
		rc = exchange(host, port, timeout_ms, outdir, "read-f186",
		    uds, 3, 0x62, &resp, sum);
		fprintf(sum, "READF186 bytes=%d nrc=%d\n",
		    (rc == 0 && resp.svc == 0x62) ? resp.n - 2 : 0, resp.nrc);
	}
	if (mkdir_step(outdir, "read-2504") == 0) {
		uds[0] = 0x22;
		uds[1] = 0x25;
		uds[2] = 0x04;
		rc = exchange(host, port, timeout_ms, outdir, "read-2504",
		    uds, 3, 0x62, &resp, sum);
		fprintf(sum, "READ2504 bytes=%d nrc=%d\n",
		    (rc == 0 && resp.svc == 0x62) ? resp.n - 2 : 0, resp.nrc);
	}

	/*
	 * 8d. FA read + activate (vehicle level, evidence only).  The
	 * SUCCESSWRITE trace proved a coding write needs NO FA write
	 * (MCD3_WriteFAtoVCM never ran; E-Sys only read FA at the start),
	 * and both car runs showed tgt=0x10 never answers from the local
	 * socket.  Kept as one cheap channel check; activation = write
	 * the identical record just read, never invented bytes.
	 */
	if (mkdir_step(outdir, "fa-read") == 0) {
		uds[0] = 0x22;
		uds[1] = (unsigned char)((DID_FA >> 8) & 0xff);
		uds[2] = (unsigned char)(DID_FA & 0xff);
		rc = exchange_tgt(host, port, timeout_ms, outdir, "fa-read",
		    uds, 3, 0x62, &resp, sum, VCM_ADDR);
		fa_n = resp.n;         /* record bytes after 62 3F 06 */
		fa_nrc = resp.nrc;
		if (rc == 0 && resp.svc == 0x62 && resp.n >= 1) {
			int k;
			int m = fa_n < 16 ? fa_n : 16;

			memcpy(fa_rec, resp.data, (size_t)fa_n);
			fprintf(sum, "FA_READ bytes=%d head=", fa_n);
			for (k = 0; k < m; k++)
				fprintf(sum, "%02x", resp.data[k]);
			fprintf(sum, "\n");
		} else {
			fa_n = 0;
			fprintf(sum, "FA_READ nrc=%d (VCM 0x10 unreachable "
			    "or FA refused)\n", fa_nrc);
		}
	}
	if (strcmp(flip_mode, "read") == 0) {
		fprintf(sum, "FA_ACTIVATE skipped read_mode=1\n");
	} else if (fa_n > 0 && mkdir_step(outdir, "fa-activate") == 0) {
		/* WDBI request = 2E + (RDBI response payload verbatim:
		 * DID + data record).  fa_rec holds resp.data, which
		 * already starts with the DID echo. */
		uds[0] = 0x2E;
		memcpy(uds + 1, fa_rec, (size_t)fa_n);
		rc = exchange_tgt(host, port, timeout_ms, outdir,
		    "fa-activate", uds, 1 + fa_n, 0x6E, &resp, sum, VCM_ADDR);
		fprintf(sum, "FA_ACTIVATE nrc=%d wrote=%d\n", resp.nrc,
		    rc == 0 && resp.svc == 0x6E ? fa_n : 0);
	}

	/*
	 * 9. THE SESSION BURST - the part every earlier probe run lost.
	 * 10 03 and 10 41 now run back-to-back on the SAME persistent
	 * socket (E-Sys: 22 ms apart), and SecurityAccess follows within
	 * seconds, so the session never drops to default in between.
	 * codingSession 0x41 per ODX compu row DSC_CODS_41 (the
	 * texttable-index misread 0x06 is sent only as evidence if 0x41
	 * is refused; it answered 0x12 subFunctionNotSupported on the
	 * BTProbeV2 car).
	 */
	if (mkdir_step(outdir, "session-extended") != 0) {
		fprintf(sum, "STOP mkdir_session_extended\n");
		fclose(sum);
		return 1;
	}
	uds[0] = 0x10;
	uds[1] = 0x03;
	rc = exchange(host, port, timeout_ms, outdir, "session-extended", uds,
	    2, 0x50, &resp, sum);
	if (rc != 0) {
		verdict = "NO_REPLY";
		fprintf(sum, "PROBE_RESULT %s\n", verdict);
		fclose(sum);
		printf("PROBE_RESULT %s\n", verdict);
		return 1;
	}
	nrc03 = resp.nrc;
	if (resp.svc == 0x50)
		session = 3;
	fprintf(sum, "SESSION extended pos=%d nrc=%d\n", resp.svc, resp.nrc);

	if (mkdir_step(outdir, "session-coding41") != 0) {
		fprintf(sum, "STOP mkdir_session_coding41\n");
		fclose(sum);
		return 1;
	}
	uds[0] = 0x10;
	uds[1] = 0x41;
	rc = exchange(host, port, timeout_ms, outdir, "session-coding41", uds,
	    2, 0x50, &resp, sum);
	if (rc != 0) {
		verdict = "NO_REPLY";
		fprintf(sum, "PROBE_RESULT %s\n", verdict);
		fclose(sum);
		printf("PROBE_RESULT %s\n", verdict);
		return 1;
	}
	nrc41 = resp.nrc;
	if (resp.svc == 0x50)
		session = 41;
	fprintf(sum, "SESSION coding41 pos=%d nrc=%d\n", resp.svc, resp.nrc);
	if (session != 41) {
		if (mkdir_step(outdir, "session-coding06") == 0) {
			uds[0] = 0x10;
			uds[1] = 0x06;
			rc = exchange(host, port, timeout_ms, outdir,
			    "session-coding06", uds, 2, 0x50, &resp, sum);
			pos06 = resp.svc;
			nrc06 = resp.nrc;
			if (rc == 0 && resp.svc == 0x50)
				session = 6;
			fprintf(sum, "SESSION coding06 pos=%d nrc=%d\n",
			    pos06, nrc06);
		}
	}

	/* activeSessionState right after the session switch: shows the
	 * session the ECU is actually in and the lock state before SA
	 * (one exchange, well inside any S3 window). */
	if (mkdir_step(outdir, "id-sessstate2") == 0) {
		uds[0] = 0x22;
		uds[1] = 0xF1;
		uds[2] = 0x00;
		rc = exchange(host, port, timeout_ms, outdir, "id-sessstate2",
		    uds, 3, 0x62, &resp, sum);
		if (rc == 0 && resp.svc == 0x62 && resp.n >= 1) {
			int k;
			int m = resp.n < 8 ? resp.n : 8;

			fprintf(sum, "SESSSTATE presa=");
			for (k = 0; k < m; k++)
				fprintf(sum, "%02x", resp.data[k]);
			fprintf(sum, "\n");
		} else {
			fprintf(sum, "SESSSTATE presa nrc=%d\n", resp.nrc);
		}
	}

	if (strcmp(flip_mode, "read") == 0) {
		fprintf(sum, "SA_SKIPPED read_mode=1\n");
		fprintf(sum, "WRITE3000_SKIPPED read_mode=1\n");
		/* Read mode never enters the SA verdict block.  A completed
		 * read-only run matches FSRESULT READ_OK. */
		verdict = "READ_OK";
	} else {
	/*
	 * 9. SecurityAccess.  Valid level pairs per the ODX texttable:
	 * requestSeed 0x01/0x03/0x05 with sendKey 0x02/0x04/0x06.  Key
	 * order: the detected L3 key with the testerId variants -
	 * ff ff ff ff FIRST (the record the SUCCESSWRITE E-Sys trace
	 * actually sent; the earlier variant list lacked it, and the MD5
	 * hash block is testerId || btld || seed, so a wrong testerId
	 * means a wrong key even with an open door) - then the remaining
	 * L3 keys (ffffffff variant), then the L4 key for the detected
	 * BTLD (ffffffff, zeros).  Fresh seed for every attempt.  A 0x22
	 * on the seed is a session/condition refusal, not a wrong key; a
	 * 0x12 means the level does not exist on this ECU (HU_CIC answers
	 * 0x12 for 03/05) and the level is skipped from then on.  Both
	 * cost no lockout; stop after SA_MAX_22 consecutive refused seeds
	 * (any NRC), SA_MAX_35 invalidKey responses in total (wrong keys
	 * are false attempts on the ECU), any delay penalty
	 * (0x24/0x36/0x37), or SA_MAX_SEEDS attempts.
	 */
	{
		const int LEVELS[3] = { 0x01, 0x03, 0x05 };
		int lev_dead[3] = { 0, 0, 0 };
		int cand_key_i;
		int cand_tid_i;
		int lev_i;
		int tmax;
		int lev;
		int keyfn;
		const int sa_probe_only = 1;
		const struct fs_key *k = NULL;
		const struct tid_v *tv = NULL;

		for (cand_key_i = -1;
		    cand_key_i <= FS_KEYS_COUNT && !unlocked && !sa_stop &&
		    sa_attempts < SA_MAX_SEEDS && consec35 < SA_MAX_35 &&
		    consec22 < SA_MAX_22; cand_key_i++) {
			if (cand_key_i == -1) {
				if (detected == NULL)
					continue;
				k = key_for(FS_KEYS, FS_KEYS_COUNT, detected);
				tmax = TIDS_N;  /* all variants, ffffffff
						 * first */
			} else if (cand_key_i < FS_KEYS_COUNT) {
				if (detected != NULL &&
				    strcmp(FS_KEYS[cand_key_i].btld,
				    detected) == 0)
					continue;   /* already tried first */
				k = &FS_KEYS[cand_key_i];
				tmax = 1;       /* ffffffff only */
			} else {
				/* L4 key for the detected BTLD. */
				if (detected == NULL || FS_KEYS_L4_COUNT == 0)
					break;
				k = key_for(FS_KEYS_L4, FS_KEYS_L4_COUNT,
				    detected);
				if (k == NULL)
					break;
				tmax = 2;       /* ffffffff, zeros */
			}
			if (k == NULL)
				continue;
			for (lev_i = 0; lev_i < 3 && !unlocked && !sa_stop &&
			    sa_attempts < SA_MAX_SEEDS && consec35 < SA_MAX_35 &&
			    consec22 < SA_MAX_22; lev_i++) {
				if (lev_dead[lev_i])
					continue;
				lev = LEVELS[lev_i];
				keyfn = lev + 1;
				for (cand_tid_i = 0;
				    cand_tid_i < tmax && !lev_dead[lev_i] &&
				    !unlocked && !sa_stop &&
				    sa_attempts < SA_MAX_SEEDS &&
				    consec35 < SA_MAX_35 && consec22 < SA_MAX_22;
				    cand_tid_i++) {
					char step[32];
					int seed_n;
					int plen = 0;
					int preq;

					tv = &TIDS[cand_tid_i];
					sa_attempts++;
					sprintf(step, "sa01-%02d", sa_attempts);
					if (mkdir_step(outdir, step) != 0)
						continue;
					preq = 0;
					uds[0] = 0x27;
					uds[1] = (unsigned char)lev;
					if (tv->len > 0) {
						memcpy(uds + 2, tv->b,
						    (size_t)tv->len);
						preq = 2 + tv->len;
					} else {
						preq = 2;
					}
					rc = exchange(host, port, timeout_ms,
					    outdir, step, uds, preq, 0x67,
					    &resp, sum);
					if (rc != 0)
						break;
					if (resp.svc != 0x67 || resp.n < 2) {
						fprintf(sum,
						    "SA_SEED attempt=%d level=%02x nrc=%d\n",
						    sa_attempts, lev,
						    resp.nrc);
						if (resp.nrc == 0x12) {
							/* level does not
							 * exist on this ECU */
							lev_dead[lev_i] = 1;
							fprintf(sum,
							    "SA_LEVEL_DEAD level=%02x\n",
							    lev);
						} else if (resp.nrc == 0x24 ||
						    resp.nrc == 0x36 ||
						    resp.nrc == 0x37) {
							sa_stop = 1;
							fprintf(sum,
							    "SA_STOP nrc=%02x\n",
							    resp.nrc);
						} else if (resp.nrc == 0x35) {
							consec35++;
						}
						if (sa_probe_only) {
							/* v2.2: two car
							 * runs proved the
							 * door is gated;
							 * one refusal is
							 * the evidence,
							 * recon matters
							 * more now */
							sa_stop = 1;
							fprintf(sum,
							    "SA_PROBE stop nrc=%d attempts=%d\n",
							    resp.nrc,
							    sa_attempts);
						}
						consec22++;
						continue;
					}
					consec22 = 0;
					seed_n = resp.n - 1; /* minus echo */
					if (seed_n > 8)
						seed_n = 8;
					seeds_ok++;
					fprintf(sum,
					    "SA_SEED attempt=%d level=%02x bytes=%d\n",
					    sa_attempts, lev, seed_n);

					sprintf(step, "sa02-%02d", sa_attempts);
					if (mkdir_step(outdir, step) != 0)
						continue;
					rc = fs_l3_payload(k, tv->b,
					    btld_val(k->btld), resp.data + 1,
					    seed_n, payload, &plen);
					if (rc != 0) {
						fprintf(sum,
						    "SA_KEY_BUILD_FAIL attempt=%d rc=%d btld=%s\n",
						    sa_attempts, rc, k->btld);
						continue;
					}
					uds[0] = 0x27;
					uds[1] = (unsigned char)keyfn;
					memcpy(uds + 2, payload, (size_t)plen);
					rc = exchange(host, port, timeout_ms,
					    outdir, step, uds, 2 + plen, 0x67,
					    &resp, sum);
					if (rc != 0)
						break;
					if (resp.svc == 0x67 && resp.n >= 1 &&
					    resp.data[0] == keyfn) {
						unlocked = 1;
						unlocked_key = k->btld;
						unlocked_tid = tv->name;
						unlocked_lev = lev;
						consec35 = 0;
						fprintf(sum,
						    "SA_UNLOCKED btld=%s testerid=%s attempts=%d level=%02x\n",
						    k->btld, tv->name,
						    sa_attempts, lev);
						break;
					}
					nrc_sa_last = resp.nrc;
					fprintf(sum,
					    "SA_KEY attempt=%d btld=%s testerid=%s nrc=%d level=%02x\n",
					    sa_attempts, k->btld, tv->name,
					    resp.nrc, lev);
					if (resp.nrc == 0x35) {
						consec35++;
						if (consec35 >= SA_MAX_35) {
							sa_stop = 1;
							fprintf(sum,
							    "SA_STOP invalidkey=%d\n",
							    consec35);
						}
					} else if (resp.nrc == 0x24 ||
					    resp.nrc == 0x36 ||
					    resp.nrc == 0x37) {
						sa_stop = 1;
						fprintf(sum, "SA_STOP nrc=%02x\n",
						    resp.nrc);
					}
				}
			}
		}
	}

	if (unlocked) {
		/* Lock state after the accepted sendKey (evidence). */
		if (mkdir_step(outdir, "id-sessstate3") == 0) {
			uds[0] = 0x22;
			uds[1] = 0xF1;
			uds[2] = 0x00;
			rc = exchange(host, port, timeout_ms, outdir,
			    "id-sessstate3", uds, 3, 0x62, &resp, sum);
			if (rc == 0 && resp.svc == 0x62 && resp.n >= 1) {
				int k;
				int m = resp.n < 8 ? resp.n : 8;

				fprintf(sum, "SESSSTATE after=");
				for (k = 0; k < m; k++)
					fprintf(sum, "%02x", resp.data[k]);
				fprintf(sum, "\n");
			} else {
				fprintf(sum, "SESSSTATE after nrc=%d\n",
				    resp.nrc);
			}
		}
		if (block_n > 0) {
			if (mkdir_step(outdir, "write-3000") != 0) {
				fprintf(sum, "STOP mkdir_write_3000\n");
				fclose(sum);
				return 1;
			}
			uds[0] = 0x2e;
			uds[1] = 0x30;
			uds[2] = 0x00;
			memcpy(uds + 3, block, (size_t)block_n);
			rc = exchange(host, port, timeout_ms, outdir,
			    "write-3000", uds, 3 + block_n, 0x6e, &resp, sum);
			if (rc == 0 && resp.svc == 0x6e) {
				wrote = 1;
				fprintf(sum, "WRITE3000 accepted bytes=%d\n",
				    block_n);
			} else {
				fprintf(sum, "WRITE3000 refused nrc=%d\n",
				    resp.nrc);
			}
		}
	} else if (sa_attempts > 0) {
		fprintf(sum, "UNLOCK_FAILED attempts=%d nrc_last=%d\n",
		    sa_attempts, nrc_sa_last);
	}

	/* Read back and compare after an accepted write. */
	if (wrote) {
		if (mkdir_step(outdir, "read-3000-after") != 0) {
			fprintf(sum, "STOP mkdir_read_after\n");
			fclose(sum);
			return 1;
		}
		uds[0] = 0x22;
		uds[1] = 0x30;
		uds[2] = 0x00;
		rc = exchange(host, port, timeout_ms, outdir,
		    "read-3000-after", uds, 3, 0x62, &resp, sum);
		if (rc == 0 && resp.svc == 0x62 && resp.n >= 2) {
			after_n = resp.n - 2;
			if (after_n > BLOCK_MAX)
				after_n = BLOCK_MAX;
			memcpy(after, resp.data + 2, (size_t)after_n);
		}
		if (after_n == block_n &&
		    memcmp(after, block, (size_t)block_n) == 0) {
			fprintf(sum, "VERIFY same bytes=%d\n", block_n);
			verdict = "UNLOCKED_WRITE_OK";
		} else {
			fprintf(sum, "VERIFY mismatch wrote=%d read=%d\n",
			    block_n, after_n);
			verdict = "UNLOCKED_VERIFY_MISMATCH";
		}

		/* CheckCodingSignature (routine 0x0F01), evidence only. */
		if (mkdir_step(outdir, "sigcheck") != 0) {
			fprintf(sum, "STOP mkdir_sigcheck\n");
			fclose(sum);
			return 1;
		}
		uds[0] = 0x31;
		uds[1] = 0x01;
		uds[2] = 0x0F;
		uds[3] = 0x01;
		rc = exchange(host, port, timeout_ms, outdir, "sigcheck", uds,
		    4, 0x71, &resp, sum);
		if (rc == 0 && resp.svc == 0x71 && resp.n >= 3)
			fprintf(sum, "SIGCHECK routine=%02x%02x status=%02x\n",
			    resp.data[1], resp.data[2],
			    resp.n >= 4 ? resp.data[3] : 0);
		else
			fprintf(sum, "SIGCHECK nrc=%d\n", resp.nrc);
	} else if (unlocked && block_n > 0) {
		verdict = "UNLOCKED_WRITE_REFUSED";
	} else if (unlocked) {
		verdict = "UNLOCKED_NOBLOCK";
	} else if (sa_attempts > 0) {
		verdict = (seeds_ok > 0) ? "LOCKED" : "NO_SEED";
	} else {
		verdict = (session != 0) ? "NO_SEED" : "NO_SESSION";
	}
	}

	/*
	 * 10. Codingtool recon (read-only): /dev listing, /dev/eeprom
	 * walk with dumps, /fs and /mnt name-scan, /proc process names,
	 * the coding block searched inside every dumped file, and the
	 * zero-write RSA self-check against Signature candidates.  The
	 * CIC codingtool storage per the E-series RE lives under
	 * /dev/eeprom (Cod_Master, Cod_Backup, Signature, CPS); the F
	 * series CIC is the same CicHighEceUsa software family, so that
	 * is where a file-level write route would have to live.
	 */
	{
		const char *fsroots;
		char roots[RECON_ROOTS][64];
		int roots_n = 0;
		FILE *tree;
		FILE *lg;
		char pbuf[RECON_PATHLEN];
		int i;
		int n;

		g_eeprom_root = getenv("FSPROBE_EEPROM");
		g_proc_root = getenv("FSPROBE_PROC");
		fsroots = getenv("FSPROBE_FSROOTS");
		if (g_eeprom_root == NULL || g_eeprom_root[0] == '\0')
			g_eeprom_root = "/dev/eeprom";
		if (g_proc_root == NULL || g_proc_root[0] == '\0')
			g_proc_root = "/proc";
		if (fsroots == NULL || fsroots[0] == '\0')
			fsroots = "/fs:/mnt";
		{
			const char *p = fsroots;

			while (*p != '\0' && roots_n < RECON_ROOTS) {
				n = 0;
				while (*p != '\0' && *p != ':' && n < 63)
					roots[roots_n][n++] = *p++;
				roots[roots_n][n] = '\0';
				if (*p == ':')
					p++;
				if (n > 0)
					roots_n++;
			}
		}
		mkdir_step(outdir, "codfind");

		if (mkdir_step(outdir, "dev-listing") == 0) {
			sprintf(pbuf, "%s/dev-listing/listing.txt", outdir);
			lg = fopen(pbuf, "w");
			n = -1;
			if (lg != NULL) {
				n = list_dir(lg, "/dev");
				fclose(lg);
			}
			fprintf(sum, "DEVLIST dir=/dev entries=%d\n", n);
		}

		if (mkdir_step(outdir, "eeprom-walk") == 0) {
			sprintf(pbuf, "%s/eeprom-walk/tree.txt", outdir);
			tree = fopen(pbuf, "w");
			/* v2.3 dump priority (v2.2 burned all 16 slots on
			 * walk-order luck): the Coding subtree first, then
			 * the tail region (reserved = top candidate for
			 * the undiagnosed NCD store; END), then the
			 * general walk.  1-byte Resv markers are listed
			 * but no longer consume slots. */
			sprintf(pbuf, "%s/Coding", g_eeprom_root);
			walk_tree(sum, tree, outdir, pbuf, 0, 1);
			sprintf(pbuf, "%s/reserved", g_eeprom_root);
			store_blob(sum, outdir, pbuf);
			sprintf(pbuf, "%s/END", g_eeprom_root);
			store_blob(sum, outdir, pbuf);
			walk_tree(sum, tree, outdir, g_eeprom_root, 0, 1);
			if (tree != NULL)
				fclose(tree);
			fprintf(sum, "EEPROMWALK root=%s seen=%ld blobs=%d "
			    "coding_first=1\n", g_eeprom_root, g_seen,
			    g_blobs_n);
		}

		if (mkdir_step(outdir, "fs-walk") == 0) {
			sprintf(pbuf, "%s/fs-walk/tree.txt", outdir);
			tree = fopen(pbuf, "w");
			for (i = 0; i < roots_n; i++) {
				fprintf(sum, "FSROOT root=%s\n", roots[i]);
				if (tree != NULL)
					fprintf(tree, "root %s\n", roots[i]);
				walk_fs(sum, tree, outdir, roots[i]);
			}
			if (tree != NULL)
				fclose(tree);
			fprintf(sum, "FSWALK roots=%d seen=%ld blobs=%d\n",
			    roots_n, g_seen, g_blobs_n);
		}

		proc_listing(sum, outdir, g_proc_root);

		if (block_n > 0) {
			for (i = 0; i < g_blobs_n; i++) {
				int off = blob_search(g_blob[i], g_bloblen[i],
				    block, block_n);

				if (off >= 0) {
					recon_hits++;
					fprintf(sum,
					    "CONTAIN hit blob=%s off=%d bytes=%d\n",
					    g_blobname[i], off, block_n);
				} else {
					fprintf(sum,
					    "CONTAIN miss blob=%s bytes=%d\n",
					    g_blobname[i], g_bloblen[i]);
				}
			}
		}

		/* v2.3: search the stored Signature (0x3401) inside every
		 * dumped file too - if the coding NCD store exists as a
		 * file (eeprom reserved region candidate), the live
		 * signature bytes must be in it. */
		if (sig132_n >= 132) {
			int sighits = 0;

			for (i = 0; i < g_blobs_n; i++) {
				int off = blob_search(g_blob[i], g_bloblen[i],
				    sig132, 132);

				if (off >= 0) {
					sighits++;
					recon_hits++;
					fprintf(sum,
					    "CONTAIN sig blob=%s off=%d bytes=%d\n",
					    g_blobname[i], off, 132);
				}
			}
			fprintf(sum, "CONTAINSIG hits=%d blobs=%d\n", sighits,
			    g_blobs_n);
		}

		selfcheck(sum, detected, &recon_sig, &recon_hit,
		    &recon_tried);
		fprintf(sum, "RECON blobs=%d contain_hits=%d sig_cand=%d "
		    "selfcheck=%s tried=%d\n", g_blobs_n, recon_hits,
		    recon_sig, recon_hit ? "HIT" : "miss", recon_tried);
	}

	/*
	 * 11. v2.4a file-write ladder (rungs 1-2, IDENTICAL bytes only).
	 * Opt-in via <stick>/CFW/fsprobe_write.marker; every gate must
	 * pass (SIGDIAG HIT, 120-byte file, verified backup) and any
	 * verify failure restores automatically.  No signature write, no
	 * coding change, Cod_Backup untouched - that is full v2.4, not
	 * this probe.
	 */
	{
		char marker_buf[RECON_PATHLEN];

		/* Read mode skips the ladder.  aktiv/revert still run
		 * their own identical-byte write test and coding flip. */
		fw_verdict = file_write_ladder(sum, outdir,
		    find_readonly_marker(outdir, marker_buf,
		    (int)sizeof(marker_buf)), g_eeprom_root, sigdiag_hit,
		    detected, host, port, timeout_ms, flip_mode,
		    flip_restrict);
	}

	/* Back to defaultSession when we changed it. */
	if (session != 0) {
		if (mkdir_step(outdir, "session-default") != 0) {
			fprintf(sum, "STOP mkdir_session_default\n");
			fclose(sum);
			return 1;
		}
		uds[0] = 0x10;
		uds[1] = 0x01;
		rc = exchange(host, port, timeout_ms, outdir,
		    "session-default", uds, 2, 0x50, &resp, sum);
		fprintf(sum, "SESSION_EXIT pos=%d nrc=%d\n", resp.svc,
		    resp.nrc);
	}

	/* v2.3: release the persistent socket. */
	if (g_sock >= 0) {
		close(g_sock);
		g_sock = -1;
	}

	fprintf(sum, "nrc41=%d nrc03=%d nrc06=%d sa_attempts=%d seeds_ok=%d "
	    "unlocked=%d lev=%02x key=%s testerid=%s block=%d wrote=%d "
	    "codfind=%d contain=%d sigcand=%d selfcheck=%d tried=%d "
	    "ncd=%d cafid=%d sig=%d sigdiag=%d sigdiag_key=%s "
	    "filewrite=%d\n",
	    nrc41, nrc03, nrc06, sa_attempts, seeds_ok, unlocked,
	    unlocked_lev,
	    unlocked_key != NULL ? unlocked_key : "none",
	    unlocked_tid != NULL ? unlocked_tid : "none",
	    block_n, wrote, g_blobs_n, recon_hits, recon_sig, recon_hit,
	    recon_tried, ncd640_n, cafid_n, sig132_n, sigdiag_hit,
	    sigdiag_key, fw_verdict);
	fprintf(sum, "PROBE_RESULT %s\n", verdict);
	fclose(sum);
	printf("PROBE_RESULT %s\n", verdict);
	return 0;
}
