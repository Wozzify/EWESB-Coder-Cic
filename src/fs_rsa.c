/*
 * fs_rsa.c - MD5 and Montgomery RSA for the F-series L3 handshake.
 * C89 for ntosh-gcc-3.3.5 (QNX 6.3.2, SH-4 little endian).
 *
 * The Montgomery ladder reads the exponent big-endian, most significant
 * bit first, skipping leading zero bits.  Limb 0 is least significant.
 */

#include "fs_rsa.h"

#include <string.h>

#define FS_MAXLIMB (FS_MAXMOD / 4)
#define B_LIMB 4294967296ULL /* 2^32 */

/* ------------------------------------------------------------------ */
/* MD5 (RFC 1321).                                                     */

struct fs_md5ctx {
	unsigned long a, b, c, d;
	unsigned long long total;
	unsigned char buf[64];
};

/* Rotate left within 32 bits.  The input must be reduced mod 2^32
 * first: on hosts where unsigned long is 64-bit, high bits from the
 * unmasked round sum would otherwise pollute the rotate. */
static unsigned long
rl32(unsigned long x, int c)
{
	x &= 0xffffffffUL;
	return ((x << c) | (x >> (32 - c))) & 0xffffffffUL;
}

static unsigned long
load32le(const unsigned char *p)
{
	return (unsigned long)p[0] | ((unsigned long)p[1] << 8) |
	    ((unsigned long)p[2] << 16) | ((unsigned long)p[3] << 24);
}

static void
store32le(unsigned char *p, unsigned long v)
{
	p[0] = (unsigned char)(v & 0xff);
	p[1] = (unsigned char)((v >> 8) & 0xff);
	p[2] = (unsigned char)((v >> 16) & 0xff);
	p[3] = (unsigned char)((v >> 24) & 0xff);
}

static void
md5_block(struct fs_md5ctx *ctx, const unsigned char *p)
{
	unsigned long m[16];
	unsigned long A, B, C, D;
	int i;

	for (i = 0; i < 16; i++)
		m[i] = load32le(p + i * 4);
	A = ctx->a;
	B = ctx->b;
	C = ctx->c;
	D = ctx->d;

#define R1(x, y, z) (((x) & (y)) | (~(x) & (z)))
#define R2(x, y, z) (((x) & (z)) | ((y) & ~(z)))
#define R3(x, y, z) ((x) ^ (y) ^ (z))
#define R4(x, y, z) ((y) ^ ((x) | ~(z)))
#define OP(f, a, b, c, d, mm, s, tt) \
	(a) = ((b) + rl32((a) + f((b), (c), (d)) + (mm) + (tt), (s))) & 0xffffffffUL
	OP(R1, A, B, C, D, m[0], 7, 0xd76aa478UL);
	OP(R1, D, A, B, C, m[1], 12, 0xe8c7b756UL);
	OP(R1, C, D, A, B, m[2], 17, 0x242070dbUL);
	OP(R1, B, C, D, A, m[3], 22, 0xc1bdceeeUL);
	OP(R1, A, B, C, D, m[4], 7, 0xf57c0fafUL);
	OP(R1, D, A, B, C, m[5], 12, 0x4787c62aUL);
	OP(R1, C, D, A, B, m[6], 17, 0xa8304613UL);
	OP(R1, B, C, D, A, m[7], 22, 0xfd469501UL);
	OP(R1, A, B, C, D, m[8], 7, 0x698098d8UL);
	OP(R1, D, A, B, C, m[9], 12, 0x8b44f7afUL);
	OP(R1, C, D, A, B, m[10], 17, 0xffff5bb1UL);
	OP(R1, B, C, D, A, m[11], 22, 0x895cd7beUL);
	OP(R1, A, B, C, D, m[12], 7, 0x6b901122UL);
	OP(R1, D, A, B, C, m[13], 12, 0xfd987193UL);
	OP(R1, C, D, A, B, m[14], 17, 0xa679438eUL);
	OP(R1, B, C, D, A, m[15], 22, 0x49b40821UL);

	OP(R2, A, B, C, D, m[1], 5, 0xf61e2562UL);
	OP(R2, D, A, B, C, m[6], 9, 0xc040b340UL);
	OP(R2, C, D, A, B, m[11], 14, 0x265e5a51UL);
	OP(R2, B, C, D, A, m[0], 20, 0xe9b6c7aaUL);
	OP(R2, A, B, C, D, m[5], 5, 0xd62f105dUL);
	OP(R2, D, A, B, C, m[10], 9, 0x02441453UL);
	OP(R2, C, D, A, B, m[15], 14, 0xd8a1e681UL);
	OP(R2, B, C, D, A, m[4], 20, 0xe7d3fbc8UL);
	OP(R2, A, B, C, D, m[9], 5, 0x21e1cde6UL);
	OP(R2, D, A, B, C, m[14], 9, 0xc33707d6UL);
	OP(R2, C, D, A, B, m[3], 14, 0xf4d50d87UL);
	OP(R2, B, C, D, A, m[8], 20, 0x455a14edUL);
	OP(R2, A, B, C, D, m[13], 5, 0xa9e3e905UL);
	OP(R2, D, A, B, C, m[2], 9, 0xfcefa3f8UL);
	OP(R2, C, D, A, B, m[7], 14, 0x676f02d9UL);
	OP(R2, B, C, D, A, m[12], 20, 0x8d2a4c8aUL);

	OP(R3, A, B, C, D, m[5], 4, 0xfffa3942UL);
	OP(R3, D, A, B, C, m[8], 11, 0x8771f681UL);
	OP(R3, C, D, A, B, m[11], 16, 0x6d9d6122UL);
	OP(R3, B, C, D, A, m[14], 23, 0xfde5380cUL);
	OP(R3, A, B, C, D, m[1], 4, 0xa4beea44UL);
	OP(R3, D, A, B, C, m[4], 11, 0x4bdecfa9UL);
	OP(R3, C, D, A, B, m[7], 16, 0xf6bb4b60UL);
	OP(R3, B, C, D, A, m[10], 23, 0xbebfbc70UL);
	OP(R3, A, B, C, D, m[13], 4, 0x289b7ec6UL);
	OP(R3, D, A, B, C, m[0], 11, 0xeaa127faUL);
	OP(R3, C, D, A, B, m[3], 16, 0xd4ef3085UL);
	OP(R3, B, C, D, A, m[6], 23, 0x04881d05UL);
	OP(R3, A, B, C, D, m[9], 4, 0xd9d4d039UL);
	OP(R3, D, A, B, C, m[12], 11, 0xe6db99e5UL);
	OP(R3, C, D, A, B, m[15], 16, 0x1fa27cf8UL);
	OP(R3, B, C, D, A, m[2], 23, 0xc4ac5665UL);

	OP(R4, A, B, C, D, m[0], 6, 0xf4292244UL);
	OP(R4, D, A, B, C, m[7], 10, 0x432aff97UL);
	OP(R4, C, D, A, B, m[14], 15, 0xab9423a7UL);
	OP(R4, B, C, D, A, m[5], 21, 0xfc93a039UL);
	OP(R4, A, B, C, D, m[12], 6, 0x655b59c3UL);
	OP(R4, D, A, B, C, m[3], 10, 0x8f0ccc92UL);
	OP(R4, C, D, A, B, m[10], 15, 0xffeff47dUL);
	OP(R4, B, C, D, A, m[1], 21, 0x85845dd1UL);
	OP(R4, A, B, C, D, m[8], 6, 0x6fa87e4fUL);
	OP(R4, D, A, B, C, m[15], 10, 0xfe2ce6e0UL);
	OP(R4, C, D, A, B, m[6], 15, 0xa3014314UL);
	OP(R4, B, C, D, A, m[13], 21, 0x4e0811a1UL);
	OP(R4, A, B, C, D, m[4], 6, 0xf7537e82UL);
	OP(R4, D, A, B, C, m[11], 10, 0xbd3af235UL);
	OP(R4, C, D, A, B, m[2], 15, 0x2ad7d2bbUL);
	OP(R4, B, C, D, A, m[9], 21, 0xeb86d391UL);
#undef OP
#undef R1
#undef R2
#undef R3
#undef R4

	ctx->a = (ctx->a + A) & 0xffffffffUL;
	ctx->b = (ctx->b + B) & 0xffffffffUL;
	ctx->c = (ctx->c + C) & 0xffffffffUL;
	ctx->d = (ctx->d + D) & 0xffffffffUL;
}

static void
md5_init(struct fs_md5ctx *ctx)
{
	ctx->a = 0x67452301UL;
	ctx->b = 0xefcdab89UL;
	ctx->c = 0x98badcfeUL;
	ctx->d = 0x10325476UL;
	ctx->total = 0;
}

static void
md5_update(struct fs_md5ctx *ctx, const unsigned char *data, int len)
{
	int have;

	ctx->total += (unsigned long long)len;
	have = (int)(ctx->total % 64) - len;
	if (have < 0)
		have += 64;
	/* have = bytes already buffered */
	if (have > 0 && have + len >= 64) {
		memcpy(ctx->buf + have, data, (size_t)(64 - have));
		md5_block(ctx, ctx->buf);
		data += 64 - have;
		len -= 64 - have;
	} else if (have + len < 64) {
		memcpy(ctx->buf + have, data, (size_t)len);
		return;
	}
	while (len >= 64) {
		md5_block(ctx, data);
		data += 64;
		len -= 64;
	}
	if (len > 0)
		memcpy(ctx->buf, data, (size_t)len);
}

static void
md5_final(struct fs_md5ctx *ctx, unsigned char *out)
{
	unsigned long long bits = ctx->total * 8ULL;
	int have = (int)(ctx->total % 64);
	unsigned char pad[72];
	int padlen;

	pad[0] = 0x80;
	padlen = (have < 56) ? (56 - have) : (120 - have);
	memset(pad + 1, 0, (size_t)(padlen - 1));
	md5_update(ctx, pad, padlen);
	store32le(pad, (unsigned long)(bits & 0xffffffffULL));
	store32le(pad + 4, (unsigned long)((bits >> 32) & 0xffffffffULL));
	md5_update(ctx, pad, 8);
	store32le(out, ctx->a);
	store32le(out + 4, ctx->b);
	store32le(out + 8, ctx->c);
	store32le(out + 12, ctx->d);
}

void
fs_md5(const unsigned char *data, int len, unsigned char out[FS_MD5_LEN])
{
	struct fs_md5ctx ctx;

	md5_init(&ctx);
	md5_update(&ctx, data, len);
	md5_final(&ctx, out);
}

/* ------------------------------------------------------------------ */
/* Hex string decoder for the generated key tables.                    */

int
fs_hex_to_bytes(const char *hex, unsigned char *out, int outlen)
{
	int i;
	int n = 0;

	while (hex[n] != '\0')
		n++;
	if (n == 0 || (n & 1) != 0)
		return -1;
	if (n / 2 != outlen)
		return -1;
	for (i = 0; i < outlen; i++) {
		int hi, lo;
		char c;

		c = hex[i * 2];
		if (c >= '0' && c <= '9') hi = c - '0';
		else if (c >= 'a' && c <= 'f') hi = c - 'a' + 10;
		else if (c >= 'A' && c <= 'F') hi = c - 'A' + 10;
		else return -1;
		c = hex[i * 2 + 1];
		if (c >= '0' && c <= '9') lo = c - '0';
		else if (c >= 'a' && c <= 'f') lo = c - 'a' + 10;
		else if (c >= 'A' && c <= 'F') lo = c - 'A' + 10;
		else return -1;
		out[i] = (unsigned char)((hi << 4) | lo);
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* Bignum helpers.  Limb 0 is least significant.                       */

struct fs_bignum {
	int n;                              /* limbs in use */
	unsigned long long v[FS_MAXLIMB + 2];
};

static void
bn_zero(struct fs_bignum *r, int L)
{
	int i;

	for (i = 0; i < L; i++)
		r->v[i] = 0;
	r->n = L;
}

static int
bn_cmp(const struct fs_bignum *a, const struct fs_bignum *b, int L)
{
	int i;

	for (i = L - 1; i >= 0; i--) {
		if (a->v[i] < b->v[i]) return -1;
		if (a->v[i] > b->v[i]) return 1;
	}
	return 0;
}

/* r -= n (caller guarantees r >= n). */
static void
bn_sub_n(struct fs_bignum *r, const struct fs_bignum *n, int L)
{
	unsigned long long borrow = 0;
	int i;

	for (i = 0; i < L; i++) {
		unsigned long long cur = r->v[i];
		unsigned long long nv = n->v[i] + borrow;

		if (cur < nv)
			r->v[i] = cur + B_LIMB - nv, borrow = 1;
		else
			r->v[i] = cur - nv, borrow = 0;
	}
}

/* Decode big-endian byte array into limbs.  High limbs are zeroed. */
static void
bn_from_be(struct fs_bignum *r, const unsigned char *be, int blen)
{
	int L = (blen + 3) / 4;
	int i;

	bn_zero(r, FS_MAXLIMB);
	for (i = 0; i < blen; i++) {
		int bytepos = blen - 1 - i;  /* byte index from the LSB */
		int limb = bytepos / 4;
		int shift = (bytepos % 4) * 8;

		r->v[limb] |= ((unsigned long long)be[i]) << shift;
	}
	r->n = (L <= FS_MAXLIMB) ? L : FS_MAXLIMB;
}

static void
bn_to_be(const struct fs_bignum *r, unsigned char *be, int blen)
{
	int i;

	memset(be, 0, (size_t)blen);
	for (i = 0; i < blen; i++) {
		int bytepos = blen - 1 - i;
		int limb = bytepos / 4;
		int shift = (bytepos % 4) * 8;

		be[i] = (unsigned char)((r->v[limb] >> shift) & 0xffULL);
	}
}

/* ------------------------------------------------------------------ */
/* Montgomery arithmetic.  R = 2^(32*L).  Values kept < n.             */

struct mont_ctx {
	int L;                          /* limbs per modulus */
	struct fs_bignum n;             /* odd modulus */
	unsigned long long n0inv;       /* -(n^-1) mod 2^32 */
	struct fs_bignum r2;            /* R^2 mod n */
};

/* n0inv = -(n^-1) mod 2^32 by Newton iteration (n odd). */
static unsigned long long
mont_n0inv(const struct fs_bignum *n)
{
	unsigned long long inv = 1;
	int i;

	for (i = 0; i < 5; i++)
		inv = inv * (2ULL - n->v[0] * inv);
	return (B_LIMB - inv) & 0xffffffffULL;
}

/* R^2 mod n by repeated doubling.  Doubling runs over L+1 limbs: for a
 * modulus with its top bit set (all RSA moduli), 2x can reach 2^(32*L),
 * and dropping the carry-out bit would silently wrap to a wrong value. */
static void
mont_r2(struct fs_bignum *r2, const struct fs_bignum *n)
{
	int L = n->n;
	int i;
	int j;

	bn_zero(r2, L + 1);
	r2->v[0] = 1;
	r2->n = L + 1;
	for (i = 0; i < 64 * L; i++) {
		unsigned long long carry = 0;

		for (j = 0; j <= L; j++) {
			unsigned long long cur = (r2->v[j] << 1) | carry;

			carry = r2->v[j] >> 31;
			r2->v[j] = cur & 0xffffffffULL;
		}
		while (bn_cmp(r2, n, L + 1) >= 0)
			bn_sub_n(r2, n, L + 1);
	}
	r2->n = L;
}

static int
mont_init(struct mont_ctx *cx, const unsigned char *nbe, int nlen)
{
	if (nlen <= 0 || nlen > FS_MAXMOD)
		return -1;
	bn_from_be(&cx->n, nbe, nlen);
	cx->L = cx->n.n;
	cx->n.v[cx->L] = 0;             /* for the (L+1)-limb final reduce */
	if ((cx->n.v[0] & 1ULL) == 0)
		return -1;              /* Montgomery needs an odd modulus */
	cx->n0inv = mont_n0inv(&cx->n);
	mont_r2(&cx->r2, &cx->n);
	return 0;
}

/* r = (a * b / R) mod n.  r may alias a or b: all reads happen before
 * the final write. */
static void
mont_mul(struct fs_bignum *r, const struct fs_bignum *a,
	 const struct fs_bignum *b, const struct mont_ctx *cx)
{
	unsigned long long t[2 * FS_MAXLIMB + 2];
	int L = cx->L;
	int i, j;

	for (i = 0; i < 2 * L + 1; i++)
		t[i] = 0;
	for (i = 0; i < L; i++) {
		unsigned long long ai = a->v[i];
		unsigned long long carry = 0;
		int k;

		if (ai == 0)
			continue;
		for (j = 0; j < L; j++) {
			unsigned long long cur = t[i + j] + ai * b->v[j] + carry;

			carry = cur >> 32;
			t[i + j] = cur & 0xffffffffULL;
		}
		k = i + L;
		while (carry) {
			unsigned long long cur = t[k] + carry;

			carry = cur >> 32;
			t[k] = cur & 0xffffffffULL;
			k++;
		}
	}
	/* REDC */
	for (i = 0; i < L; i++) {
		unsigned long long m = (t[i] * cx->n0inv) & 0xffffffffULL;
		unsigned long long carry;
		int k;

		if (m == 0)
			continue;
		carry = 0;
		for (j = 0; j < L; j++) {
			unsigned long long cur = t[i + j] + m * cx->n.v[j] + carry;

			carry = cur >> 32;
			t[i + j] = cur & 0xffffffffULL;
		}
		k = i + L;
		while (carry) {
			unsigned long long cur = t[k] + carry;

			carry = cur >> 32;
			t[k] = cur & 0xffffffffULL;
			k++;
		}
	}
	/* Fold the overflow limb and reduce: the value (a*b + m*n)/R is
	 * < 2n because a, b < n and m < R, so one conditional subtraction
	 * of n over L+1 limbs always suffices.  Dropping t[2L] instead
	 * would change the residue (n > R/2 for RSA moduli). */
	r->n = L + 1;
	for (i = 0; i < L; i++)
		r->v[i] = t[L + i];
	r->v[L] = t[2 * L];
	while (bn_cmp(r, &cx->n, L + 1) >= 0)
		bn_sub_n(r, &cx->n, L + 1);
	r->n = L;
}

/* to Montgomery form: r = a * R mod n. */
static void
mont_to(const struct mont_ctx *cx, struct fs_bignum *r,
	const struct fs_bignum *a)
{
	mont_mul(r, a, &cx->r2, cx);
}

/* from Montgomery form: r = r * 1 / R mod n. */
static void
mont_from(const struct mont_ctx *cx, struct fs_bignum *r)
{
	struct fs_bignum one;

	bn_zero(&one, cx->L);
	one.v[0] = 1;
	mont_mul(r, r, &one, cx);
}

/* r = a_mont^d mod n (r in Montgomery form).  dbe is big-endian. */
static int
mont_powmod(const struct mont_ctx *cx, struct fs_bignum *r,
	    const struct fs_bignum *a_mont,
	    const unsigned char *dbe, int dlen)
{
	struct fs_bignum x, t;
	int started = 0;
	int bi, bit;

	if (dlen <= 0 || dlen > FS_MAXMOD)
		return -1;
	bn_zero(&x, cx->L);
	x.v[0] = 1;
	mont_to(cx, &x, &x);            /* Montgomery form of 1 */
	for (bi = 0; bi < dlen; bi++) {
		unsigned char byte = dbe[bi];

		for (bit = 7; bit >= 0; bit--) {
			int set = (int)((byte >> bit) & 1);

			if (!started) {
				if (!set)
					continue;
				started = 1;
			}
			mont_mul(&t, &x, &x, cx);
			x = t;
			if (set) {
				mont_mul(&t, &x, a_mont, cx);
				x = t;
			}
		}
	}
	if (!started)
		return -1;              /* exponent is zero */
	*r = x;
	return 0;
}

/* ------------------------------------------------------------------ */
/* Public entry points.                                                */

int
fs_modexp(const unsigned char *nbe, int nlen,
	  const unsigned char *dbe, int dlen,
	  const unsigned char *mbuf, int mlen,
	  unsigned char *out, int outlen)
{
	struct mont_ctx cx;
	struct fs_bignum m, a, s;
	int rc;

	if (nlen <= 0 || nlen > FS_MAXMOD || outlen < nlen)
		return -1;
	if (mlen <= 0 || mlen > FS_MAXMOD || dlen <= 0 || dlen > FS_MAXMOD)
		return -1;
	if (mont_init(&cx, nbe, nlen) != 0)
		return -1;
	bn_from_be(&m, mbuf, mlen);
	m.n = cx.L;
	while (bn_cmp(&m, &cx.n, cx.L) >= 0)
		bn_sub_n(&m, &cx.n, cx.L);
	mont_to(&cx, &a, &m);
	rc = mont_powmod(&cx, &s, &a, dbe, dlen);
	if (rc != 0)
		return rc;
	mont_from(&cx, &s);
	bn_to_be(&s, out, nlen);
	return 0;
}

int
fs_l3_payload(const struct fs_key *key,
	      const unsigned char *testerid4,
	      unsigned long btld,
	      const unsigned char *seed, int seedlen,
	      unsigned char *out, int *outlen)
{
	struct mont_ctx cx;
	struct fs_bignum m, a, x, s, c, one;
	unsigned char nbe[FS_MAXMOD];
	unsigned char dbe[FS_MAXMOD];
	unsigned char block[24];
	unsigned char digest[FS_MD5_LEN];
	unsigned char sig[FS_MAXMOD];
	unsigned char le[FS_MAXMOD];
	unsigned long long mw[FS_MAXLIMB];
	int i, modbytes, limbs, rc;

	if (key == NULL || out == NULL || outlen == NULL ||
	    seed == NULL || testerid4 == NULL)
		return -1;
	if (seedlen < 0 || seedlen > 8)
		return -1;
	modbytes = key->nbytes;
	if (modbytes != 64 && modbytes != 128)
		return -1;
	if (key->dbytes <= 0 || key->dbytes > FS_MAXMOD)
		return -1;
	if (fs_hex_to_bytes(key->n, nbe, modbytes) != 0)
		return -1;
	if (fs_hex_to_bytes(key->d, dbe, key->dbytes) != 0)
		return -1;
	if (mont_init(&cx, nbe, modbytes) != 0)
		return -1;

	/* block = testerId(4 BE) || btld(4 BE) || seed */
	memcpy(block, testerid4, 4);
	block[4] = (unsigned char)((btld >> 24) & 0xff);
	block[5] = (unsigned char)((btld >> 16) & 0xff);
	block[6] = (unsigned char)((btld >> 8) & 0xff);
	block[7] = (unsigned char)(btld & 0xff);
	if (seedlen > 0)
		memcpy(block + 8, seed, (size_t)seedlen);
	fs_md5(block, 8 + seedlen, digest);

	/* m = MD5 digest read as a little-endian integer */
	for (i = 0; i < 4; i++)
		mw[i] = (unsigned long long)digest[i * 4] |
		    ((unsigned long long)digest[i * 4 + 1] << 8) |
		    ((unsigned long long)digest[i * 4 + 2] << 16) |
		    ((unsigned long long)digest[i * 4 + 3] << 24);
	for (i = 4; i < FS_MAXLIMB; i++)
		mw[i] = 0;
	limbs = modbytes / 4;
	bn_zero(&m, limbs);
	for (i = 0; i < limbs; i++)
		m.v[i] = mw[i];
	m.n = limbs;
	while (bn_cmp(&m, &cx.n, cx.L) >= 0)
		bn_sub_n(&m, &cx.n, cx.L);

	mont_to(&cx, &a, &m);
	rc = mont_powmod(&cx, &x, &a, dbe, key->dbytes);
	if (rc != 0)
		return rc;

	bn_zero(&one, cx.L);
	one.v[0] = 1;

	/* self-check: s^3 mod n == m (all recovered keys have e = 3) */
	c = x;
	mont_mul(&c, &c, &x, &cx);
	mont_mul(&c, &c, &x, &cx);
	mont_mul(&c, &c, &one, &cx);
	if (bn_cmp(&c, &m, cx.L) != 0)
		return -2;

	/* sig = s little-endian, word-swapped, after BE32 word count */
	s = x;
	mont_mul(&s, &s, &one, &cx);
	bn_to_be(&s, sig, modbytes);
	for (i = 0; i < modbytes; i++)
		le[i] = sig[modbytes - 1 - i];
	for (i = 0; i < modbytes; i += 4) {
		out[4 + i] = le[i + 3];
		out[4 + i + 1] = le[i + 2];
		out[4 + i + 2] = le[i + 1];
		out[4 + i + 3] = le[i];
	}
	out[0] = (unsigned char)(((modbytes / 4) >> 24) & 0xff);
	out[1] = (unsigned char)(((modbytes / 4) >> 16) & 0xff);
	out[2] = (unsigned char)(((modbytes / 4) >> 8) & 0xff);
	out[3] = (unsigned char)((modbytes / 4) & 0xff);
	*outlen = 4 + modbytes;
	return 0;
}

/* v2.5: sign a coding blob exactly the way the CIC's CheckCodingSignature
 * scheme validates it (proven on-car: SIGDIAG HIT 000003FC/00000C7D, and
 * byte-exact reconstruction of both SUCCESSWRITE TAL signatures):
 *
 *   m = MD5(blob) read as little-endian integer
 *   s = m^d mod n                     (raw RSA, recovered private key)
 *   out = BE32(modbytes/4) || wordswap(s little-endian, modbytes)
 *
 * Self-check (e = 3): s^3 mod n == m, else -2.  bloblen is the full
 * signature input (648 B = six NCD blocks + CAF_ID).
 * Returns 0, -1 bad input, -2 self-check failure. */
int
fs_ncd_sign(const struct fs_key *key, const unsigned char *blob,
	    int bloblen, unsigned char *out, int *outlen)
{
	struct mont_ctx cx;
	struct fs_bignum m, a, x, s, c, one;
	unsigned char nbe[FS_MAXMOD];
	unsigned char dbe[FS_MAXMOD];
	unsigned char digest[FS_MD5_LEN];
	unsigned char sig[FS_MAXMOD];
	unsigned char le[FS_MAXMOD];
	unsigned long long mw[FS_MAXLIMB];
	int i, modbytes, limbs, rc;

	if (key == NULL || blob == NULL || out == NULL || outlen == NULL ||
	    bloblen <= 0)
		return -1;
	modbytes = key->nbytes;
	if (modbytes != 64 && modbytes != 128)
		return -1;
	if (key->dbytes <= 0 || key->dbytes > FS_MAXMOD)
		return -1;
	if (fs_hex_to_bytes(key->n, nbe, modbytes) != 0)
		return -1;
	if (fs_hex_to_bytes(key->d, dbe, key->dbytes) != 0)
		return -1;
	if (mont_init(&cx, nbe, modbytes) != 0)
		return -1;

	fs_md5(blob, bloblen, digest);

	/* m = MD5 digest read as a little-endian integer */
	for (i = 0; i < 4; i++)
		mw[i] = (unsigned long long)digest[i * 4] |
		    ((unsigned long long)digest[i * 4 + 1] << 8) |
		    ((unsigned long long)digest[i * 4 + 2] << 16) |
		    ((unsigned long long)digest[i * 4 + 3] << 24);
	for (i = 4; i < FS_MAXLIMB; i++)
		mw[i] = 0;
	limbs = modbytes / 4;
	bn_zero(&m, limbs);
	for (i = 0; i < limbs; i++)
		m.v[i] = mw[i];
	m.n = limbs;
	while (bn_cmp(&m, &cx.n, cx.L) >= 0)
		bn_sub_n(&m, &cx.n, cx.L);

	mont_to(&cx, &a, &m);
	rc = mont_powmod(&cx, &x, &a, dbe, key->dbytes);
	if (rc != 0)
		return rc;

	bn_zero(&one, cx.L);
	one.v[0] = 1;

	/* self-check: s^3 mod n == m (all recovered keys have e = 3) */
	c = x;
	mont_mul(&c, &c, &x, &cx);
	mont_mul(&c, &c, &x, &cx);
	mont_mul(&c, &c, &one, &cx);
	if (bn_cmp(&c, &m, cx.L) != 0)
		return -2;

	/* sig = s little-endian, word-swapped, after BE32 word count */
	s = x;
	mont_mul(&s, &s, &one, &cx);
	bn_to_be(&s, sig, modbytes);
	for (i = 0; i < modbytes; i++)
		le[i] = sig[modbytes - 1 - i];
	for (i = 0; i < modbytes; i += 4) {
		out[4 + i] = le[i + 3];
		out[4 + i + 1] = le[i + 2];
		out[4 + i + 2] = le[i + 1];
		out[4 + i + 3] = le[i];
	}
	out[0] = (unsigned char)(((modbytes / 4) >> 24) & 0xff);
	out[1] = (unsigned char)(((modbytes / 4) >> 16) & 0xff);
	out[2] = (unsigned char)(((modbytes / 4) >> 8) & 0xff);
	out[3] = (unsigned char)((modbytes / 4) & 0xff);
	*outlen = 4 + modbytes;
	return 0;
}
