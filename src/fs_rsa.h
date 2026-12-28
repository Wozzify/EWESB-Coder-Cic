/*
 * fs_rsa.h - C89 helpers for the F-series SecurityAccess L3 handshake.
 *
 * The L3 unlock is (psdzdata sec_auth_l3.xml, nbtcode/l3.py reference):
 *
 *   27 01 [testerId bytes]  ->  67 01 <seed bytes>
 *   block  = testerId(4 BE) || btld(4 BE) || seed
 *   m      = MD5(block) read as little-endian integer
 *   s      = m^d mod n                       (raw RSA, e = 3)
 *   payload= BE32(modlen/4) || wordswap(s as little-endian, modlen bytes)
 *   27 02 <payload>         ->  67 02
 *
 * wordswap reverses each 4-byte group of the little-endian signature.
 *
 * This module provides MD5, a Montgomery modular exponentiation for the
 * recovered private keys, the L3 payload builder, and the hex-string
 * decoder used by the generated fs_keys.h tables.  It uses only C89
 * constructs plus unsigned long long (supported by ntosh-gcc-3.3.5 on
 * SH-4).  No dynamic allocation, no globals, no fork.
 */

#ifndef FS_RSA_H
#define FS_RSA_H

#define FS_MAXMOD 128
#define FS_MD5_LEN 16

/* Key table row.  n and d hold ASCII hex text (generated fs_keys.h). */
struct fs_key {
	const char *btld;       /* "000003FC" hex text, as read from the SVK */
	const char *n;          /* modulus, ASCII hex, most significant first */
	const char *d;          /* private exponent, ASCII hex */
	int nbytes;             /* modulus length in bytes (64 or 128) */
	int dbytes;             /* private exponent length in bytes */
	int type;               /* psdzdata keyData type (20, 21) */
};

/* MD5 of len bytes. */
void fs_md5(const unsigned char *data, int len, unsigned char out[FS_MD5_LEN]);

/* Decode an ASCII hex string into out (exactly outlen bytes).  Returns
 * 0, or -1 when the text is not hex or the length does not match. */
int fs_hex_to_bytes(const char *hex, unsigned char *out, int outlen);

/* out = m^d mod n.  n,d,m big-endian byte arrays.  Needs an odd n.
 * Returns 0, or -1 on bad input. */
int fs_modexp(const unsigned char *nbe, int nlen,
	      const unsigned char *dbe, int dlen,
	      const unsigned char *mbuf, int mlen,
	      unsigned char *out, int outlen);

/* Build the 27 02 payload for one recovered key.
 * testerid4: exactly the tester id sent with 27 01 (zero padded to 4).
 * btld: 32-bit bootloader id, big-endian in the hash block.
 * seed: the bytes from 67 01 (8 on every known ECU), seedlen 0..8.
 * out: at least 4 + key->nbytes bytes.  *outlen = 4 + key->nbytes.
 * Returns 0, or -1 on bad input, -2 if the e=3 self-check fails. */
int fs_l3_payload(const struct fs_key *key,
		  const unsigned char *testerid4,
		  unsigned long btld,
		  const unsigned char *seed, int seedlen,
		  unsigned char *out, int *outlen);

/* v2.5: sign a coding blob (648 B = six NCD blocks + CAF_ID) exactly the
 * way the CIC validates it (proven: SIGDIAG HIT on-car; byte-exact
 * reconstruction of the SUCCESSWRITE TAL signatures):
 *   m = MD5(blob) as little-endian integer, s = m^d mod n,
 *   out = BE32(modbytes/4) || wordswap(s little-endian, modbytes).
 * out: at least 4 + key->nbytes bytes; *outlen = 4 + key->nbytes.
 * Returns 0, -1 bad input, -2 e=3 self-check failure. */
int fs_ncd_sign(const struct fs_key *key, const unsigned char *blob,
		int bloblen, unsigned char *out, int *outlen);

#endif /* FS_RSA_H */
