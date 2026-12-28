#!/usr/bin/env python3
"""gen_pub_headers.py - generate PUBLIC-ONLY key headers for the check build.

Reads build/fs_keys.json and emits check/fs_keys_pub.h (L3 + L4 tables)
and check/fs_ncdkeys_pub.h (NCD table): same macros, array names and
struct usage as the private headers (fs_keys.h / fs_ncdkeys.h), but with
every private exponent (d) replaced by an empty string and dbytes = 0.

The verification path (fs_modexp: s^e mod n) needs ONLY the public
modulus n, so SIGDIAG key identification works identically.  The
signing paths (fs_l3_payload / fs_ncd_sign) fail at runtime by design.

Run from the project root:  python3 tools/gen_pub_headers.py
"""
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, 'check')

BANNER = """/* GENERATED FILE - tools/gen_pub_headers.py - DO NOT EDIT.
 * PUBLIC MODULI ONLY - NO PRIVATE KEY MATERIAL.
 * d is empty and dbytes is 0: verification (fs_modexp, s^e mod n)
 * works; every signing path (fs_l3_payload, fs_ncd_sign) fails at
 * runtime by design.  This header is safe to distribute.
 * Source data: build/fs_keys.json (recovered from PSdZData).
 */
#ifndef %s
#define %s

#include "fs_rsa.h"
"""


def table(cmacro, cname, array, keys):
    body = '%s\nstatic const struct fs_key %s[%s] = {\n' % (
        cmacro, array, cname)
    for btld in keys:
        item = keys[btld]
        n = item['n']
        ntext = ('\n  ').join('"%s"' % n[i:i + 32]
                              for i in range(0, len(n), 32))
        body += ('\t{ /* BTLD %s type %d public-only */\t "%s",\t %s,\t'
                 ' "", %d, 0, %d},\n'
                 % (btld, item['type'], btld, ntext,
                    item['nbytes'], item['type']))
    body += '};\n'
    return body


def emit(fname, guard, tables):
    text = BANNER % (guard, guard)
    for cmacro, cname, array, keys in tables:
        text += table(cmacro, cname, array, keys) + '\n'
    text += '#endif /* %s */\n' % guard
    open(os.path.join(OUT, fname), 'w').write(text)
    print('wrote check/%s (%s)'
          % (fname, ', '.join('%d %s' % (len(t[3]), t[2]) for t in tables)))


def main():
    data = json.load(open(os.path.join(ROOT, 'build', 'fs_keys.json')))
    os.makedirs(OUT, exist_ok=True)
    emit('fs_keys_pub.h', 'FS_KEYS_PUB_H', [
        ('#define FS_KEYS_COUNT 8', 'FS_KEYS_COUNT', 'FS_KEYS', data['l3']),
        ('#define FS_KEYS_L4_COUNT 7', 'FS_KEYS_L4_COUNT', 'FS_KEYS_L4',
         data['l4']),
    ])
    emit('fs_ncdkeys_pub.h', 'FS_NCDKEYS_PUB_H', [
        ('#define FS_NCDKEYS_COUNT 8', 'FS_NCDKEYS_COUNT', 'FS_NCDKEYS',
         data['ncd']),
    ])


if __name__ == '__main__':
    main()
