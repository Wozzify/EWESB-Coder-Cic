#!/usr/bin/env python3
"""mock_route_ecu.py - tiny HSFZ ECU for diag_route host tests.

Usage: mock_route_ecu.py <port> <e|f|silent>

  e      accept the identical-byte 2E write (e-series behaviour)
  f      refuse it with NRC 0x33 (f-series behaviour)
  silent accept the connection then never reply
"""
import socket
import struct
import sys
import threading

BLOCK = bytearray(range(120))
BLOCK[19] = 0x44


def hsfz(uds):
    body = bytes([0x63, 0xF4]) + uds
    return struct.pack('>IH', len(body), 1) + body   # ctrl=1 = diag reply


def serve(port, mode):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('127.0.0.1', port))
    srv.listen(4)
    print('mock_route: listening on 127.0.0.1:%d mode=%s' % (port, mode),
          flush=True)
    while True:
        conn, _ = srv.accept()
        try:
            while True:
                hdr = b''
                while len(hdr) < 6:
                    c = conn.recv(6 - len(hdr))
                    if not c:
                        return
                    hdr += c
                blen, ctrl = struct.unpack('>IH', hdr)
                body = b''
                while len(body) < blen:
                    c = conn.recv(blen - len(body))
                    if not c:
                        return
                    body += c
                if mode == 'silent':
                    continue
                uds = body[2:]
                # real CIC acks every request with a control-2 frame
                # echoing the tester's message (f4 63 + uds)
                ack = bytes([0xF4, 0x63]) + uds
                conn.sendall(struct.pack('>IH', len(ack), 2) + ack)
                if uds[0] == 0x22 and uds[1:3] == b'\x30\x00':
                    conn.sendall(hsfz(bytes([0x62, 0x30, 0x00]) + bytes(BLOCK)))
                elif uds[0] == 0x2E and uds[1:3] == b'\x30\x00':
                    if len(uds) == 3 + 120 and uds[3:] == bytes(BLOCK):
                        if mode == 'e':
                            conn.sendall(hsfz(bytes([0x6E, 0x30, 0x00])))
                        else:
                            conn.sendall(hsfz(bytes([0x7F, 0x2E, 0x33])))
                    else:
                        conn.sendall(hsfz(bytes([0x7F, 0x2E, 0x72])))
                else:
                    conn.sendall(hsfz(bytes([0x7F, uds[0], 0x11])))
        except (ConnectionResetError, OSError):
            pass
        finally:
            conn.close()


if __name__ == '__main__':
    serve(int(sys.argv[1]), sys.argv[2])
