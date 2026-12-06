#!/usr/bin/env python3
import sys, socket, select, os
host, port = sys.argv[1], int(sys.argv[2])
s = socket.create_connection(("127.0.0.1", 7890), timeout=15)
s.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
buf = b""
while b"\r\n\r\n" not in buf:
    chunk = s.recv(4096)
    if not chunk: sys.exit(1)
    buf += chunk
if b" 200 " not in buf.split(b"\r\n")[0]:
    sys.exit(2)
extra = buf.split(b"\r\n\r\n", 1)[1]
if extra:
    os.write(1, extra)
s.setblocking(False)
os.set_blocking(0, False)
while True:
    r, _, _ = select.select([0, s], [], [])
    if 0 in r:
        data = os.read(0, 65536)
        if not data: break
        s.sendall(data)
    if s in r:
        data = s.recv(65536)
        if not data: break
        os.write(1, data)
