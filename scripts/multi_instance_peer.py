#!/usr/bin/env python3
import socket
import sys
import time

ip, port, expected = sys.argv[1], int(sys.argv[2]), sys.argv[3].encode()
deadline = time.time() + 10.0
s = None
while time.time() < deadline:
    try:
        s = socket.create_connection((ip, port), timeout=1.0)
        break
    except OSError:
        time.sleep(0.1)
if s is None:
    raise SystemExit("connect timeout")

s.settimeout(10.0)
data = s.recv(1)
if data != expected:
    raise SystemExit(f"expected {expected!r}, got {data!r}")
s.sendall(data)
s.close()
