#!/usr/bin/env python3
import socket
import sys
import time

ip, port, expected = sys.argv[1], int(sys.argv[2]), sys.argv[3].encode()
ops = int(sys.argv[4]) if len(sys.argv) > 4 else 1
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

print(f"peer {ip}:{port} connected", flush=True)
s.settimeout(30.0)
for i in range(ops):
    data = s.recv(1)
    if data != expected:
        raise SystemExit(f"expected {expected!r}, got {data!r} at {i}")
    s.sendall(data)
print(f"peer {ip}:{port} echoed {ops}", flush=True)
time.sleep(1.0)
s.close()
