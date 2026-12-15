"""Refresh active inventory. The two arguments are the east and west cache ports."""
import socket
import sys
import time

ports = dict(zip(("east", "west"), map(int, sys.argv[1:])))
for site, region, sku, lease in [("east", "east", 17, 0), ("west", "pacific", 42, 30)]:
    key = f"{site}:{sku}"
    value = f"{site}/{sku}"
    with socket.create_connection(("127.0.0.1", ports[site]), 1) as conn:
        conn.sendall(f"set {key} 0 90 {len(value)}\r\n{value}\r\ntouch {key} {lease}\r\n".encode())
        reader = conn.makefile("rb")
        result = (reader.readline() + reader.readline()).split()
        print(time.time(), site, sku, *[s.decode() for s in result])
        if result != [b"STORED", b"TOUCHED"]:
            raise RuntimeError(result)
