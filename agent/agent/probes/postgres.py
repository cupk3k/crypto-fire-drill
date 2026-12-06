"""Postgres SSLRequest: 8-byte packet, server answers 'S' (TLS available) or 'N' (plaintext only)."""
from __future__ import annotations

import socket
import struct


def probe(host: str, port: int) -> dict:
    try:
        with socket.create_connection((host, port), timeout=5) as s:
            s.sendall(struct.pack("!ii", 8, 80877103))
            b = s.recv(1)
    except OSError:
        return {"reachable": False}
    return {"reachable": True, "ssl": b == b"S", "reply": b.decode(errors="replace")}
