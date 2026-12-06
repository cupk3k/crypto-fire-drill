"""Does this port answer as a website without encryption? Sends one HEAD request, reads the status line."""
from __future__ import annotations

import socket


def parse(resp: bytes) -> dict:
    text = resp.decode(errors="replace")
    if not text.startswith("HTTP/"):
        return {"http": False}
    lines = text.split("\r\n")
    status = lines[0].split(" ", 2)
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    code = int(status[1]) if len(status) > 1 and status[1].isdigit() else 0
    location = headers.get("location", "")
    return {"http": True, "status": code, "server": headers.get("server"),
            "redirects_to_https": 300 <= code < 400 and location.lower().startswith("https://"),
            "location": location or None}


def probe(host: str, port: int) -> dict:
    try:
        with socket.create_connection((host, port), timeout=2) as s:
            s.settimeout(2)
            s.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: crypto-fire-drill\r\n\r\n".encode())
            data = s.recv(4096)
    except OSError:
        return {"reachable": False}
    return {"reachable": True, **parse(data)}
