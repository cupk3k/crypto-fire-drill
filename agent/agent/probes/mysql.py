"""MariaDB / MySQL probe. The server speaks first: its handshake packet says whether it offers TLS
(capability flag CLIENT_SSL). If it does, `openssl s_client -starttls mysql` shows the TLS version and group.
No login needed, nothing is written."""
from __future__ import annotations

import socket
import struct

from . import tls

CLIENT_SSL = 0x0800


def parse_handshake(pkt: bytes) -> dict:
    """pkt = payload after the 4-byte header. Protocol v10."""
    if not pkt or pkt[0] == 0xFF:  # error packet (e.g. host not allowed)
        return {"error": pkt[3:].decode(errors="replace") if len(pkt) > 3 else "error packet"}
    if pkt[0] != 10:
        return {"error": f"protocol {pkt[0]}"}
    end = pkt.index(b"\x00", 1)
    version = pkt[1:end].decode(errors="replace")
    i = end + 1 + 4 + 8 + 1  # thread id, auth data part 1, filler
    caps = struct.unpack("<H", pkt[i:i + 2])[0]
    return {"server_version": version, "ssl_offered": bool(caps & CLIENT_SSL),
            "product": "MariaDB" if "mariadb" in version.lower() else "MySQL"}


def probe(host: str, port: int) -> dict:
    try:
        with socket.create_connection((host, port), timeout=5) as s:
            hdr = s.recv(4)
            if len(hdr) < 4:
                return {"reachable": False}
            n = hdr[0] | hdr[1] << 8 | hdr[2] << 16
            pkt = b""
            while len(pkt) < n:
                chunk = s.recv(n - len(pkt))
                if not chunk:
                    break
                pkt += chunk
    except OSError:
        return {"reachable": False}
    d = {"reachable": True, **parse_handshake(pkt)}
    if d.get("ssl_offered"):
        h = tls.handshake_starttls(host, port, "mysql")
        d.update({"tls_version": h.get("version"), "group": h.get("group"),
                  "hybrid": h.get("group") in tls.HYBRID})
    return d
