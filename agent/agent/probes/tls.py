"""TLS probe with OpenSSL 3.5 s_client. Reads the negotiated group strictly (no guessing)."""
from __future__ import annotations

import re
import subprocess
from datetime import datetime, timezone

HYBRID = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768", "MLKEM1024"}
PEM = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)


def _s_client(host: str, port: int, *extra: str, timeout: int = 8) -> tuple[bool, str]:
    cmd = ["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", host, *extra]
    try:
        p = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, "timeout"
    out = p.stdout + p.stderr
    ok = p.returncode == 0 and ("CONNECTION ESTABLISHED" in out or "Cipher is" in out or "Protocol version" in out)
    return ok, out


def parse_brief(out: str) -> dict:
    d: dict = {}
    m = re.search(r"Protocol version:\s*(\S+)", out)
    d["version"] = m.group(1) if m else None
    m = re.search(r"Ciphersuite:\s*(\S+)", out)
    d["cipher"] = m.group(1) if m else None
    # TLS 1.3: "Negotiated TLS1.3 group: X25519MLKEM768"; TLS 1.2: "Peer Temp Key: X25519, 253 bits"
    m = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", out) or re.search(r"(?:Peer|Server) Temp Key:\s*([^,\s]+)", out)
    d["group"] = m.group(1) if m else None
    return d


def handshake(host: str, port: int, groups: str | None = None) -> dict:
    extra = ["-brief"] + (["-groups", groups] if groups else [])
    ok, out = _s_client(host, port, *extra)
    d = parse_brief(out) if ok else {}
    d["ok"] = ok
    return d


def handshake_starttls(host: str, port: int, proto: str) -> dict:
    """TLS inside another protocol (mysql, postgres, smtp...)."""
    ok, out = _s_client(host, port, "-brief", "-starttls", proto)
    d = parse_brief(out) if ok else {}
    d["ok"] = ok
    return d


def cert_info(host: str, port: int) -> dict:
    ok, out = _s_client(host, port, "-showcerts")
    m = PEM.search(out) if ok else None
    if not m:
        return {}
    return parse_cert(m.group(0))


def parse_cert(pem: str) -> dict:
    p = subprocess.run(["openssl", "x509", "-noout", "-text", "-enddate", "-subject"], input=pem, capture_output=True, text=True)
    t = p.stdout
    d: dict = {}
    m = re.search(r"Public Key Algorithm:\s*(\S+)", t)
    alg = m.group(1) if m else "unknown"
    d["key"] = {"rsaEncryption": "RSA", "id-ecPublicKey": "EC"}.get(alg, alg)
    m = re.search(r"Public-Key:\s*\((\d+) bit", t)
    d["bits"] = int(m.group(1)) if m else None
    m = re.search(r"notAfter=(.+)", t)
    if m:
        try:
            end = datetime.strptime(m.group(1).strip(), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            d["not_after"] = end.isoformat()
            d["days_left"] = (end - datetime.now(timezone.utc)).days
        except ValueError:
            pass
    m = re.search(r"subject=(.+)", t)
    d["subject"] = m.group(1).strip() if m else None
    d["quantum_safe"] = "ML-DSA" in alg.upper() or "SLH-DSA" in alg.upper()
    return d


def probe(host: str, port: int) -> dict:
    default = handshake(host, port)
    if not default["ok"]:
        return {"reachable": False}
    tls13 = _s_client(host, port, "-brief", "-tls1_3")[0]
    rsa_kex = _s_client(host, port, "-brief", "-tls1_2", "-cipher", "kRSA:@SECLEVEL=0")[0]
    return {
        "reachable": True,
        "version": default.get("version"),
        "cipher": default.get("cipher"),
        "group": default.get("group"),
        "hybrid": default.get("group") in HYBRID,
        "tls13": tls13,
        "rsa_kex": rsa_kex,
        "cert": cert_info(host, port),
    }


def accepts_group(host: str, port: int, group: str) -> bool:
    d = handshake(host, port, group)
    return d["ok"] and d.get("group") == group
