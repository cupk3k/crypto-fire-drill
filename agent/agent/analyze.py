"""Probe one target and turn what we saw into findings (contract/finding.schema.json)."""
from __future__ import annotations

from . import config
from .playbooks import PLAYBOOKS
from .probes import library, postgres, ssh, tls
from .targets import Target

EXPIRY_DAYS = 30


def risk_for(category: str, shelf: float) -> str:
    if category in ("plaintext", "tls12-rsa-kex"):
        return "red"
    if category == "classical-kex":
        return "red" if shelf >= 10 else "orange"
    return "orange"


def make(t: Target, playbook: str, observed: dict, source: dict | None = None, extra_report: str = "") -> dict:
    pb = PLAYBOOKS[playbook]
    report = pb.get("report")
    if report and extra_report:
        report = f"{extra_report} {report}"
    level = pb["level"]
    if t.kind == "docker" and pb.get("edits") and not t.config_source:
        # config is baked into the image: an in-container edit is lost on the next restart
        level = "never"
        report = (f"{pb.get('why', '')} Config {t.config_path} is inside the image, so a live edit would not survive "
                  f"a restart. Apply this change in the Dockerfile or mount the config, then redeploy.").strip()
    return {
        "id": f"{t.name}:{playbook}",
        "layer": pb["layer"], "category": pb["category"], "title": pb["title"],
        "workload": t.name, "endpoint": t.endpoint, "observed": observed, "source": source or {},
        "risk": risk_for(pb["category"], t.shelf_life_years), "asset": t.asset,
        "shelf_life_years": t.shelf_life_years, "playbook": playbook, "level": level,
        "report": report or pb.get("why"), "owasp": pb.get("owasp", []), "cvss": {"vector": pb.get("cvss")},
        "status": "detected",
    }


def _source(t: Target, playbook: str) -> dict:
    try:
        text, src = config.read(t)
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}
    edits = PLAYBOOKS[playbook].get("edits") or []
    loc = config.locate(text, edits[0]["match"]) if edits else {}
    return {**src, **loc}


def analyze(t: Target) -> list[dict] | None:
    """None means the target did not answer (so we don't mark its old findings fixed)."""
    if t.protocol == "tls":
        return _tls(t)
    if t.protocol == "ssh":
        p = ssh.probe(t.host, t.port)
        if not p["reachable"]:
            return None
        return [] if p["hybrid"] else [make(t, "sshd-hybrid-kex", {"kex": p["kex"]}, _source(t, "sshd-hybrid-kex"))]
    if t.protocol == "postgres":
        p = postgres.probe(t.host, t.port)
        if not p["reachable"]:
            return None
        return [] if p["ssl"] else [make(t, "db-tls", {"ssl": False, "reply": p["reply"]})]
    return []


def _tls(t: Target) -> list[dict] | None:
    p = tls.probe(t.host, t.port)
    if not p["reachable"]:
        return None
    lib = library.probe(t.exec)
    obs = {k: p[k] for k in ("version", "cipher", "group", "hybrid", "tls13", "rsa_kex")}
    if lib.get("openssl"):
        obs["openssl"] = lib["openssl"]
    out = []
    web = "apache" if t.service == "apache" else "nginx"
    if lib.get("pq_capable") is False:
        out.append(make(t, "image-upgrade", obs, extra_report=f"Running OpenSSL {lib['openssl']}."))
    elif not p["tls13"] or p["rsa_kex"]:
        out.append(make(t, f"{web}-tls13-pfs", obs, _source(t, f"{web}-tls13-pfs")))
    elif not p["hybrid"]:
        out.append(make(t, f"{web}-hybrid-group", obs, _source(t, f"{web}-hybrid-group")))

    cert = p.get("cert") or {}
    if not cert:
        pem = config.cert_pem(t)
        cert = tls.parse_cert(pem) if pem else {}
    if cert:
        days = cert.get("days_left")
        if days is not None and days < EXPIRY_DAYS:
            out.append(make(t, "cert-expiring", cert, extra_report=f"{days} days left."))
        elif not cert.get("quantum_safe"):
            out.append(make(t, "cert-report", cert, extra_report=f"{cert.get('key')}-{cert.get('bits')}."))
    return out
