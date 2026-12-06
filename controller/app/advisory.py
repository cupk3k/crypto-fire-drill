"""Advisory views computed from findings (nothing stored, the finding shape is unchanged):
- deadline(f): when the algorithm behind a finding stops being allowed (NIST IR 8547, final 27 Oct 2026) and the
  Malaysian national roadmap milestones (NACSA, as reported).
- cbom(findings): CycloneDX 1.6 Cryptography Bill of Materials built from live handshakes and configs."""
from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone

NIST = {"name": "NIST IR 8547 (final, 27 Oct 2026)",
        "url": "https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf"}
NACSA = {"name": "Malaysia NACSA PQC roadmap (as reported)", "discovery_by": 2028, "migrate_by": 2035,
         "url": "https://www.pwc.com/my/en/assets/publications/2026/pwc-my-post-quantum-security-in-malaysia.pdf"}

# category -> what NIST IR 8547 says about the algorithm behind it
RULES = {
    "classical-kex": ("Key establishment with ECDH / X25519 / finite-field DH", 2030, 2035),
    "tls12-rsa-kex": ("RSA key transport (and no forward secrecy today)", 2030, 2035),
    "cert-quantum": ("RSA / ECDSA certificate signatures", 2030, 2035),
    "old-library": ("Server crypto library cannot do ML-KEM, so key establishment stays classical", 2030, 2035),
}


def _years_until_end_of(year: int, now: float) -> float:
    end = datetime(year, 12, 31, 23, 59, tzinfo=timezone.utc).timestamp()
    return round(max(end - now, 0) / (365.25 * 86400), 1)


def deadline(f, now: float | None = None) -> dict | None:
    now = now or time.time()
    if f.category == "plaintext":
        return {"what": "No encryption at all", "status": "non-compliant now",
                "summary": "Not encrypted today: no deadline to wait for.", "sources": [NIST]}
    rule = RULES.get(f.category)
    if not rule:
        return None
    what, dep, dis = rule
    y_dep, y_dis = _years_until_end_of(dep, now), _years_until_end_of(dis, now)
    status = "fixed" if f.status == "fixed" else ("disallowed" if y_dis == 0 else "deprecated" if y_dep == 0 else "allowed")
    return {
        "what": what, "status": status,
        "deprecated_after": dep, "disallowed_after": dis, "years_to_deprecated": y_dep, "years_to_disallowed": y_dis,
        "nacsa_migrate_by": NACSA["migrate_by"],
        "summary": (f"Deprecated after {dep} ({y_dep:g} yrs), disallowed after {dis} ({y_dis:g} yrs). "
                    f"Malaysia's roadmap targets full migration by {NACSA['migrate_by']}."),
        "sources": [NIST, NACSA],
    }


# ---------------- CBOM ----------------

# name -> (primitive, nistQuantumSecurityLevel, classicalSecurityLevel)
ALGS = {
    "X25519MLKEM768": ("kem", 3, 128), "mlkem768x25519-sha256": ("kem", 3, 128),
    "SecP256r1MLKEM768": ("kem", 3, 128), "SecP384r1MLKEM1024": ("kem", 5, 192),
    "MLKEM768": ("kem", 3, 0), "MLKEM1024": ("kem", 5, 0),
    "sntrup761x25519-sha512@openssh.com": ("kem", 1, 128), "sntrup761x25519-sha512": ("kem", 1, 128),
    "X25519": ("key-agree", 0, 128), "curve25519-sha256": ("key-agree", 0, 128),
    "curve25519-sha256@libssh.org": ("key-agree", 0, 128), "X448": ("key-agree", 0, 224),
    "prime256v1": ("key-agree", 0, 128), "secp384r1": ("key-agree", 0, 192), "P-256": ("key-agree", 0, 128),
    "ecdh-sha2-nistp256": ("key-agree", 0, 128), "ecdh-sha2-nistp384": ("key-agree", 0, 192),
    "ecdh-sha2-nistp521": ("key-agree", 0, 256),
    "diffie-hellman-group14-sha256": ("key-agree", 0, 112), "diffie-hellman-group16-sha512": ("key-agree", 0, 128),
    "diffie-hellman-group18-sha512": ("key-agree", 0, 192), "diffie-hellman-group-exchange-sha256": ("key-agree", 0, 112),
    "RSA": ("pke", 0, 112), "EC": ("signature", 0, 128),
}


class _Bom:
    def __init__(self):
        self.components: dict[str, dict] = {}
        self.services: list[dict] = []
        self.deps: list[dict] = []

    def alg(self, name: str) -> str:
        ref = f"crypto/algorithm/{name}"
        if ref not in self.components:
            prim, q, c = ALGS.get(name, ("unknown", None, None))
            props = {"primitive": prim, "executionEnvironment": "software-plain-ram", "cryptoFunctions":
                     ["keygen", "encapsulate", "decapsulate"] if prim == "kem" else ["keygen"]}
            if q is not None:
                props["nistQuantumSecurityLevel"] = q
            if c:
                props["classicalSecurityLevel"] = c
            self.components[ref] = {"type": "cryptographic-asset", "bom-ref": ref, "name": name,
                                    "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props}}
        return ref

    def add(self, ref: str, comp: dict) -> str:
        self.components.setdefault(ref, {"type": "cryptographic-asset", "bom-ref": ref, **comp})
        return ref


def _current(f) -> dict:
    """What the endpoint does now: the live proof after a fix, else what the scan saw."""
    return (f.evidence.get("after") if f.status == "fixed" else None) or f.observed or {}


def cbom(findings, host: str | None = None, now: float | None = None) -> dict:
    now = now or time.time()
    b = _Bom()
    by_workload: dict[str, list] = {}
    for f in findings:
        by_workload.setdefault(f.workload, []).append(f)
    for wl, fs in sorted(by_workload.items()):
        refs: list[str] = []
        endpoint = next((f.endpoint for f in fs if f.endpoint), None)
        for f in fs:
            o = _current(f)
            if o.get("kex"):  # SSH: every offered key exchange
                kex = o["kex"] if isinstance(o["kex"], list) else [o["kex"]]
                refs.append(b.add(f"crypto/protocol/ssh/{wl}", {"name": f"SSH ({wl})", "cryptoProperties": {
                    "assetType": "protocol", "protocolProperties": {"type": "ssh",
                    "cryptoRefArray": [b.alg(k) for k in kex]}}}))
            if o.get("group") or o.get("version") or o.get("tls_version"):  # TLS (web or database)
                ver = (o.get("version") or o.get("tls_version") or "").replace("TLSv", "")
                algs = [b.alg(o["group"])] if o.get("group") else []
                suites = [{"name": o["cipher"], "algorithms": algs}] if o.get("cipher") else []
                refs.append(b.add(f"crypto/protocol/tls/{wl}", {"name": f"TLS {ver} ({wl})".replace("  ", " "),
                    "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
                        "type": "tls", "version": ver, "cipherSuites": suites, "cryptoRefArray": algs}}}))
            if o.get("key") and o.get("subject") is not None:  # certificate
                key = b.add(f"crypto/key/{wl}/{o['key']}-{o.get('bits')}", {"name": f"{o['key']}-{o.get('bits')}",
                    "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {
                        "type": "public-key", "algorithmRef": b.alg(o["key"]), "size": o.get("bits")}}})
                refs.append(b.add(f"crypto/certificate/{wl}", {"name": o.get("subject") or wl, "cryptoProperties": {
                    "assetType": "certificate", "certificateProperties": {"subjectName": o.get("subject"),
                    "notValidAfter": o.get("not_after"), "certificateFormat": "X.509", "subjectPublicKeyRef": key}}}))
        svc = {"bom-ref": f"service/{wl}", "name": wl,
               "endpoints": [endpoint] if endpoint else [],
               "properties": [{"name": "cfd:finding", "value": f"{f.id} [{f.status}]"} for f in fs]
               + [{"name": "cfd:asset", "value": fs[0].asset}] * bool(fs[0].asset)}
        b.services.append(svc)
        b.deps.append({"ref": svc["bom-ref"], "dependsOn": sorted(set(refs))})
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {"timestamp": datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                     "tools": {"components": [{"type": "application", "name": "crypto-fire-drill"}]},
                     "component": {"type": "device", "bom-ref": "host", "name": host or "scanned host"},
                     "properties": [{"name": "cfd:source", "value": "live handshakes + deployed config"}]},
        "components": list(b.components.values()), "services": b.services, "dependencies": b.deps,
    }


def quantum_summary(bom: dict) -> dict:
    """Counts for a one-line answer: how many algorithms in use are quantum-safe."""
    algs = [c for c in bom["components"] if c["cryptoProperties"]["assetType"] == "algorithm"]
    safe = [c["name"] for c in algs if c["cryptoProperties"]["algorithmProperties"].get("nistQuantumSecurityLevel", 0) > 0]
    return {"algorithms": len(algs), "quantum_safe": len(safe), "safe_names": safe,
            "classical_names": [c["name"] for c in algs if c["name"] not in safe], "services": len(bom["services"])}
