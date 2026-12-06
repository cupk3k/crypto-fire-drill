import json
from datetime import datetime, timezone

from app import advisory
from app.models import Finding

NOW = datetime(2026, 12, 6, tzinfo=timezone.utc).timestamp()


def f(**kw):
    base = dict(id="x:p", layer="transport", category="classical-kex", title="t", workload="web", playbook="p",
                level="auto", endpoint="127.0.0.1:443")
    return Finding(**{**base, **kw})


def test_deadline_classical_kex():
    d = advisory.deadline(f(), NOW)
    assert (d["deprecated_after"], d["disallowed_after"], d["status"]) == (2030, 2035, "allowed")
    assert d["years_to_deprecated"] == 4.1 and "2035" in d["summary"]
    assert advisory.deadline(f(status="fixed"), NOW)["status"] == "fixed"
    assert advisory.deadline(f(category="plaintext"), NOW)["status"] == "non-compliant now"
    assert advisory.deadline(f(category="cert-expiring"), NOW) is None


def test_cbom_from_live_observations():
    fs = [
        f(id="web:tls", observed={"version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "group": "X25519"}),
        f(id="web:cert", category="cert-quantum", observed={"key": "RSA", "bits": 2048, "subject": "CN=localhost",
                                                            "not_after": "2027-12-06T03:30:14+00:00"}),
        f(id="sshd:kex", workload="sshd-22", status="fixed", observed={"kex": ["curve25519-sha256"]},
          evidence={"after": {"kex": ["mlkem768x25519-sha256", "curve25519-sha256"]}}),
    ]
    bom = advisory.cbom(fs, "shakie", NOW)
    json.dumps(bom)
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    names = {c["name"]: c for c in bom["components"]}
    assert names["X25519"]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    assert names["mlkem768x25519-sha256"]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 3
    assert "CN=localhost" in names and {s["name"] for s in bom["services"]} == {"web", "sshd-22"}
    s = advisory.quantum_summary(bom)
    assert s["quantum_safe"] == 1 and "X25519" in s["classical_names"]
