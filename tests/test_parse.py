from agent.probes import library, tls


def test_brief_tls13():
    out = "CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nCiphersuite: TLS_AES_256_GCM_SHA384\nNegotiated TLS1.3 group: X25519MLKEM768\n"
    d = tls.parse_brief(out)
    assert d == {"version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "group": "X25519MLKEM768"}


def test_brief_tls12():
    d = tls.parse_brief("Protocol version: TLSv1.2\nCiphersuite: ECDHE-RSA-AES128-GCM-SHA256\nPeer Temp Key: X25519, 253 bits\n")
    assert d["group"] == "X25519"


def test_library():
    assert library.parse("nginx version: nginx/1.26.3\nbuilt with OpenSSL 3.0.15 3 Sep 2024")["pq_capable"] is False
    assert library.parse("built with OpenSSL 3.5.4 30 Sep 2025")["pq_capable"] is True
    assert library.parse("built with OpenSSL 3.0.2\nrunning with OpenSSL 3.5.1")["openssl"] == "3.5.1"


def test_agent_refuses_old_openssl(monkeypatch):
    import subprocess
    import pytest
    from agent import main
    monkeypatch.delenv("CFD_ALLOW_OLD_OPENSSL", raising=False)
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, "OpenSSL 3.0.13 30 Jan 2024", ""))
    with pytest.raises(SystemExit, match="needs 3.5"):
        main.openssl_check()
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, "OpenSSL 3.6.5 29 Sep 2026", ""))
    assert main.openssl_check()["openssl"] == "3.6.5"
