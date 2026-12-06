import pytest

from agent.playbooks import PLAYBOOKS
from agent.runner import EditError, apply_edits

EDGE = """server {
    listen 443 ssl;
    ssl_certificate /certs/edge.crt;
    ssl_certificate_key /certs/edge.key;
    ssl_ecdh_curve X25519:prime256v1;
}
"""


def test_replace_keeps_indent():
    out = apply_edits(EDGE, PLAYBOOKS["nginx-hybrid-group"]["edits"])
    assert "    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;" in out


def test_insert_after_anchor():
    src = EDGE.replace("    ssl_ecdh_curve X25519:prime256v1;\n", "")
    out = apply_edits(src, PLAYBOOKS["nginx-hybrid-group"]["edits"])
    lines = out.splitlines()
    i = next(i for i, l in enumerate(lines) if "ssl_certificate_key" in l)
    assert lines[i + 1] == "    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;"


def test_tls13_pfs_chain():
    src = "server {\n    ssl_certificate_key k;\n    ssl_protocols TLSv1.2;\n    ssl_ciphers AES128-GCM-SHA256;\n}\n"
    out = apply_edits(src, PLAYBOOKS["nginx-tls13-pfs"]["edits"])
    assert "ssl_protocols TLSv1.2 TLSv1.3;" in out
    assert "ssl_ciphers ECDHE+AESGCM:ECDHE+CHACHA20;" in out
    assert "ssl_ecdh_curve X25519MLKEM768" in out


def test_sshd_append_and_replace():
    out = apply_edits("Port 22\nMatch User x\n  X11Forwarding no\n", PLAYBOOKS["sshd-hybrid-kex"]["edits"])
    assert out.startswith("KexAlgorithms mlkem768x25519-sha256")  # before any Match block
    out = apply_edits("Port 22\nKexAlgorithms curve25519-sha256\n", PLAYBOOKS["sshd-hybrid-kex"]["edits"])
    assert out.count("KexAlgorithms") == 1 and "mlkem768x25519-sha256" in out


def test_no_anchor_fails():
    with pytest.raises(EditError):
        apply_edits("nothing here\n", PLAYBOOKS["nginx-hybrid-group"]["edits"])


def test_apache_hybrid_and_pfs():
    vh = "<VirtualHost *:443>\n    SSLEngine on\n    SSLCertificateFile c\n    SSLCertificateKeyFile k\n    SSLProtocol -all +TLSv1.2\n    SSLCipherSuite AES128-GCM-SHA256\n</VirtualHost>\n"
    out = apply_edits(vh, PLAYBOOKS["apache-hybrid-group"]["edits"])
    assert "    SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1" in out
    out = apply_edits(vh, PLAYBOOKS["apache-tls13-pfs"]["edits"])
    assert "SSLProtocol -all +TLSv1.2 +TLSv1.3" in out and "SSLCipherSuite ECDHE+AESGCM:ECDHE+CHACHA20" in out
    assert out.index("SSLCipherSuite") < out.index("SSLOpenSSLConfCmd")


def test_undo_restores_oldest_backup(tmp_path, monkeypatch):
    import json, time
    from agent import runner, undo
    from agent.targets import Target
    live = tmp_path / "site.conf"
    live.write_text("weak\n")
    monkeypatch.setattr(runner, "STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(undo, "DIRS", [str(tmp_path / "state" / "backups")])
    t = Target(name="apache-443", host="x", port=1, protocol="tls", kind="host", config_path=str(live), reload="true")
    runner._backup(t, "weak\n", [])
    live.write_text("fixed\n")
    time.sleep(1.1)
    runner._backup(t, "fixed\n", [])  # a second drill must not make "fixed" the thing we restore
    assert undo.main() == 0
    assert live.read_text() == "weak\n"
    assert list((tmp_path / "state" / "backups").iterdir()) == []
