import socket
import struct
import threading

from agent import analyze
from agent.probes import http, mysql
from agent.targets import Target


def handshake(version: bytes, caps: int) -> bytes:
    payload = b"\x0a" + version + b"\x00" + struct.pack("<I", 7) + b"12345678" + b"\x00" + struct.pack("<H", caps) \
        + b"\x21" + b"\x02\x00" + b"\x00\x00" + b"\x00" * 11
    return struct.pack("<I", len(payload))[:3] + b"\x00" + payload


def serve_once(reply: bytes, wait_for_request: bool = False) -> int:
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def run():
        c, _ = srv.accept()
        if wait_for_request:
            c.recv(1024)
        c.sendall(reply)
        c.close()
        srv.close()

    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1]


def test_parse_mariadb_handshake():
    d = mysql.parse_handshake(handshake(b"11.8.3-MariaDB-1", 0xFFFF)[4:])
    assert d == {"server_version": "11.8.3-MariaDB-1", "ssl_offered": True, "product": "MariaDB"}
    assert mysql.parse_handshake(handshake(b"8.0.36", 0xF7FF)[4:])["ssl_offered"] is False


def test_mariadb_without_tls_is_a_finding():
    port = serve_once(handshake(b"10.11.6-MariaDB", 0xF7FF))
    t = Target(name="mariadb-3306", host="127.0.0.1", port=port, protocol="mysql", kind="host", service="mariadb")
    (f,) = analyze.analyze(t)
    assert f["playbook"] == "mariadb-tls" and f["level"] == "never" and f["observed"]["ssl_offered"] is False


def test_http_parse():
    d = http.parse(b"HTTP/1.1 301 Moved\r\nLocation: https://x/\r\nServer: nginx\r\n\r\n")
    assert d["redirects_to_https"] and d["status"] == 301
    assert http.parse(b"\x16\x03\x01garbage") == {"http": False}


def test_plain_http_app_on_loopback_is_orange():
    port = serve_once(b"HTTP/1.1 200 OK\r\nServer: Werkzeug/3.0\r\n\r\n", wait_for_request=True)
    t = Target(name="python3-4002", host="127.0.0.1", port=port, protocol="http", kind="host", service="http",
               extra={"bind": "127.0.0.1", "process": "python3"})
    (f,) = analyze.analyze(t)
    assert f["playbook"] == "plaintext-http" and f["risk"] == "orange" and "loopback" in f["report"]


def test_https_redirect_is_fine():
    port = serve_once(b"HTTP/1.1 301 Moved\r\nLocation: https://clinic.lab/\r\n\r\n", wait_for_request=True)
    t = Target(name="apache-80", host="127.0.0.1", port=port, protocol="http", kind="host", service="http",
               extra={"bind": "0.0.0.0"})
    assert analyze.analyze(t) == []
