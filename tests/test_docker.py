import struct

from agent.dockerapi import demux
from agent.targets import host_source, nginx_ssl_files

DUMP = """nginx: the configuration file /etc/nginx/nginx.conf syntax is ok
# configuration file /etc/nginx/nginx.conf:
http { include /etc/nginx/conf.d/*.conf; }
# configuration file /etc/nginx/conf.d/default.conf:
server {
    listen 80;
}
server {
    listen 443 ssl;
    listen [::]:443 ssl;
}
# configuration file /etc/nginx/conf.d/api.conf:
server { listen 127.0.0.1:8443 ssl http2; }
"""


def test_nginx_ssl_files():
    assert nginx_ssl_files(DUMP) == {443: "/etc/nginx/conf.d/default.conf", 8443: "/etc/nginx/conf.d/api.conf"}


def test_host_source_file_and_dir_mounts():
    info = {"Mounts": [
        {"Type": "bind", "Source": "/srv/conf.d", "Destination": "/etc/nginx/conf.d"},
        {"Type": "bind", "Source": "/srv/one.conf", "Destination": "/etc/nginx/conf.d/one.conf"},
        {"Type": "volume", "Name": "v", "Destination": "/data"},
    ]}
    assert host_source(info, "/etc/nginx/conf.d/one.conf") == "/srv/one.conf"  # most specific wins
    assert host_source(info, "/etc/nginx/conf.d/two.conf") == "/srv/conf.d/two.conf"
    assert host_source(info, "/etc/ssh/sshd_config") is None  # baked into image


def test_demux():
    raw = struct.pack(">BxxxI", 1, 3) + b"abc" + struct.pack(">BxxxI", 2, 2) + b"de"
    assert demux(raw) == "abcde"


# ---- containers we don't recognise by image name: identify ports by handshake ----

from agent import analyze, targets  # noqa: E402
from test_db_http import handshake, serve_once  # noqa: E402


def serve_http() -> int:
    """Keeps answering (sniff connects more than once, like any real client would)."""
    import socket
    import threading
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)

    def run():
        while True:
            c, _ = srv.accept()
            c.settimeout(3)
            try:
                if c.recv(1024).startswith(b"HEAD"):
                    c.sendall(b"HTTP/1.1 200 OK\r\nServer: Werkzeug\r\n\r\n")
            except OSError:
                pass
            c.close()

    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1]


def test_sniff_by_handshake():
    assert targets.sniff("127.0.0.1", serve_once(b"SSH-2.0-OpenSSH_9.6\r\n")) == "ssh"
    assert targets.sniff("127.0.0.1", serve_once(handshake(b"10.11.6-MariaDB", 0xF7FF))) == "mysql"
    assert targets.sniff("127.0.0.1", serve_http()) == "http"


def test_unknown_image_is_scanned(monkeypatch):
    """A custom image (no nginx/sshd/... in its name) that serves plain HTTP on an unpublished port is still found."""
    port = serve_http()
    info = {"Name": "/team-web", "Config": {"Image": "team/web:latest", "Cmd": ["python", "app.py"],
                                            "ExposedPorts": {f"{port}/tcp": {}, "53/udp": {}}},
            "NetworkSettings": {"Ports": {}, "Networks": {"bridge": {"IPAddress": "127.0.0.1"}}}, "Mounts": []}
    from agent import dockerapi
    monkeypatch.setattr(dockerapi, "containers", lambda: [{"Id": "x", "Labels": {}}])
    monkeypatch.setattr(dockerapi, "inspect", lambda cid: info)
    (t,) = targets._docker()
    assert (t.protocol, t.container_port, t.extra["bind"]) == ("http", port, "docker-network")
    (f,) = analyze.analyze(t)
    assert f["playbook"] == "plaintext-http" and f["risk"] == "orange" and "Not published" in f["report"]


def test_handshake_found_tls_without_config_is_report_only():
    t = targets.Target(name="team-tls", host="x", port=1, protocol="tls", kind="docker", image="team/tls",
                       container_port=8443)
    f = analyze.make(t, "nginx-hybrid-group", {})
    assert f["level"] == "never" and "not located" in f["report"]


def test_apache_in_docker_auto_becomes_ask():
    t = targets.Target(name="web", host="x", port=1, protocol="tls", kind="docker", service="apache",
                       config_path="/usr/local/apache2/conf/extra/httpd-ssl.conf", config_source="/srv/httpd-ssl.conf")
    assert analyze.make(t, "apache-hybrid-group", {})["level"] == "ask"
