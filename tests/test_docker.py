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
