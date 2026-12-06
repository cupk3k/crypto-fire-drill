"""Where to look.
auto (default): services installed on this host (apache2, nginx, sshd, postgres via `ss`) + docker containers if the
               socket is reachable. Run as root to edit host configs.
docker:        containers only (how install.sh runs the agent as a container).
host:          host services only.
k8s:           parked, untested.
Business context: container labels cfd.dev/asset, cfd.dev/shelf-life-years, cfd.dev/ignore; for host services
/etc/cfd/context.yaml ({<target name>: {asset: ..., shelf_life_years: ...}})."""
from __future__ import annotations

import glob
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Optional

MODE = os.environ.get("CFD_MODE", "auto")
CONTEXT_FILE = os.environ.get("CFD_CONTEXT", "/etc/cfd/context.yaml")
NS = os.environ.get("TARGET_NAMESPACE", "clinicq")
PROBE_HOST = os.environ.get("PROBE_HOST", "127.0.0.1")
DEFAULT_SHELF = float(os.environ.get("CFD_DEFAULT_SHELF_LIFE", "10"))
A = "cfd.dev/"


@dataclass
class Target:
    name: str
    host: str
    port: int
    protocol: str  # tls | ssh | postgres | mysql | http
    asset: Optional[str] = None
    shelf_life_years: float = 0
    kind: str = "docker"  # docker | host | k8s
    # docker
    container: Optional[str] = None
    image: Optional[str] = None
    service: Optional[str] = None  # nginx | sshd | postgres
    config_path: Optional[str] = None  # inside the container
    config_source: Optional[str] = None  # host path if bind-mounted, else None (baked into image)
    container_port: Optional[int] = None
    reload: Optional[str] = None
    restart: Optional[str] = None  # host: brings a dead service back after a rollback
    # k8s
    namespace: str = NS
    deployment: Optional[str] = None
    configmap: Optional[str] = None
    configmap_key: Optional[str] = None
    tls_secret: Optional[str] = None
    extra: dict = field(default_factory=dict)

    @property
    def endpoint(self) -> str:
        return f"{self.host}:{self.port}"

    def exec(self, cmd: str) -> str:
        """Run a read-only shell command inside the workload."""
        if self.kind == "host":
            return sh(cmd)[1]
        if self.kind == "docker":
            from . import dockerapi
            return dockerapi.exec_(self.container, cmd)[1] if self.container else ""
        from . import k8s
        return k8s.exec_in_deployment(self.namespace, self.deployment, cmd) if self.deployment else ""


def discover() -> list[Target]:
    if MODE == "k8s":
        return _k8s()
    if MODE == "docker":
        return _docker()
    out = _host()
    if MODE == "auto":
        try:
            out += _docker()
        except Exception:  # noqa: BLE001  (no docker, or no permission)
            pass
    return out


def sh(cmd: str, timeout: int = 20) -> tuple[int, str]:
    try:
        p = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout + p.stderr
    except (subprocess.TimeoutExpired, OSError) as e:
        return -1, str(e)


# ---------------- host (bare metal) ----------------

def listening() -> list[tuple[str, int, str]]:
    """(addr, port, process) for every listening TCP socket, from `ss -ltnpH`."""
    if not shutil.which("ss"):
        return []
    out = []
    for line in sh("ss -ltnpH")[1].splitlines():
        m = re.search(r"\s(\S+):(\d+)\s+\S+\s+users:\(\(\"([^\"]+)\"", line)
        if m:
            out.append((m.group(1).strip("[]"), int(m.group(2)), m.group(3)))
        else:  # process hidden (e.g. owned by another user without ptrace rights): fall back on well-known ports
            m = re.search(r"\s(\S+):(5432|3306)\s", line)
            if m:
                out.append((m.group(1).strip("[]"), int(m.group(2)), "postgres" if m.group(2) == "5432" else "mariadbd"))
    return out


def apache_vhosts(dump: str) -> dict[int, str]:
    """From `apache2ctl -S`, map port -> first vhost file declared for it."""
    out: dict[int, str] = {}
    for m in re.finditer(r"(?:^\S*:(\d+)\s+\S+|port (\d+) namevhost \S+)\s+\((/[^:()]+):\d+\)", dump, re.M):
        out.setdefault(int(m.group(1) or m.group(2)), m.group(3))
    return out


def sshd_config_file() -> str:
    """sshd takes the first value it reads; drop-ins are read via Include before most of the main file."""
    for f in sorted(glob.glob("/etc/ssh/sshd_config.d/*.conf")) + ["/etc/ssh/sshd_config"]:
        try:
            if re.search(r"^\s*KexAlgorithms\s", open(f).read(), re.M):
                return f
        except OSError:
            continue
    return "/etc/ssh/sshd_config"


def _context() -> dict:
    try:
        import yaml
        with open(CONTEXT_FILE) as fh:
            return yaml.safe_load(fh) or {}
    except (OSError, ValueError):
        return {}


def _addr(a: str) -> str:
    return PROBE_HOST if a in ("0.0.0.0", "*", "::", "") else a


def _host() -> list[Target]:
    ctx, out, seen = _context(), [], set()
    socks = listening()
    procs = {p for _, _, p in socks}

    def add(name, addr, port, proto, svc, path=None, reload=None, restart=None):
        if (port, proto) in seen:
            return
        seen.add((port, proto))
        c = ctx.get(name) or {}
        out.append(Target(name=name, host=_addr(addr), port=port, protocol=proto, kind="host", service=svc,
                          config_path=path, config_source=path, container_port=port, reload=reload, restart=restart,
                          asset=c.get("asset"), shelf_life_years=float(c.get("shelf_life_years", DEFAULT_SHELF))))

    if procs & {"apache2", "httpd"}:
        ctl = "apache2ctl" if shutil.which("apache2ctl") else "apachectl"
        vh = apache_vhosts(sh(f"{ctl} -S 2>&1")[1])
        for addr, port, proc in socks:
            path = vh.get(port)
            if proc in ("apache2", "httpd") and path and re.search(r"^\s*SSLEngine\s+on", _read(path), re.M | re.I):
                add(f"apache-{port}", addr, port, "tls", "apache", path, f"{ctl} configtest && {ctl} graceful",
                    f"systemctl restart apache2 2>/dev/null || {ctl} start")
    if "nginx" in procs:
        for port, path in nginx_ssl_files(sh("nginx -T 2>/dev/null")[1]).items():
            addr = next((a for a, p, pr in socks if p == port and pr == "nginx"), None)
            if addr:
                add(f"nginx-{port}", addr, port, "tls", "nginx", path, "nginx -t && nginx -s reload",
                    "systemctl restart nginx 2>/dev/null || nginx")
    for addr, port, proc in socks:
        if proc == "sshd" or proc.startswith("sshd"):
            add(f"sshd-{port}", addr, port, "ssh", "sshd", sshd_config_file(),
                "sshd -t && (systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null "
                "|| kill -HUP $(cat /run/sshd.pid))",
                "systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || service ssh restart")
        elif proc.startswith("postgres"):
            add(f"postgres-{port}", addr, port, "postgres", "postgres")
        elif proc in ("mariadbd", "mysqld", "mariadb", "mysql"):
            add(f"mariadb-{port}", addr, port, "mysql", "mariadb")
    # anything else that listens: is it a website without TLS? (apps on their own port, Apache :80, ...)
    taken = {t.port for t in out} | _own_ports()
    for addr, port, proc in socks:
        if port in taken or proc in SKIP_PROCS or proc.startswith(("sshd", "postgres")):
            continue
        taken.add(port)
        name = "apache" if proc in ("apache2", "httpd") else re.sub(r"[^a-z0-9]+", "", proc.lower()) or "app"
        c = ctx.get(f"{name}-{port}") or {}
        out.append(Target(name=f"{name}-{port}", host=_addr(addr), port=port, protocol="http", kind="host",
                          service="http", asset=c.get("asset"), extra={"bind": addr, "process": proc},
                          shelf_life_years=float(c.get("shelf_life_years", DEFAULT_SHELF))))
    return out


SKIP_PROCS = {"docker-proxy", "tor", "privoxy", "polipo", "containerd", "dockerd", "systemd-resolve", "cupsd", "mariadbd", "mysqld",
              "chronyd", "dnsmasq", "rpcbind"}


def _own_ports() -> set[int]:
    """Don't report our own controller."""
    m = re.match(r"https?://(localhost|127\.0\.0\.1|\[::1\])(?::(\d+))?", os.environ.get("CONTROLLER_URL", ""))
    return {int(m.group(2) or 80)} if m else set()


def _read(path: str) -> str:
    try:
        with open(path) as fh:
            return fh.read()
    except OSError:
        return ""


# ---------------- docker ----------------

NGINX_FILE = re.compile(r"^# configuration file (\S+):\s*$", re.M)


def nginx_ssl_files(dump: str) -> dict[int, str]:
    """From `nginx -T`, map each `listen <port> ... ssl` port to the file it is declared in."""
    out: dict[int, str] = {}
    parts = NGINX_FILE.split(dump)
    for path, body in zip(parts[1::2], parts[2::2]):
        for m in re.finditer(r"(?:^|[{;])\s*listen\s+(?:[\[\]\w.:]*:)?(\d+)\b[^;]*\bssl\b", body, re.M):
            out.setdefault(int(m.group(1)), path)
    return out


def published(info: dict, cport: int) -> Optional[tuple[str, int]]:
    binds = (info.get("NetworkSettings", {}).get("Ports") or {}).get(f"{cport}/tcp") or []
    for b in binds:
        if b.get("HostPort"):
            return PROBE_HOST, int(b["HostPort"])
    nets = info.get("NetworkSettings", {}).get("Networks") or {}
    ip = next((n.get("IPAddress") for n in nets.values() if n.get("IPAddress")), None)
    return (ip, cport) if ip else None  # unpublished: reachable from a Linux host via the bridge


def host_source(info: dict, path: str) -> Optional[str]:
    """Host path behind a file inside the container, if it comes from a bind mount."""
    best = None
    for m in info.get("Mounts") or []:
        d = m.get("Destination", "")
        if m.get("Type") == "bind" and (path == d or path.startswith(d.rstrip("/") + "/")):
            if best is None or len(d) > len(best["Destination"]):
                best = m
    if not best:
        return None
    return best["Source"] + path[len(best["Destination"]):]


def _service(info: dict) -> Optional[str]:
    image = (info.get("Config", {}).get("Image") or "").lower()
    cmd = " ".join((info.get("Config", {}).get("Entrypoint") or []) + (info.get("Config", {}).get("Cmd") or [])).lower()
    for name, keys in (("nginx", ("nginx",)), ("apache", ("httpd", "apache")), ("postgres", ("postgres",)),
                       ("sshd", ("sshd", "openssh")), ("mariadb", ("mariadb", "mysql"))):
        if any(k in image or k in cmd for k in keys):
            return name
    return None


def container_ports(info: dict) -> list[int]:
    """Every TCP port the container exposes or publishes."""
    keys = set((info.get("Config", {}).get("ExposedPorts") or {}).keys())
    keys |= set((info.get("NetworkSettings", {}).get("Ports") or {}).keys())
    return sorted({int(k.split("/")[0]) for k in keys if k.endswith("/tcp") and k.split("/")[0].isdigit()})


def bind_of(info: dict, cport: int) -> str:
    """Where the port is reachable from: the published host address, or only inside Docker networks."""
    binds = (info.get("NetworkSettings", {}).get("Ports") or {}).get(f"{cport}/tcp") or []
    return next((b.get("HostIp") or "0.0.0.0" for b in binds if b.get("HostPort")), DOCKER_ONLY)


DOCKER_ONLY = "docker-network"


def sniff(host: str, port: int) -> Optional[str]:
    """What protocol answers on this port, by talking to it (image names lie). ssh | mysql | postgres | tls | http."""
    import socket
    data = b""
    try:
        with socket.create_connection((host, port), timeout=2) as s:
            s.settimeout(1.5)
            try:
                data = s.recv(64)
            except socket.timeout:
                pass
    except OSError:
        return None
    if data.startswith(b"SSH-"):
        return "ssh"
    if len(data) > 4 and data[4] in (10, 0xFF):  # MySQL / MariaDB server greeting (or "host not allowed")
        return "mysql"
    if port == 5432:
        return "postgres"
    from .probes import http, tls
    if not data and tls.handshake(host, port)["ok"]:
        return "tls"
    if http.probe(host, port).get("http"):
        return "http"
    return None


def _docker() -> list[Target]:
    from . import dockerapi
    out = []
    for c in dockerapi.containers():
        labels = c.get("Labels") or {}
        if labels.get(A + "ignore") == "true" or labels.get(A + "role"):
            continue
        info = dockerapi.inspect(c["Id"])
        svc = _service(info)
        name = info["Name"].lstrip("/")
        base = dict(asset=labels.get(A + "asset"), kind="docker", container=name, image=info["Config"]["Image"],
                    shelf_life_years=float(labels.get(A + "shelf-life-years", DEFAULT_SHELF)))
        found: list[Target] = []

        def add(cport: int, proto: str, service: Optional[str], **kw) -> None:
            ep = published(info, cport)
            if ep:
                found.append(Target(name=name if not found else f"{name}-{cport}", host=ep[0], port=ep[1],
                                    protocol=proto, service=service, container_port=cport,
                                    extra={"bind": bind_of(info, cport)}, **base, **kw))

        # 1. known web servers: find the config file behind each TLS port, so we can fix it
        if svc == "nginx":
            code, dump = dockerapi.exec_(name, "nginx -T 2>/dev/null")
            for cport, path in nginx_ssl_files(dump).items():
                add(cport, "tls", "nginx", config_path=path, config_source=host_source(info, path),
                    reload="nginx -s reload")
        elif svc == "apache":
            code, dump = dockerapi.exec_(name, "apachectl -S 2>&1 || httpd -S 2>&1")
            for cport, path in apache_vhosts(dump).items():
                ep = published(info, cport)
                if ep and sniff(*ep) == "tls":
                    add(cport, "tls", "apache", config_path=path, config_source=host_source(info, path),
                        reload="(apachectl -t && apachectl -k graceful) || (httpd -t && httpd -k graceful)")
        # 2. every other port: identify it by handshake
        done = {t.container_port for t in found}
        for cport in container_ports(info):
            if cport in done:
                continue
            ep = published(info, cport)
            proto = sniff(*ep) if ep else None
            if proto == "ssh":
                path = "/etc/ssh/sshd_config"
                add(cport, "ssh", "sshd", config_path=path, config_source=host_source(info, path),
                    reload="kill -HUP $(cat /var/run/sshd.pid 2>/dev/null || echo 1)")
            elif proto == "mysql":
                add(cport, "mysql", "mariadb")
            elif proto == "postgres":
                add(cport, "postgres", "postgres")
            elif proto == "tls":
                add(cport, "tls", svc if svc in ("nginx", "apache") else None)  # config not located: report only
            elif proto == "http":
                add(cport, "http", "http")
        out += found
    return out


# ---------------- k8s (parked) ----------------

def _k8s() -> list[Target]:
    from . import k8s
    out = []
    for svc in k8s.list_services(NS):
        ann = svc.metadata.annotations or {}
        proto = ann.get(A + "protocol")
        if not proto:
            continue
        port = int(ann.get(A + "port") or svc.spec.ports[0].port)
        out.append(Target(
            name=svc.metadata.name, host=f"{svc.metadata.name}.{NS}.svc", port=port, protocol=proto, kind="k8s",
            asset=ann.get(A + "asset"), shelf_life_years=float(ann.get(A + "shelf-life-years", 0)),
            deployment=ann.get(A + "deployment"), configmap=ann.get(A + "configmap"),
            configmap_key=ann.get(A + "configmap-key"), tls_secret=ann.get(A + "tls-secret"),
        ))
    return out


def find(name: str) -> Optional[Target]:
    return next((t for t in discover() if t.name == name), None)
