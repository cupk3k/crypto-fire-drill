"""Where to look.
docker mode (default): every running container on this host; protocol found from the image + nginx -T.
k8s mode (parked, untested): annotated Services.
Business context comes from container labels: cfd.dev/asset, cfd.dev/shelf-life-years, cfd.dev/ignore."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Optional

MODE = os.environ.get("CFD_MODE", "docker")
NS = os.environ.get("TARGET_NAMESPACE", "clinicq")
PROBE_HOST = os.environ.get("PROBE_HOST", "127.0.0.1")
DEFAULT_SHELF = float(os.environ.get("CFD_DEFAULT_SHELF_LIFE", "10"))
A = "cfd.dev/"


@dataclass
class Target:
    name: str
    host: str
    port: int
    protocol: str  # tls | ssh | postgres
    asset: Optional[str] = None
    shelf_life_years: float = 0
    kind: str = "docker"  # docker | k8s
    # docker
    container: Optional[str] = None
    image: Optional[str] = None
    service: Optional[str] = None  # nginx | sshd | postgres
    config_path: Optional[str] = None  # inside the container
    config_source: Optional[str] = None  # host path if bind-mounted, else None (baked into image)
    container_port: Optional[int] = None
    reload: Optional[str] = None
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
        if self.kind == "docker":
            from . import dockerapi
            return dockerapi.exec_(self.container, cmd)[1] if self.container else ""
        from . import k8s
        return k8s.exec_in_deployment(self.namespace, self.deployment, cmd) if self.deployment else ""


def discover() -> list[Target]:
    return _k8s() if MODE == "k8s" else _docker()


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
    for name, keys in (("nginx", ("nginx",)), ("postgres", ("postgres",)), ("sshd", ("sshd", "openssh"))):
        if any(k in image or k in cmd for k in keys):
            return name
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
        if not svc:
            continue
        name = info["Name"].lstrip("/")
        base = dict(asset=labels.get(A + "asset"), kind="docker", container=name, image=info["Config"]["Image"],
                    service=svc, shelf_life_years=float(labels.get(A + "shelf-life-years", DEFAULT_SHELF)))
        if svc == "nginx":
            code, dump = dockerapi.exec_(name, "nginx -T 2>/dev/null")
            for i, (cport, path) in enumerate(nginx_ssl_files(dump).items()):
                ep = published(info, cport)
                if ep:
                    out.append(Target(name=name if i == 0 else f"{name}-{cport}",
                                      host=ep[0], port=ep[1], protocol="tls", config_path=path,
                                      config_source=host_source(info, path), container_port=cport,
                                      reload="nginx -s reload", **base))
        elif svc == "sshd":
            ep = published(info, 22)
            path = "/etc/ssh/sshd_config"
            if ep:
                out.append(Target(name=name, host=ep[0], port=ep[1], protocol="ssh", config_path=path,
                                  config_source=host_source(info, path), container_port=22,
                                  reload="kill -HUP $(cat /var/run/sshd.pid 2>/dev/null || echo 1)", **base))
        elif svc == "postgres":
            ep = published(info, 5432)
            if ep:
                out.append(Target(name=name, host=ep[0], port=ep[1], protocol="postgres", container_port=5432, **base))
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
