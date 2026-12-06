"""Where to look. k8s mode: annotated Services. Static mode: a YAML file (local docker targets)."""
from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass, field
from typing import Optional

import yaml

NS = os.environ.get("TARGET_NAMESPACE", "clinicq")
TARGETS_FILE = os.environ.get("TARGETS_FILE")
A = "cfd.dev/"


@dataclass
class Target:
    name: str
    host: str
    port: int
    protocol: str  # tls | ssh | postgres
    asset: Optional[str] = None
    shelf_life_years: float = 0
    kind: str = "k8s"  # k8s | static
    # k8s
    namespace: str = NS
    deployment: Optional[str] = None
    configmap: Optional[str] = None
    configmap_key: Optional[str] = None
    tls_secret: Optional[str] = None
    # static
    config_file: Optional[str] = None
    docker_container: Optional[str] = None
    reload: Optional[str] = None
    extra: dict = field(default_factory=dict)

    @property
    def endpoint(self) -> str:
        return f"{self.host}:{self.port}"

    def exec(self, cmd: str) -> str:
        """Run a read-only shell command inside the workload."""
        if self.kind == "static":
            if not self.docker_container:
                return ""
            p = subprocess.run(["docker", "exec", self.docker_container, "sh", "-c", cmd], capture_output=True, text=True, timeout=20)
            return p.stdout + p.stderr
        from . import k8s
        return k8s.exec_in_deployment(self.namespace, self.deployment, cmd) if self.deployment else ""


def discover() -> list[Target]:
    return _static(TARGETS_FILE) if TARGETS_FILE else _k8s()


def _static(path: str) -> list[Target]:
    base = os.path.dirname(os.path.abspath(path))
    with open(path) as fh:
        items = yaml.safe_load(fh)["targets"]
    out = []
    for it in items:
        cfg = it.get("config_file")
        out.append(Target(
            name=it["name"], host=it.get("host", "127.0.0.1"), port=int(it["port"]), protocol=it["protocol"],
            asset=it.get("asset"), shelf_life_years=float(it.get("shelf_life_years", 0)), kind="static",
            config_file=os.path.join(base, cfg) if cfg else None,
            docker_container=it.get("docker_container"), reload=it.get("reload"),
            extra={"container_port": it.get("container_port"), "config_mount": it.get("config_mount")},
        ))
    return out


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
            name=svc.metadata.name, host=f"{svc.metadata.name}.{NS}.svc", port=port, protocol=proto,
            asset=ann.get(A + "asset"), shelf_life_years=float(ann.get(A + "shelf-life-years", 0)),
            deployment=ann.get(A + "deployment"), configmap=ann.get(A + "configmap"),
            configmap_key=ann.get(A + "configmap-key"), tls_secret=ann.get(A + "tls-secret"),
        ))
    return out


def find(name: str) -> Optional[Target]:
    return next((t for t in discover() if t.name == name), None)
