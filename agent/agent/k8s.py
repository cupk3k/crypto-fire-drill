"""Thin Kubernetes layer. Only touches what RBAC allows in the target namespace."""
from __future__ import annotations

import copy
import time

from kubernetes import client, config
from kubernetes.stream import stream

_core: client.CoreV1Api | None = None
_apps: client.AppsV1Api | None = None
MANAGED = {"cfd.dev/managed": "true"}


def init() -> None:
    global _core, _apps
    if _core:
        return
    try:
        config.load_incluster_config()
    except config.ConfigException:
        config.load_kube_config()
    _core, _apps = client.CoreV1Api(), client.AppsV1Api()


def core() -> client.CoreV1Api:
    init()
    return _core  # type: ignore[return-value]


def apps() -> client.AppsV1Api:
    init()
    return _apps  # type: ignore[return-value]


def list_services(ns: str):
    return core().list_namespaced_service(ns).items


def read_configmap(ns: str, name: str):
    return core().read_namespaced_config_map(name, ns)


def create_configmap_copy(ns: str, src: str, key: str, text: str, dry_run: bool = False) -> str:
    """New ConfigMap '<src>-cfd-<ts>' with the edited key. Old one is kept for rollback."""
    old = read_configmap(ns, src)
    name = f"{src}-cfd-{int(time.time())}"
    data = dict(old.data or {})
    data[key] = text
    body = client.V1ConfigMap(
        metadata=client.V1ObjectMeta(name=name, labels={**MANAGED, "cfd.dev/source": src}), data=data)
    core().create_namespaced_config_map(ns, body, dry_run="All" if dry_run else None)
    return name


def delete_configmap(ns: str, name: str) -> None:
    try:
        core().delete_namespaced_config_map(name, ns)
    except client.ApiException:
        pass


def mounted_configmap(ns: str, dep: str, base: str) -> str | None:
    """Name of the ConfigMap the Deployment mounts now (base or a cfd copy of it)."""
    d = apps().read_namespaced_deployment(dep, ns)
    for v in d.spec.template.spec.volumes or []:
        if v.config_map and (v.config_map.name == base or v.config_map.name.startswith(base + "-cfd-")):
            return v.config_map.name
    return None


def swap_configmap(ns: str, dep: str, old: str, new: str) -> None:
    d = apps().read_namespaced_deployment(dep, ns)
    for v in d.spec.template.spec.volumes or []:
        if v.config_map and v.config_map.name == old:
            v.config_map.name = new
    ann = d.spec.template.metadata.annotations or {}
    ann["cfd.dev/restarted"] = str(time.time())
    d.spec.template.metadata.annotations = ann
    apps().replace_namespaced_deployment(dep, ns, d)


def wait_rollout(ns: str, dep: str, timeout: int = 90) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        d = apps().read_namespaced_deployment(dep, ns)
        s, want = d.status, d.spec.replicas or 1
        if (s.observed_generation or 0) >= d.metadata.generation and (s.updated_replicas or 0) == want \
                and (s.available_replicas or 0) == want and (s.replicas or 0) == want:
            return True
        time.sleep(2)
    return False


def create_shadow(ns: str, dep: str, old_cm: str, new_cm: str) -> str:
    """Copy of the Deployment + a Service, mounting the new ConfigMap. Real traffic never reaches it."""
    src = apps().read_namespaced_deployment(dep, ns)
    name = f"{dep}-shadow"
    labels = {"app": name, "cfd.dev/shadow-of": dep, **MANAGED}
    spec = copy.deepcopy(src.spec)
    spec.replicas = 1
    spec.selector = client.V1LabelSelector(match_labels={"app": name})
    spec.template.metadata = client.V1ObjectMeta(labels=labels)
    for v in spec.template.spec.volumes or []:
        if v.config_map and v.config_map.name == old_cm:
            v.config_map.name = new_cm
    body = client.V1Deployment(metadata=client.V1ObjectMeta(name=name, labels=labels), spec=spec)
    delete_shadow(ns, dep)
    apps().create_namespaced_deployment(ns, body)
    svc_src = next(s for s in list_services(ns) if (s.metadata.annotations or {}).get("cfd.dev/deployment") == dep)
    ports = [client.V1ServicePort(name=p.name, port=p.port, target_port=p.target_port, protocol=p.protocol)
             for p in svc_src.spec.ports]
    core().create_namespaced_service(ns, client.V1Service(
        metadata=client.V1ObjectMeta(name=name, labels=labels),
        spec=client.V1ServiceSpec(selector={"app": name}, ports=ports)))
    return name


def delete_shadow(ns: str, dep: str) -> None:
    name = f"{dep}-shadow"
    for fn in (lambda: apps().delete_namespaced_deployment(name, ns),
               lambda: core().delete_namespaced_service(name, ns)):
        try:
            fn()
        except client.ApiException:
            pass


def exec_in_deployment(ns: str, dep: str, cmd: str) -> str:
    d = apps().read_namespaced_deployment(dep, ns)
    sel = ",".join(f"{k}={v}" for k, v in d.spec.selector.match_labels.items())
    pods = [p for p in core().list_namespaced_pod(ns, label_selector=sel).items if p.status.phase == "Running"]
    if not pods:
        return ""
    return stream(core().connect_get_namespaced_pod_exec, pods[0].metadata.name, ns,
                  command=["sh", "-c", cmd], stderr=True, stdout=True, stdin=False, tty=False)


def read_secret_cert(ns: str, name: str) -> str | None:
    import base64
    s = core().read_namespaced_secret(name, ns)
    crt = (s.data or {}).get("tls.crt")
    return base64.b64decode(crt).decode() if crt else None


def annotate_service(ns: str, name: str, key: str, value: str) -> None:
    core().patch_namespaced_service(name, ns, {"metadata": {"annotations": {key: value}}})
