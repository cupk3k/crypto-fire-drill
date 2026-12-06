"""Minimal Docker Engine API client over the unix socket (or DOCKER_HOST=tcp:// for a socket proxy).
No docker CLI needed inside the agent image."""
from __future__ import annotations

import base64
import io
import os
import struct
import tarfile
import time

import httpx

_client: httpx.Client | None = None


def _sock() -> str:
    for p in ("/var/run/docker.sock", os.path.expanduser("~/.docker/run/docker.sock")):
        if os.path.exists(p):
            return p
    return "/var/run/docker.sock"


def api() -> httpx.Client:
    global _client
    if _client is None:
        host = os.environ.get("DOCKER_HOST", "")
        if host.startswith("tcp://"):
            _client = httpx.Client(base_url="http://" + host[6:], timeout=60)
        else:
            path = host[7:] if host.startswith("unix://") else _sock()
            _client = httpx.Client(transport=httpx.HTTPTransport(uds=path), base_url="http://docker", timeout=60)
    return _client


def _ok(r: httpx.Response) -> httpx.Response:
    if r.status_code >= 400:
        raise RuntimeError(f"docker {r.request.method} {r.request.url.path}: {r.status_code} {r.text.strip()[:200]}")
    return r


def containers() -> list[dict]:
    return _ok(api().get("/containers/json")).json()


def inspect(cid: str) -> dict:
    return _ok(api().get(f"/containers/{cid}/json")).json()


def demux(raw: bytes) -> str:
    """Docker multiplexed stream: 8-byte header [stream,0,0,0,size(4)] then payload."""
    out, i = [], 0
    while i + 8 <= len(raw):
        size = struct.unpack(">I", raw[i + 4:i + 8])[0]
        out.append(raw[i + 8:i + 8 + size])
        i += 8 + size
    if i == 0 and raw:  # not multiplexed (tty)
        return raw.decode(errors="replace")
    return b"".join(out).decode(errors="replace")


def exec_(cid: str, cmd: str, user: str = "") -> tuple[int, str]:
    body = {"AttachStdout": True, "AttachStderr": True, "Cmd": ["sh", "-c", cmd]}
    if user:
        body["User"] = user
    eid = _ok(api().post(f"/containers/{cid}/exec", json=body)).json()["Id"]
    raw = _ok(api().post(f"/exec/{eid}/start", json={"Detach": False, "Tty": False})).content
    code = _ok(api().get(f"/exec/{eid}/json")).json().get("ExitCode")
    return (code if code is not None else -1), demux(raw)


def create(name: str, cfg: dict) -> str:
    remove(name)
    return _ok(api().post("/containers/create", params={"name": name}, json=cfg)).json()["Id"]


def start(cid: str) -> None:
    _ok(api().post(f"/containers/{cid}/start"))


def wait(cid: str, timeout: int = 30) -> int:
    r = _ok(api().post(f"/containers/{cid}/wait", timeout=timeout))
    return r.json().get("StatusCode", -1)


def remove(cid: str) -> None:
    api().delete(f"/containers/{cid}", params={"force": "true"})


def put_file(cid: str, path: str, text: str) -> None:
    """Upload one file into a (created, not started) container's own filesystem."""
    buf = io.BytesIO()
    data = text.encode()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        info = tarfile.TarInfo(os.path.basename(path))
        info.size, info.mode, info.mtime = len(data), 0o644, int(time.time())
        tar.addfile(info, io.BytesIO(data))
    _ok(api().put(f"/containers/{cid}/archive", params={"path": os.path.dirname(path)}, content=buf.getvalue(),
                  headers={"Content-Type": "application/x-tar"}))


def write_host_file(image: str, host_path: str, text: str) -> None:
    """Write a host file in place (same inode, so single-file bind mounts see it) using a throwaway
    helper container from an image that is already on the host. Works even if the target mounts it read-only."""
    b64 = base64.b64encode(text.encode()).decode()
    cid = create(f"cfd-helper-{int(time.time() * 1000)}", {
        "Image": image, "User": "0:0", "Entrypoint": ["sh", "-c"],
        "Cmd": ['printf %s "$CFD_B64" | base64 -d > /cfd/target'],
        "Env": [f"CFD_B64={b64}"], "Labels": {"cfd.dev/role": "helper"},
        "HostConfig": {"Binds": [f"{host_path}:/cfd/target"]},
    })
    try:
        start(cid)
        code = wait(cid)
        if code != 0:
            raise RuntimeError(f"helper exited {code}")
    finally:
        remove(cid)
