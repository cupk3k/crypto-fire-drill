# Crypto Fire Drill

> **Direction:** Linux servers: bare metal (Apache/nginx/sshd/Postgres from apt) and Docker. Test on Kali: `sudo sh lab/kali-test.sh`, guide in `docs/TESTING.md`. macOS/Windows on the roadmap, Kubernetes parked. See `AGENTS.md`.

One-command agent for Linux servers. It finds weak crypto (classical key exchange, TLS 1.2 RSA, plaintext DB, old OpenSSL, quantum-weak or expiring certs), fixes what is safe, proves each fix with a live handshake, and rolls back if the proof fails.

- **auto**: fixed and verified live (hybrid PQ groups on nginx, hybrid SSH KEX).
- **ask**: tested on a shadow copy first, then a human approves (dashboard or Telegram, signed token that expires).
- **never**: reported with a next step (cert reissue, image upgrade, DB TLS).

Every finding carries OWASP labels and a CVSS v4.0 vector and score. Dry-run shows the exact diff before anything changes.

## Layout

```
contract/finding.schema.json   shared finding format (dashboard + bot read this)
controller/                    FastAPI: findings, drills, approvals, audit
agent/                         probes, playbooks, fixes; talks to Docker over its socket
install.sh                     one-line agent install for Linux + Docker
dev/                           five weak docker targets for local testing
tests/
```

## Install the agent on a Linux host (Docker)

```bash
curl -fsSL https://raw.githubusercontent.com/cupk3k/sunway-kiro-hackathon-dec-2026/main/install.sh \
  | CONTROLLER_URL=http://<controller-ip>:8000 AGENT_TOKEN=<token> sh
```

The agent runs as a container with `--network host`, a read-only filesystem, no capabilities and no open ports.
It needs the Docker socket (root-equivalent; a socket proxy is a later hardening step).
It finds nginx, sshd and postgres containers by itself, reads `nginx -T` to locate the TLS config, and traces it
back to the host file through the container's mounts. Business context comes from container labels:

| label | example |
|---|---|
| `cfd.dev/asset` | `patient records` |
| `cfd.dev/shelf-life-years` | `25` (default 10) |
| `cfd.dev/ignore` | `true` to skip a container |

How fixes work on Docker:
- **auto**: the host config file is rewritten in place by a throwaway helper container (works for `:ro` mounts),
  the service is reloaded, a real handshake proves it, otherwise the old file is put back.
- **ask**: a shadow copy of the container (same image, cmd, mounts, network, new config uploaded into it) is started
  on a random port, tested, and removed. A human then approves the live change.
- config baked into the image (no mount): reported as **never** with a Dockerfile change, since a live edit would
  not survive a restart.

## Run locally

```bash
make venv
make dev-up          # 5 weak targets in docker
make controller      # terminal 1, http://localhost:8000/docs
make dev-agent       # terminal 2 (agent on this machine)  -- or: make agent-run (agent as a container)
curl -X POST localhost:8000/scan
curl localhost:8000/findings
curl -X POST localhost:8000/dryrun -H 'content-type: application/json' -d '{"drill":"full"}'
curl -X POST localhost:8000/drill  -H 'content-type: application/json' -d '{"drill":"full"}'
curl localhost:8000/drill/status
make dev-reset       # back to the weak state
```

On macOS, Docker Desktop's host network is its own VM: run the agent container with
`CONTROLLER_URL=http://host.docker.internal:8000`. On Linux, `127.0.0.1` works.

Kubernetes support (`agent/agent/k8s.py`, `agent/agent.yaml`, `CFD_MODE=k8s`) is parked and untested.

## Controller API

| method | path | what |
|---|---|---|
| POST | `/scan` | queue a scan |
| POST | `/dryrun` `{drill}` | plans only, nothing changes |
| POST | `/drill` `{drill}` | run the drill (`ecdh-x25519`, `rsa`, `full`) |
| GET | `/findings`, `/status`, `/drill/status`, `/audit` | read state (each finding also carries `mosca` and `deadline`: NIST IR 8547 2030/2035, NACSA 2035) |
| GET | `/cbom` | CycloneDX 1.6 Cryptography Bill of Materials built from live handshakes + deployed configs |
| POST | `/findings/{id}/approve` `{token, via}` | approve an ask fix |
| POST | `/findings/{id}/reject` | reject it |
| POST | `/killswitch` `{on}` | stop all fixes |
| POST | `/reset` | clear state |
| — | `/agent/*` | agent only, header `X-Agent-Token` |

## Credits

ssh-audit, OpenSSL 3.5 (`s_client`), Docker Engine API, FastAPI, `cvss` (RedHat). Scan only our own lab.
