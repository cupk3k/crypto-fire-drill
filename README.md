# Crypto Fire Drill

> **Direction:** Linux + Docker hosts first (one-line `docker run` install), plain Linux services next. Kubernetes support below is parked and untested. See `AGENTS.md`.

One-command agent for Linux servers. It finds weak crypto (classical key exchange, TLS 1.2 RSA, plaintext DB, old OpenSSL, quantum-weak or expiring certs), fixes what is safe, proves each fix with a live handshake, and rolls back if the proof fails.

- **auto**: fixed and verified live (hybrid PQ groups on nginx, hybrid SSH KEX).
- **ask**: tested on a shadow copy first, then a human approves (dashboard or Telegram, signed token that expires).
- **never**: reported with a next step (cert reissue, image upgrade, DB TLS).

Every finding carries OWASP labels and a CVSS v4.0 vector and score. Dry-run shows the exact diff before anything changes.

## Layout

```
contract/finding.schema.json   shared finding format (dashboard + bot read this)
controller/                    FastAPI: findings, drills, approvals, audit
agent/                         runs in the cluster (or locally): probes, playbooks, fixes
dev/                           local docker targets that mirror the lab (no kind needed)
lab/                           kind cluster + clinicq workloads (teammate B)
tests/
```

## Run locally (no cluster)

```bash
make venv
make dev-up          # 5 weak targets in docker
make controller      # terminal 1, http://localhost:8000/docs
make dev-agent       # terminal 2
curl -X POST localhost:8000/scan
curl localhost:8000/findings
curl -X POST localhost:8000/dryrun -H 'content-type: application/json' -d '{"drill":"full"}'
curl -X POST localhost:8000/drill  -H 'content-type: application/json' -d '{"drill":"full"}'
curl localhost:8000/drill/status
```

## Run in kind (parked, untested)

```bash
make lab && make up && make agent
```

The agent finds targets from Service annotations in `clinicq`:

| annotation | example |
|---|---|
| `cfd.dev/protocol` | `tls` \| `ssh` \| `postgres` |
| `cfd.dev/port` | `443` |
| `cfd.dev/asset` | `patient records` |
| `cfd.dev/shelf-life-years` | `25` |
| `cfd.dev/deployment` | `edge` |
| `cfd.dev/configmap` / `cfd.dev/configmap-key` | `edge-conf` / `default.conf` |
| `cfd.dev/tls-secret` | `edge-tls` |

Workloads the agent may change carry the label `cfd.dev/managed=true` (used by `make reset`).

## Controller API

| method | path | what |
|---|---|---|
| POST | `/scan` | queue a scan |
| POST | `/dryrun` `{drill}` | plans only, nothing changes |
| POST | `/drill` `{drill}` | run the drill (`ecdh-x25519`, `rsa`, `full`) |
| GET | `/findings`, `/status`, `/drill/status`, `/audit` | read state |
| POST | `/findings/{id}/approve` `{token, via}` | approve an ask fix |
| POST | `/findings/{id}/reject` | reject it |
| POST | `/killswitch` `{on}` | stop all fixes |
| POST | `/reset` | clear state |
| — | `/agent/*` | agent only, header `X-Agent-Token` |

## Credits

ssh-audit, OpenSSL 3.5 (`s_client`), Kubernetes Python client, FastAPI, `cvss` (RedHat). Scan only our own lab.
