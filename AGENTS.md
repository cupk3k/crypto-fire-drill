# Context for AI assistants (Claude, Kiro, Cursor, ...)

Crypto Fire Drill — Sunway x Kiro Cybersecurity Hackathon, 6 Dec 2026. Team of 4.

## What it does
An agent on a Linux server finds weak crypto, fixes what is safe, proves each fix with a real handshake, and rolls back if the proof fails. A controller holds the state; a dashboard and a Telegram bot read it.

Safety levels per playbook:
- `auto`: fix live, verify, roll back on failure. A failed auto fix drops that playbook to `ask` (circuit breaker).
- `ask`: test on a throwaway copy (shadow), then a human approves with a signed token that expires and is bound to the exact diff.
- `never`: report a next step only (cert reissue, image upgrade, DB TLS).

## Direction (current)
- Target: **Linux hosts running Docker** first, then plain Linux services (no Docker). macOS/Windows later.
- Kubernetes is **parked**. `agent/agent/k8s.py` and `agent/agent.yaml` exist but are untested; don't build on them.
- One-line install: `install.sh` runs the agent image with the Docker socket. Docker mode is built and tested (agent on host and as a container).
- Next: Apache (httpd) support, then native Linux services without Docker. Team test box is Kali + Apache.

## Layout
- `contract/finding.schema.json` — the shared finding format. Dashboard and bot must read only this shape.
- `controller/app/` — FastAPI. `main.py` (endpoints, drill logic), `store.py` (state + audit), `approvals.py` (HMAC tokens, `notify()` calls `telegram_bot.send_approval(finding)` if that module exists), `drill.py`, `cvss.py` (CVSS v4.0 via `cvss` lib).
- `agent/agent/` — `main.py` (poll loop), `targets.py` (discovers docker containers; labels `cfd.dev/asset`, `cfd.dev/shelf-life-years`, `cfd.dev/ignore`), `dockerapi.py` (socket client: exec, helper write, shadow), `analyze.py` (probe -> findings), `runner.py` (plan / fix / verify / rollback), `probes/` (tls via `openssl s_client`, ssh via `ssh-audit -j`, postgres SSLRequest, library = OpenSSL version), `playbooks/*.yaml`.
- `dev/` — five weak docker targets (cfd-edge, cfd-internal-api, cfd-reports, cfd-bastion, cfd-patient-db). `baseline/` = weak configs, `live/` = what the containers mount and the agent edits. `dev/targets.yaml` is unused (old static mode).
- `tests/` — pytest, no network needed.

## Run
```
make venv && make dev-up
make controller        # terminal 1 -> http://localhost:8000/docs
make dev-agent         # terminal 2 (or: make agent-run, agent as a container)
curl -X POST localhost:8000/scan
curl -X POST localhost:8000/drill -H 'content-type: application/json' -d '{"drill":"full"}'
curl localhost:8000/drill/status
make dev-reset         # back to the weak state
make test
```
Expected after a full drill + approving internal-api: "3 fixed, 0 waiting for approval, 5 need a human".

## Who owns what
- Jing: controller + agent.
- Cybersecurity: probes, playbooks, least-privilege story.
- A: dashboard (polls `/status`, `/findings`, `/drill/status`, `/audit`; approve = POST `/findings/{id}/approve` with `finding.approval.token`).
- B: lab targets + Telegram bot (`controller/app/telegram_bot.py` with `send_approval(finding)`), demo story.

## Rules
- Scan only our own lab. Never commit `.env` or tokens.
- Don't change the finding shape without telling the team; update `contract/finding.schema.json` and `controller/app/models.py` together.
- OpenSSL 3.5+ is needed for ML-KEM (X25519MLKEM768). Parse the negotiated group strictly.
