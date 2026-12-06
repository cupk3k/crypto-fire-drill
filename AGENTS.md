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
- Bare-metal mode built: agent runs on the host (`CFD_MODE=auto|host`), finds apache2/nginx/sshd/postgres/mariadb via `ss`, and flags any other listening port that answers plain HTTP, Apache vhosts via `apache2ctl -S`, edits /etc files in place with backups in /var/lib/cfd/backups. Apache fixes are pre-flighted on a shadow Apache (configtest misses bad SSL values).
- **Team test box: Kali VM on a Windows laptop, Apache from apt.** Run `sudo sh lab/kali-test.sh` (guide: `docs/TESTING.md` / `docs/TESTING.pdf`). Focus: layers 5-6 (TLS/SSH). Layer 7 (app code) comes later via `POST /findings/import`.
- Docker discovery identifies every container port by handshake (published or not), so unknown images are still scanned (report-only when the config isn't located). Apache-in-Docker: found and fixed via shadow + approval (never auto). `lab/docker-test.sh` scans a VM's existing containers without building the fake lab.
- macOS / Windows servers: roadmap.

## Layout
- `contract/finding.schema.json` — the shared finding format. Dashboard and bot must read only this shape.
- `controller/app/` — FastAPI. `main.py` (endpoints, drill logic), `store.py` (state + audit), `approvals.py` (HMAC tokens, `notify()` calls `telegram_bot.send_approval(finding)` if that module exists), `drill.py`, `cvss.py` (CVSS v4.0 via `cvss` lib).
- `agent/agent/` — `main.py` (poll loop), `targets.py` (discovers docker containers; labels `cfd.dev/asset`, `cfd.dev/shelf-life-years`, `cfd.dev/ignore`), `dockerapi.py` (socket client: exec, helper write, shadow), `analyze.py` (probe -> findings), `runner.py` (plan / fix / verify / rollback), `probes/` (tls via `openssl s_client`, ssh via `ssh-audit -j`, postgres SSLRequest, library = OpenSSL version), `playbooks/*.yaml`.
- `dev/` — five weak docker targets (cfd-edge, cfd-internal-api, cfd-reports, cfd-bastion, cfd-patient-db). `baseline/` = weak configs, `live/` = what the containers mount and the agent edits. `dev/targets.yaml` is unused (old static mode).
- `lab/kali-setup.sh` (weak Kali lab; `reset`), `lab/kali-test.sh` (one-command end-to-end test with PASS/FAIL).
- `docs/TESTING.md` — step-by-step test + integration guide.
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
Local docker lab, after drill + approval: "3 fixed, 0 waiting for approval, 5 need a human". Kali lab: "3 fixed, 0 waiting for approval, 4 need a human".

## Who owns what
- Jing: controller + agent.
- Cybersecurity: probes, playbooks, least-privilege story.
- A: dashboard. A reference one is served at `/` from `controller/app/static/index.html` (polls `/status`, `/findings`, `/drill/status`, `/audit`; approve = POST `/findings/{id}/approve` with `finding.approval.token`; sends `X-Admin-Token` when `CFD_ADMIN_TOKEN` is set).
- B: Telegram bot is built (`controller/app/telegram_bot.py`, env `TELEGRAM_TOKEN`, `TELEGRAM_CHAT_ID`), demo story.

## Rules
- Scan only our own lab. Never commit `.env` or tokens.
- Don't change the finding shape without telling the team; update `contract/finding.schema.json` and `controller/app/models.py` together.
- OpenSSL 3.5+ is needed for ML-KEM (X25519MLKEM768). Parse the negotiated group strictly.
