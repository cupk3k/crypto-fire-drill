# Crypto Fire Drill

**Find weak encryption on your servers, fix what is safe, prove every fix, and roll back if the proof fails.**

Built for the Sunway x Kiro Cybersecurity Hackathon (6 Dec 2026).

Quantum computers are expected to break the classical key exchange used by most servers today (RSA, ECDH/X25519).
Attackers can record encrypted traffic now and decrypt it later ("harvest now, decrypt later"). Crypto Fire Drill runs
a fire drill for that day: it checks every service on a Linux server with a real connection test, switches the safe
ones to hybrid post-quantum encryption (ML-KEM), asks a human before risky changes, and hands the rest to a person
with clear next steps. The headline number is **Time to safe**: seconds from "start" to "everything that can be fixed
is fixed and proven".

---

## Contents

1. [How it works](#how-it-works)
2. [What it checks and fixes](#what-it-checks-and-fixes)
3. [Tech stack](#tech-stack)
4. [AI used](#ai-used)
5. [Setup](#setup)
6. [Using the dashboard](#using-the-dashboard)
7. [Telegram bot](#telegram-bot)
8. [Configuration](#configuration)
9. [Controller API](#controller-api)
10. [Project layout](#project-layout)
11. [Tests](#tests)
12. [Security notes and limits](#security-notes-and-limits)
13. [Team and credits](#team-and-credits)

---

## How it works

```
 Linux server                              Controller (FastAPI)                 People
 ┌──────────────────────────┐   outbound   ┌─────────────────────────┐   ┌──────────────────┐
 │ Agent                    │ ───────────▶ │ findings, drills,       │◀──│ Dashboard (web)  │
 │  - discovers services    │  heartbeat,  │ approvals (signed),     │   │ Check / Fix /    │
 │  - real handshakes       │  tasks,      │ kill switch, audit log  │   │ Review           │
 │  - plans + applies fixes │  results     │                         │◀──│ Telegram bot     │
 │  - proves or rolls back  │              │                         │   │ Approve / Reject │
 └──────────────────────────┘              └─────────────────────────┘   └──────────────────┘
```

- The **agent** runs on the server. It only dials out to the controller and opens no ports.
- The **controller** holds the state: findings, drills, approvals and an audit log.
- The **dashboard** and the **Telegram bot** only read and act through the controller.

**The flow (what a user sees):**

1. **Check:** the agent finds every listening service and tests each one with a real handshake. It covers Apache, nginx, sshd, Postgres and MariaDB/MySQL on the host, plus every port of every Docker container, even unknown images. Checking changes nothing.
2. **Fix:** someone clicks **Fix them**. Nothing is ever fixed without a click. Each problem has a safety level:

   | level | what happens |
   |---|---|
   | `auto` | Fixed live, then proven with a real handshake. If the proof fails, the old config is put back. A failed auto fix drops that playbook to `ask` (circuit breaker). |
   | `ask` | Tried on a throwaway copy of the server first (same image, same mounts, random port). If it works, it waits for a human to approve. |
   | `never` | Not changed by the agent. Reported with the next step for a person (reissue a certificate, upgrade an image, turn on DB TLS). |

3. **Review:** approve or reject the `ask` fixes. An approval is an HMAC-signed token bound to the exact diff (plan hash). It expires after 10 minutes and can only apply that one change.

**Safety features:**
- **Pause all fixes** (kill switch) blocks every change at once.
- Every config is backed up before an edit (`/var/lib/cfd/backups`, with a JSON sidecar) and can be restored with `lab/undo.sh`.
- Apache fixes are pre-flighted on a shadow Apache, because `configtest` misses bad SSL values.
- Every action is written to an audit log (JSONL).
- Every finding carries a **CVSS v4.0** vector and score, **OWASP Top 10 2025** labels and a **Mosca's theorem** risk check (x + y > z: data shelf life + migration time vs years until a quantum computer).

## What it checks and fixes

| playbook | finds | level |
|---|---|---|
| `nginx-hybrid-group` | nginx TLS uses classical key exchange only | auto |
| `nginx-tls13-pfs` | nginx allows TLS 1.2 with RSA key transport (no forward secrecy) | ask |
| `apache-hybrid-group` | Apache TLS uses classical key exchange only | auto (ask in Docker) |
| `apache-tls13-pfs` | Apache allows TLS 1.2 with RSA key transport | ask |
| `sshd-hybrid-kex` | SSH key exchange is classical only (fix: `mlkem768x25519-sha256`) | auto |
| `cert-report` | certificate uses a classical key (RSA/ECDSA) | never |
| `cert-expiring` | certificate expires soon | never |
| `mariadb-kex`, `mariadb-tls` | database TLS is classical, or off | never |
| `db-tls` | Postgres without TLS | never |
| `plaintext-http` | a port answers plain HTTP | never |
| `image-upgrade` | OpenSSL too old for ML-KEM | never |

In Docker, any fix whose config can't be located, or is baked into the image, becomes `never` with a
Dockerfile/mount instruction, because a live edit would not survive a restart.

The quantum-safe target is the hybrid group **X25519MLKEM768** for TLS (ML-KEM is NIST FIPS 203) and
**mlkem768x25519-sha256** for SSH. The negotiated group is parsed strictly from the handshake.

Layers covered: transport (TLS/SSH, OSI layers 5-6), certificates and databases. Findings from application code can be
pushed in through `POST /findings/import`.

## Tech stack

| part | technology |
|---|---|
| Language | **Python 3.12** (agent, controller, tests); **HTML + CSS + vanilla JavaScript** (dashboard); **POSIX sh** (install and lab scripts) |
| Controller | **FastAPI** + **Uvicorn**, **Pydantic v2** models, in-memory state + JSONL audit log |
| Agent | Python poll loop; its own small **Docker Engine API** client over the Unix socket (no Docker SDK) |
| Dashboard | One static file (`controller/app/static/index.html`): no framework, no build step, no CDN. Hand-drawn SVG donut chart. Polls the API every 1.5 s. |
| Bot | **Telegram Bot API** over HTTPS with long polling (outbound only, no public URL or ngrok needed) |
| Crypto probes | **OpenSSL 3.5+** `s_client` (TLS handshakes, ML-KEM groups), **ssh-audit** (SSH key exchange), raw protocol greetings for Postgres (SSLRequest) and MySQL/MariaDB |
| Scoring | **cvss** library (CVSS v4.0), OWASP Top 10 2025 + WSTG labels, Mosca's theorem |
| Packaging | **Docker** images (`python:3.12-alpine` agent, `python:3.12-slim` controller), `docker-compose.yml`, systemd service via `install.sh` |
| Tests | **pytest** (no network needed) |
| Docs | Markdown; `docs/TESTING.pdf` built with **pandoc** + headless Chrome |

**Python libraries**

| library | used for |
|---|---|
| `fastapi` | controller REST API |
| `uvicorn[standard]` | ASGI server |
| `pydantic` (v2) | finding / task / result models |
| `httpx` | agent → controller calls, Telegram Bot API |
| `cvss` (Red Hat) | CVSS v4.0 scores from vectors |
| `pyyaml` | playbooks (`agent/agent/playbooks/*.yaml`) |
| `ssh-audit` | SSH key exchange audit (`ssh-audit -j`) |
| `kubernetes` | parked Kubernetes mode only (not used in the demo) |
| `pytest` | tests |

**System tools the agent uses:** `openssl` (3.5 or newer), `ssh-audit`, `ss` (listening ports), `nginx -T`,
`apachectl -S` / `apache2ctl -S`, `sshd -t`, the Docker socket.

## AI used

- **Claude Code** (Anthropic, Claude Opus model) was used while building: design discussions, code, tests, lab scripts, docs and debugging on the test VM.
- `AGENTS.md` (also loaded through `CLAUDE.md`) is the shared project brief for AI coding assistants (Claude, Kiro, Cursor), so every assistant works from the same rules.
- **No AI model runs inside the product.** Findings and fixes come from deterministic playbooks and real handshakes, so every decision is explainable and repeatable, and no server data is sent to an AI service.

## Setup

### Requirements

- Python 3.12 (3.13 also works), `make`, `git`
- For real scans: a Linux host (Kali, Debian, Ubuntu) with **OpenSSL 3.5 or newer** (needed for ML-KEM; the agent refuses older versions unless `CFD_ALLOW_OLD_OPENSSL=1`)
- Docker (for the Docker lab and container scanning)
- Scan only machines you own or are allowed to test

```bash
git clone https://github.com/cupk3k/sunway-kiro-hackathon-dec-2026.git
cd sunway-kiro-hackathon-dec-2026
```

### Option A: look at the dashboard, no servers needed (about 1 minute)

```bash
make venv
make ui-demo        # controller + a fake agent with real findings -> http://localhost:8010
```

### Option B: Linux VM with Docker containers (the demo setup)

On the VM (for example Kali), from the repo folder:

```bash
sudo sh lab/docker-test.sh
```

The script shows a progress bar for each step. It:
1. lists what is running;
2. installs Python packages and `ssh-audit`;
3. starts the controller on `127.0.0.1:8000`;
4. starts the agent in lab mode;
5. runs a check;
6. runs a preview.

**It never fixes anything:** fixes only start from the dashboard. Logs go to `/tmp/cfd-test/`.

From your laptop, open a tunnel in its own terminal tab and keep it open:

```bash
ssh -q -N -L 8000:127.0.0.1:8000 <user>@<vm-ip>
```

Then open **http://127.0.0.1:8000** on the laptop. (`-q` hides "channel open failed" noise while the controller restarts.)

To update the VM later: `git pull -q && sudo sh lab/docker-test.sh`. Restarting clears the dashboard's memory but keeps
fixes already made on the servers. Press **↺ Restore weak lab** to start again from the weak state.

Other ways to reach the dashboard: `CFD_CONTROLLER_HOST=0.0.0.0` opens it to the network (it has no login unless
`CFD_ADMIN_TOKEN` is set, so use this in a lab only). `CFD_MODE=docker` skips host services.

### Option C: Kali VM, bare metal (Apache, sshd and Postgres from apt)

```bash
sudo sh lab/kali-test.sh     # builds a weak lab, then runs check -> preview -> fix -> approve -> independent checks
sudo sh lab/kali-setup.sh reset    # weak configs back
```

This is an automated end-to-end test with PASS/FAIL lines, so unlike Option B it does apply fixes. Step-by-step guide:
`docs/TESTING.md`.

### Option D: local Docker lab on your laptop (5 weak containers)

```bash
make venv
make dev-up          # cfd-edge, cfd-internal-api, cfd-reports, cfd-bastion, cfd-patient-db
make controller      # terminal 1 -> http://localhost:8000
make dev-agent       # terminal 2 (or: make agent-run, the agent as a container)
make dev-reset       # back to the weak state
make dev-down
```

On macOS, Docker Desktop's host network is its own VM: run the agent container with
`CONTROLLER_URL=http://host.docker.internal:8000`.

### Option E: install on any Linux server (one line)

All-in-one (agent + controller on the same box, token generated for you):

```bash
curl -fsSL https://raw.githubusercontent.com/cupk3k/sunway-kiro-hackathon-dec-2026/main/install.sh | sudo CFD_CONTROLLER=1 sh
```

Agent only, reporting to a controller elsewhere:

```bash
curl -fsSL https://raw.githubusercontent.com/cupk3k/sunway-kiro-hackathon-dec-2026/main/install.sh \
  | sudo CONTROLLER_URL=http://<controller>:8000 AGENT_TOKEN=<token> sh
```

- `CFD_INSTALL=native` (the default) runs the agent on the host as a systemd service. It scans host services, plus Docker containers if Docker is there.
- `CFD_INSTALL=docker` runs the agent as a container: read-only filesystem, no capabilities, no open ports. It scans containers only.

Container labels add business context:

| label | example |
|---|---|
| `cfd.dev/asset` | `patient records` |
| `cfd.dev/shelf-life-years` | `25` (default 10) |
| `cfd.dev/ignore` | `true` to skip a container |

## Using the dashboard

The page tells you what to do next:

- **Step tracker:** Check → Fix → Review, with the current step highlighted.
- **Next step box:** one sentence and one button, for example "We found 5 problems. 2 can be fixed for you." with **Fix them**, or "1 fix needs your OK" with **Review now**.
- **Live progress:** while something runs, you see the time so far, about how long is left (based on the last run), a bar, and each item ticked off ("trying on a safe copy…", "fixed ✓", "handed to a person").
- **Time to safe:** the clock for the last fix run.
- **Status donut:** Not fixed yet, Fixing now, Needs your OK, Needs a person, Fixed. Click a slice or its name to filter the list, and click it again to show everything.
- **Problems found:** plain-language rows, for example "Remote login (SSH) on sshd-22: Not safe against future quantum computers". Rows needing your OK come first.
- **Click a row** to open the details panel:
  - why this change;
  - the exact diff;
  - before / after from a real handshake;
  - Approve / Reject with a countdown;
  - source file and line;
  - CVSS, OWASP and Mosca.
- **↺ Restore weak lab** (lab mode only) undoes every fix on the lab servers and checks again.
- **Advanced ▾** menu:
  - scenario (`full`, `ecdh-x25519`, `rsa`);
  - **Preview fixes** (shows each diff, applies nothing);
  - **Pause all fixes** (kill switch);
  - **Clear this page** (forgets findings here; fixes on the servers stay);
  - admin token.
- **Activity log** (collapsed): every event with its time.

## Telegram bot

Approvals and status in Telegram, through the same signed-token checks and audit log as the dashboard.

1. In Telegram, talk to **@BotFather** → `/newbot` → copy the token.
2. Open your new bot and press **Start**.
3. Find your chat id:
   ```bash
   cd controller && TELEGRAM_TOKEN=<token> ../.venv/bin/python -m app.telegram_bot
   ```
   It prints `TELEGRAM_CHAT_ID=...`. Run it again with both values set to receive a test message.
4. Start the lab with both values:
   ```bash
   sudo TELEGRAM_TOKEN=<token> TELEGRAM_CHAT_ID=<chat id> sh lab/docker-test.sh
   ```

Commands: `/status`, `/scan`, `/drill [full|ecdh-x25519|rsa]`, `/pending`, `/help`. Each fix waiting for approval
arrives with its diff and **Approve / Reject** buttons. Only the configured chat can act. Never commit the token.

## Configuration

Copy `.env.example` to `.env` for `docker compose up` (`make up`). Never commit `.env`.

| variable | where | default | what |
|---|---|---|---|
| `AGENT_TOKEN` | both | `dev-token` (`lab-token` in lab scripts) | shared secret, header `X-Agent-Token` |
| `CONTROLLER_URL` | agent | `http://localhost:8000` | where the agent reports |
| `CFD_MODE` | agent | `auto` | `auto` (host + Docker), `host`, `docker`, `k8s` (parked) |
| `CFD_LAB_RESTORE` | agent | empty | command for the Restore weak lab button; set only by lab scripts |
| `CFD_STATE_DIR` | agent | `/var/lib/cfd` | backups of edited configs |
| `CFD_ALLOW_OLD_OPENSSL` | agent | `0` | allow OpenSSL older than 3.5 (no ML-KEM probing) |
| `CFD_DEFAULT_SHELF_LIFE` | agent | `10` | data shelf life in years when no label is set |
| `POLL_SECONDS` | agent | `1` | how often the agent asks for work |
| `APPROVAL_SECRET` | controller | random per start | HMAC key for approval tokens |
| `APPROVAL_TTL` | controller | `600` | approval lifetime in seconds |
| `CFD_ADMIN_TOKEN` | controller | empty | if set, every change needs header `X-Admin-Token` |
| `AUDIT_PATH` | controller | `controller/data/audit.jsonl` | audit log file |
| `CRQC_YEAR` | controller | `2035` | assumed year of a cryptographically relevant quantum computer (Mosca z) |
| `TELEGRAM_TOKEN`, `TELEGRAM_CHAT_ID` | controller | empty | Telegram bot |
| `CFD_CONTROLLER_HOST` | lab scripts | `127.0.0.1` | `0.0.0.0` opens the dashboard to the network |

## Controller API

Interactive docs at `http://<controller>:8000/docs`.

| method | path | what |
|---|---|---|
| GET | `/` | dashboard |
| POST | `/scan` | queue a check (read-only) |
| POST | `/dryrun` `{drill}` | preview: plans only, nothing changes |
| POST | `/drill` `{drill}` | fix run: `full`, `ecdh-x25519`, `rsa` |
| GET | `/drills` | available scenarios |
| GET | `/findings`, `/findings/{id}` | findings (shape: `contract/finding.schema.json`) |
| GET | `/status`, `/drill/status`, `/audit` | state, Time to safe, audit log |
| POST | `/findings/{id}/approve` `{token, via}` | approve an `ask` fix |
| POST | `/findings/{id}/reject` | reject it (goes to a person) |
| POST | `/killswitch` `{on}` | pause or resume all fixes |
| POST | `/lab/restore` | lab only: undo every fix, then check again |
| POST | `/reset` | clear the controller's memory (fixes on servers stay) |
| POST | `/findings/import` | push findings from other tools (agent token) |
| — | `/agent/heartbeat`, `/agent/tasks`, `/agent/results` | agent only, header `X-Agent-Token` |

## Project layout

```
contract/finding.schema.json     shared finding format (dashboard and bot read only this shape)
controller/app/
  main.py                        endpoints, drill logic, headline, Mosca
  store.py                       state, task queue, kill switch, audit log
  approvals.py                   HMAC approval tokens bound to the plan hash
  cvss.py                        CVSS v4.0 scoring
  telegram_bot.py                Telegram commands + approval buttons
  static/index.html              the dashboard (single file)
agent/agent/
  main.py                        poll loop, OpenSSL check, lab restore
  targets.py                     discovery: host services (ss), Docker containers, port sniffing
  dockerapi.py                   Docker Engine API over the Unix socket (exec, helper writes, shadow copies)
  analyze.py                     probe results -> findings
  runner.py                      plan / fix / verify / rollback, backups
  undo.py                        restore backed-up configs
  probes/                        tls (openssl s_client), ssh (ssh-audit), postgres, mysql, http, library
  playbooks/*.yaml               one file per problem type
install.sh                       one-line install (native systemd or container)
lab/                             docker-test.sh, docker-reset.sh, kali-setup.sh, kali-test.sh, undo.sh
dev/                             local weak Docker lab, fake agent for the UI demo, sample findings
docs/TESTING.md                  step-by-step test guide (+ PDF)
tests/                           pytest
AGENTS.md                        project brief for AI assistants
```

## Tests

```bash
make venv
make test        # pytest, no network needed
```

The tests cover approvals and token binding, the drill flow, lab restore, Docker discovery and port sniffing,
config edits and undo, and probe parsing.

## Security notes and limits

- **Scan only your own systems.** The lab scripts target only the local machine and its containers.
- The agent needs root (native) or the Docker socket (container mode), which is root-equivalent. A socket proxy is a planned hardening step.
- The dashboard API has no login unless `CFD_ADMIN_TOKEN` is set. Keep it on `127.0.0.1` with an SSH tunnel, or set the token.
- Secrets (agent token, approval secret, Telegram token) come from the environment only, never from the repo.
- TLS that the application terminates itself (for example Node or Python apps serving HTTPS directly) is not fixed by the agent. Those findings belong in the app's code and can be pushed in through `/findings/import`.
- Kubernetes support (`agent/agent/k8s.py`, `agent/agent.yaml`) exists but is parked and untested. macOS and Windows servers are on the roadmap.

## Team and credits

Team of 4 for the Sunway x Kiro Cybersecurity Hackathon, 6 Dec 2026:
- controller and agent;
- cybersecurity (probes, playbooks, least-privilege story);
- dashboard;
- Telegram bot and demo story.

Built on: OpenSSL 3.5 (ML-KEM), OpenSSH, ssh-audit, Docker Engine API, FastAPI, Pydantic, httpx, `cvss` (Red Hat),
PyYAML, pytest. Standards: NIST FIPS 203 (ML-KEM), CVSS v4.0 (FIRST), OWASP Top 10 2025 and WSTG.
