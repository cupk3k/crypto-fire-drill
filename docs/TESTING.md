---
title: "Crypto Fire Drill: test and integration guide"
subtitle: "Kali VM, bare metal, Apache from apt. Layers 5-6 (TLS / SSH) first."
date: "6 Dec 2026"
---

# What this tests

One Kali VM plays a small clinic server. The script makes it deliberately weak, then our agent finds the weak crypto, fixes what is safe, proves each fix with a real handshake, and asks a human for the risky one.

| Target | Weakness planted | Expected result |
|---|---|---|
| Apache :443 (ClinicQ page) | classical key exchange only (X25519) | **auto fix** to hybrid X25519MLKEM768, verified live |
| Apache :443 | RSA-2048 certificate | report (needs a human) |
| Apache :8443 (StudentPay page) | TLS 1.2 only + RSA key transport | **shadow test**, then **waits for approval** |
| Apache :8443 | certificate expires in 7 days | report (needs a human) |
| sshd :22 | classical SSH key exchange pinned | **auto fix** to mlkem768x25519-sha256 |
| Postgres :5432 | `ssl = off` (plaintext) | report (needs a human) |
| Apache :80 (Kali default page) | plain HTTP, no redirect to HTTPS | report (needs a human) |

Final line after approval: **"3 fixed, 0 waiting for approval, 4 need a human"**.

Also found automatically if they are on the VM (not part of the PASS/FAIL list):

| Target | Finding |
|---|---|
| **MariaDB / MySQL** :3306 | TLS not offered → report; TLS offered but classical key exchange → report. Read from the server greeting, no login. |
| **Apps on their own port over HTTP** (e.g. Node :4001, Flask :4002) | plain HTTP → report. Bound to 127.0.0.1 = orange (this machine only), bound to all interfaces = red. |

Layer 7 (Jared's app code: ClinicQ, StudentPay) is **not** in this test. It plugs in later through `POST /findings/import` (step 9).

# What you need

- Kali VM (VirtualBox/VMware on the Windows laptop), 2 GB RAM, internet (apt + pip + GitHub).
- A user with `sudo`.
- About 10 minutes for the first run (apt installs), about 1 minute after that.

Check OpenSSL first. It must be **3.5 or newer** (ML-KEM support):

```bash
openssl version
```

# Quick path: install the agent on the VM with one line

No clone needed. Two commands: make the VM weak (lab only), then install agent + controller as services.

```bash
curl -fsSL https://raw.githubusercontent.com/cupk3k/sunway-kiro-hackathon-dec-2026/main/lab/kali-setup.sh | sudo sh
```

```bash
curl -fsSL https://raw.githubusercontent.com/cupk3k/sunway-kiro-hackathon-dec-2026/main/install.sh | sudo CFD_CONTROLLER=1 sh
```

The second line installs to `/opt/cfd-agent`, starts two systemd services (`cfd-controller` on port 8000, `cfd-agent`), and prints the agent token. Then:

```bash
curl -X POST localhost:8000/scan
```

```bash
curl -s localhost:8000/findings | python3 -m json.tool | less
```

Continue with the demo flow in Step 5 (dry run, drill, approve). Logs: `journalctl -u cfd-agent -f`. Uninstall: `sudo systemctl disable --now cfd-agent cfd-controller`.

On a real server you install only the agent and point it at a controller elsewhere:
`curl -fsSL .../install.sh | sudo CONTROLLER_URL=http://<controller-ip>:8000 AGENT_TOKEN=<token> sh`

The steps below are the **full test with PASS/FAIL checks** (needs a clone). Run it before the quick path, or on a fresh VM.

# Step 1: get the code

```bash
sudo apt-get update && sudo apt-get install -y git
git clone https://github.com/cupk3k/sunway-kiro-hackathon-dec-2026.git
cd sunway-kiro-hackathon-dec-2026
```

# Step 2: run the whole test with one command

```bash
sudo sh lab/kali-test.sh
```

It does, in order, printing PASS / FAIL for each check:

1. **Weak lab**: installs Apache, sshd, Postgres, ssh-audit; writes the weak configs; makes test certificates.
2. **Python env** in `.venv`.
3. **Controller** (FastAPI) on port 8000.
4. **Agent** on the host (bare-metal mode). It finds services with `ss`, Apache vhosts with `apache2ctl -S`.
5. **Scan**: prints every finding with risk, safety level, CVSS v4.0 score and asset. Expects the six findings above.
6. **Dry run**: shows the exact config diff and checks that no file changed.
7. **Drill** ("suppose X25519/ECDH and RSA break today"): prints Time-to-Safe and the headline. Expects two auto fixes done, one waiting for approval, the rest reported.
8. **Approval**: first a forged token (must be refused with 403), then the real token. Expects the :8443 fix to go live.
9. **Independent checks** with plain `openssl` and `ssh-audit`, not our agent:
    - :443 negotiates X25519MLKEM768, and a classical-only client still connects;
    - :8443 is TLS 1.3 + hybrid and refuses RSA key transport;
    - sshd offers mlkem768x25519-sha256;
    - a backup of every changed file exists in `/var/lib/cfd/backups`.
10. **Audit trail**: every event the controller recorded.

The last line says `RESULT: N passed, M failed`. **Send the whole output to Jing** if anything fails, plus `/tmp/cfd-test/agent.log`.

# Step 2b: the VM already runs its own containers (web, TLS, SSH, database)

Don't run `kali-test.sh` there: its fake Apache lab needs ports 443/8443, which your containers already hold (it now stops with "port 443 or 8443 is already taken"). Scan what is running instead:

```bash
sudo sh lab/docker-test.sh
```

It lists your containers, starts the controller and agent, scans, and shows the planned fixes as diffs. **It changes nothing.** The agent checks every port of every container, published or not, and identifies each by handshake (SSH banner, MySQL greeting, TLS, HTTP), so custom image names don't matter. What it can fix depends on what it finds:

| Found | Result |
|---|---|
| nginx or Apache, config mounted from the host | fix planned (Apache: shadow test first, then approval) |
| config baked into the image | report: change the Dockerfile |
| TLS on a server we don't recognise | report with the exact change to make |
| SSH (OpenSSH) | key exchange fix if `sshd_config` is mounted, else report |
| MariaDB / MySQL / Postgres | report: TLS on or off |
| plain HTTP | report (orange if only reachable inside Docker or on 127.0.0.1) |

For a repeat demo, the dashboard's **Restore weak lab** button (shown only when the agent was started by a lab script) undoes every fix on the lab servers and rescans; the plain **Reset** button only clears the dashboard's memory.

The script never fixes anything. To apply the safe fixes (live, with rollback), open the dashboard and click **Fix them**; risky fixes then wait for **Approve**.

# Step 3: run it again / reset

The test script resets the lab itself, so you can run it again any time:

```bash
sudo sh lab/kali-test.sh
```

To only put the weak configs back (for a live demo):

```bash
sudo sh lab/kali-setup.sh reset
```

```bash
curl -X POST localhost:8000/reset
```

Stop everything:

```bash
sudo pkill -f agent.main; sudo pkill -f 'uvicorn app.main:app'
```

# Step 4: dashboard in a browser

The dashboard is at `http://127.0.0.1:8000/` inside the VM (API docs at `/docs`). To open it from the Windows browser, open the API to the VM network and set an admin token so nobody else on the network can press buttons:

```bash
sudo CFD_CONTROLLER_HOST=0.0.0.0 CFD_ADMIN_TOKEN=pick-a-word sh lab/kali-test.sh
```

(with the one-line install: `curl -fsSL .../install.sh | sudo CFD_CONTROLLER=1 CFD_CONTROLLER_HOST=0.0.0.0 CFD_ADMIN_TOKEN=pick-a-word sh`)

```bash
ip -4 addr show | grep inet
```

Then browse `http://<vm-ip>:8000/` from Windows (VM network set to Bridged or Host-only). The first button press asks for the admin token. Reading needs no token.

Note: with `CFD_ADMIN_TOKEN` set, the test script's own curl calls need it too, so run the PASS/FAIL test once **without** it first.

# Step 4b: Telegram approvals

1. In Telegram, talk to **@BotFather**, send `/newbot`, pick a name, copy the token.
2. Open your new bot, press **Start**. (For a team group: add the bot to the group and send `/start` there.)
3. Get the chat id and check the token, from the repo root (after Step 2 made `.venv`):

```bash
cd controller && TELEGRAM_TOKEN=<token> ../.venv/bin/python -m app.telegram_bot; cd ..
```

It prints `TELEGRAM_CHAT_ID=...`. Run it again with both values set: you should get "bot connected" in Telegram.

4. Run the test with both values. Only that chat can approve.

```bash
sudo TELEGRAM_TOKEN=<token> TELEGRAM_CHAT_ID=<chat id> sh lab/kali-test.sh
```

(one-line install: add the same two variables before `sh`; they land in `/etc/cfd/controller.env`)

During a drill the bot posts the waiting fix with the shadow-test proof and the diff, plus **Approve** / **Reject** buttons, and posts Time-to-Safe when the drill ends. Commands (also in Telegram's `/` menu): `/status`, `/scan`, `/drill [full|ecdh-x25519|rsa]`, `/pending`, `/help`. The VM needs internet; no public URL is needed (the bot polls Telegram). Keep the token out of git.

# Step 5: drive it by hand (demo flow)

After the script has run once, reset the lab, then use these calls (the dashboard and Telegram bot make the same calls):

```bash
sudo sh lab/kali-setup.sh reset && curl -X POST localhost:8000/reset
```

```bash
curl -X POST localhost:8000/scan
```

```bash
curl -s localhost:8000/findings | python3 -m json.tool | less
```

```bash
curl -X POST localhost:8000/dryrun -H 'content-type: application/json' -d '{"drill":"full"}'
```

```bash
curl -X POST localhost:8000/drill -H 'content-type: application/json' -d '{"drill":"full"}'
```

```bash
curl -s localhost:8000/drill/status
```

Approve the waiting fix (the token is in the finding's `approval.token`):

```bash
T=$(curl -s localhost:8000/findings/apache-8443:apache-tls13-pfs | python3 -c 'import sys,json;print(json.load(sys.stdin)["approval"]["token"])')
curl -X POST localhost:8000/findings/apache-8443:apache-tls13-pfs/approve -H 'content-type: application/json' -d "{\"token\":\"$T\",\"via\":\"dashboard\"}"
```

Kill switch (holds all fixes): `curl -X POST localhost:8000/killswitch -H 'content-type: application/json' -d '{"on":true}'`

# Step 6: install the agent the "real" way (one line)

This is the line we show judges. On a fresh Linux server with services from apt, it installs the agent as a systemd service that only dials out to the controller:

```bash
curl -fsSL https://raw.githubusercontent.com/cupk3k/sunway-kiro-hackathon-dec-2026/main/install.sh | sudo CONTROLLER_URL=http://<controller-ip>:8000 AGENT_TOKEN=<token> sh
```

Logs: `journalctl -u cfd-agent -f`. For servers that run everything in Docker, add `CFD_INSTALL=docker` (agent runs as a container).

# How each fix is kept safe

- **Dry run** first: the exact diff, nothing touched.
- **Apache fixes** start a throwaway second Apache with the new config on a random local port. The live server is only changed if that copy passes the real handshake. (Apache's own `configtest` does not catch bad SSL values; a bad value would make Apache exit.)
- **Live change**: backup copy, write the file in place, `configtest` + graceful reload, then a real handshake must show the new group.
- **Rollback**: if the handshake fails, the old file goes back, and the agent checks the port answers again (restarts the service if not; if it still does not answer, the log says *SERVICE DOWN* loudly).
- **Ask** fixes need a signed approval token that expires in 10 minutes and is tied to the exact diff. A changed diff or a forged token is refused.
- **Circuit breaker**: an auto fix that fails once is dropped to "ask" for the rest of the session.

# Integration points for the team

| Who | What to connect | How |
|---|---|---|
| A (dashboard) | read state | a working reference dashboard is served at `/` (`controller/app/static/index.html`); reuse or replace it. Poll `GET /status`, `/findings`, `/drill/status`, `/audit` every 1-2 s |
| A (dashboard) | buttons | `POST /scan`, `/dryrun`, `/drill`, `/findings/{id}/approve` with `approval.token`, `/findings/{id}/reject`, `/killswitch` |
| B (Telegram bot) | approval message | built: `controller/app/telegram_bot.py` (long polling, Approve/Reject buttons, /status /scan /drill /pending). Set `TELEGRAM_TOKEN` + `TELEGRAM_CHAT_ID` (Step 4b). Extend wording / commands there. |
| Jared (layer 7) | code findings | when the code scanner is ready, `POST /findings/import` with header `X-Agent-Token`, a JSON list in `contract/finding.schema.json` shape, `layer: "application"`. They show up in the same list and drill (reported, never auto-fixed on the server). |
| Cybersecurity | playbooks | `agent/agent/playbooks/*.yaml` (edits, verify checks, OWASP, CVSS vector). Apache: `apache-*.yaml`, nginx: `nginx-*.yaml`. |

Example code finding for Jared's importer:

```json
[{"id": "studentpay:md5-password", "layer": "application", "category": "weak-password-hash",
  "title": "MD5 password hash", "workload": "studentpay", "risk": "red", "playbook": "argon2-password",
  "level": "auto", "owasp": ["A04:2025 Cryptographic Failures"],
  "cvss": {"vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"},
  "source": {"file": "studentpay/app.py", "line": 42}}]
```

# Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `openssl version` below 3.5 | old Kali image | `sudo apt-get update && sudo apt-get full-upgrade` |
| agent online FAIL | controller not reachable or token mismatch | check `/tmp/cfd-test/agent.log` |
| a finding missing at scan | service not listening | `sudo ss -ltnp`, `sudo systemctl status apache2 ssh postgresql` |
| Apache fix FAIL with "pre-flight on shadow failed" | the new config was rejected by a test copy; live untouched | read the reason in the finding; send it to Jing |
| sshd fix FAIL | `sshd -t` rejected it, or old OpenSSH | `ssh -V` must be 9.9+; Kali ships 10.x |
| port 8000 busy | an old controller still running | `sudo pkill -f 'uvicorn app.main:app'` |

# Not covered yet (say so if judges ask)

- Layer 7 app code (waits for the app code base), and HTTP-level checks such as HSTS and cookie flags.
- Apps over plain HTTP and MariaDB are reported, not fixed (fixing means changing the app or every DB client).
- Apache/nginx inside Docker on Kali (the Docker mode is built and was tested with nginx; Apache-in-Docker is next).
- macOS and Windows servers (roadmap). Kubernetes (parked).
- The API login is one shared admin token (`CFD_ADMIN_TOKEN`), not per-user accounts.
