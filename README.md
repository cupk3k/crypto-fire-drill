# Crypto Fire Drill

**Find weak encryption on your servers, fix what is safe, prove every fix, and roll back if the proof fails.**

Built for the Sunway x Kiro Cybersecurity Hackathon (6 Dec 2026).

Quantum computers are expected to break the classical key exchange used by most servers today (RSA, ECDH/X25519).
Attackers can record encrypted traffic now and decrypt it later ("harvest now, decrypt later"). Crypto Fire Drill runs
a fire drill for that day: it checks every service on a Linux server with a real connection test, switches the safe
ones to hybrid post-quantum encryption (ML-KEM), asks a human before risky changes, and hands the rest to a person
with clear next steps. The headline number is **Time to safe**: seconds from "start" to "everything that can be fixed
is fixed and proven".

We are one of the world's first autonomous server agents that finds weak encryption, fixes it automatically, and gives clear solutions to prepare a server for post-quantum cryptography.

---

## What it does

- **Scans the entire server.** It finds every listening service and tests it with a real connection: web servers (Apache, nginx), SSH, databases (Postgres, MariaDB/MySQL), certificates, and every port of every Docker container.
- **Detects what is running by itself.** You do not need to list your services or write any config. The agent looks at what is listening on the server, works out whether each one is a Docker container, a web server, SSH, a database or something else, and picks the right test for it. Even unknown Docker images are checked, because it probes each open port to see what it speaks.
- **Fixes only what is safe.** Nothing changes until you click **Fix them**. Risky changes are tested on a throwaway copy first, then wait for your approval.
- **Proves every fix.** Each change is checked with a real handshake. If the check fails, the old config is restored automatically.
- **Tells you what to do next.** Problems the tool should not touch (for example an old certificate) are handed to a person with clear instructions.
- **Shows one number: Time to safe.** The seconds from "start" until everything that can be fixed is fixed and proven.

## How it works

Crypto Fire Drill has two small parts:

- **The agent** runs on your server. It finds every service, tests each one with a real connection, applies fixes, and checks that they worked. It only connects out and opens no ports.
- **The dashboard** shows you what was found and lets you click to fix or approve. It also keeps a full log of every action.

Because the agent tests with real connections instead of guessing from config files, a result like "this service is not quantum-safe" is something it has actually seen happen, not an assumption.

## What gets checked

| What | Examples of what it looks for |
|---|---|
| Web servers | Apache and nginx using classical key exchange only, or allowing old TLS 1.2 with no forward secrecy |
| SSH | Remote login using classical key exchange only |
| Databases | Postgres or MariaDB/MySQL with TLS off or classical |
| Certificates | Certificates using classical keys (RSA/ECDSA), or expiring soon |
| Docker containers | Every port of every container, even unknown images |
| Plain HTTP | Ports that answer without any encryption |

The quantum-safe target is **X25519MLKEM768** for TLS and **mlkem768x25519-sha256** for SSH. Both combine today's encryption with ML-KEM (NIST FIPS 203), so a server stays protected even if one of the two is broken.

## One-step setup

Works on any Linux hosting server: VPS, cloud instance, dedicated server, or a VM. Run one command:

```bash
curl -fsSL https://raw.githubusercontent.com/cupk3k/sunway-kiro-hackathon-dec-2026/main/install.sh | sudo CFD_CONTROLLER=1 sh
```

That installs everything on the server (agent and dashboard) and generates the access token for you.

Then open the dashboard. It has no login by default, so reach it through an SSH tunnel from your laptop:

```bash
ssh -N -L 8000:127.0.0.1:8000 <user>@<server-ip>
```

Open **http://127.0.0.1:8000**.

**Requirements:** Linux with OpenSSL 3.5 or newer (needed to detect ML-KEM). Docker is optional and only needed to scan containers.

## How to use it

1. **Check:** find and test every service. Nothing is changed.
2. **Fix:** click **Fix them**. Safe fixes are applied and proven; risky ones wait for your OK.
3. **Review:** approve or reject the fixes that need a human decision.

Every problem has a safety level that decides what happens when you click **Fix them**:

| Level | What happens |
|---|---|
| **Auto** | Fixed right away, then proven with a real connection. If the proof fails, the old config is put back. |
| **Ask** | Tried first on a throwaway copy of the service. If it works, it waits for you to approve. |
| **Never** | The agent does not touch it. You get the problem and the next step (for example: reissue a certificate or upgrade an image). |

Each finding also shows why the change matters, the exact diff, and a before/after result from a real connection, so you can see what changed before you approve anything.

## Safety

- The agent only dials out. It opens no ports.
- A **Pause all fixes** switch blocks every change instantly.
- Every config is backed up before an edit and can be restored.
- Approvals are signed, expire after 10 minutes, and apply to one exact change only.
- Every action is written to an audit log.
- **No AI runs inside the product.** Findings come from fixed rules and real handshakes, so every result is explainable and no server data leaves your machine.

## Try it without a server

```bash
git clone https://github.com/cupk3k/sunway-kiro-hackathon-dec-2026.git
cd sunway-kiro-hackathon-dec-2026
make venv
make ui-demo     # opens a demo dashboard at http://localhost:8010
```

## Limits

- Linux servers only for now. macOS and Windows are on the roadmap.
- Scan only machines you own or are allowed to test.
- HTTPS handled directly inside an app (for example Node or Python) is not fixed by the agent.

## Built with

Python, FastAPI, OpenSSL 3.5, ssh-audit, Docker Engine API. Standards: NIST FIPS 203 (ML-KEM), CVSS v4.0, OWASP Top 10 2025.

Team of 4, Sunway x Kiro Cybersecurity Hackathon, 6 Dec 2026.
