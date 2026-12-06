"""Controller flow with a fake agent: scan -> drill -> shadow ok -> approve -> live ok."""
from fastapi.testclient import TestClient

from app.main import app
from app.store import store

H = {"X-Agent-Token": "dev-token"}
VEC = "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N/E:U/CR:H"


def f(wl, pb, level, cat, risk="red"):
    return {"id": f"{wl}:{pb}", "layer": "transport", "category": cat, "title": pb, "workload": wl,
            "risk": risk, "playbook": pb, "level": level, "cvss": {"vector": VEC}, "status": "detected"}


FINDINGS = [
    f("edge", "nginx-hybrid-group", "auto", "classical-kex"),
    f("internal-api", "nginx-tls13-pfs", "ask", "tls12-rsa-kex"),
    f("patient-db", "db-tls", "never", "plaintext"),
]


def take(c):
    return c.get("/agent/tasks", headers=H).json()


def post(c, **kw):
    assert c.post("/agent/results", headers=H, json=kw).status_code == 200


def test_full_flow():
    store.reset()
    c = TestClient(app)
    assert c.get("/agent/tasks").status_code == 401
    assert c.post("/drill", json={"drill": "full"}).status_code == 409  # scan first

    t = c.post("/scan").json()["task"]
    assert take(c)["id"] == t
    post(c, task_id=t, type="scan", findings=FINDINGS, scanned=["edge", "internal-api", "patient-db"])
    fs = c.get("/findings").json()
    assert len(fs) == 3 and fs[0]["cvss"]["score"] is not None and "mosca" in fs[0]

    r = c.post("/drill", json={"drill": "full"}).json()
    assert r["started"]
    st = {x["id"]: x["status"] for x in c.get("/findings").json()}
    assert st["patient-db:db-tls"] == "needs_human"

    a, b = take(c), take(c)
    tasks = {x["findings"][0]["id"]: x for x in (a, b)}
    live, shadow = tasks["edge:nginx-hybrid-group"], tasks["internal-api:nginx-tls13-pfs"]
    assert live["target"] == "live" and shadow["target"] == "shadow"

    post(c, task_id=live["id"], type="fix", finding_id="edge:nginx-hybrid-group", target="live", ok=True,
         evidence_after={"group": "X25519MLKEM768"})
    post(c, task_id=shadow["id"], type="fix", finding_id="internal-api:nginx-tls13-pfs", target="shadow", ok=True,
         plans={"internal-api:nginx-tls13-pfs": "--- a\n+++ b\n"})
    d = c.get("/drill/status").json()
    assert d["time_to_safe"] is not None
    assert d["headline"] == "1 fixed, 1 waiting for approval, 1 need a human"

    fa = c.get("/findings/internal-api:nginx-tls13-pfs").json()
    assert c.post("/findings/internal-api:nginx-tls13-pfs/approve", json={"token": "1.bad"}).status_code == 403
    assert c.post("/findings/internal-api:nginx-tls13-pfs/approve",
                  json={"token": fa["approval"]["token"], "via": "telegram"}).status_code == 200
    t3 = take(c)
    assert t3["target"] == "live"
    post(c, task_id=t3["id"], type="fix", finding_id="internal-api:nginx-tls13-pfs", target="live", ok=True)
    assert c.get("/findings/internal-api:nginx-tls13-pfs").json()["status"] == "fixed"


def test_circuit_breaker_and_killswitch():
    store.reset()
    c = TestClient(app)
    t = c.post("/scan").json()["task"]
    take(c)
    post(c, task_id=t, type="scan", findings=FINDINGS[:1], scanned=["edge"])
    c.post("/killswitch", json={"on": True})
    c.post("/drill", json={"drill": "ecdh-x25519"})
    assert take(c) is None  # fixes held
    c.post("/killswitch", json={"on": False})
    fix = take(c)
    post(c, task_id=fix["id"], type="fix", finding_id="edge:nginx-hybrid-group", target="live", ok=False, reason="verify failed")
    e = c.get("/findings/edge:nginx-hybrid-group").json()
    assert e["status"] == "needs_human" and e["level"] == "ask"
    assert any(a["event"] == "circuit_breaker" for a in c.get("/audit").json())


def test_import_code_findings():
    store.reset()
    c = TestClient(app)
    code = {"id": "studentpay:md5-password", "layer": "application", "category": "weak-password-hash",
            "title": "MD5 password hash", "workload": "studentpay", "risk": "red", "playbook": "argon2-password",
            "level": "auto", "cvss": {"vector": VEC}, "source": {"file": "studentpay/app.py"}}
    assert c.post("/findings/import", json=[code]).status_code == 401
    assert c.post("/findings/import", headers=H, json=[code]).json()["count"] == 1
    c.post("/drill", json={"drill": "full"})
    assert take(c) is None  # code findings are never sent to the server agent
    assert c.get("/findings/studentpay:md5-password").json()["status"] == "needs_human"


def test_admin_token(monkeypatch):
    import app.main as m
    store.reset()
    c = TestClient(app)
    monkeypatch.setattr(m, "ADMIN_TOKEN", "s3cret")
    assert c.post("/scan").status_code == 401
    assert c.post("/scan", headers={"X-Admin-Token": "s3cret"}).status_code == 200
    assert c.get("/findings").status_code == 200  # reads stay open
    assert c.get("/").status_code == 200


def test_telegram_approve_path():
    import app.main as m
    from app import approvals, telegram_bot
    store.reset()
    f = m.Finding(**{**FINDINGS[1], "status": "awaiting_approval", "plan": "--- a\n+++ b\n+x\n"})
    f.approval = approvals.issue(f.id, approvals.plan_hash(f.plan))
    store.findings[f.id] = f
    telegram_bot._api.update(m.app_api())
    assert telegram_bot._act("a", "nope", "telegram:@x").startswith("Finding not found")
    out = telegram_bot._act("a", f.id, "telegram:@nurse")
    assert out.startswith("Approved by @nurse") and store.findings[f.id].status == "fixing"
    assert telegram_bot._act("a", f.id, "telegram:@nurse").startswith("Not done")  # no double approve
    assert any(a["event"] == "approved" and a["via"] == "telegram:@nurse" for a in store.audit)


def test_telegram_deadlines_and_cbom(monkeypatch):
    import asyncio
    import app.main as m
    from app import telegram_bot
    store.reset()
    for raw in FINDINGS:
        f = m.Finding(**raw)
        store.findings[f.id] = f
    telegram_bot._api.update(m.app_api())
    monkeypatch.setattr(telegram_bot, "CHAT", "42")
    sent, files = [], []

    async def fake_call(method, **kw):
        sent.append((method, kw))
        return {"ok": True}

    async def fake_file(chat, name, data, caption):
        files.append((name, data, caption))
        return {"ok": True}

    monkeypatch.setattr(telegram_bot, "_call", fake_call)
    monkeypatch.setattr(telegram_bot, "_send_file", fake_file)
    msg = lambda t: {"message": {"chat": {"id": 42}, "text": t, "from": {"username": "jing"}}}  # noqa: E731
    asyncio.run(telegram_bot._handle(msg("/deadlines")))
    assert "2035" in sent[-1][1]["text"] and sent[-1][1]["parse_mode"] == "HTML"
    asyncio.run(telegram_bot._handle(msg("/cbom")))
    name, data, caption = files[-1]
    assert name.endswith(".json") and b'"bomFormat": "CycloneDX"' in data and "quantum-safe" in caption
