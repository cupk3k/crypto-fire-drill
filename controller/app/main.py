"""Crypto Fire Drill controller. The agent polls it; the dashboard and bot read it."""
from __future__ import annotations

import os
import time
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse

from . import approvals, telegram_bot
from .cvss import score
from .drill import DRILLS, select
from .models import ApproveReq, DrillReq, Finding, KillReq, TaskResult
from .store import store

AGENT_TOKEN = os.environ.get("AGENT_TOKEN", "dev-token")
ADMIN_TOKEN = os.environ.get("CFD_ADMIN_TOKEN", "")  # empty = no login (lab on a private network only)
STATIC = os.path.join(os.path.dirname(__file__), "static", "index.html")
CRQC_YEAR = int(os.environ.get("CRQC_YEAR", "2035"))  # assumption for Mosca z
MIGRATION_YEARS = {"auto": 0.1, "ask": 0.5, "never": 2.0}  # rough y per level
IN_PROGRESS = ("affected", "fixing", "awaiting_approval")

app = FastAPI(title="Crypto Fire Drill")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


@app.on_event("startup")
async def _start_bot() -> None:
    telegram_bot.start(app_api())


@app.on_event("shutdown")
async def _stop_bot() -> None:
    await telegram_bot.stop()


def admin_auth(x_admin_token: Optional[str] = Header(None)) -> None:
    if ADMIN_TOKEN and x_admin_token != ADMIN_TOKEN:
        raise HTTPException(401, "admin token required")


def agent_auth(x_agent_token: Optional[str] = Header(None)) -> None:
    if x_agent_token != AGENT_TOKEN:
        raise HTTPException(401, "bad agent token")


def get_finding(fid: str) -> Finding:
    f = store.findings.get(fid)
    if not f:
        raise HTTPException(404, "no such finding")
    return f


def mosca(f: Finding) -> dict:
    x = f.shelf_life_years
    y = MIGRATION_YEARS[f.level]
    z = max(CRQC_YEAR - time.gmtime().tm_year, 0)
    return {"x": x, "y": y, "z": z, "at_risk": f.risk != "green" and x + y > z}


def check_done() -> None:
    d = store.drill
    if not d["started"] or d["ended"] or d["dry_run"]:
        return
    if any(f.status in ("affected", "fixing") for f in store.findings.values()):
        return
    d["ended"] = time.time()
    d["time_to_safe"] = round(d["ended"] - d["started"], 1)
    store.audit_log("drill_done", None, drill=d["name"], time_to_safe=d["time_to_safe"], summary=summary())
    telegram_bot.send_text(f"Drill '{d['name']}' done. Time-to-Safe {d['time_to_safe']} s. {headline()}")


def headline() -> str:
    c = summary()
    text = (f"{c.get('fixed', 0)} fixed, {c.get('awaiting_approval', 0)} waiting for approval, "
            f"{c.get('needs_human', 0)} need a human")
    if not any(c.get(k) for k in ("fixed", "awaiting_approval", "fixing", "detected")):
        text += " (nothing the agent can fix: the rest needs a person)"
    return text


def summary() -> dict:
    by = {}
    for f in store.findings.values():
        by[f.status] = by.get(f.status, 0) + 1
    return by


# ---------------- agent side ----------------

@app.post("/agent/heartbeat", dependencies=[Depends(agent_auth)])
async def heartbeat(info: dict | None = None):
    store.agent = {"last_seen": time.time(), "info": info or {}}
    return {"ok": True, "kill_switch": store.kill_switch}


@app.get("/agent/tasks", dependencies=[Depends(agent_auth)])
async def next_task():
    store.agent["last_seen"] = time.time()
    t = store.next_task()
    return t.model_dump() if t else None


@app.post("/agent/results", dependencies=[Depends(agent_auth)])
async def results(r: TaskResult):
    if r.type == "scan":
        merge_scan(r)
    elif r.type == "plan":
        for fid, plan in r.plans.items():
            if fid in store.findings:
                store.findings[fid].plan = plan
        store.audit_log("plans_ready", None, count=len(r.plans))
    elif r.type == "fix":
        apply_fix_result(r)
    elif r.type == "restore":
        if r.ok:
            store.findings.clear()
            store.drill.update(name=None, started=None, ended=None, time_to_safe=None, dry_run=False)
            store.audit_log("lab_restored", None, log=r.log)
            store.enqueue("scan")
        else:
            store.audit_log("lab_restore_failed", None, reason=r.reason, log=r.log)
    return {"ok": True}


def merge_scan(r: TaskResult) -> None:
    store.scanned_at = time.time()
    seen = set()
    for nf in r.findings:
        seen.add(nf.id)
        nf.cvss = score(nf.cvss.vector)
        if nf.playbook in store.downgraded and nf.level == "auto":
            nf.level = "ask"
        old = store.findings.get(nf.id)
        if old and old.status in IN_PROGRESS:
            old.observed = nf.observed  # keep its state, refresh what we saw
            continue
        if old and old.status == "fixed":
            store.audit_log("regressed", nf.id)
        nf.evidence.setdefault("before", nf.observed)
        store.findings[nf.id] = nf
    scanned = set(r.scanned)
    for fid, f in store.findings.items():
        if fid not in seen and f.workload in scanned and f.status not in ("fixed",):
            f.status, f.risk = "fixed", "green"
            f.reason = f.reason or "no longer seen by scan"
    store.audit_log("scan", None, found=len(r.findings), workloads=sorted(scanned))


def apply_fix_result(r: TaskResult) -> None:
    f = store.findings.get(r.finding_id or "")
    if not f:
        return
    if r.plans.get(f.id):
        f.plan = r.plans[f.id]
    if r.target == "shadow":
        f.evidence["shadow"] = r.evidence_after
        if r.ok:
            f.status = "awaiting_approval"
            f.approval = approvals.issue(f.id, approvals.plan_hash(f.plan))
            store.audit_log("shadow_ok", f.id, log=r.log)
            approvals.notify(f)
        else:
            f.status, f.reason = "needs_human", f"shadow test failed: {r.reason}"
            store.audit_log("shadow_failed", f.id, reason=r.reason, log=r.log)
    else:
        if r.ok:
            f.status, f.risk, f.reason, f.approval = "fixed", "green", None, None
            f.evidence["after"] = r.evidence_after
            store.audit_log("fixed", f.id, after=r.evidence_after, log=r.log)
        else:
            f.status, f.reason = "needs_human", f"fix failed, rolled back: {r.reason}"
            store.audit_log("fix_failed_rolled_back", f.id, reason=r.reason, log=r.log)
            if f.level == "auto":
                f.level = "ask"
                store.downgraded.add(f.playbook)
                store.audit_log("circuit_breaker", f.id, playbook=f.playbook, now="ask")
    check_done()


@app.post("/findings/import", dependencies=[Depends(agent_auth)])
async def import_findings(items: list[Finding]):
    """External scanners (e.g. the layer-7 code scanner + fix_templates) push findings in the same shape."""
    for nf in items:
        nf.cvss = score(nf.cvss.vector)
        old = store.findings.get(nf.id)
        if old and old.status in IN_PROGRESS:
            continue
        store.findings[nf.id] = nf
    store.audit_log("import", None, count=len(items), layers=sorted({f.layer for f in items}))
    return {"ok": True, "count": len(items)}


# ---------------- dashboard / bot side ----------------

@app.get("/", include_in_schema=False)
async def dashboard():
    if os.path.exists(STATIC):
        return FileResponse(STATIC)
    return JSONResponse({"service": "crypto-fire-drill controller", "docs": "/docs"})


def do_scan(via: str = "dashboard") -> dict:
    t = store.enqueue("scan")
    store.audit_log("scan_requested", None, via=via)
    return {"task": t.id}


@app.post("/scan", dependencies=[Depends(admin_auth)])
async def scan():
    return do_scan()


@app.post("/lab/restore", dependencies=[Depends(admin_auth)])
async def lab_restore(via: str = "dashboard"):
    """Lab only: undo every fix on the lab servers (weak configs back), clear findings, rescan."""
    if not (store.agent.get("info") or {}).get("lab"):
        raise HTTPException(400, "the agent was not started in lab mode")
    t = store.enqueue("restore")
    store.audit_log("lab_restore_requested", None, via=via)
    return {"task": t.id}


@app.get("/drills")
async def drills():
    return [{"id": k, "title": v["title"]} for k, v in DRILLS.items()]


def _selected(drill: str) -> list[Finding]:
    if drill not in DRILLS:
        raise HTTPException(400, f"unknown drill, pick one of {list(DRILLS)}")
    if not store.findings:
        raise HTTPException(409, "no findings yet, run /scan first")
    return select(list(store.findings.values()), drill)


@app.post("/dryrun", dependencies=[Depends(admin_auth)])
async def dryrun(req: DrillReq):
    chosen = _selected(req.drill)
    t = store.enqueue("plan", chosen)
    store.drill = {"name": req.drill, "started": None, "ended": None, "time_to_safe": None, "dry_run": True}
    store.audit_log("dryrun", None, drill=req.drill, findings=[f.id for f in chosen])
    return {"task": t.id, "findings": [f.id for f in chosen]}


@app.post("/drill", dependencies=[Depends(admin_auth)])
async def drill(req: DrillReq):
    return do_drill(req.drill)


def do_drill(name: str, via: str = "dashboard") -> dict:
    chosen = _selected(name)
    if not chosen:
        return {"started": False, "reason": "nothing affected"}
    now = time.time()
    store.drill = {"name": name, "started": now, "ended": None, "time_to_safe": None, "dry_run": False}
    store.audit_log("drill_started", None, drill=name, via=via, findings=[f.id for f in chosen])
    for f in chosen:
        f.status = "affected"
        if f.layer == "application":  # code fixes run in the code pipeline, not on the server
            f.status, f.reason = "needs_human", f.report or "code change: apply the fix template, test, redeploy"
        elif f.level == "never":
            f.status, f.reason = "needs_human", f.report or "no safe automatic fix"
        elif f.level == "auto":
            f.status = "fixing"
            store.enqueue("fix", [f], "live")
        else:
            f.status = "fixing"
            store.enqueue("fix", [f], "shadow")
        store.audit_log("triaged", f.id, level=f.level, status=f.status)
    check_done()
    return {"started": True, "findings": [f.id for f in chosen]}


@app.get("/findings")
async def findings():
    out = []
    for f in sorted(store.findings.values(), key=lambda f: -(f.cvss.score or 0)):
        d = f.model_dump()
        d["mosca"] = mosca(f)
        out.append(d)
    return out


@app.get("/findings/{fid}")
async def finding(fid: str):
    f = get_finding(fid)
    return {**f.model_dump(), "mosca": mosca(f)}


@app.get("/status")
async def status():
    sev = {}
    for f in store.findings.values():
        if f.risk != "green":
            k = f.cvss.severity or "Unscored"
            sev[k] = sev.get(k, 0) + 1
    return {
        "agent": {"online": time.time() - store.agent["last_seen"] < 10, **store.agent},
        "drill": store.drill,
        "kill_switch": store.kill_switch,
        "scanned_at": store.scanned_at,
        "counts": summary(),
        "open_by_severity": sev,
        "queued_tasks": len(store.tasks),
    }


@app.get("/drill/status")
async def drill_status():
    d = dict(store.drill)
    if d["started"] and not d["ended"]:
        d["elapsed"] = round(time.time() - d["started"], 1)
    d["headline"] = headline()
    return d


def do_approve(fid: str, token: str, via: str) -> dict:
    f = get_finding(fid)
    if f.status != "awaiting_approval":
        raise HTTPException(409, f"finding is {f.status}, not awaiting approval")
    ok, why = approvals.check(token, f.id, approvals.plan_hash(f.plan))
    if not ok:
        store.audit_log("approval_rejected", f.id, via=via, reason=why)
        raise HTTPException(403, why)
    f.status = "fixing"
    store.enqueue("fix", [f], "live")
    store.audit_log("approved", f.id, via=via)
    return {"ok": True}


def do_reject(fid: str, via: str) -> dict:
    f = get_finding(fid)
    f.status, f.reason, f.approval = "needs_human", f"rejected via {via}", None
    store.audit_log("rejected", f.id, via=via)
    return {"ok": True}


@app.post("/findings/{fid}/approve", dependencies=[Depends(admin_auth)])
async def approve(fid: str, req: ApproveReq):
    return do_approve(fid, req.token, req.via)


@app.post("/findings/{fid}/reject", dependencies=[Depends(admin_auth)])
async def reject(fid: str, via: str = "dashboard"):
    return do_reject(fid, via)


@app.get("/audit")
async def audit(limit: int = 200):
    return store.audit[-limit:]


@app.post("/killswitch", dependencies=[Depends(admin_auth)])
async def killswitch(req: KillReq):
    store.kill_switch = req.on
    store.audit_log("killswitch", None, on=req.on)
    return {"kill_switch": store.kill_switch}


@app.post("/reset", dependencies=[Depends(admin_auth)])
async def reset():
    store.reset()
    store.audit_log("reset", None)
    return {"ok": True}


def app_api() -> dict:
    """What the Telegram bot may call. Same functions, same checks, same audit log as the dashboard."""
    return {"approve": do_approve, "reject": do_reject, "drill": do_drill, "scan": do_scan,
            "headline": headline, "findings": lambda: store.findings, "drill_state": lambda: store.drill}
