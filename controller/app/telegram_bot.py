"""Telegram bot: approval buttons + a few commands. Long polling (outbound only, no public URL needed).

Env: TELEGRAM_TOKEN (from @BotFather), TELEGRAM_CHAT_ID (the only chat allowed to act).
Without TELEGRAM_TOKEN everything here is a no-op. Without TELEGRAM_CHAT_ID the bot only replies with the chat id,
so you can set it. Approvals go through the same checks and audit log as the dashboard (signed token, plan hash).
"""
from __future__ import annotations

import asyncio
import html
import os
import time
from typing import Any, Optional

import httpx

TOKEN = os.environ.get("TELEGRAM_TOKEN", "")
CHAT = os.environ.get("TELEGRAM_CHAT_ID", "")
API = f"https://api.telegram.org/bot{TOKEN}"

_api: dict = {}
_task: Optional[asyncio.Task] = None
_pending: set = set()


def enabled() -> bool:
    return bool(TOKEN)


def start(app_api: dict) -> None:
    global _task
    _api.update(app_api)
    if enabled() and _task is None:
        _task = asyncio.get_running_loop().create_task(_poll())


async def stop() -> None:
    if _task:
        _task.cancel()


def _spawn(coro) -> None:
    """Fire and forget from sync code running inside the event loop."""
    try:
        t = asyncio.get_running_loop().create_task(coro)
    except RuntimeError:
        return
    _pending.add(t)
    t.add_done_callback(_pending.discard)


COMMANDS = [
    {"command": "status", "description": "Headline and last Time-to-Safe"},
    {"command": "scan", "description": "Scan now"},
    {"command": "drill", "description": "Run a drill: full | ecdh-x25519 | rsa"},
    {"command": "pending", "description": "Re-send fixes waiting for approval"},
    {"command": "deadlines", "description": "When each weak algorithm stops being allowed (NIST, NACSA)"},
    {"command": "cbom", "description": "Crypto inventory as a CycloneDX CBOM file"},
    {"command": "help", "description": "List commands"},
]


async def _call(method: str, **payload: Any) -> dict:
    async with httpx.AsyncClient(timeout=40) as c:
        r = await c.post(f"{API}/{method}", json=payload)
        # Bad HTML in dynamic text makes Telegram reject the whole message: retry once as plain text.
        if r.status_code == 400 and "parse entities" in r.text and "parse_mode" in payload:
            payload.pop("parse_mode")
            r = await c.post(f"{API}/{method}", json=payload)
        d = r.json()
        if not d.get("ok") and method != "getUpdates":
            print(f"[telegram] {method} failed: {d.get('description')}")
        return d


# ---------------- outbound ----------------

def send_text(text: str) -> None:
    if enabled() and CHAT:
        _spawn(_call("sendMessage", chat_id=CHAT, text=text))


async def _send_file(chat: str, name: str, data: bytes, caption: str) -> dict:
    async with httpx.AsyncClient(timeout=40) as c:
        r = await c.post(f"{API}/sendDocument", data={"chat_id": chat, "caption": caption[:1000]},
                         files={"document": (name, data, "application/json")})
        d = r.json()
        if not d.get("ok"):
            print(f"[telegram] sendDocument failed: {d.get('description')}")
        return d


def deadlines_text(findings, deadline_fn) -> str:
    open_ = [f for f in findings if f.status != "fixed"]
    rows = []
    for f in sorted(open_, key=lambda f: -(f.cvss.score or 0)):
        d = deadline_fn(f)
        if not d:
            continue
        when = d["status"] if d["status"] == "non-compliant now" else f"deprecated {d['deprecated_after']}, disallowed {d['disallowed_after']}"
        rows.append(f"• <b>{html.escape(f.workload)}</b>: {html.escape(f.title)}\n  {html.escape(when)}")
    fixed = sum(f.status == "fixed" for f in findings)
    if not rows:
        return f"Nothing open with a deadline. {fixed} fixed."
    return ("<b>Deadlines for open findings</b>\n" + "\n".join(rows[:15])
            + f"\n\n{fixed} already fixed. Source: NIST IR 8547 (final, Oct 2026): classical key exchange and "
              "signatures deprecated after 2030, disallowed after 2035. Malaysia's NACSA roadmap: full migration by 2035.")


def send_approval(f) -> None:
    if not (enabled() and CHAT):
        return
    shadow = f.evidence.get("shadow") or {}
    proof = ", ".join(f"{k}={v}" for k, v in shadow.items() if k in ("version", "group", "tls13", "rsa_kex"))
    mins = max(int(((f.approval or {}).get("expires", time.time()) - time.time()) // 60), 0)
    diff = "\n".join(l for l in (f.plan or "").splitlines() if l.startswith(("+", "-")) and not l.startswith(("+++", "---")))
    dl = _api["deadline"](f) if "deadline" in _api else None
    text = (f"<b>Approval needed</b>: {html.escape(f.title)}\n"
            f"<b>{html.escape(f.workload)}</b> ({html.escape(f.asset or 'unknown asset')}), CVSS {f.cvss.score}\n"
            f"Shadow test passed: {html.escape(proof or 'ok')}\n"
            + (f"Deadline: {html.escape(dl['summary'])}\n" if dl else "")
            + f"<pre>{html.escape(diff[:1500])}</pre>\n"
            f"Expires in {mins} min.")
    kb = {"inline_keyboard": [[{"text": "Approve", "callback_data": f"a:{f.id}"[:64]},
                               {"text": "Reject", "callback_data": f"r:{f.id}"[:64]}]]}
    _spawn(_call("sendMessage", chat_id=CHAT, text=text, parse_mode="HTML", reply_markup=kb))


# ---------------- inbound ----------------

async def _poll() -> None:
    offset = 0
    try:  # a webhook left on this token blocks getUpdates (409); register the command picker
        await _call("deleteWebhook")
        await _call("setMyCommands", commands=COMMANDS)
    except Exception as e:  # noqa: BLE001
        print(f"[telegram] setup: {e}")
    while True:
        try:
            r = await _call("getUpdates", offset=offset, timeout=25, allowed_updates=["message", "callback_query"])
            for u in r.get("result", []):
                offset = u["update_id"] + 1
                try:
                    await _handle(u)
                except Exception as e:  # noqa: BLE001
                    print(f"[telegram] update failed: {e}")
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001
            print(f"[telegram] poll error: {e}")
            await asyncio.sleep(5)


def _who(user: dict) -> str:
    return "telegram:@" + (user.get("username") or str(user.get("id")))


async def _handle(u: dict) -> None:
    if "callback_query" in u:
        q = u["callback_query"]
        msg = q.get("message") or {}
        chat = str(msg.get("chat", {}).get("id", ""))
        if not CHAT or chat != CHAT:
            await _call("answerCallbackQuery", callback_query_id=q["id"], text="Not allowed from this chat")
            return
        action, _, fid = (q.get("data") or "").partition(":")
        result = _act(action, fid, _who(q.get("from", {})))
        await _call("answerCallbackQuery", callback_query_id=q["id"], text=result[:190])
        await _call("editMessageReplyMarkup", chat_id=chat, message_id=msg.get("message_id"),
                    reply_markup={"inline_keyboard": []})
        await _call("sendMessage", chat_id=chat, text=result, reply_to_message_id=msg.get("message_id"))
        return

    m = u.get("message") or {}
    chat, text = str(m.get("chat", {}).get("id", "")), (m.get("text") or "").strip()
    if not text.startswith("/"):
        return
    if not CHAT:
        await _call("sendMessage", chat_id=chat, text=f"This chat id is {chat}. Set TELEGRAM_CHAT_ID={chat} and restart.")
        return
    if chat != CHAT:
        return
    cmd, _, arg = text.partition(" ")
    cmd = cmd.split("@")[0]
    if cmd == "/status":
        d = _api["drill_state"]()
        tts = f" Last Time-to-Safe {d['time_to_safe']} s." if d.get("time_to_safe") else ""
        reply = f"{_api['headline']()}.{tts}"
    elif cmd == "/scan":
        _api["scan"](_who(m.get("from", {})))
        reply = "Scan queued."
    elif cmd == "/drill":
        try:
            r = _api["drill"](arg.strip() or "full", _who(m.get("from", {})))
            reply = f"Drill started on {len(r.get('findings', []))} findings." if r.get("started") else r.get("reason", "")
        except Exception as e:  # noqa: BLE001
            reply = f"Drill not started: {getattr(e, 'detail', e)}"
    elif cmd == "/deadlines":
        await _call("sendMessage", chat_id=chat, text=deadlines_text(list(_api["findings"]().values()), _api["deadline"]),
                    parse_mode="HTML")
        return
    elif cmd == "/cbom":
        import json
        from . import advisory
        bom = _api["cbom"]()
        q = advisory.quantum_summary(bom)
        cap = (f"CBOM (CycloneDX 1.6) from live handshakes: {q['services']} services, {q['algorithms']} algorithms, "
               f"{q['quantum_safe']} quantum-safe ({', '.join(q['safe_names']) or 'none'}).")
        await _send_file(chat, "cbom.cdx.json", json.dumps(bom, indent=1).encode(), cap)
        return
    elif cmd == "/pending":
        waiting = [f for f in _api["findings"]().values() if f.status == "awaiting_approval"]
        for f in waiting:
            send_approval(f)
        reply = f"{len(waiting)} waiting for approval."
    else:
        reply = "Commands:\n" + "\n".join(f"/{c['command']}  {c['description']}" for c in COMMANDS)
    await _call("sendMessage", chat_id=chat, text=reply)


def _act(action: str, fid: str, who: str) -> str:
    f = _api["findings"]().get(fid)
    if not f:
        return "Finding not found (reset?)"
    try:
        if action == "a":
            token = (f.approval or {}).get("token", "")
            _api["approve"](fid, token, who)
            return f"Approved by {who.split(':', 1)[1]}: applying {fid} live, then verifying."
        if action == "r":
            _api["reject"](fid, who)
            return f"Rejected by {who.split(':', 1)[1]}: {fid} handed to a human."
    except Exception as e:  # noqa: BLE001
        return f"Not done: {getattr(e, 'detail', e)}"
    return "Unknown action"


def _check() -> None:
    """Setup check without starting the controller:  python -m app.telegram_bot  (from controller/)."""
    import json
    if not TOKEN:
        raise SystemExit("TELEGRAM_TOKEN is not set")
    me = httpx.get(f"{API}/getMe", timeout=10).json()
    if not me.get("ok"):
        raise SystemExit(f"token rejected: {me.get('description')}")
    print(f"bot ok: @{me['result']['username']}")
    if CHAT:
        r = httpx.post(f"{API}/sendMessage", json={"chat_id": CHAT, "text": "Crypto Fire Drill: bot connected."}, timeout=10).json()
        print("test message sent" if r.get("ok") else f"send failed: {r.get('description')} (did you press Start in the chat?)")
        return
    httpx.post(f"{API}/deleteWebhook", timeout=10)
    ups = httpx.get(f"{API}/getUpdates", timeout=10).json().get("result", [])
    chats = {str((u.get("message") or {}).get("chat", {}).get("id")): (u.get("message") or {}).get("chat", {}) for u in ups if u.get("message")}
    if not chats:
        print("no messages yet: open the bot in Telegram, press Start (or send /start), run this again")
    for cid, c in chats.items():
        print(f"TELEGRAM_CHAT_ID={cid}   ({c.get('type')} {c.get('title') or c.get('username') or ''})")


if __name__ == "__main__":
    _check()
