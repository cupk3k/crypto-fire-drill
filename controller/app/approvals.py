"""Signed, expiring approval tokens bound to the exact plan. Telegram hook is optional."""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time

SECRET = (os.environ.get("APPROVAL_SECRET") or secrets.token_hex(32)).encode()
TTL = int(os.environ.get("APPROVAL_TTL", "600"))


def plan_hash(plan: str | None) -> str:
    return hashlib.sha256((plan or "").encode()).hexdigest()[:16]


def _sig(finding_id: str, exp: int, ph: str) -> str:
    return hmac.new(SECRET, f"{finding_id}|{exp}|{ph}".encode(), hashlib.sha256).hexdigest()[:32]


def issue(finding_id: str, ph: str, ttl: int | None = None) -> dict:
    exp = int(time.time()) + (TTL if ttl is None else ttl)
    return {"token": f"{exp}.{_sig(finding_id, exp, ph)}", "expires": exp}


def check(token: str, finding_id: str, ph: str) -> tuple[bool, str]:
    try:
        exp_s, sig = token.split(".", 1)
        exp = int(exp_s)
    except (ValueError, AttributeError):
        return False, "malformed token"
    if exp < time.time():
        return False, "token expired"
    if not hmac.compare_digest(sig, _sig(finding_id, exp, ph)):
        return False, "bad signature (plan changed or wrong finding)"
    return True, "ok"


def notify(finding) -> None:
    """Push an ask-fix to Telegram if teammate B's bot module is present."""
    try:
        from . import telegram_bot  # type: ignore
    except ImportError:
        return
    try:
        telegram_bot.send_approval(finding)
    except Exception:
        pass
