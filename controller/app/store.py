"""In-memory state + append-only audit log. Single process, async handlers."""
from __future__ import annotations

import json
import os
import time
from collections import deque
from typing import Any, Optional

from .models import Finding, Task

AUDIT_PATH = os.environ.get("AUDIT_PATH", "data/audit.jsonl")


class Store:
    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.findings: dict[str, Finding] = {}
        self.tasks: deque[Task] = deque()
        self.tasks_by_id: dict[str, Task] = {}
        self.agent: dict[str, Any] = {"last_seen": 0.0, "info": {}}
        self.drill: dict[str, Any] = {"name": None, "started": None, "ended": None, "time_to_safe": None, "dry_run": False}
        self.kill_switch = False
        self.downgraded: set[str] = set()  # playbooks dropped auto -> ask by the circuit breaker
        self.scanned_at: Optional[float] = None
        self.audit: list[dict[str, Any]] = []

    def audit_log(self, event: str, finding_id: Optional[str] = None, **detail: Any) -> dict:
        entry = {"ts": time.time(), "event": event, "finding": finding_id, **detail}
        self.audit.append(entry)
        try:
            os.makedirs(os.path.dirname(AUDIT_PATH) or ".", exist_ok=True)
            with open(AUDIT_PATH, "a") as fh:
                fh.write(json.dumps(entry, default=str) + "\n")
        except OSError:
            pass
        return entry

    def enqueue(self, type_: str, findings: Optional[list[Finding]] = None, target: str = "live") -> Task:
        t = Task(type=type_, findings=findings or [], target=target)
        self.tasks.append(t)
        self.tasks_by_id[t.id] = t
        return t

    def next_task(self) -> Optional[Task]:
        """Pop the first runnable task. Fix tasks wait while the kill switch is on."""
        for t in list(self.tasks):
            if t.type in ("fix", "restore") and self.kill_switch:
                continue
            self.tasks.remove(t)
            return t
        return None


store = Store()
