"""Shared shapes. Mirrors contract/finding.schema.json."""
from __future__ import annotations

import time
import uuid
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

Risk = Literal["red", "orange", "green"]
Level = Literal["auto", "ask", "never"]
Status = Literal["detected", "affected", "fixing", "fixed", "awaiting_approval", "needs_human"]


class Cvss(BaseModel):
    vector: Optional[str] = None
    score: Optional[float] = None
    severity: Optional[str] = None


class Finding(BaseModel):
    id: str
    layer: str
    category: str
    title: str
    workload: str
    endpoint: Optional[str] = None
    observed: dict[str, Any] = Field(default_factory=dict)
    source: dict[str, Any] = Field(default_factory=dict)
    risk: Risk = "orange"
    asset: Optional[str] = None
    shelf_life_years: float = 0
    playbook: str
    level: Level
    report: Optional[str] = None
    owasp: list[str] = Field(default_factory=list)
    cvss: Cvss = Field(default_factory=Cvss)
    status: Status = "detected"
    reason: Optional[str] = None
    evidence: dict[str, Any] = Field(default_factory=dict)
    plan: Optional[str] = None
    approval: Optional[dict[str, Any]] = None


class Task(BaseModel):
    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    type: Literal["scan", "plan", "fix", "restore"]
    findings: list[Finding] = Field(default_factory=list)
    target: Literal["live", "shadow"] = "live"
    created: float = Field(default_factory=time.time)


class TaskResult(BaseModel):
    task_id: str
    type: Literal["scan", "plan", "fix", "restore"]
    findings: list[Finding] = Field(default_factory=list)  # scan
    scanned: list[str] = Field(default_factory=list)  # scan: workloads that answered
    plans: dict[str, str] = Field(default_factory=dict)  # plan: finding_id -> diff
    finding_id: Optional[str] = None  # fix
    target: Literal["live", "shadow"] = "live"
    ok: Optional[bool] = None
    evidence_after: dict[str, Any] = Field(default_factory=dict)
    reason: Optional[str] = None
    log: list[str] = Field(default_factory=list)


class DrillReq(BaseModel):
    drill: str = "full"


class ApproveReq(BaseModel):
    token: str
    via: str = "dashboard"


class KillReq(BaseModel):
    on: bool = True
