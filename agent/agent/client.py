"""Talks to the controller. The agent only calls out; it opens no ports."""
from __future__ import annotations

import os

import httpx

URL = os.environ.get("CONTROLLER_URL", "http://localhost:8000").rstrip("/")
TOKEN = os.environ.get("AGENT_TOKEN", "dev-token")


class Controller:
    def __init__(self) -> None:
        self.http = httpx.Client(base_url=URL, headers={"X-Agent-Token": TOKEN}, timeout=10)

    def heartbeat(self, info: dict) -> dict:
        return self.http.post("/agent/heartbeat", json=info).json()

    def next_task(self) -> dict | None:
        return self.http.get("/agent/tasks").json()

    def post(self, result: dict) -> None:
        self.http.post("/agent/results", json=result).raise_for_status()
