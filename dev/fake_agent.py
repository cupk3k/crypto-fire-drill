"""Fake agent for dashboard work without a VM: replays dev/sample-findings.json (real findings from the Kali
Docker lab), says yes to every shadow test and fix after 1.5 s. Run: make ui-demo  ->  http://localhost:8010"""
import json, sys, time, httpx
import os
API = os.environ.get("CFD_API", "http://127.0.0.1:8010")
TOK = {"X-Agent-Token": os.environ.get("AGENT_TOKEN", "ui-demo")}
saved = json.load(open(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "sample-findings.json")))
for f in saved:
    f["status"] = "detected"; f.pop("approval", None); f.pop("plan", None); f.pop("evidence", None); f.pop("mosca", None)
fixed = set()
c = httpx.Client(headers=TOK, timeout=10)
while True:
    try:
        c.post(f"{API}/agent/heartbeat", json={"host": "shakie", "mode": "auto", "openssl": "3.6.5", "lab": True})
        t = c.get(f"{API}/agent/tasks").json()
        if t:
            out = {"task_id": t["id"], "type": t["type"], "target": t.get("target", "live")}
            if t["type"] == "scan":
                out["findings"] = [f for f in saved if f["id"] not in fixed]
                out["scanned"] = sorted({f["workload"] for f in saved})
            elif t["type"] == "restore":
                fixed.clear(); out.update(ok=True, log=["weak again: lab-web-1", "weak again: host sshd"])
            elif t["type"] == "plan":
                out["plans"] = {f["id"]: "--- a (live)\n+++ a (proposed)\n@@ -1 +1 @@\n-old\n+new" for f in t["findings"]}
            else:
                f = t["findings"][0]; time.sleep(1.5)
                out.update(finding_id=f["id"], ok=True, evidence_after={"version": "TLSv1.3", "group": "X25519MLKEM768", "tls13": True, "rsa_kex": False},
                           log=["fake fix"], plans={f["id"]: "--- a (live)\n+++ a (proposed)\n-old\n+new"})
                if out["target"] == "live": fixed.add(f["id"])
            c.post(f"{API}/agent/results", json=out)
            continue
    except Exception as e:
        print("err", e)
    time.sleep(0.5)
