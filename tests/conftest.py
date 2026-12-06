import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "controller"), os.path.join(ROOT, "agent")]
os.environ.setdefault("AUDIT_PATH", os.path.join(ROOT, ".pytest_cache", "audit.jsonl"))
os.environ.setdefault("AGENT_TOKEN", "dev-token")
