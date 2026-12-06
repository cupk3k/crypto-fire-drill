PY ?= .venv/bin/python

.PHONY: ui-demo venv up controller dev-certs dev-live dev-up dev-down dev-reset dev-agent agent-image agent-run test k8s-agent

venv:
	python3 -m venv .venv
	.venv/bin/pip install -q -r controller/requirements.txt -r agent/requirements.txt pytest

up:            # controller in docker
	docker compose up -d --build

controller:    # controller on this machine
	cd controller && AGENT_TOKEN=dev-token ../$(PY) -m uvicorn app.main:app --port 8000

dev-certs:
	sh dev/make-certs.sh

dev-live:
	mkdir -p dev/live && cp dev/baseline/* dev/live/

dev-up: dev-certs dev-live
	docker compose -f dev/docker-compose.yml up -d --build

dev-reset: dev-live
	docker compose -f dev/docker-compose.yml restart
	curl -s -X POST localhost:8000/reset >/dev/null || true

dev-down:
	docker compose -f dev/docker-compose.yml down

dev-agent:     # agent on this machine, scanning local docker containers
	cd agent && CONTROLLER_URL=http://localhost:8000 AGENT_TOKEN=dev-token ../$(PY) -m agent.main

agent-image:
	docker build -t cfd-agent:latest agent

agent-run: agent-image   # agent as a container, exactly the way install.sh runs it
	CFD_IMAGE=cfd-agent:latest CONTROLLER_URL=http://127.0.0.1:8000 AGENT_TOKEN=dev-token CFD_INSTALL=docker sh install.sh

test:
	$(PY) -m pytest -q tests

k8s-agent:     # parked, untested
	docker build -t cfd-agent:dev agent
	kubectl apply -f agent/agent.yaml

ui-demo:  ## dashboard with a fake agent (real findings from the Kali Docker lab), no VM needed -> http://localhost:8010
	@echo "dashboard: http://localhost:8010   (Ctrl-C stops both)"
	cd controller && AGENT_TOKEN=ui-demo AUDIT_PATH=/tmp/cfd-ui-demo-audit.jsonl ../.venv/bin/python -m uvicorn app.main:app --port 8010 & \
	sleep 2; AGENT_TOKEN=ui-demo .venv/bin/python dev/fake_agent.py; kill %1
