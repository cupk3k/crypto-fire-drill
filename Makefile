CLUSTER ?= cfd
NS ?= clinicq
PY ?= .venv/bin/python

.PHONY: venv lab up agent reset dev-certs dev-live dev-up dev-down dev-reset dev-agent controller test

venv:
	python3 -m venv .venv
	.venv/bin/pip install -q -r controller/requirements.txt -r agent/requirements.txt pytest

lab:
	kind create cluster --name $(CLUSTER) --config lab/kind-config.yaml || true
	kubectl apply -f lab/k8s/

up:
	docker compose up -d --build

agent:
	docker build -t cfd-agent:dev agent
	kind load docker-image cfd-agent:dev --name $(CLUSTER)
	kubectl apply -f agent/agent.yaml

reset:
	kubectl delete deploy,svc,cm -n $(NS) -l cfd.dev/managed=true --ignore-not-found
	kubectl apply -f lab/k8s/
	curl -s -X POST localhost:8000/reset >/dev/null || true

controller:
	cd controller && AGENT_TOKEN=dev-token ../$(PY) -m uvicorn app.main:app --port 8000 --reload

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

dev-agent:
	cd agent && TARGETS_FILE=../dev/targets.yaml CONTROLLER_URL=http://localhost:8000 AGENT_TOKEN=dev-token ../$(PY) -m agent.main

test:
	$(PY) -m pytest -q tests
