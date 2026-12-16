# Developer / DevSecOps commands (run from repo root)
SHELL := /bin/bash
IMAGE ?= chrome-security-ledger:local
PYTHON ?= python3

.PHONY: help data check serve docker-build docker-run docker-scan docker-test hadolint all

help:
	@echo "targets:"
	@echo "  make data          rebuild site/data from Chrome Releases feed"
	@echo "  make check         run data invariant + spot checks"
	@echo "  make serve         serve site/ on :8000"
	@echo "  make docker-build  build the hardened multi-stage image"
	@echo "  make docker-run    run it read-only on 127.0.0.1:8080"
	@echo "  make docker-test   smoke-test the built image over HTTP"
	@echo "  make docker-scan   Trivy scan (config + image, HIGH/CRITICAL)"
	@echo "  make hadolint      lint the Dockerfile (if installed)"

data:
	$(PYTHON) scripts/build_db.py

check:
	$(PYTHON) scripts/check_db.py

serve:
	$(PYTHON) -m http.server 8000 -d site

docker-build:
	docker build -t $(IMAGE) .

docker-run:
	docker run --rm -p 127.0.0.1:8080:8080 --read-only \
	  --tmpfs /tmp:rw,noexec,nosuid,size=16m --cap-drop ALL \
	  --security-opt no-new-privileges:true $(IMAGE)

docker-test:
	./scripts/docker-smoke.sh $(IMAGE)

docker-scan:
	trivy image --severity HIGH,CRITICAL --exit-code 1 $(IMAGE)
	trivy config --severity HIGH,CRITICAL --exit-code 1 .

hadolint:
	hadolint Dockerfile
