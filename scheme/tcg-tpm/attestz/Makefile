# Copyright 2026 Contributors to the Veraison project.
# SPDX-License-Identifier: Apache-2.0
#
# attestz: OpenConfig TPM enrollment/attestation for switches, wired into the
# TCG-TPM scheme. Nothing here runs on the host: builds, tests and stub
# generation run in a golang container, and the services run from
# deploy/docker-compose.yml. `make device` cross-builds the switch-side server
# as a static Linux binary (for GOARCH) into bin/.

REPO    := $(abspath ../../..)
HERE    := scheme/tcg-tpm/attestz
GO_IMG  ?= golang:1.26-bookworm
GEN_IMG ?= fluidstack/fs-attestz-gen:local
GOARCH  ?= amd64
BIN     ?= bin
COMPOSE ?= docker compose -f deploy/docker-compose.yml
NODES   ?=
DASHBOARD_URL ?= http://app:3000
SITE    ?= lab

# `go` in a container: the repo bind-mounted, module + build caches on named
# volumes so repeat runs are fast. Colima mounts ~/git, so the repo path works.
GO = docker run --rm -v $(REPO):/src -w /src/$(HERE) \
       -v fs-attestz-gomod:/go/pkg/mod -v fs-attestz-gocache:/root/.cache/go-build \
       -e GOFLAGS -e CGO_ENABLED=0 $(GO_IMG)

.DEFAULT_GOAL := build
.PHONY: build images device test lint fmt gen gen-python pki up down logs \
        enroll attest baseline list packages switch sim clean

build images: ## container images: bridge (+device binaries), switch stand-in, sim
	$(COMPOSE) --profile e2e --profile sim --profile tools build

device: ## static switch-side server for GOARCH into $(BIN)/ (ships in packages; built in the container)
	$(GO) sh -c 'GOOS=linux GOARCH=$(GOARCH) go build -trimpath -ldflags "-s -w" \
	    -o $(BIN)/fs-attestz-device-linux-$(GOARCH) ./cmd/fs-attestz-device'

test: ## go test ./... in the container
	$(GO) go test ./...

lint: ## go vet + gofmt check in the container
	$(GO) go vet ./...
	$(GO) sh -c 'test -z "$$(gofmt -l . | grep -v /pb/ | grep -v third_party)" || { gofmt -l .; exit 1; }'

fmt:
	$(GO) sh -c 'gofmt -w $$(find . -name "*.go" -not -path "./pb/*" -not -path "./third_party/*")'

gen: gen-image ## regenerate pb/ from the vendored protos
	docker run --rm -v $(REPO):/src -w /src/$(HERE) -v fs-attestz-gomod:/go/pkg/mod $(GEN_IMG) ./gen.sh

gen-python: gen-image ## also emit Python stubs into pygen/
	docker run --rm -v $(REPO):/src -w /src/$(HERE) -v fs-attestz-gomod:/go/pkg/mod $(GEN_IMG) ./gen.sh python

gen-image:
	docker build -q -f deploy/Dockerfile.gen -t $(GEN_IMG) deploy >/dev/null

# --- lab (deploy/docker-compose.yml) ------------------------------------------

pki: ## lab PKI into deploy/pki (idempotent; ISSUE_SANS="DNS:...,IP:..." for real switches)
	$(COMPOSE) --profile pki run --rm pki

up: ## issuance API + dashboard worklist
	$(COMPOSE) up -d serve worklist

switch: ## run the package in deploy/packages/*.tar.gz as a stand-in switch (sim-leaf1.lab:9339)
	$(COMPOSE) --profile e2e up -d switch

sim: ## the swtpm sim with factory-style certs (attestz-sim.lab:9339)
	$(COMPOSE) --profile sim up -d sim

down:
	$(COMPOSE) --profile e2e --profile sim --profile attest down

logs:
	$(COMPOSE) --profile e2e --profile sim --profile attest logs -f --tail=100

# Flags every one-shot bridge command gets: inventory from the dashboard,
# the lab PKI, and the lab Veraison by service name on veraison-net.
BRIDGE_FLAGS = --dashboard-url=$(DASHBOARD_URL) --token-file=/secrets/ingest.tok --site=$(SITE) \
  --state-dir=/state/switches \
  --owner-ca-cert=/pki/owner-ca.crt --owner-ca-key=/pki/owner-ca.key \
  --vendor-ca=/pki/vendor-bundle.crt --self-vendor-ca-cert=/pki/self-vendor-ca.crt \
  --client-cert=/pki/bridge.crt --client-key=/pki/bridge.key \
  --veraison-url=https://verification-service:8443 --provision-url=https://provisioning-service:9443 \
  --veraison-ca=/veraison-pki/veraison-rootCA.crt \
  --veraison-client-cert=/veraison-pki/veraison-client.crt --veraison-client-key=/veraison-pki/veraison-client.key \
  --replace-anchor-on-reenroll --provision-unsigned --events-file=/state/events.jsonl
RUN_BRIDGE = $(COMPOSE) --profile tools run --rm bridge

enroll: ## NODES="a b" (all when empty)
	$(RUN_BRIDGE) enroll $(BRIDGE_FLAGS) $(NODES)
attest:
	$(RUN_BRIDGE) attest $(BRIDGE_FLAGS) $(NODES)
baseline: ## TOFU golden PCRs for the class of NODES
	$(RUN_BRIDGE) baseline --force $(BRIDGE_FLAGS) $(NODES)
list:
	$(RUN_BRIDGE) list $(BRIDGE_FLAGS) $(NODES)
packages: ## issuance tokens minted / used / expired
	$(RUN_BRIDGE) packages --package-file=/state/packages.json

clean:
	$(RM) -rf $(BIN) pygen
