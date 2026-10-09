# Copyright 2026 Contributors to the Veraison project.
# SPDX-License-Identifier: Apache-2.0
#
# Cross-compile the device attestor. The CM8100 is ARM; override GOARCH
# (e.g. arm with GOARM=7 for 32-bit) if the target differs.

GOOS   ?= linux
GOARCH ?= arm64
BIN    ?= bin/fs-tpm-attestor
PKG    := github.com/veraison/services/scheme/tcg-tpm/attestor

.DEFAULT_GOAL := build

.PHONY: build host clean
build: ## cross-compile a static attestor for the device
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) \
		go build -trimpath -ldflags "-s -w" -o $(BIN) $(PKG)
	@echo "built $(BIN) for $(GOOS)/$(GOARCH)"

host: ## build for this host (quick smoke test)
	go build -o bin/fs-tpm-attestor.host $(PKG)

clean:
	$(RM) -rf ./bin
