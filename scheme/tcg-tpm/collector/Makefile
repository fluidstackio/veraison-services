# Copyright 2026 Contributors to the Veraison project.
# SPDX-License-Identifier: Apache-2.0
#
# Build the evidence collector. It runs on the conveyer side (a management host or
# the admission gateway), so it builds for this host by default; override GOOS/
# GOARCH to target elsewhere.

GOOS   ?=
GOARCH ?=
BIN    ?= bin/fs-tpm-collector
PKG    := github.com/veraison/services/scheme/tcg-tpm/collector

.DEFAULT_GOAL := build

.PHONY: build clean
build: ## build the collector
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) \
		go build -trimpath -ldflags "-s -w" -o $(BIN) $(PKG)
	@echo "built $(BIN)"

clean:
	$(RM) -rf ./bin
