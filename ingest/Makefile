# Copyright 2026 Contributors to the Veraison project.
# SPDX-License-Identifier: Apache-2.0
.DEFAULT_GOAL := test

GOPKG := github.com/veraison/services/ingest
SRCS := $(wildcard *.go)

SUBDIR += cmd/fs-rim-ingest

include ../mk/common.mk
include ../mk/lint.mk
include ../mk/pkg.mk
include ../mk/subdir.mk
include ../mk/test.mk

.PHONY: image
image:
	docker build -f deploy/Dockerfile.ingest -t fluidstack/fs-rim-ingest:local ..
