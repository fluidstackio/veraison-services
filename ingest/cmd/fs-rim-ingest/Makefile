# Copyright 2026 Contributors to the Veraison project.
# SPDX-License-Identifier: Apache-2.0
.DEFAULT_GOAL := all

GOPKG := github.com/veraison/services/ingest/cmd/fs-rim-ingest
CMD := fs-rim-ingest
SRCS := main.go
CMD_DEPS := $(wildcard ../../*.go ../../*/*.go)

include ../../../mk/common.mk
include ../../../mk/cmd.mk
include ../../../mk/test.mk
include ../../../mk/lint.mk
include ../../../mk/pkg.mk
