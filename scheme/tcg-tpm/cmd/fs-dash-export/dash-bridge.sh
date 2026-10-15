#!/usr/bin/env bash
# Copyright 2026 Contributors to the Veraison project.
# SPDX-License-Identifier: Apache-2.0
#
# dash-bridge.sh — refresh the Veraison attestation dashboard from the collector's
# interaction log. Run it on the host that holds the collector's --events-file
# (e.g. from cron, every few minutes).
#
# It does two things:
#   1. fs-dash-export --db-out: build the dashboard's {rows,updated} documents.
#   2. push them into the dashboard artifact's database (collection "data").
#
# The database can only be written through Claude (the ArtifactData tool), so the
# push runs Claude Code headless. That host therefore needs Claude Code installed,
# authenticated, and able to open the dashboard artifact. Confirm the `claude`
# invocation suits your environment before scheduling — this is the integration
# point, left deliberately simple.
#
#   EVENTS=./events.jsonl PINS=./pins.json \
#   ART=https://claude.ai/artifact/XXXX ./dash-bridge.sh
set -euo pipefail

EVENTS="${EVENTS:-./events.jsonl}"
PINS="${PINS:-./pins.json}"
ART="${ART:?set ART to the dashboard artifact URL}"
EXPORT_BIN="${EXPORT_BIN:-fs-dash-export}"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

pins_arg=()
[ -f "$PINS" ] && pins_arg=(--pins "$PINS")

"$EXPORT_BIN" --events "$EVENTS" "${pins_arg[@]}" --db-out "$WORK/docs" >/dev/null
echo "built $(ls -1 "$WORK/docs" | wc -l | tr -d ' ') documents from $EVENTS"

# Push: set each document on collection "data" (doc id = filename without .json).
claude -p "For each .json file in $WORK/docs, use the ArtifactData tool to set a \
document on artifact $ART in collection \"data\": doc_id is the filename without \
its .json extension, and the document body is that file (pass it as file_path). \
Overwrite any existing document. When all are written, stop and report what you set." \
  >/dev/null

echo "dashboard refreshed: $ART"
