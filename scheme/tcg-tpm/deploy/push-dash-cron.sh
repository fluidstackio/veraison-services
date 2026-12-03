#!/bin/bash
# push-dash-cron.sh -- the scheduled form of push-dash.sh for the lab stack on
# this Mac: every 15 minutes copy the collector's event log, pins and the
# baseline record to the local Bare Metal Security dashboard. push-dash.sh is
# idempotent (the dashboard keys events by event_key), so a run with nothing
# new reports "0 new". Installed by launchd/io.fluidstack.veraison-push-dash.plist;
# the Veraison overview page only moves when this (or a by-hand push) runs.
set -u
export PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:$PATH
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
LOG="$HERE/push-dash-cron.log"
{
  echo "=== $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  if ! docker ps --format '{{.Names}}' | grep -qx tcg-tpm-collector-1; then echo "collector not running; nothing to push"; exit 0; fi
  [ -x "$ROOT/bin/fs-dash-export" ] || (cd "$ROOT" && go build -o bin/fs-dash-export ./scheme/tcg-tpm/cmd/fs-dash-export) || { echo "cannot build fs-dash-export"; exit 1; }
  EXPORT_BIN="$ROOT/bin/fs-dash-export" DASH_URL="${DASH_URL:-http://localhost:3100/api/attest}" \
    TOKEN_FILE="${TOKEN_FILE:-$HOME/.fs-dash.tok}" "$HERE/push-dash.sh" 2>&1 | sed -E 's/[A-Za-z0-9_.-]{40,}/[redacted]/g'
} >> "$LOG" 2>&1
tail -n 2000 "$LOG" > "$LOG.tmp" && mv "$LOG.tmp" "$LOG"
