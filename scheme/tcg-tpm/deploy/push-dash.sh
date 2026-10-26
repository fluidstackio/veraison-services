#!/usr/bin/env bash
# Copyright 2026 Contributors to the Veraison project.
# SPDX-License-Identifier: Apache-2.0
#
# push-dash.sh -- push the lab collector's interaction log, pin registry, the
# baseline's golden-measurement record and the public CA certificates to the
# attestation dashboard and/or the site export service. The log, registry and
# TOFU record live on the compose `registry` volume, so this copies them out of
# the running containers; the certificates come from PKI_DIR (./pki). Only .crt
# files are passed, and fs-dash-export refuses any file holding a private key.
#
# Dashboard (central push, the old topology):
#   DASH_URL=http://localhost:3100/api/attest TOKEN_FILE=~/.fs-dash.tok ./push-dash.sh
#
# Site export service (signed, the pull topology; site-export-contract.md):
#   SITE=wdl2 SITE_URL=http://localhost:9470 SITE_TOKEN_FILE=~/.site-ingest.tok \
#   SITE_COLLECTOR_KEY=~/.site/wdl2-collector.key ./push-dash.sh
#
# Set both to run both from one copy of the log (migration). SITE_KID overrides
# the <key>.kid sidecar. The private key never leaves this host: fs-dash-export
# reads it, signs the body bytes, and sends X-Site-Key-Id / X-Site-Signature.
#
# Idempotent either way: the dashboard deduplicates events by content and the
# site keys the record by a hash of the body, so run it as often as you like
# (cron every few minutes is the intended cadence).
set -euo pipefail

DASH_URL="${DASH_URL:-}"
TOKEN_FILE="${TOKEN_FILE:-}"
SITE="${SITE:-}"
SITE_URL="${SITE_URL:-}"
SITE_TOKEN_FILE="${SITE_TOKEN_FILE:-}"
SITE_KID="${SITE_KID:-}"
EXPORT_BIN="${EXPORT_BIN:-fs-dash-export}"
COLLECTOR="${COLLECTOR:-tcg-tpm-collector-1}"
BASELINE="${BASELINE:-tcg-tpm-baseline-1}"
PKI_DIR="${PKI_DIR:-$(cd "$(dirname "$0")" && pwd)/pki}"

if [ -z "$DASH_URL" ] && [ -z "$SITE_URL" ]; then
  echo "set DASH_URL (dashboard /api/attest) and/or SITE_URL (site export service)" >&2
  exit 2
fi
if [ -n "$DASH_URL" ] && [ -z "$TOKEN_FILE" ]; then
  echo "DASH_URL needs TOKEN_FILE (the dashboard ingest token file)" >&2
  exit 2
fi
if [ -n "$SITE_URL" ]; then
  : "${SITE:?SITE_URL needs SITE (the site slug the service is scoped to)}"
  : "${SITE_TOKEN_FILE:?SITE_URL needs SITE_TOKEN_FILE (the site ingest token file)}"
  : "${SITE_COLLECTOR_KEY:?SITE_URL needs SITE_COLLECTOR_KEY (PKCS#8 PEM Ed25519 private key)}"
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

docker cp "$COLLECTOR:/registry/events.jsonl" "$WORK/events.jsonl"
docker cp "$COLLECTOR:/registry/pins.json" "$WORK/pins.json"

extra=()
[ -n "$SITE" ] && extra+=(--site "$SITE")
[ -n "$DASH_URL" ] && extra+=(--push "$DASH_URL" --token-file "$TOKEN_FILE")
if [ -n "$SITE_URL" ]; then
  extra+=(--site-push "$SITE_URL" --site-token-file "$SITE_TOKEN_FILE")
  [ -n "$SITE_KID" ] && extra+=(--site-kid "$SITE_KID")
fi

# The baseline may not have baselined anything yet; a missing record is not an error.
if docker cp "$BASELINE:/registry/tofu.json" "$WORK/tofu.json" 2>/dev/null; then
  extra+=(--tofu "$WORK/tofu.json")
fi

# Role -> certificate, mirroring the collector/baseline flags in docker-compose.yml.
# server-ca signs the TLS identity devices pin; veraison-rootCA is what the
# collector trusts when it talks to Veraison.
for pair in \
  tpm_enrollment_ca=enrollment-ca.crt \
  tpm_bootstrap_ca=bootstrap-ca.crt \
  tpm_ek_root=st-ca.crt \
  tpm_server_ca=server-ca.crt \
  tpm_veraison_ca=veraison-rootCA.crt; do
  kind="${pair%%=*}"; file="$PKI_DIR/${pair#*=}"
  [ -f "$file" ] && extra+=(--anchor "$kind=$file")
done

"$EXPORT_BIN" --events "$WORK/events.jsonl" --pins "$WORK/pins.json" "${extra[@]}"
