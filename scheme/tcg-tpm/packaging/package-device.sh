#!/usr/bin/env bash
# Copyright 2026 Contributors to the Veraison project.
# SPDX-License-Identifier: Apache-2.0
#
# package-device.sh -- build a per-device bring-up bundle for an Opengear CM8100.
#
# Emits og-<node-id>.tar.gz (and the staging directory) carrying everything a
# device needs to provision its TPM and enrol against the collector with one
# command on the device:
#
#   - fs-tpm-attestor        the cross-compiled device attestor (built elsewhere
#                            with `make GOARCH=arm64` in ../attestor)
#   - bootstrap.crt + .key   the per-device bootstrap credential (from
#                            cmd/fs-bootstrap-cert); the key is kept 0600
#   - fs-attestor.conf       the rendered per-device config overlay
#   - first-boot.sh          the on-device one-command provision + enroll runner
#
# This is the ZTP config-OVERLAY model: the bootstrap credential and the server
# SPKI pin are delivered as config alongside the binary, NOT baked into it. See
# README.md in this directory.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
TEMPLATE="$SCRIPT_DIR/templates/fs-attestor.conf.in"
FIRST_BOOT="$SCRIPT_DIR/first-boot.sh"

PROG="$(basename -- "$0")"

usage() {
    cat >&2 <<EOF
$PROG -- build a per-device CM8100 attestation bring-up bundle.

Usage:
  $PROG --node-id ID --collector-url URL --server-pin HEX \\
        --bootstrap-cert FILE --bootstrap-key FILE --attestor-bin FILE \\
        [--platform CLASS] [--ek-cert FILE] [--out-dir DIR] [--no-tar]

Required (flag or environment variable):
  --node-id         NODE_ID         stable device identity (foundry node-id / serial)
  --collector-url   COLLECTOR_URL   collector base URL, e.g. https://collector:9443
  --server-pin      SERVER_PIN      collector server SPKI, hex sha-256 (64 hex chars)
  --bootstrap-cert  BOOTSTRAP_CERT  per-device bootstrap cert PEM (cmd/fs-bootstrap-cert)
  --bootstrap-key   BOOTSTRAP_KEY   per-device bootstrap key PEM  (cmd/fs-bootstrap-cert)
  --attestor-bin    ATTESTOR_BIN    cross-compiled fs-tpm-attestor (make GOARCH=arm64)

Optional:
  --platform        PLATFORM        firmware class, e.g. opengear-cm8100/25.11.2
  --ek-cert         EK_CERT         pre-extracted device EK cert to stage (else
                                    provision extracts it on the device)
  --out-dir         OUT_DIR         output directory (default: current directory)
  --no-tar                          leave the staging directory, skip the tarball
  -h, --help                        show this help

Output:
  <out-dir>/og-<node-id>/           staging directory (bundle layout)
  <out-dir>/og-<node-id>.tar.gz     the bundle tarball (unless --no-tar)
EOF
}

die() {
    printf '%s: %s\n' "$PROG" "$1" >&2
    exit 1
}

# --- inputs (flags override environment) -------------------------------------
NODE_ID="${NODE_ID:-}"
COLLECTOR_URL="${COLLECTOR_URL:-}"
SERVER_PIN="${SERVER_PIN:-}"
BOOTSTRAP_CERT="${BOOTSTRAP_CERT:-}"
BOOTSTRAP_KEY="${BOOTSTRAP_KEY:-}"
ATTESTOR_BIN="${ATTESTOR_BIN:-}"
PLATFORM="${PLATFORM:-}"
EK_CERT="${EK_CERT:-}"
OUT_DIR="${OUT_DIR:-.}"
NO_TAR=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --node-id)        NODE_ID="${2:-}"; shift 2 ;;
        --collector-url)  COLLECTOR_URL="${2:-}"; shift 2 ;;
        --server-pin)     SERVER_PIN="${2:-}"; shift 2 ;;
        --bootstrap-cert) BOOTSTRAP_CERT="${2:-}"; shift 2 ;;
        --bootstrap-key)  BOOTSTRAP_KEY="${2:-}"; shift 2 ;;
        --attestor-bin)   ATTESTOR_BIN="${2:-}"; shift 2 ;;
        --platform)       PLATFORM="${2:-}"; shift 2 ;;
        --ek-cert)        EK_CERT="${2:-}"; shift 2 ;;
        --out-dir)        OUT_DIR="${2:-}"; shift 2 ;;
        --no-tar)         NO_TAR=1; shift ;;
        -h|--help)        usage; exit 0 ;;
        *)                usage; die "unknown argument: $1" ;;
    esac
done

# --- validation --------------------------------------------------------------
[[ -n "$NODE_ID" ]]        || { usage; die "--node-id is required"; }
[[ -n "$COLLECTOR_URL" ]]  || { usage; die "--collector-url is required"; }
[[ -n "$SERVER_PIN" ]]     || { usage; die "--server-pin is required"; }
[[ -n "$BOOTSTRAP_CERT" ]] || { usage; die "--bootstrap-cert is required"; }
[[ -n "$BOOTSTRAP_KEY" ]]  || { usage; die "--bootstrap-key is required"; }
[[ -n "$ATTESTOR_BIN" ]]   || { usage; die "--attestor-bin is required"; }

# node-id goes into a filename; keep it to a safe, predictable charset.
[[ "$NODE_ID" =~ ^[A-Za-z0-9._-]+$ ]] \
    || die "--node-id '$NODE_ID' must be [A-Za-z0-9._-] (it becomes the bundle name)"

# server pin must be exactly 64 hex chars (sha-256 of the SPKI).
PIN_LC="$(printf '%s' "$SERVER_PIN" | tr '[:upper:]' '[:lower:]')"
[[ "$PIN_LC" =~ ^[0-9a-f]{64}$ ]] \
    || die "--server-pin must be 64 hex chars (sha-256 of the collector SPKI)"
SERVER_PIN="$PIN_LC"

[[ -f "$BOOTSTRAP_CERT" ]] || die "--bootstrap-cert not found: $BOOTSTRAP_CERT"
[[ -f "$BOOTSTRAP_KEY" ]]  || die "--bootstrap-key not found: $BOOTSTRAP_KEY"
[[ -f "$ATTESTOR_BIN" ]]   || die "--attestor-bin not found: $ATTESTOR_BIN"
[[ -f "$TEMPLATE" ]]       || die "config template missing: $TEMPLATE"
[[ -f "$FIRST_BOOT" ]]     || die "first-boot.sh missing: $FIRST_BOOT"
if [[ -n "$EK_CERT" ]]; then
    [[ -f "$EK_CERT" ]] || die "--ek-cert not found: $EK_CERT"
fi
if [[ -z "$PLATFORM" ]]; then
    printf '%s: warning: --platform not set; enroll will send an empty platform\n' "$PROG" >&2
fi

# --- stage the bundle --------------------------------------------------------
BUNDLE_NAME="og-$NODE_ID"
STAGE="$OUT_DIR/$BUNDLE_NAME"

mkdir -p -- "$OUT_DIR"
rm -rf -- "$STAGE"
mkdir -p -- "$STAGE/bootstrap" "$STAGE/ek" "$STAGE/state"

# attestor binary (executable)
install -m 0755 -- "$ATTESTOR_BIN" "$STAGE/fs-tpm-attestor"

# first-boot runner (executable)
install -m 0755 -- "$FIRST_BOOT" "$STAGE/first-boot.sh"

# bootstrap credential: cert world-readable, key 0600.
install -m 0644 -- "$BOOTSTRAP_CERT" "$STAGE/bootstrap/bootstrap.crt"
install -m 0600 -- "$BOOTSTRAP_KEY" "$STAGE/bootstrap/bootstrap.key"

# optional pre-staged EK cert.
if [[ -n "$EK_CERT" ]]; then
    install -m 0644 -- "$EK_CERT" "$STAGE/ek/ek.crt"
fi

# --- render the config overlay from the template -----------------------------
# Substitute @PLACEHOLDER@ tokens with bash parameter expansion (no sed escaping
# pitfalls with URLs / hex). Only the identity + collector fields are templated;
# TPM handles and paths keep the template's documented defaults.
render_config() {
    local line out=""
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line//@NODE_ID@/$NODE_ID}"
        line="${line//@PLATFORM@/$PLATFORM}"
        line="${line//@COLLECTOR_URL@/$COLLECTOR_URL}"
        line="${line//@SERVER_PIN@/$SERVER_PIN}"
        out+="$line"$'\n'
    done < "$TEMPLATE"
    printf '%s' "$out"
}

CONF="$STAGE/fs-attestor.conf"
render_config > "$CONF"
chmod 0600 "$CONF"

# Guard against an unrendered template leaking into the bundle.
if grep -q '@[A-Z_]\{1,\}@' "$CONF"; then
    die "config still has unrendered placeholders; aborting"
fi

printf '%s: staged bundle at %s\n' "$PROG" "$STAGE" >&2

# --- tar it up (unless --no-tar) ---------------------------------------------
if [[ "$NO_TAR" -eq 1 ]]; then
    printf '%s: --no-tar set; leaving directory %s\n' "$PROG" "$STAGE" >&2
    printf '%s\n' "$STAGE"
    exit 0
fi

TARBALL="$OUT_DIR/$BUNDLE_NAME.tar.gz"
# -C so the archive holds og-<node-id>/... and preserves the 0600 key perms.
tar -czf "$TARBALL" -C "$OUT_DIR" "$BUNDLE_NAME"

printf '%s: wrote %s\n' "$PROG" "$TARBALL" >&2
printf '%s\n' "$TARBALL"
