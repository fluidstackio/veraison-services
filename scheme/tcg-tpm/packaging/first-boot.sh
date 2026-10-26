#!/usr/bin/env bash
# Copyright 2026 Contributors to the Veraison project.
# SPDX-License-Identifier: Apache-2.0
#
# first-boot.sh -- one-command device bring-up, run on the CM8100.
#
# Drop this bundle on the device and run ./first-boot.sh. It sources the
# per-device config overlay (fs-attestor.conf) and drives the attestor through
# the two one-time steps:
#
#   1. provision  -- TPM setup: persist the EK/AK handles and extract the EK cert
#   2. enroll     -- present the bootstrap credential, prove the TPM via
#                    credential activation, and earn the per-device client cert
#
# After this, the device holds its own client key + EK-bound cert and attests
# routinely with `fs-tpm-attestor attest ...` (not run here). Re-running is safe:
# provision is idempotent and a re-enroll just re-earns a fresh credential.

set -euo pipefail

# Resolve the bundle root (this script's directory) and work from there so the
# relative paths in the config resolve regardless of the caller's cwd.
BUNDLE_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
cd -- "$BUNDLE_DIR"

CONFIG="${1:-$BUNDLE_DIR/fs-attestor.conf}"

if [[ ! -r "$CONFIG" ]]; then
    printf 'first-boot: config not found or unreadable: %s\n' "$CONFIG" >&2
    exit 1
fi

# shellcheck source=/dev/null
source "$CONFIG"

# Fail early if the overlay is incomplete rather than part-way through enroll.
require() {
    local name="$1" val="$2"
    if [[ -z "$val" ]]; then
        printf 'first-boot: %s is not set in %s\n' "$name" "$CONFIG" >&2
        exit 1
    fi
}
require NODE_ID "${NODE_ID:-}"
require COLLECTOR_URL "${COLLECTOR_URL:-}"
require SERVER_PIN "${SERVER_PIN:-}"
require BOOTSTRAP_CERT "${BOOTSTRAP_CERT:-}"
require BOOTSTRAP_KEY "${BOOTSTRAP_KEY:-}"
require ATTESTOR_BIN "${ATTESTOR_BIN:-}"

if [[ ! -x "$ATTESTOR_BIN" ]]; then
    printf 'first-boot: attestor binary not executable: %s\n' "$ATTESTOR_BIN" >&2
    exit 1
fi

# Make sure the directories the attestor writes into exist (EK cert, client cred).
mkdir -p -- "$(dirname -- "${EK_CERT:-ek/ek.crt}")" \
            "$(dirname -- "${CLIENT_CERT:-state/client.crt}")" \
            "$(dirname -- "${CLIENT_KEY:-state/client.key}")"

# Optional platform flag: only pass it when the overlay set one.
platform_args=()
if [[ -n "${PLATFORM:-}" ]]; then
    platform_args=(--platform "$PLATFORM")
fi

printf '==> [1/3] provision: TPM setup for node %s\n' "$NODE_ID" >&2
# `provision` persists the EK/AK handles and extracts the EK certificate the
# enroll step presents. Added by the attestor; driven here from the overlay.
"$ATTESTOR_BIN" provision \
    --tpm "${TPM:-device:/dev/tpmrm0}" \
    --ek-ctx "${EK_CTX:-0x81010001}" \
    --ak-ctx "${AK_CTX:-0x81010002}" \
    --out-ek-cert "${EK_CERT:-ek/ek.crt}" \
    --out-ak-pub "${AK_PUB:-ek/ak.pub}" \
    --out-ak-name "${AK_NAME:-ek/ak.name}"

printf '==> [2/3] enroll: earn the per-device credential\n' >&2
"$ATTESTOR_BIN" enroll \
    --collector "$COLLECTOR_URL" \
    --server-pin "$SERVER_PIN" \
    --bootstrap-cert "$BOOTSTRAP_CERT" \
    --bootstrap-key "$BOOTSTRAP_KEY" \
    --ek-cert "${EK_CERT:-ek/ek.crt}" \
    --ek-ctx "${EK_CTX:-0x81010001}" \
    --ak-ctx "${AK_CTX:-0x81010002}" \
    --node-id "$NODE_ID" \
    --pcrs "${PCRS:-sha256:0,1,4,15}" \
    --tpm "${TPM:-device:/dev/tpmrm0}" \
    "${platform_args[@]}" \
    --out-cert "${CLIENT_CERT:-state/client.crt}" \
    --out-key "${CLIENT_KEY:-state/client.key}" \
    --install-attestor

# Lock down the issued client key.
if [[ -f "${CLIENT_KEY:-state/client.key}" ]]; then
    chmod 0600 "${CLIENT_KEY:-state/client.key}"
fi

if [[ "${ATTEST_EVERY:-60m}" != "none" ]]; then
    printf '==> [3/3] schedule: attest every %s\n' "${ATTEST_EVERY:-60m}" >&2
    "$ATTESTOR_BIN" schedule install --config "$CONFIG" --every "${ATTEST_EVERY:-60m}" \
        ${SCHEDULE_MODE:+--mode "$SCHEDULE_MODE"}
fi
printf '==> done. node %s enrolled; client cred at %s / %s\n' \
    "$NODE_ID" "${CLIENT_CERT:-state/client.crt}" "${CLIENT_KEY:-state/client.key}" >&2
printf 'routine attestation:\n' >&2
printf '  %s attest --collector %s --server-pin <pin> \\\n' "$ATTESTOR_BIN" "$COLLECTOR_URL" >&2
printf '    --client-cert %s --client-key %s --node-id %s\n' \
    "${CLIENT_CERT:-state/client.crt}" "${CLIENT_KEY:-state/client.key}" "$NODE_ID" >&2
