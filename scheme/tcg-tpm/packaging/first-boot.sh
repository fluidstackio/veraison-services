#!/bin/sh
# Copyright 2026 Contributors to the Veraison project.
# SPDX-License-Identifier: Apache-2.0
#
# first-boot.sh -- one-command bring-up of a node with a TPM: an Opengear
# CM8100, or a Linux compute node through enroll-<node>.sh.
#
# Run it from the unpacked bundle, as root: ./first-boot.sh [--check] [CONFIG].
# It sources the per-node config overlay (fs-attestor.conf) and drives the
# attestor through:
#
#   1. provision  -- TPM setup: check the EK certificate against the EK the
#                    bootstrap credential is bound to, then persist (or reuse)
#                    the EK/AK handles and write the EK cert
#   2. enroll     -- present the bootstrap credential, prove the TPM via
#                    credential activation, and earn the per-node client cert
#   3. schedule   -- install periodic attestation
#
# --check stops after step 1: it proves the TPM is the one the bundle was
# issued for without spending the bootstrap credential. Re-running is safe:
# provision is idempotent and a re-enroll just re-earns a fresh credential.
#
# POSIX sh, so it runs under dash, busybox ash and bash alike.

set -eu

CHECK=0
CONFIG=
for arg in "$@"; do
    case $arg in
        --check) CHECK=1 ;;
        -h | --help)
            printf 'usage: %s [--check] [CONFIG]\n' "$0" >&2
            exit 0
            ;;
        -*)
            printf 'first-boot: unknown option %s\n' "$arg" >&2
            exit 2
            ;;
        *) CONFIG=$arg ;;
    esac
done

# Work from the bundle root (this script's directory) so the relative paths in
# the config resolve regardless of the caller's cwd.
BUNDLE_DIR=$(cd -- "$(dirname -- "$0")" && pwd -P)
cd -- "$BUNDLE_DIR"
CONFIG=${CONFIG:-$BUNDLE_DIR/fs-attestor.conf}

if [ ! -r "$CONFIG" ]; then
    printf 'first-boot: config not found or unreadable: %s\n' "$CONFIG" >&2
    exit 1
fi

# shellcheck source=/dev/null
. "$CONFIG"

# Fail early if the overlay is incomplete rather than part-way through enroll.
require() {
    if [ -z "$2" ]; then
        printf 'first-boot: %s is not set in %s\n' "$1" "$CONFIG" >&2
        exit 1
    fi
}
require NODE_ID "${NODE_ID:-}"
require COLLECTOR_URL "${COLLECTOR_URL:-}"
require SERVER_PIN "${SERVER_PIN:-}"
require BOOTSTRAP_CERT "${BOOTSTRAP_CERT:-}"
require BOOTSTRAP_KEY "${BOOTSTRAP_KEY:-}"
require ATTESTOR_BIN "${ATTESTOR_BIN:-}"

if [ ! -x "$ATTESTOR_BIN" ]; then
    printf 'first-boot: attestor binary not executable: %s\n' "$ATTESTOR_BIN" >&2
    exit 1
fi

TPM=${TPM:-device:/dev/tpmrm0}
EK_CTX=${EK_CTX:-0x81010001}
AK_CTX=${AK_CTX:-0x81010002}
EK_CERT=${EK_CERT:-ek/ek.crt}
CLIENT_CERT=${CLIENT_CERT:-state/client.crt}
CLIENT_KEY=${CLIENT_KEY:-state/client.key}

# The directories the attestor writes into (EK cert, client cred).
mkdir -p -- "$(dirname -- "$EK_CERT")" "$(dirname -- "$CLIENT_CERT")" "$(dirname -- "$CLIENT_KEY")"

printf '==> [1/3] provision: TPM setup for node %s\n' "$NODE_ID" >&2
"$ATTESTOR_BIN" provision \
    --tpm "$TPM" \
    --ek-ctx "$EK_CTX" \
    --ak-ctx "$AK_CTX" \
    --bootstrap-cert "$BOOTSTRAP_CERT" \
    --out-ek-cert "$EK_CERT" \
    --out-ak-pub "${AK_PUB:-ek/ak.pub}" \
    --out-ak-name "${AK_NAME:-ek/ak.name}"

if [ "$CHECK" -eq 1 ]; then
    printf '==> check passed: this TPM is the one the bundle was issued for; the bootstrap credential was not used\n' >&2
    exit 0
fi

printf '==> [2/3] enroll: earn the per-node credential\n' >&2
# The platform flag is passed only when the overlay set one.
set -- --collector "$COLLECTOR_URL" \
    --server-pin "$SERVER_PIN" \
    --bootstrap-cert "$BOOTSTRAP_CERT" \
    --bootstrap-key "$BOOTSTRAP_KEY" \
    --ek-cert "$EK_CERT" \
    --ek-ctx "$EK_CTX" \
    --ak-ctx "$AK_CTX" \
    --node-id "$NODE_ID" \
    --pcrs "${PCRS:-sha256:0,1,4,15}" \
    --tpm "$TPM" \
    --out-cert "$CLIENT_CERT" \
    --out-key "$CLIENT_KEY" \
    --install-attestor
if [ -n "${PLATFORM:-}" ]; then
    set -- "$@" --platform "$PLATFORM"
fi
"$ATTESTOR_BIN" enroll "$@"

# Lock down the issued client key.
if [ -f "$CLIENT_KEY" ]; then
    chmod 0600 "$CLIENT_KEY"
fi

if [ "${ATTEST_EVERY:-60m}" != "none" ]; then
    printf '==> [3/3] schedule: attest every %s\n' "${ATTEST_EVERY:-60m}" >&2
    set -- schedule install --config "$CONFIG" --every "${ATTEST_EVERY:-60m}"
    if [ -n "${SCHEDULE_MODE:-}" ]; then
        set -- "$@" --mode "$SCHEDULE_MODE"
    fi
    "$ATTESTOR_BIN" "$@"
fi
printf '==> done. node %s enrolled; client cred at %s / %s\n' "$NODE_ID" "$CLIENT_CERT" "$CLIENT_KEY" >&2
printf 'routine attestation: %s attest --config %s\n' "$ATTESTOR_BIN" "$CONFIG" >&2
