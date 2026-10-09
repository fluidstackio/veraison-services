#!/usr/bin/env bash
# Copyright 2026 Contributors to the Veraison project.
# SPDX-License-Identifier: Apache-2.0
#
# Wire the two roles together for one attestation of an Opengear CM8100:
#
#   attestor  (on the device)  -- produces the evidence; holds only the TPM.
#   collector (on this host)   -- holds the per-device mTLS credential, opens the
#                                 Veraison session, asks the attestor to quote over
#                                 its nonce, and submits over mutual TLS.
#
# This script just moves the attestor onto the device and runs the collector here,
# pointing it at the device over ssh. The device never holds a network credential;
# the collector never produces evidence.
#
#   online (mTLS to Veraison):
#     ./attest.sh \
#        --host         root@cm8100.mgmt \
#        --node-id      og-cm8100-0001 \
#        --attestor-bin ./attestor/bin/fs-tpm-attestor \
#        --collector-bin ./collector/bin/fs-tpm-collector \
#        --veraison-url https://WDL101:8443 \
#        --client-cert  ./pki/og-cm8100-0001.crt   # per-device cert, HERE (collector side)
#        --client-key   ./pki/og-cm8100-0001.key \
#        --server-pin   <hex sha256 of server SPKI> \
#        --out ./evidence.cbor --ear-out ./result.jwt
#
#   offline (no verifier; quote only, bundle copied back):
#     ./attest.sh --host ... --node-id ... --attestor-bin ... --nonce "<base64>" --out ./evidence.cbor

set -euo pipefail

HOST="" NODE_ID="" ATTESTOR_BIN="" COLLECTOR_BIN="" VERIF_URL="" NONCE=""
PCRS="sha256:0,1,4,15" AK_CTX="0x81010002" TPM="device:/dev/tpmrm0"
REMOTE_DIR="/tmp" OUT="./evidence.cbor" EAR_OUT="" SSH_OPTS=""
CLIENT_CERT="" CLIENT_KEY="" SERVER_PIN="" SERVER_CA=""

die() { echo "error: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host)          HOST="$2"; shift 2 ;;
    --node-id)       NODE_ID="$2"; shift 2 ;;
    --attestor-bin)  ATTESTOR_BIN="$2"; shift 2 ;;
    --collector-bin) COLLECTOR_BIN="$2"; shift 2 ;;
    --veraison-url)  VERIF_URL="${2%/}"; shift 2 ;;
    --nonce)         NONCE="$2"; shift 2 ;;
    --pcrs)          PCRS="$2"; shift 2 ;;
    --ak-ctx)        AK_CTX="$2"; shift 2 ;;
    --tpm)           TPM="$2"; shift 2 ;;
    --remote-dir)    REMOTE_DIR="${2%/}"; shift 2 ;;
    --out)           OUT="$2"; shift 2 ;;
    --ear-out)       EAR_OUT="$2"; shift 2 ;;
    --client-cert)   CLIENT_CERT="$2"; shift 2 ;;
    --client-key)    CLIENT_KEY="$2"; shift 2 ;;
    --server-pin)    SERVER_PIN="$2"; shift 2 ;;
    --server-ca)     SERVER_CA="$2"; shift 2 ;;
    --ssh-opts)      SSH_OPTS="$2"; shift 2 ;;
    -h|--help)       sed -n '2,33p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ -n "$HOST"         ]] || die "--host is required"
[[ -n "$NODE_ID"      ]] || die "--node-id is required"
[[ -n "$ATTESTOR_BIN" && -f "$ATTESTOR_BIN" ]] || die "--attestor-bin must be an existing file"
command -v ssh >/dev/null && command -v scp >/dev/null || die "ssh/scp required"

# shellcheck disable=SC2206
SSH_ARGS=( $SSH_OPTS )
REMOTE_ATTESTOR="$REMOTE_DIR/fs-tpm-attestor"

# Upload the attestor to the device (its only job; no credentials go with it).
echo ">> uploading attestor -> $HOST:$REMOTE_ATTESTOR"
scp "${SSH_ARGS[@]}" "$ATTESTOR_BIN" "$HOST:$REMOTE_ATTESTOR"
ssh "${SSH_ARGS[@]}" "$HOST" "chmod +x $REMOTE_ATTESTOR"

REMOTE_QUOTE_CMD="$REMOTE_ATTESTOR --node-id '$NODE_ID' --pcrs '$PCRS' --ak-ctx '$AK_CTX' --tpm '$TPM'"

if [[ -n "$VERIF_URL" ]]; then
  # Online: the collector (here) drives the session and submits over mTLS, asking
  # the device's attestor to quote the session nonce via ssh.
  [[ -n "$COLLECTOR_BIN" && -f "$COLLECTOR_BIN" ]] || die "online mode needs --collector-bin"
  [[ -n "$CLIENT_CERT" && -f "$CLIENT_CERT" ]] || die "online mode needs --client-cert (per-device, here)"
  [[ -n "$CLIENT_KEY"  && -f "$CLIENT_KEY"  ]] || die "online mode needs --client-key (per-device, here)"
  [[ -n "$SERVER_PIN" || -n "$SERVER_CA" ]] || die "online mode needs --server-pin or --server-ca"

  ssh_prefix="ssh"
  [[ ${#SSH_ARGS[@]} -gt 0 ]] && ssh_prefix="ssh ${SSH_ARGS[*]}"
  # The attestor streams the bundle to its stdout; ssh relays it to the collector.
  attestor_cmd="$ssh_prefix $HOST \"$REMOTE_QUOTE_CMD --nonce '\$FS_NONCE' --out -\""

  trust=(--server-pin "$SERVER_PIN")
  [[ -n "$SERVER_CA" ]] && trust=(--server-ca "$SERVER_CA")
  earflag=()
  [[ -n "$EAR_OUT" ]] && earflag=(--ear-out "$EAR_OUT")

  echo ">> running collector (session + submit over mTLS)"
  "$COLLECTOR_BIN" \
    --veraison-url "$VERIF_URL" \
    --client-cert "$CLIENT_CERT" --client-key "$CLIENT_KEY" "${trust[@]}" \
    --attestor-cmd "$attestor_cmd" \
    --out "$OUT" "${earflag[@]}"
  echo "   bundle: $OUT"
  [[ -n "$EAR_OUT" ]] && echo "   result: $EAR_OUT (verify the EAR at the PEP before admitting)"
else
  # Offline: no verifier. Quote with a supplied nonce and copy the bundle back.
  [[ -n "$NONCE" ]] || die "offline mode needs --nonce"
  REMOTE_BUNDLE="$REMOTE_DIR/evidence.cbor"
  echo ">> running attestor offline (quote only)"
  ssh "${SSH_ARGS[@]}" "$HOST" "$REMOTE_QUOTE_CMD --nonce '$NONCE' --out '$REMOTE_BUNDLE'"
  scp "${SSH_ARGS[@]}" "$HOST:$REMOTE_BUNDLE" "$OUT"
  ssh "${SSH_ARGS[@]}" "$HOST" "rm -f $REMOTE_BUNDLE" || true
  echo "   bundle: $OUT ($(wc -c <"$OUT" | tr -d ' ') bytes); submit it to your session yourself"
fi
