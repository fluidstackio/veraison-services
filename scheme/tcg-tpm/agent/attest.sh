#!/usr/bin/env bash
# Copyright 2026 Contributors to the Veraison project.
# SPDX-License-Identifier: Apache-2.0
#
# Drive one attestation of an Opengear CM8100 from the origin host: upload the
# agent, log in and run it, and copy the evidence bundle back.
#
# The attestation channel itself is between the DEVICE and Veraison, over mutual
# TLS: in online mode the agent on the device opens the session and submits the
# evidence using the device's own per-device client certificate, so the private
# key never leaves the box. This wrapper only moves the agent and the results.
#
#   online  (--veraison-url + client cert/key on the device): the agent opens the
#           session, quotes, and submits over mTLS; the EAR is copied back too.
#   offline (--nonce): the agent just quotes and writes the bundle; you submit it.
#
# Usage:
#   ./attest.sh \
#       --host        root@cm8100.mgmt \
#       --node-id     og-cm8100-0001 \
#       --agent-bin   ./bin/fs-tpm-agent \
#       --veraison-url https://WDL101:8443 \
#       --client-cert /etc/fs-attest/client.crt   # path ON the device
#       --client-key  /etc/fs-attest/client.key   # path ON the device
#       --server-pin  <hex sha256 of server SPKI>  # or --server-ca-file <local pem>
#       [--pcrs sha256:0,1,4,15] [--ak-ctx 0x81010002] [--tpm device:/dev/tpmrm0]
#       [--remote-dir /tmp] [--out ./evidence.cbor] [--ear-out ./result.jwt]
#       [--ssh-opts "-i /path/key -o StrictHostKeyChecking=accept-new"]
#
#   offline:
#   ./attest.sh --host ... --node-id ... --agent-bin ... --nonce "<base64>" --out ./evidence.cbor

set -euo pipefail

HOST="" NODE_ID="" AGENT_BIN="" VERIF_URL="" NONCE="" PCRS="sha256:0,1,4,15"
AK_CTX="0x81010002" TPM="device:/dev/tpmrm0" REMOTE_DIR="/tmp" OUT="./evidence.cbor"
EAR_OUT="" SSH_OPTS="" CLIENT_CERT="" CLIENT_KEY="" SERVER_PIN="" SERVER_CA_FILE=""

die() { echo "error: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host)           HOST="$2"; shift 2 ;;
    --node-id)        NODE_ID="$2"; shift 2 ;;
    --agent-bin)      AGENT_BIN="$2"; shift 2 ;;
    --veraison-url)   VERIF_URL="${2%/}"; shift 2 ;;
    --nonce)          NONCE="$2"; shift 2 ;;
    --pcrs)           PCRS="$2"; shift 2 ;;
    --ak-ctx)         AK_CTX="$2"; shift 2 ;;
    --tpm)            TPM="$2"; shift 2 ;;
    --remote-dir)     REMOTE_DIR="${2%/}"; shift 2 ;;
    --out)            OUT="$2"; shift 2 ;;
    --ear-out)        EAR_OUT="$2"; shift 2 ;;
    --client-cert)    CLIENT_CERT="$2"; shift 2 ;;
    --client-key)     CLIENT_KEY="$2"; shift 2 ;;
    --server-pin)     SERVER_PIN="$2"; shift 2 ;;
    --server-ca-file) SERVER_CA_FILE="$2"; shift 2 ;;
    --ssh-opts)       SSH_OPTS="$2"; shift 2 ;;
    -h|--help)        sed -n '2,36p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ -n "$HOST"      ]] || die "--host is required"
[[ -n "$NODE_ID"   ]] || die "--node-id is required"
[[ -n "$AGENT_BIN" && -f "$AGENT_BIN" ]] || die "--agent-bin must be an existing file"
command -v ssh >/dev/null || die "ssh not found"
command -v scp >/dev/null || die "scp not found"

ONLINE=0
if [[ -n "$VERIF_URL" ]]; then
  ONLINE=1
  [[ -n "$CLIENT_CERT" && -n "$CLIENT_KEY" ]] || die "online mode needs --client-cert and --client-key (device paths)"
  [[ -n "$SERVER_PIN" || -n "$SERVER_CA_FILE" ]] || die "online mode needs --server-pin or --server-ca-file"
elif [[ -z "$NONCE" ]]; then
  die "pass --veraison-url (online mTLS) or --nonce (offline)"
fi

# shellcheck disable=SC2206
SSH_ARGS=( $SSH_OPTS )
REMOTE_AGENT="$REMOTE_DIR/fs-tpm-agent"
REMOTE_BUNDLE="$REMOTE_DIR/evidence.cbor"
REMOTE_EAR="$REMOTE_DIR/result.jwt"
REMOTE_CA=""

# 1. Upload the agent (and the server CA, if submitting by CA rather than pin).
echo ">> uploading agent -> $HOST:$REMOTE_AGENT"
scp "${SSH_ARGS[@]}" "$AGENT_BIN" "$HOST:$REMOTE_AGENT"
ssh "${SSH_ARGS[@]}" "$HOST" "chmod +x $REMOTE_AGENT"
if [[ -n "$SERVER_CA_FILE" ]]; then
  [[ -f "$SERVER_CA_FILE" ]] || die "--server-ca-file not found"
  REMOTE_CA="$REMOTE_DIR/server-ca.pem"
  scp "${SSH_ARGS[@]}" "$SERVER_CA_FILE" "$HOST:$REMOTE_CA"
fi

# 2. Run the agent on the device.
if [[ $ONLINE -eq 1 ]]; then
  echo ">> running agent online (device opens session + submits over mTLS)"
  trust="--server-pin '$SERVER_PIN'"
  [[ -n "$REMOTE_CA" ]] && trust="--server-ca '$REMOTE_CA'"
  ssh "${SSH_ARGS[@]}" "$HOST" \
    "$REMOTE_AGENT --node-id '$NODE_ID' --veraison-url '$VERIF_URL' \
       --client-cert '$CLIENT_CERT' --client-key '$CLIENT_KEY' $trust \
       --pcrs '$PCRS' --ak-ctx '$AK_CTX' --tpm '$TPM' \
       --out '$REMOTE_BUNDLE' --ear-out '$REMOTE_EAR'"
else
  echo ">> running agent offline (quote only)"
  ssh "${SSH_ARGS[@]}" "$HOST" \
    "$REMOTE_AGENT --node-id '$NODE_ID' --nonce '$NONCE' --pcrs '$PCRS' \
       --ak-ctx '$AK_CTX' --tpm '$TPM' --out '$REMOTE_BUNDLE'"
fi

# 3. Copy results back to the origin.
echo ">> copying bundle back -> $OUT"
scp "${SSH_ARGS[@]}" "$HOST:$REMOTE_BUNDLE" "$OUT"
ssh "${SSH_ARGS[@]}" "$HOST" "rm -f $REMOTE_BUNDLE" || true
echo "   bundle: $OUT ($(wc -c <"$OUT" | tr -d ' ') bytes)"

if [[ $ONLINE -eq 1 ]]; then
  dest="${EAR_OUT:-./result.jwt}"
  scp "${SSH_ARGS[@]}" "$HOST:$REMOTE_EAR" "$dest" || die "could not copy EAR back"
  ssh "${SSH_ARGS[@]}" "$HOST" "rm -f $REMOTE_EAR" || true
  echo "   result: $dest (verify the EAR signature at the PEP before admitting)"
else
  echo ">> offline: submit $OUT to your session yourself"
fi
