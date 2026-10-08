#!/usr/bin/env bash
# Copyright 2026 Contributors to the Veraison project.
# SPDX-License-Identifier: Apache-2.0
#
# Drive one attestation of an Opengear CM8100 from the origin host:
#
#   1. (optional) open a Veraison challenge-response session -> session nonce
#   2. upload   fs-tpm-agent to the device
#   3. login    and run it there with the session nonce
#   4. copy     the resulting CBOR bundle back to the origin
#   5. (optional) submit the bundle to the session -> EAR (JWT)
#
# Steps 2-4 are the core and always run. Steps 1 and 5 run when --verif-url is
# given; otherwise pass --nonce yourself and the bundle is left local for you to
# submit.
#
# Usage:
#   ./attest.sh \
#       --host       root@cm8100.mgmt            # ssh target for the device
#       --node-id    og-cm8100-0001              # device identity (must match provisioning)
#       --agent-bin  ./bin/fs-tpm-agent          # cross-compiled agent for the device
#       [--verif-url https://WDL101:8443]        # Veraison verification base (enables 1 & 5)
#       [--nonce     <base64>]                   # instead of --verif-url: supply the nonce
#       [--pcrs      sha256:0,1,4,15]
#       [--ak-ctx    0x81010002]
#       [--tpm       device:/dev/tpmrm0]
#       [--remote-dir /tmp]
#       [--out       ./evidence.cbor]
#       [--ssh-opts  "-i /path/key -o StrictHostKeyChecking=accept-new"]

set -euo pipefail

MEDIA_TYPE="application/vnd.fluidstack.tcg-tpm-evidence+cbor"
HOST="" NODE_ID="" AGENT_BIN="" VERIF_URL="" NONCE="" PCRS="sha256:0,1,4,15"
AK_CTX="0x81010002" TPM="device:/dev/tpmrm0" REMOTE_DIR="/tmp" OUT="./evidence.cbor" SSH_OPTS=""

die() { echo "error: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host)       HOST="$2"; shift 2 ;;
    --node-id)    NODE_ID="$2"; shift 2 ;;
    --agent-bin)  AGENT_BIN="$2"; shift 2 ;;
    --verif-url)  VERIF_URL="${2%/}"; shift 2 ;;
    --nonce)      NONCE="$2"; shift 2 ;;
    --pcrs)       PCRS="$2"; shift 2 ;;
    --ak-ctx)     AK_CTX="$2"; shift 2 ;;
    --tpm)        TPM="$2"; shift 2 ;;
    --remote-dir) REMOTE_DIR="${2%/}"; shift 2 ;;
    --out)        OUT="$2"; shift 2 ;;
    --ssh-opts)   SSH_OPTS="$2"; shift 2 ;;
    -h|--help)    sed -n '2,40p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ -n "$HOST"      ]] || die "--host is required"
[[ -n "$NODE_ID"   ]] || die "--node-id is required"
[[ -n "$AGENT_BIN" && -f "$AGENT_BIN" ]] || die "--agent-bin must be an existing file"
[[ -n "$VERIF_URL" || -n "$NONCE" ]] || die "pass --verif-url (to open a session) or --nonce"
command -v ssh >/dev/null || die "ssh not found"
command -v scp >/dev/null || die "scp not found"

# shellcheck disable=SC2206
SSH_ARGS=( $SSH_OPTS )
REMOTE_AGENT="$REMOTE_DIR/fs-tpm-agent"
REMOTE_BUNDLE="$REMOTE_DIR/evidence.cbor"
SESSION_URL=""

# 1. Open a session (verifier mints the nonce).
if [[ -n "$VERIF_URL" ]]; then
  command -v curl >/dev/null || die "curl needed for --verif-url"
  command -v python3 >/dev/null || die "python3 needed for --verif-url"
  echo ">> opening session at $VERIF_URL"
  hdrs="$(mktemp)"; body="$(mktemp)"
  trap 'rm -f "$hdrs" "$body"' EXIT
  curl -fsS -D "$hdrs" -o "$body" \
    -X POST "$VERIF_URL/challenge-response/v1/newSession?nonceSize=32" \
    || die "newSession failed"

  loc="$(awk 'tolower($1)=="location:"{print $2}' "$hdrs" | tr -d '\r')"
  [[ -n "$loc" ]] || die "no Location header on newSession response"
  case "$loc" in
    http*) SESSION_URL="$loc" ;;
    /*)    SESSION_URL="$VERIF_URL$loc" ;;
    *)     SESSION_URL="$VERIF_URL/$loc" ;;
  esac
  NONCE="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["nonce"])' "$body")" \
    || die "could not read nonce from session body"
  echo "   session: $SESSION_URL"
fi

[[ -n "$NONCE" ]] || die "no nonce to quote with"

# 2. Upload the agent.
echo ">> uploading $AGENT_BIN -> $HOST:$REMOTE_AGENT"
scp "${SSH_ARGS[@]}" "$AGENT_BIN" "$HOST:$REMOTE_AGENT"
ssh "${SSH_ARGS[@]}" "$HOST" "chmod +x $REMOTE_AGENT"

# 3. Login and run it with the session nonce.
echo ">> running agent on $HOST"
ssh "${SSH_ARGS[@]}" "$HOST" \
  "$REMOTE_AGENT --node-id '$NODE_ID' --nonce '$NONCE' --pcrs '$PCRS' \
     --ak-ctx '$AK_CTX' --tpm '$TPM' --out '$REMOTE_BUNDLE'"

# 4. Copy the bundle back to the origin.
echo ">> copying bundle back -> $OUT"
scp "${SSH_ARGS[@]}" "$HOST:$REMOTE_BUNDLE" "$OUT"
ssh "${SSH_ARGS[@]}" "$HOST" "rm -f $REMOTE_BUNDLE" || true
echo "   bundle: $OUT ($(wc -c <"$OUT" | tr -d ' ') bytes)"

# 5. Submit to the session -> EAR.
if [[ -n "$SESSION_URL" ]]; then
  echo ">> submitting evidence"
  curl -fsS -X POST "$SESSION_URL" \
    -H "Content-Type: $MEDIA_TYPE" \
    --data-binary @"$OUT" \
    || die "evidence submission failed"
  echo
  echo "   (above is the attestation result; verify the EAR signature at the PEP)"
else
  echo ">> no --verif-url: submit $OUT yourself, e.g."
  echo "   curl -X POST \"<session-url>\" -H \"Content-Type: $MEDIA_TYPE\" --data-binary @$OUT"
fi
