#!/bin/bash
# Switch-side attestz sim. Brings up swtpm, creates and persists an ECC P-384
# IAK, mints the lab IAK/IDevID certificates (stand-in for the vendor factory)
# on first run, then serves enrollz/attestz on :9339 until stopped.
#
#   SOFT=1          skip swtpm; use the in-process soft signer
#   SERIAL=...      control-card serial (default SIM0000001)
#   CLIENT_CA=...   PEM bundle; when set the server requires mTLS from the bridge
#   IDEVID_DNS=...  DNS SAN on the IDevID (default attestz-sim.lab)
set -euo pipefail

SERIAL="${SERIAL:-SIM0000001}"
STATE=/state
PKI=/pki
AK_HANDLE=0x81010003
TPM="swtpm:host=127.0.0.1,port=2321"

step() { echo; echo "==== $* ===="; }

[ -r "$PKI/vendor-ca.crt" ] && [ -r "$PKI/vendor-ca.key" ] || {
  echo "mount the lab vendor CA at $PKI/vendor-ca.{crt,key} (see README.md)"; exit 1; }

SIGNER=()
if [ "${SOFT:-0}" = "1" ]; then
  step "soft signer (no swtpm)"
  SIGNER=(--soft)
else
  # shellcheck source=tpm-up.sh
  source /sim/tpm-up.sh
  TPM_TCTI="$TPM" tpm_up
  SIGNER=(--tpm "$TPM" --ak-ctx "$AK_HANDLE")
fi

if [ ! -f "$STATE/identity.json" ]; then
  step "init: mint lab IAK/IDevID certificates for serial $SERIAL (LAB stand-in for the factory)"
  fs-attestz-device init --dir "$STATE" --serial "$SERIAL" \
      --chassis-manufacturer "${CHASSIS_MFR:-Lab}" --chassis-part "${CHASSIS_PART:-SIM-7280}" \
      --vendor-ca-cert "$PKI/vendor-ca.crt" --vendor-ca-key "$PKI/vendor-ca.key" \
      --idevid-dns "${IDEVID_DNS:-attestz-sim.lab}" "${SIGNER[@]}"
else
  echo "state exists in $STATE (serial $(sed -n 's/.*"Serial": *"\([^"]*\)".*/\1/p' "$STATE/identity.json")); keeping it"
fi
echo "--- IAK cert ---"
openssl x509 -in "$STATE/iak.crt" -noout -subject -issuer

step "serve enrollz/attestz on :9339"
CLIENT=()
[ -n "${CLIENT_CA:-}" ] && CLIENT=(--client-ca "$CLIENT_CA")
exec fs-attestz-device serve --dir "$STATE" --listen :9339 "${SIGNER[@]}" "${CLIENT[@]}"
