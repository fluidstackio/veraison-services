#!/bin/bash
# Device-side connect-back sim: a software TPM (swtpm) standing in for an
# Opengear CM8100, whose EK cert chains to the lab st-ca, then provision + enroll
# against the collector over mTLS. Keeps swtpm running so `attest` can be exec'd
# later once the Veraison backend is up.
set -euo pipefail

NODE="${NODE:-og-cm8100-sim-0001}"
COLLECTOR="${COLLECTOR:-https://collector.lab:9443}"
PIN="${SERVER_PIN:?set SERVER_PIN to the collector SPKI pin}"
TPM="swtpm:host=127.0.0.1,port=2321"
export TPM
export TPM2TOOLS_TCTI="$TPM"   # for our own tpm2 helper calls below

step() { echo; echo "==== $* ===="; }

step "swtpm_setup: create state + EK/platform certs signed by st-ca"
mkdir -p /tpmstate /var/lib/swtpm-localca
swtpm_setup --tpm2 --tpmstate /tpmstate \
    --create-ek-cert --create-platform-cert \
    --config /sim/swtpm_setup.conf \
    --overwrite --logfile /tmp/swtpm_setup.log || { echo "--- swtpm_setup.log ---"; cat /tmp/swtpm_setup.log; exit 1; }
echo "swtpm_setup done"

step "start swtpm socket server on :2321 (ctrl :2322)"
swtpm socket --tpm2 --tpmstate dir=/tpmstate \
    --server type=tcp,port=2321 --ctrl type=tcp,port=2322 \
    --flags startup-clear --daemon --pid file=/tmp/swtpm.pid \
    --log file=/tmp/swtpm.log,level=1
sleep 1
tpm2 startup -c 2>/dev/null || true
echo "swtpm up (pid $(cat /tmp/swtpm.pid 2>/dev/null))"

step "free the EK handle swtpm_setup persisted (attestor re-creates the same seed-derived EK)"
if tpm2 evictcontrol -C o -c 0x81010001 >/dev/null 2>&1; then
  echo "evicted 0x81010001 (owner auth)"
else
  echo "0x81010001 not persisted (nothing to free)"
fi

step "attestor provision: persist EK/AK, extract EK cert from NV 0x01c00002"
fs-tpm-attestor provision --tpm "$TPM" \
    --ek-ctx 0x81010001 --ak-ctx 0x81010002 --ek-nv-index 0x01c00002 \
    --out-ek-cert /tmp/ek.crt --out-ak-pub /tmp/ak.pub --out-ak-name /tmp/ak.name
echo "--- EK cert issuer/subject ---"
openssl x509 -in /tmp/ek.crt -noout -subject -issuer 2>/dev/null || \
  openssl x509 -inform DER -in /tmp/ek.crt -noout -subject -issuer

step "attestor enroll: credential activation -> per-device EK-bound cert"
fs-tpm-attestor enroll --tpm "$TPM" --collector "$COLLECTOR" --server-pin "$PIN" \
    --platform "${PLATFORM:-opengear-cm8100/25.11.2}" \
    --bootstrap-cert "/pki/bootstrap-$NODE.crt" --bootstrap-key "/pki/bootstrap-$NODE.key" \
    --ek-cert /tmp/ek.crt --ek-ctx 0x81010001 --ak-ctx 0x81010002 \
    --out-cert /tmp/client.crt --out-key /tmp/client.key --install-attestor
echo "--- issued per-device client cert ---"
openssl x509 -in /tmp/client.crt -noout -subject -ext subjectAltName

echo
echo "#### ENROLL ROUND-TRIP OK ####"
echo "client cert: /tmp/client.crt   (exec 'attest' here once Veraison is up)"
if [ "${KEEP_ALIVE:-0}" = "1" ]; then
  echo "keeping swtpm alive; container idle."
  exec sleep infinity
fi
