#!/bin/bash
# One node for the SPIRE end-to-end harness, run inside the harness image:
# a software TPM whose EK certificate chains to the lab ST CA, then
# fs-tpm-attestor provision and enroll against the collector, as
# enroll-<node>.sh does on a real node. Then it idles; run.sh starts the SPIRE
# agent in it.
#
# Usage: node.sh <node> [stale|drift]
#   stale: after enrolling, keep the issued credential as client-stale.* and
#   renew, so the pin moves to a new certificate and client-stale.* is a
#   certificate from the enrollment CA that is not the one pinned.
#   drift: after enrolling, extend PCR 4, so the node's PCRs no longer match
#   the class's golden values.
#        node.sh <node> reenroll
#   enroll the running node again (same TPM, same AK) and exit.
set -euo pipefail
NODE="$1"
MODE="${2:-}"
S=/node
P=/e2e/state/pki
B=/e2e/bin
PIN="$(cat "$P/collector.pin")"
COLLECTOR=https://collector.e2e:9443
export TPM="swtpm:host=127.0.0.1,port=2321"
export TPM2TOOLS_TCTI="$TPM"

enroll() {
    "$B/fs-tpm-attestor" enroll --tpm "$TPM" --collector "$COLLECTOR" --server-pin "$PIN" \
        --platform lab/swtpm-e2e \
        --bootstrap-cert "$P/bootstrap-$NODE.crt" --bootstrap-key "$P/bootstrap-$NODE.key" \
        --ek-cert "$S/ek.crt" --ek-ctx 0x81010001 --ak-ctx 0x81010002 \
        --out-cert "$S/client.crt" --out-key "$S/client.key" --enroll-log "$S/enroll-log.json" \
        --no-fetch-attestor
}

if [ "$MODE" = reenroll ]; then
    echo "== $NODE: enroll again"
    enroll
    exit 0
fi

mkdir -p "$S/localca" "$S/tpm"
cat > "$S/swtpm-localca.conf" <<EOF
statedir = $S/localca
signingkey = $P/st-ca.key
issuercert = $P/st-ca.crt
certserial = $S/localca/certserial
EOF
cat > "$S/swtpm_setup.conf" <<EOF
create_certs_tool = /usr/bin/swtpm_localca
create_certs_tool_config = $S/swtpm-localca.conf
create_certs_tool_options = /e2e/conf/swtpm-localca.options
EOF

echo "== $NODE: swtpm with an EK certificate from the lab ST CA"
swtpm_setup --tpm2 --tpmstate "$S/tpm" --create-ek-cert --create-platform-cert \
    --config "$S/swtpm_setup.conf" --overwrite --logfile "$S/swtpm_setup.log" \
    || { cat "$S/swtpm_setup.log"; exit 1; }
swtpm socket --tpm2 --tpmstate dir="$S/tpm" --server type=tcp,port=2321 \
    --ctrl type=tcp,port=2322 --flags startup-clear --daemon --pid file="$S/swtpm.pid"
sleep 1
tpm2 evictcontrol -C o -c 0x81010001 >/dev/null 2>&1 || true

echo "== $NODE: provision"
"$B/fs-tpm-attestor" provision --tpm "$TPM" --ek-ctx 0x81010001 --ak-ctx 0x81010002 \
    --ek-nv-index 0x01c00002 --out-ek-cert "$S/ek.crt" --out-ak-pub "$S/ak.pub" --out-ak-name "$S/ak.name"

echo "== $NODE: enroll"
enroll

case "$MODE" in
stale)
    echo "== $NODE: renew, keeping the superseded credential as client-stale.*"
    cp "$S/client.crt" "$S/client-stale.crt"
    cp "$S/client.key" "$S/client-stale.key"
    "$B/fs-tpm-attestor" renew --collector "$COLLECTOR" --server-pin "$PIN" \
        --client-cert "$S/client.crt" --client-key "$S/client.key"
    ;;
drift)
    echo "== $NODE: extend PCR 4 past the golden value"
    tpm2 pcrextend "4:sha256=$(printf 'e2e drift' | sha256sum | cut -d' ' -f1)"
    tpm2 pcrread sha256:4
    ;;
esac

touch "$S/ready"
echo "== $NODE: ready"
exec sleep infinity
