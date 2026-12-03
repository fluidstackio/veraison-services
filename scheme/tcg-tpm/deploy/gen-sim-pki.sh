#!/usr/bin/env bash
# Derive the device sim's PKI into ./pki/sim from the lab PKI ./gen-pki.sh produced.
# Non-destructive: it only reads the existing CAs, so it is safe to run against a
# live deployment (it does not touch the collector's server cert or its pin).
#
# It produces, for the sim node (default og-cm8100-sim-0001):
#   - st-ca.crt + st-ca.key   (shared with the collector; the sim's swtpm-localca
#     signs the emulated EK cert with it, so the EK chains to st-ca as a real one would)
#   - bootstrap-<node>.crt + .key  (a bootstrap credential signed by the bootstrap CA)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
PKI="$HERE/pki"
SIM="$PKI/sim"
NODE="${1:-og-cm8100-sim-0001}"

for f in st-ca.crt st-ca.key bootstrap-ca.crt bootstrap-ca.key; do
    [ -f "$PKI/$f" ] || { echo "missing $PKI/$f; run ./gen-pki.sh first" >&2; exit 1; }
done

mkdir -p "$SIM"
cp "$PKI/st-ca.crt" "$PKI/st-ca.key" "$SIM/"

echo "==> minting bootstrap credential for $NODE"
( cd "$REPO" && go run ./scheme/tcg-tpm/cmd/fs-bootstrap-cert \
    -ca-cert "$PKI/bootstrap-ca.crt" -ca-key "$PKI/bootstrap-ca.key" \
    -node-id "$NODE" \
    -out-cert "$SIM/bootstrap-$NODE.crt" -out-key "$SIM/bootstrap-$NODE.key" )

echo "sim PKI for $NODE -> $SIM"
