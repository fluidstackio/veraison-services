#!/usr/bin/env bash
# Generate the lab PKI for the TCG-TPM connect-back POC into ./pki.
#
# What it produces (all lab-only; in production the CAs are offline and the service
# certs come from your PKI):
#   - bootstrap/enrollment/st/server CAs + the collector's server cert (via fs-pki),
#     with collector.lab and baseline.lab as SANs so one server cert serves both;
#   - a throwaway client cert the collector/baseline present to Veraison (the local
#     Veraison runs auth:none, so it is not verified, but the flag is required);
#   - the local Veraison deployment's root CA, so the services trust it.
#
# It prints the server SPKI pin a device pins with --server-pin.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../../.." && pwd)"
PKI="$HERE/pki"
VERAISON_CERTS="$REPO/deployments/docker/src/certs"

mkdir -p "$PKI"

LAN="$(ipconfig getifaddr en0 2>/dev/null || ipconfig getifaddr en1 2>/dev/null || true)"
echo "==> generating lab CAs + server cert (SANs: collector.lab, baseline.lab, 127.0.0.1${LAN:+, $LAN})"
( cd "$REPO" && go run ./scheme/tcg-tpm/cmd/fs-pki \
    -out-dir "$PKI" \
    -server-dns "collector.lab,baseline.lab" \
    -server-ip "127.0.0.1${LAN:+,$LAN}" )

echo "==> generating the Veraison client credential (lab; Veraison runs auth:none here)"
openssl ecparam -name prime256v1 -genkey -noout -out "$PKI/veraison-client.key" 2>/dev/null
openssl req -new -x509 -key "$PKI/veraison-client.key" -out "$PKI/veraison-client.crt" \
    -days 365 -subj "/CN=fs-tpm-services-to-veraison" 2>/dev/null

if [ -f "$VERAISON_CERTS/rootCA.crt" ]; then
    cp "$VERAISON_CERTS/rootCA.crt" "$PKI/veraison-rootCA.crt"
    echo "==> copied Veraison root CA from $VERAISON_CERTS/rootCA.crt"
else
    echo "WARNING: $VERAISON_CERTS/rootCA.crt not found; bring up the Veraison docker" >&2
    echo "         deployment first, or drop its rootCA at $PKI/veraison-rootCA.crt." >&2
fi

echo "==> generating the services CA + an operator client credential (onboarding / endorsement API)"
"$HERE/gen-services-pki.sh"

echo "==> deriving the device sim PKI (./pki/sim)"
"$HERE/gen-sim-pki.sh"

echo
echo "PKI written to $PKI"
echo "Devices dial the services with --server-pin set to the server SPKI printed above."
