#!/bin/bash
# Lab PKI for the SPIRE end-to-end harness, run inside the harness image.
# Writes /e2e/state/pki: the collector's CAs and server cert (fs-pki), one
# bootstrap credential per node, the services CA with the SPIRE server's client
# credential, and the fake verifier's CA, server cert and EAR key.
# Usage: gen-pki.sh <node>...
set -euo pipefail
P=/e2e/state/pki
B=/e2e/bin
mkdir -p "$P"
cd "$P"

"$B/fs-pki" -out-dir "$P" -server-dns collector.e2e -server-ip 127.0.0.1 > fs-pki.out
sed -n 's/^collector server SPKI pin (hex sha-256): //p' fs-pki.out > collector.pin
[ -s collector.pin ] || { echo "no collector pin in fs-pki output" >&2; exit 1; }

# ca <name> <cn>
ca() {
    openssl ecparam -name prime256v1 -genkey -noout -out "$1.key" 2>/dev/null
    openssl req -new -x509 -key "$1.key" -out "$1.crt" -days 30 -subj "/CN=$2" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null
}
# leaf <name> <cn> <ca> <extensions>
leaf() {
    openssl ecparam -name prime256v1 -genkey -noout -out "$1.key" 2>/dev/null
    openssl req -new -key "$1.key" -subj "/CN=$2" -out "$1.csr" 2>/dev/null
    openssl x509 -req -in "$1.csr" -CA "$3.crt" -CAkey "$3.key" -CAcreateserial -days 30 \
        -out "$1.crt" -extfile <(printf '%b' "$4") 2>/dev/null
    rm -f "$1.csr"
}

ca services-ca "spire-e2e services CA"
leaf spire-services "spire-server" services-ca 'extendedKeyUsage=clientAuth\nkeyUsage=digitalSignature\n'
ca veraison-ca "spire-e2e verifier CA"
leaf fake-veraison "fake-veraison.e2e" veraison-ca \
    'extendedKeyUsage=serverAuth\nkeyUsage=digitalSignature\nsubjectAltName=DNS:fake-veraison.e2e\n'
# The fake verifier's EAR signing key; the SPIRE server pins its public half.
openssl ecparam -name prime256v1 -genkey -noout -out fake-ear.key 2>/dev/null
openssl ec -in fake-ear.key -pubout -out fake-ear.pub 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out veraison-client.key 2>/dev/null
openssl req -new -x509 -key veraison-client.key -out veraison-client.crt -days 30 \
    -subj "/CN=fs-tpm-collector-to-veraison" 2>/dev/null

for node in "$@"; do
    "$B/fs-bootstrap-cert" -ca-cert bootstrap-ca.crt -ca-key bootstrap-ca.key -node-id "$node" \
        -days 1 -out-cert "bootstrap-$node.crt" -out-key "bootstrap-$node.key" >/dev/null
done
rm -f ./*.srl
echo "PKI in $P; collector pin $(cat collector.pin)"
