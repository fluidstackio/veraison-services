#!/usr/bin/env bash
# Copyright 2026 Contributors to the Veraison project.
# SPDX-License-Identifier: Apache-2.0
#
# gen-services-pki.sh -- the services CA the collector's operator-facing listener
# trusts (--services-ca-cert), plus one operator client credential signed by it,
# for curl / foundry to call POST /v1/onboard and the endorsement routes.
# Idempotent: existing files are kept.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PKI="$HERE/pki"
mkdir -p "$PKI"
if [ ! -f "$PKI/services-ca.crt" ]; then
    openssl ecparam -name prime256v1 -genkey -noout -out "$PKI/services-ca.key" 2>/dev/null
    openssl req -new -x509 -key "$PKI/services-ca.key" -out "$PKI/services-ca.crt" \
        -days 730 -subj "/CN=fs-tpm-services-ca" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null
    echo "  services CA:     $PKI/services-ca.crt"
fi
if [ ! -f "$PKI/services-operator.crt" ]; then
    openssl ecparam -name prime256v1 -genkey -noout -out "$PKI/services-operator.key" 2>/dev/null
    openssl req -new -key "$PKI/services-operator.key" -subj "/CN=operator" -out "$PKI/services-operator.csr" 2>/dev/null
    openssl x509 -req -in "$PKI/services-operator.csr" -CA "$PKI/services-ca.crt" -CAkey "$PKI/services-ca.key" \
        -CAcreateserial -days 365 -out "$PKI/services-operator.crt" \
        -extfile <(printf 'extendedKeyUsage=clientAuth\nkeyUsage=digitalSignature\n') 2>/dev/null
    rm -f "$PKI/services-operator.csr" "$PKI/services-ca.srl"
    echo "  operator client: $PKI/services-operator.crt (+ .key)"
fi
chmod 0600 "$PKI"/services-*.key
