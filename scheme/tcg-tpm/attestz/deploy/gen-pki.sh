#!/bin/bash
# Lab PKI for the attestz bridge, written to /pki (bind-mounted ./pki). Runs
# inside the bridge image (`make pki`); nothing is generated on the host.
#
# All lab-only. In production the owner CA and the self-vendor CA are offline
# CAs and the issuance API's TLS cert comes from your PKI.
#
#   owner-ca.{crt,key}        switch-owner CA: signs oIAK/oIDevID at enrollment and
#                             is the switches' TLS client CA (bridge.crt chains to it)
#   bridge.{crt,key}          the bridge's mTLS client cert to switches
#   self-vendor-ca.{crt,key}  the bridge as "vendor": issues IAK/IDevID to device-mode
#                             switches through the issuance API
#   vendor-ca.{crt,key}       lab stand-in for Arista's device CA (the swtpm sim)
#   vendor-bundle.crt         vendor-ca + self-vendor-ca, for --vendor-ca
#   issue-ca.{crt,key}        signs the issuance API's TLS cert; shipped in packages
#   issue.{crt,key}           issuance API TLS server cert, SAN bridge.lab + $ISSUE_SANS
#
#   ISSUE_SANS="DNS:bridge.example,IP:10.0.0.5"   extra SANs real switches dial
set -euo pipefail
PKI="${PKI:-/pki}"
mkdir -p "$PKI"
cd "$PKI"
umask 077

ca() { # name subject curve
  [ -f "$1.key" ] && { echo "$1: exists, keeping"; return; }
  openssl ecparam -name "$3" -genkey -noout -out "$1.key"
  openssl req -x509 -new -key "$1.key" -sha384 -days 3650 -subj "$2" \
      -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
      -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$1.crt"
  chmod 0644 "$1.crt"
  echo "$1: $(openssl x509 -in "$1.crt" -noout -subject)"
}
leaf() { # name subject ca curve extfile-content
  [ -f "$1.key" ] && { echo "$1: exists, keeping"; return; }
  openssl ecparam -name "$4" -genkey -noout -out "$1.key"
  openssl req -new -key "$1.key" -subj "$2" -out "$1.csr"
  printf '%s\n' "$5" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA "$3.crt" -CAkey "$3.key" -CAcreateserial \
      -days 825 -sha384 -extfile "$1.ext" -out "$1.crt"
  rm -f "$1.csr" "$1.ext"
  chmod 0644 "$1.crt"
  echo "$1: $(openssl x509 -in "$1.crt" -noout -subject -ext subjectAltName | tr '\n' ' ')"
}

ca owner-ca       "/O=Fluidstack lab/CN=attestz switch-owner CA"  secp384r1
ca self-vendor-ca "/O=Fluidstack lab/CN=attestz self-vendor CA"   secp384r1
ca vendor-ca      "/O=Lab/CN=lab switch vendor CA (Arista stand-in)" secp384r1
ca issue-ca       "/O=Fluidstack lab/CN=attestz bridge services CA" prime256v1

leaf bridge "/O=Fluidstack lab/CN=fs-attestz-bridge" owner-ca secp384r1 \
  "basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth"

SANS="DNS:bridge.lab,DNS:localhost,IP:127.0.0.1${ISSUE_SANS:+,$ISSUE_SANS}"
leaf issue "/O=Fluidstack lab/CN=attestz issuance API" issue-ca prime256v1 \
  "basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=$SANS"

cat vendor-ca.crt self-vendor-ca.crt > vendor-bundle.crt
chmod 0644 vendor-bundle.crt
rm -f ./*.srl
echo "PKI written to $PKI"
