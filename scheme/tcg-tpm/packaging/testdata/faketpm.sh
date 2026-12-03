#!/bin/sh
# Copyright 2026 Contributors to the Veraison project.
# SPDX-License-Identifier: Apache-2.0
#
# faketpm.sh stands in for the tpm2-tools commands provisioning and the enroll
# script use, for tests. Install it under each tool's name (tpm2_createek,
# tpm2_getcap, ...); it acts on the state directory named by FAKETPM_DIR:
#
#   ekcert.der        what tpm2_nvread returns for the EK certificate index
#   ek.pem            the public key tpm2_createek creates
#   ak.pem, ak.name   what tpm2_createak writes
#   persist/<handle>  an object persisted at <handle>; its content is a kind
#   <kind>.pem        tpm2_readpublic -f pem output for an object of that kind
#   <kind>.tss/.name  tpm2_readpublic -f tss output and name for that kind
#   log               one line per call
set -eu
D=${FAKETPM_DIR:?FAKETPM_DIR is not set}
tool=$(basename "$0")
printf '%s %s\n' "$tool" "$*" >>"$D/log"
ctx='' out='' pub='' name='' fmt='' last=''
while [ $# -gt 0 ]; do
    case $1 in
        -c) ctx=$2; shift 2 ;;
        -u) pub=$2; shift 2 ;;
        -o) out=$2; shift 2 ;;
        -n) name=$2; shift 2 ;;
        -f) fmt=$2; shift 2 ;;
        -T | -G | -g | -s | -C | -P | -S) shift 2 ;;
        -t) shift ;;
        *) last=$1; shift ;;
    esac
done
mkdir -p "$D/persist"
case $tool in
    tpm2_getcap)
        for f in "$D"/persist/*; do
            [ -e "$f" ] && printf '%s\n' "- $(basename "$f")"
        done
        ;;
    tpm2_nvread) cp "$D/ekcert.der" "$out" ;;
    tpm2_createek) echo ek >"$ctx"; cp "$D/ek.pem" "$pub" ;;
    tpm2_createak) echo ak >"$ctx"; cp "$D/ak.pem" "$pub"; cp "$D/ak.name" "$name" ;;
    tpm2_evictcontrol)
        if [ -e "$D/persist/$last" ]; then
            echo "ERROR: handle $last is occupied" >&2
            exit 1
        fi
        cp "$ctx" "$D/persist/$last"
        ;;
    tpm2_readpublic)
        if [ ! -e "$D/persist/$ctx" ]; then
            echo "ERROR: no object at $ctx" >&2
            exit 1
        fi
        kind=$(cat "$D/persist/$ctx")
        if [ "$fmt" = pem ]; then
            cp "$D/$kind.pem" "$out"
        else
            cp "$D/$kind.tss" "$out"
            cp "$D/$kind.name" "$name"
        fi
        ;;
    *) ;;
esac
exit 0
