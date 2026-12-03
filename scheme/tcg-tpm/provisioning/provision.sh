#!/usr/bin/env bash
# Copyright 2026 Contributors to the Veraison project.
# SPDX-License-Identifier: Apache-2.0
#
# Build and (optionally) submit a TCG-TPM endorsement CoRIM to Veraison:
# an AK trust anchor (per device) plus golden PCR reference values (per
# firmware class), wrapped in one unsigned CoRIM.
#
# It generates the two CoMID JSON files from real inputs -- handling the
# encodings that are easy to get wrong by hand (standard base64 for the bytes
# class/instance ids, base64url for the PCR digests) -- then drives cocli
# exactly as the Opengear Attestation Runbook describes.
#
# Usage:
#   ./provision.sh \
#       --ak-pub      ak.pub                 # PEM SubjectPublicKeyInfo (ECDSA)
#       --node-id     og-cm8100-0001         # stable device identity
#       --class       opengear-cm8100/25.11.2  # platform/firmware class
#       --pcr-file    golden.pcrs            # lines: "<index> <hex-digest>"
#       [--prov-url   https://HOST:9443/endorsement-provisioning/v1/submit]
#       [--out-dir    ./out]
#       [--submit]                           # actually POST to Veraison
#
# golden.pcrs example (from tpm2_pcrread sha256:0,1,4,15 on a known-good boot):
#   0  a0a0...   (64 hex chars for sha-256)
#   1  b1b1...
#   4  c4c4...
#   15 dfdf...

set -euo pipefail

PROFILE="tag:fluidstack.io,2026:veraison/tcg-tpm"
AK_PUB="" NODE_ID="" CLASS="" PCR_FILE="" PROV_URL="" OUT_DIR="./out" SUBMIT=0

die() { echo "error: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --ak-pub)   AK_PUB="$2"; shift 2 ;;
    --node-id)  NODE_ID="$2"; shift 2 ;;
    --class)    CLASS="$2"; shift 2 ;;
    --pcr-file) PCR_FILE="$2"; shift 2 ;;
    --prov-url) PROV_URL="$2"; shift 2 ;;
    --out-dir)  OUT_DIR="$2"; shift 2 ;;
    --submit)   SUBMIT=1; shift ;;
    -h|--help)  sed -n '2,40p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ -n "$AK_PUB"   && -f "$AK_PUB"   ]] || die "--ak-pub must be an existing PEM file"
[[ -n "$NODE_ID"  ]] || die "--node-id is required"
[[ -n "$CLASS"    ]] || die "--class is required"
[[ -n "$PCR_FILE" && -f "$PCR_FILE" ]] || die "--pcr-file must be an existing file"
command -v python3 >/dev/null || die "python3 is required"
[[ $SUBMIT -eq 1 && -z "$PROV_URL" ]] && die "--submit needs --prov-url"

mkdir -p "$OUT_DIR"
AK_JSON="$OUT_DIR/comid-og-ak.json"
RV_JSON="$OUT_DIR/comid-og-refval.json"
CORIM_JSON="$OUT_DIR/corim-og.json"

# Generate the two CoMIDs and the CoRIM header. All encoding lives here so the
# shapes match what the scheme's validator accepts: bytes ids as standard
# base64 (TaggedBytes/StdEncoding), PCR digests as base64url without padding.
AK_PUB="$AK_PUB" NODE_ID="$NODE_ID" CLASS="$CLASS" PCR_FILE="$PCR_FILE" \
AK_JSON="$AK_JSON" RV_JSON="$RV_JSON" CORIM_JSON="$CORIM_JSON" PROFILE="$PROFILE" \
python3 - <<'PY'
import base64, json, os, sys

def b64std(s: bytes) -> str:   # TaggedBytes: standard base64, padded
    return base64.b64encode(s).decode()

def b64url(s: bytes) -> str:   # Digest value: base64url, no padding
    return base64.urlsafe_b64encode(s).rstrip(b"=").decode()

ak_pem   = open(os.environ["AK_PUB"]).read().strip()
node_id  = os.environ["NODE_ID"].encode()
klass    = os.environ["CLASS"].encode()

measurements = []
for lineno, raw in enumerate(open(os.environ["PCR_FILE"]), 1):
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    parts = line.split()
    if len(parts) != 2:
        sys.exit(f"pcr-file line {lineno}: expected '<index> <hex>', got: {line!r}")
    idx, hexval = parts
    try:
        digest = bytes.fromhex(hexval)
    except ValueError:
        sys.exit(f"pcr-file line {lineno}: {hexval!r} is not hex")
    measurements.append({"value": {"name": str(int(idx)),
                                   "digests": [[1, b64url(digest)]]}})

if not measurements:
    sys.exit("pcr-file contained no PCR lines")

entities = [{"name": "Fluidstack", "regid": "https://fluidstack.io",
             "roles": ["tagCreator", "creator", "maintainer"]}]
class_env = {"class": {"id": {"type": "bytes", "value": b64std(klass)}}}

ak = {
    "tag-identity": {"id": "00000000-0000-0000-0000-00000000a001"},
    "entities": entities,
    "triples": {"attester-verification-keys": [{
        "environment": {**class_env,
                        "instance": {"type": "bytes", "value": b64std(node_id)}},
        "verification-keys": [{"type": "pkix-base64-key", "value": ak_pem}],
    }]},
}
rv = {
    "tag-identity": {"id": "00000000-0000-0000-0000-00000000a002"},
    "entities": entities,
    "triples": {"reference-values": [{"environment": class_env,
                                      "measurements": measurements}]},
}
corim = {"corim-id": "00000000-0000-0000-a000-000000000001",
         "profile": {"type": "uri", "value": os.environ["PROFILE"]}}

json.dump(ak,    open(os.environ["AK_JSON"], "w"),    indent=2)
json.dump(rv,    open(os.environ["RV_JSON"], "w"),    indent=2)
json.dump(corim, open(os.environ["CORIM_JSON"], "w"), indent=2)
print(f"wrote {os.environ['AK_JSON']} ({1} trust anchor)")
print(f"wrote {os.environ['RV_JSON']} ({len(measurements)} golden PCRs)")
print(f"wrote {os.environ['CORIM_JSON']}")
PY

if ! command -v cocli >/dev/null; then
  echo
  echo "cocli not on PATH -- JSON generated but not compiled/submitted."
  echo "Install it (go install github.com/veraison/corim/cocli@latest) then run:"
  echo "  cocli comid create --template $AK_JSON"
  echo "  cocli comid create --template $RV_JSON"
  echo "  cocli corim create -m ${AK_JSON%.json}.cbor -m ${RV_JSON%.json}.cbor -t $CORIM_JSON -o $OUT_DIR/corim-og.cbor"
  [[ -n "$PROV_URL" ]] && echo "  cocli corim submit -f $OUT_DIR/corim-og.cbor --api-server \"$PROV_URL\" --media-type application/corim-unsigned+cbor"
  exit 0
fi

echo
cocli comid create --template "$AK_JSON" --output-dir "$OUT_DIR"
cocli comid create --template "$RV_JSON" --output-dir "$OUT_DIR"
cocli corim create \
  -m "${AK_JSON%.json}.cbor" \
  -m "${RV_JSON%.json}.cbor" \
  -t "$CORIM_JSON" \
  -o "$OUT_DIR/corim-og.cbor"

if [[ $SUBMIT -eq 1 ]]; then
  cocli corim submit \
    -f "$OUT_DIR/corim-og.cbor" \
    --api-server "$PROV_URL" \
    --media-type "application/corim-unsigned+cbor"
  echo "submitted $OUT_DIR/corim-og.cbor to $PROV_URL"
else
  echo "built $OUT_DIR/corim-og.cbor (not submitted; pass --submit --prov-url ... to POST)"
fi
