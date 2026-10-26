# TCG-TPM scheme

Appraises a raw TCG TPM 2.0 quote against golden PCR values. Built for the
Opengear CM8100 / NGCS attester, which emits a plain `tpm2_quote` over a
verifier-issued nonce rather than a stock profile's token. Companion to the
Opengear Attestation Runbook.

- **Scheme name:** `TCG-TPM`
- **Evidence media type:** `application/vnd.fluidstack.tcg-tpm-evidence+cbor`
- **CoRIM profile:** `tag:fluidstack.io,2026:veraison/tcg-tpm`

## What it checks

Three hard gates run in `ValidateEvidenceIntegrity`, before any appraisal:

1. **Signature** — the quote is signed by the device's enrolled AK (the trust
   anchor public key).
2. **Freshness** — the quote's qualifying data (`TPMS_ATTEST.ExtraData`) equals
   the session nonce Veraison issued, failed closed. This is the
   challenge-nonce freshness gap guarded against rather than assumed away.
3. **PCR binding** — the raw PCR values carried in the bundle are re-hashed into
   the quote's signed composite `PCRDigest` and must match. Only then are the
   individual values trusted, which is what makes per-register appraisal sound.

`AppraiseClaims` then compares each quoted PCR against the provisioned golden
values. All present and equal → `affirming`. A fresh, authentic quote whose PCRs
differ from golden → `warning` (firmware/config drift: quarantine and triage, not
a hard reject — a forged or stale quote never reaches here).

`PCR 15` becomes "required, not optional" simply by provisioning its golden
sentinel value: every provisioned PCR must match.

## Evidence bundle (CBOR)

| field | key | meaning |
|---|---|---|
| `schema_version` | 1 | bundle schema, currently `"1"` |
| `agent_version` | 2 | device attestation agent id (informational) |
| `node_id` | 3 | stable device identity; the trust-anchor lookup key |
| `quote` | 4 | `TPMS_ATTEST`, byte for byte (`tpm2_quote -m`) |
| `signature` | 5 | `TPMT_SIGNATURE` (`tpm2_quote -s`) |
| `pcrs` | 6 | the selected PCR values, `[{index, value}]` (`tpm2_quote -o`) |
| `ak_name` | 7 | AK TPM name (optional, informational) |

## Provisioning

Trust anchors are **per device**, reference values **per firmware version**.
Both go in one CoRIM under the profile above:

- **Trust anchor CoMID** — environment keyed by instance = `node_id` and a
  platform **class**; one verification key = the AK public key (PEM
  SubjectPublicKeyInfo, ECDSA). Reference values are looked up by that class, so
  the class must be present.
- **Reference-value CoMID** — environment keyed by that same **class** (no
  instance); one measurement per PCR, the measurement *name* being the PCR index
  (e.g. `"0"`, `"4"`, `"15"`) and the digest being the golden register value.

The golden PCR values come straight from the device's `tpm2_pcrread` at a
known-good boot of the target firmware.

## Switches: OpenConfig attestz

Network switches that implement the OpenConfig `enrollz`/`attestz` gRPC API
(Arista EOS 4.36.0F+ natively) attest into this same scheme through
[`attestz/`](attestz/README.md): `fs-attestz-bridge` is the attestz "switch
owner" that enrolls each switch (vendor IAK/IDevID chain → owner certs over the
same TPM keys → AK anchor CoRIM) and relays nonce-bound PCR quotes converted
to the bundle above. `fs-attestz-device` is the switch-side reference server
for the lab and for switches without native attestz. The direction is inverted
relative to the Opengear connect-back collector (the owner dials the switch),
which is why it is a separate binary; the evidence, anchors and reference
values are identical in shape.
