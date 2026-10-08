# TCG-TPM provisioning

Endorsements for the `TCG-TPM` scheme: an **AK trust anchor** (per device) and
**golden PCR reference values** (per firmware class), submitted to Veraison's
provisioning service as one unsigned CoRIM under the profile
`tag:fluidstack.io,2026:veraison/tcg-tpm`.

This is the **enrollment** half of the Opengear Attestation Runbook (§03). Run
it once per device for the trust anchor, and once per firmware release for the
reference values (both can ship in the same CoRIM, as here).

## Quick start

```bash
./provision.sh \
  --ak-pub   ak.pub                     # the device's AK public key, PEM SPKI (ECDSA)
  --node-id  og-cm8100-0001             # stable device identity (serial / foundry node-id)
  --class    opengear-cm8100/25.11.2    # platform + firmware class
  --pcr-file golden.pcrs                # golden PCR digests, one per line
  --prov-url https://WDL101_HOST:9443/endorsement-provisioning/v1/submit \
  --submit
```

Without `--submit` it writes the CoMID/CoRIM files and stops. Without `cocli` on
`PATH` it writes the JSON and prints the exact `cocli` commands to run.

### `golden.pcrs`

One `"<index> <hex-digest>"` per line, straight from a known-good boot:

```
# tpm2_pcrread sha256:0,1,4,15  on a reference unit at fw 25.11.2
0  a0a0a0a0...        # 64 hex chars for sha-256
1  b1b1b1b1...
4  c4c4c4c4...
15 dfdfdfdf...        # the disk-key sentinel: SHA256(0x32 || "NGCS disk encryption key loaded.")
```

Provision PCR 15 and it becomes required — every provisioned PCR must match for
an `affirming` result.

## What the templates look like

`comid-og-ak.json` and `comid-og-refval.json` are committed as worked examples
(and are exercised by `provisioning_test.go`, which checks them against the
scheme's own validator). `provision.sh` regenerates the same shapes from real
inputs; prefer the script, because it handles the two encodings that are easy to
get wrong by hand:

- **class / instance ids** are `bytes` → **standard base64, padded**.
- **PCR digests** are `[1, "<value>"]` where `1` = sha-256 and the value is
  **base64url without padding**.

## Keying model

| Triple | Keyed by | Why |
|---|---|---|
| Trust anchor (AK key) | instance = `node-id`, plus the class | the AK is per device; the signature is checked against it |
| Reference values (PCRs) | class only | golden PCRs are a property of the firmware, shared across the fleet |

The class lives on **both** triples and must match exactly — that is the join
the verifier uses to find a device's reference values from its trust anchor.

## Updating firmware

A new NGCS release changes PCR 0/1/4. Provision a new reference-value CoRIM under
a new class (e.g. `opengear-cm8100/25.11.3`) **before** the fleet updates, and
re-point each device's trust anchor class at it, or every updated box drops to
`warning`. Keep per-version reference values.
