# TCG-TPM attestor

The **Attester** role (runbook §04, evidence production). `fs-tpm-attestor` runs on
the Opengear CM8100 and does exactly one thing: quote the TPM over a nonce it is
given and emit the CBOR evidence bundle the `TCG-TPM` scheme appraises.

It holds no network credential and never talks to Veraison — conveying evidence is
the [collector](../collector)'s job. That separation lets the attestor live in the
device's unmeasured config overlay with nothing but tpm2-tools and a persisted AK,
and keeps the party that *produces* evidence distinct from the party that
*conveys* it.

## Build

```bash
make                       # cross-compile for the device (default linux/arm64)
make GOARCH=arm GOARM=7    # 32-bit ARM, if that is the target
make host                  # build for this host, for a quick smoke test
```

Static (`CGO_ENABLED=0`): drops onto the device with no runtime deps beyond
tpm2-tools.

## Use

```bash
fs-tpm-attestor \
  --node-id og-cm8100-0001 \
  --nonce   "<base64 nonce>" \
  --pcrs    sha256:0,1,4,15 \
  --ak-ctx  0x81010002 \
  --tpm     device:/dev/tpmrm0 \
  --out     evidence.cbor        # or "-" to stream the bundle to stdout
```

`--out -` writes the bundle to stdout, which is how the collector collects it over
ssh (`... --nonce "$FS_NONCE" --out -`).

### Notes

- **Nonce, always the verifier's.** The attestor quotes with the nonce it is handed
  and never invents one. The scheme fails closed if the quote's `ExtraData` is not
  the session nonce.
- **Persisted AK.** `--ak-ctx` is a persistent handle (`tpm2_evictcontrol` the AK
  there at enrollment) or a context file, so the attestor survives reboots without
  re-creating the key — and without touching the privacy-sensitive EK.
- **PCR selection** feeds both the quote (`-l`) and the register read, so every
  quoted PCR is in the bundle; the scheme re-derives the signed composite digest
  from those values and fails binding if they disagree.
- Read-only on the TPM, so running it from the unmeasured overlay shifts no PCR.
