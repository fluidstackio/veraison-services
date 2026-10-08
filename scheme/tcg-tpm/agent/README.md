# TCG-TPM attestation agent

The **attestation** half of the Opengear Attestation Runbook (§04): quote the
CM8100's TPM over a verifier-issued nonce and produce the CBOR evidence bundle the
`TCG-TPM` scheme appraises.

Two pieces:

- **`fs-tpm-agent`** (Go, runs on the device) — takes a nonce, shells out to
  tpm2-tools, and writes the bundle. Lean on purpose: it imports only the shared
  `bundle` wire types, so it can run from the CM8100's writable config overlay
  with nothing but tpm2-tools and a persisted AK.
- **`attest.sh`** (runs on the origin) — uploads the agent, logs in, runs it, and
  copies the bundle back. With `--verif-url` it also opens the Veraison session
  and submits the bundle, closing the loop to an EAR.

## Build

```bash
make                       # cross-compile for the device (default linux/arm64)
make GOARCH=arm GOARM=7    # 32-bit ARM, if that is the target
make host                  # build for this host, for a quick smoke test
```

The binary is static (`CGO_ENABLED=0`), so it drops onto the device with no
runtime dependencies beyond tpm2-tools.

## One-shot attestation from the origin

```bash
./attest.sh \
  --host      root@cm8100.mgmt \
  --node-id   og-cm8100-0001 \
  --agent-bin ./bin/fs-tpm-agent \
  --verif-url https://WDL101_HOST:8443 \
  --out       ./evidence.cbor
```

That runs the whole chain: open session → upload → run → copy back → submit →
print the attestation result. The four middle steps (upload, login, run, copy
back) always run; the session open and submit run only with `--verif-url`.

Without a reachable verifier, supply the nonce yourself and submit later:

```bash
./attest.sh --host root@cm8100.mgmt --node-id og-cm8100-0001 \
  --agent-bin ./bin/fs-tpm-agent --nonce "<base64-nonce>" --out ./evidence.cbor
```

## Running the agent directly on the device

```bash
fs-tpm-agent \
  --node-id og-cm8100-0001 \
  --nonce   "<base64 session nonce>" \
  --pcrs    sha256:0,1,4,15 \
  --ak-ctx  0x81010002 \
  --tpm     device:/dev/tpmrm0 \
  --out     /tmp/evidence.cbor
```

### Notes

- **Nonce, always the verifier's.** The agent quotes with the nonce it is given
  and never invents one. The scheme fails closed if the quote's `ExtraData` is not
  the session nonce.
- **Persisted AK.** `--ak-ctx` is a persistent handle (`tpm2_evictcontrol` the AK
  there at enrollment) or a context file, so the agent survives reboots without
  re-creating the key — and without touching the privacy-sensitive EK.
- **PCR selection** feeds both the quote (`-l`) and the register read, so every
  quoted PCR is in the bundle. The scheme re-derives the signed composite digest
  from those values; a quote and a read that disagree fail binding rather than
  producing a plausible bundle.
- The agent only reads the TPM, so running it from the unmeasured overlay does not
  shift any PCR.
