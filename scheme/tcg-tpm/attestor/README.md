# TCG-TPM attestor

`fs-tpm-attestor` runs on the Opengear CM8100 and is the device-side connect-back
client: it dials the [collector](../collector) over mTLS to enrol, attest, and renew,
and it quotes the TPM. It holds its own key and its TPM — nothing else.

See [`../docs/connect-back-protocol.md`](../docs/connect-back-protocol.md) and
[`../docs/device-identity-and-enrollment.md`](../docs/device-identity-and-enrollment.md).

## Build

```bash
make                       # cross-compile for the device (default linux/arm64)
make GOARCH=arm GOARM=7    # 32-bit ARM, if that is the target
make host                  # build for this host, for a quick smoke test
```

Static (`CGO_ENABLED=0`): drops onto the device with no runtime deps beyond
tpm2-tools.

## Commands

### `enroll` — earn a per-device credential (once, or after a revoke)

Present the bootstrap/IDevID credential, prove the TPM via credential activation,
and receive a per-device EK-bound cert. The client key is generated here and never
leaves the device.

```bash
fs-tpm-attestor enroll \
  --collector      https://collector:9443 \
  --server-pin     <hex sha256 of collector SPKI> \   # or --server-ca <pem>
  --bootstrap-cert ./bootstrap.crt  --bootstrap-key ./bootstrap.key \
  --ek-cert        ./ek.crt \        # provisioned EK certificate (PEM or DER)
  --ek-ctx         0x81010001 \      # EK handle/context for activatecredential
  --ak-ctx         0x81010002 \
  --out-cert       ./client.crt  --out-key ./client.key
```

### `attest` — one attestation round

```bash
fs-tpm-attestor attest \
  --collector   https://collector:9443 --server-pin <hex> \
  --client-cert ./client.crt --client-key ./client.key \
  --node-id     og-cm8100-0001 \
  --pcrs        sha256:0,1,4,15 --ak-ctx 0x81010002
# prints the EAR
```

### `renew` — swap in a fresh credential over the live channel (no TPM)

```bash
fs-tpm-attestor renew \
  --collector   https://collector:9443 --server-pin <hex> \
  --client-cert ./client.crt --client-key ./client.key   # overwritten in place by default
```

### `quote` — standalone evidence producer (lab)

The original one-shot quote, for lab use and smoke tests:

```bash
fs-tpm-attestor quote --node-id og-cm8100-0001 --nonce "<base64>" --out -
```

## Notes

- **Nonce, always the verifier's.** The attestor quotes with the nonce the collector
  relays from Veraison and never invents one; the scheme fails closed if the quote's
  `ExtraData` is not the session nonce.
- **Persisted AK.** `--ak-ctx` is a persistent handle (`tpm2_evictcontrol` the AK
  there at enrollment) or a context file, so the attestor survives reboots without
  re-creating the key.
- **Disposable credential.** The per-device cert is short-lived and renewable; if it
  is revoked, re-run `enroll` — the hardware root of trust re-earns it unattended.
- The quote is read-only on the TPM, so it shifts no PCR.
