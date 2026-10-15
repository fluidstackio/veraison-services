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

### `provision` — one-time device-side TPM setup (before first enrol)

Create and persist the EK and AK and extract the EK certificate, so a fresh
CM8100 has the handles and files the other commands take as a precondition.
The EK is RSA (TCG EK profile; credential activation needs an RSA EK); the AK is
ECC/sha256/ecdsa, created under the EK whose auth is an endorsement-hierarchy
policy session (as credential activation uses). The EK certificate is read from
the TPM's NV index by default (`0x01c00002`, the RSA EK cert on an ST TPM).

```bash
fs-tpm-attestor provision \
  --tpm         device:/dev/tpmrm0 \
  --ek-ctx      0x81010001 \        # EK persisted here (enroll --ek-ctx)
  --ak-ctx      0x81010002 \        # AK persisted here (enroll/attest --ak-ctx)
  --ek-nv-index 0x01c00002 \        # or --ek-cert-from-service to use tpm2_getekcertificate
  --out-ek-cert ./ek.crt \          # EK cert PEM (enroll --ek-cert)
  --out-ak-pub  ./ak.pub --out-ak-name ./ak.name
```

It runs, in order: `tpm2_createek` → `tpm2_evictcontrol` (EK → `--ek-ctx`);
`tpm2_nvread` (or `tpm2_getekcertificate`) → validate + wrap the cert to PEM;
`tpm2_startauthsession --policy-session` → `tpm2_policysecret -c e` →
`tpm2_createak` → `tpm2_evictcontrol` (AK → `--ak-ctx`). The flags line up with
`enroll`/`attest`, so provision then enrol with the same paths and handles:

```bash
fs-tpm-attestor enroll --ek-cert ./ek.crt --ek-ctx 0x81010001 --ak-ctx 0x81010002 ...
```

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
- **Provision once.** `provision` persists the EK and AK at their handles; re-running
  it fails at `tpm2_evictcontrol` if a handle is already occupied (the key is already
  there). tpm2-tools flag spellings are the common forms and are confirmed per device
  in the lab.
