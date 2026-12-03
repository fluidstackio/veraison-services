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
ECC/sha256/ecdsa, created under the EK. The EK certificate is read from the
TPM's NV index by default (`0x01c00002`, the RSA EK cert on an ST TPM) and must
parse as x509.

```bash
fs-tpm-attestor provision \
  --tpm         device:/dev/tpmrm0 \
  --ek-ctx      0x81010001 \        # EK persisted here (enroll --ek-ctx)
  --ak-ctx      0x81010002 \        # AK persisted here (enroll/attest --ak-ctx)
  --ek-nv-index 0x01c00002 \        # or --ek-cert-from-service to use tpm2_getekcertificate
  --out-ek-cert ./ek.crt \          # EK cert PEM (enroll --ek-cert)
  --out-ak-pub  ./ak.pub --out-ak-name ./ak.name
```

It runs, in order: `tpm2_nvread` (or `tpm2_getekcertificate`) → validate the
EK cert (NV padding after the DER is cut off); with `--bootstrap-cert`, require
the cert's sha-256 or its public key's sha-256 to equal the credential's
`ek-sha256` binding, before anything persistent changes; `tpm2_getcap
handles-persistent`; for the EK, reuse the handle if it is occupied, otherwise
`tpm2_createek` → `tpm2_evictcontrol` (EK → `--ek-ctx`) → `tpm2_flushcontext
-t`, then `tpm2_readpublic` to require the persisted key to be the cert's; for
the AK, reuse a restricted signing key already at `--ak-ctx`, otherwise
`tpm2_createak` (which satisfies the EK's endorsement policy itself) →
`tpm2_evictcontrol` (AK → `--ak-ctx`) → `tpm2_flushcontext -t`. A handle
holding another key is an error naming the `tpm2_evictcontrol` that frees it.
Re-running provision, or running it where the EK is already persisted (common
on Linux nodes), is safe. It prints `ek_sha256=<hex>` (public key) and
`ek_cert_sha256=<hex>` (certificate DER, Foundry's `ek_cert_hash`) on stdout
for onboarding.
The flags line up with `enroll`/`attest`, so provision then enrol with the same
paths and handles:

```bash
fs-tpm-attestor enroll --ek-cert ./ek.crt --ek-ctx 0x81010001 --ak-ctx 0x81010002 ...
```

### `enroll` — earn a per-device credential (once, or after a revoke)

Present the bootstrap/IDevID credential, prove the TPM via credential activation,
and receive a per-device EK-bound cert. The client key is generated here and never
leaves the device. Enroll sends the AK's TPM public area with its name and PEM
(`tpm2_readpublic -f tss`), and checks first that the name is that area's and that
the AK is a restricted, non-exportable signing key, so the collector can run with
`--require-ak-public`.

```bash
fs-tpm-attestor enroll \
  --collector      https://collector:9443 \
  --server-pin     <hex sha256 of collector SPKI> \   # and/or --server-ca <pem>
  --bootstrap-cert ./bootstrap.crt  --bootstrap-key ./bootstrap.key \
  --ek-cert        ./ek.crt \        # provisioned EK certificate (PEM or DER)
  --ek-ctx         0x81010001 \      # EK handle/context for activatecredential
  --ak-ctx         0x81010002 \
  --out-cert       ./client.crt  --out-key ./client.key
```

If the collector offers a different attestor build for this architecture, enroll
fetches it with the new credential and checks its size and sha-256 against the
offer before writing it to `<this executable>.new` (`--attestor-out`), or over
this executable with `--install-attestor`. `--no-fetch-attestor` skips it.

### `attest` — one attestation round

```bash
fs-tpm-attestor attest \
  --collector   https://collector:9443 --server-pin <hex> \
  --client-cert ./client.crt --client-key ./client.key \
  --node-id     og-cm8100-0001 \
  --pcrs        sha256:0,1,4,15 --ak-ctx 0x81010002
# prints the EAR
```

`attest --config fs-attestor.conf` reads the collector, pin, node id, TPM, PCRs and
credential paths from the bundle config instead, renews the credential when it is
within `--renew-before` (24h) of expiry, and with `--every 60m` keeps attesting.

### `schedule` — attest periodically

```bash
fs-tpm-attestor schedule install --config /opt/og/fs-attestor.conf --every 60m   # or show / remove
```

Installs a systemd oneshot service and timer where systemd runs, else a
`/etc/cron.d` entry, else prints the `attest --config --every` command to run
under the box's init. `--dry-run` prints the files instead. The executable and
config paths must be absolute and free of spaces, `%` and shell metacharacters,
since they are written unquoted into the unit or cron line.

### `baseline` — record this device's PCRs as golden (TOFU)

Same flags as `attest`, with `--collector` pointing at the baseline server.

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
  relays from Veraison (8 to 64 bytes) and never invents one. It checks the TPM's
  quote carries that nonce as `ExtraData` before sending it, and the scheme checks
  again.
- **Trusting the collector.** `--collector` must be `https://`. `--server-pin` is
  the hex sha-256 of the collector's SPKI; give a comma-separated list to carry the
  next key's pin across a rotation. With both `--server-pin` and `--server-ca`,
  both must pass. TLS 1.3 only; redirects are not followed.
- **Files.** Keys, certificates, the EK cert, schedule files and delivered builds
  are written to a temp file and renamed into place, so a crash never leaves a
  partial file. Keys are `0600`. `--work` is the parent of a per-run temp dir that
  is removed afterwards.
- **Persisted AK.** `--ak-ctx` is a persistent handle (`tpm2_evictcontrol` the AK
  there at enrollment) or a context file, so the attestor survives reboots without
  re-creating the key.
- **Disposable credential.** The per-device cert is short-lived and renewable; if it
  is revoked, re-run `enroll` — the hardware root of trust re-earns it unattended.
- The quote is read-only on the TPM, so it shifts no PCR.
- **Provision once.** `provision` persists the EK and AK at their handles; re-running
  it reuses them. tpm2-tools flag spellings are the common forms (checked against
  tpm2-tools 5.4 on swtpm) and are confirmed per device in the lab.
