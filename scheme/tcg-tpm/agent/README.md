# TCG-TPM attestation agent

The **attestation** half of the Opengear Attestation Runbook (§04): quote the
CM8100's TPM over a verifier-issued nonce and produce — and, over mutual TLS,
submit — the CBOR evidence bundle the `TCG-TPM` scheme appraises.

- **`fs-tpm-agent`** (Go, runs on the device). Two modes:
  - **online** (`--veraison-url`): the device is the mTLS client. It opens a
    challenge-response session, quotes over its nonce, and submits the evidence,
    authenticating with its own per-device, EK-bound client certificate (see
    [`../admission`](../admission)). The private key never leaves the device, and
    the device trusts only the server identity it pins — the TPM endorses
    everything else.
  - **offline** (`--nonce`): quote with a supplied nonce and write the bundle for
    something else to submit. Lean enough to run from the unmeasured config
    overlay with nothing but tpm2-tools and a persisted AK.
- **`attest.sh`** (runs on the origin): uploads the agent, logs in, runs it, and
  copies the bundle (and, online, the EAR) back.

## Build

```bash
make                       # cross-compile for the device (default linux/arm64)
make GOARCH=arm GOARM=7    # 32-bit ARM, if that is the target
make host                  # build for this host, for a quick smoke test
```

Static (`CGO_ENABLED=0`), so it drops onto the device with no runtime deps beyond
tpm2-tools.

## Online, end to end over mTLS

The client cert/key are provisioned to the device at enrollment (paths below are
on the device). The server is pinned by its SPKI fingerprint — no other trust:

```bash
./attest.sh \
  --host         root@cm8100.mgmt \
  --node-id      og-cm8100-0001 \
  --agent-bin    ./bin/fs-tpm-agent \
  --veraison-url https://WDL101_HOST:8443 \
  --client-cert  /etc/fs-attest/client.crt \
  --client-key   /etc/fs-attest/client.key \
  --server-pin   <hex sha256 of server SPKI> \
  --out ./evidence.cbor --ear-out ./result.jwt
```

Or run the agent directly on the device:

```bash
fs-tpm-agent \
  --node-id og-cm8100-0001 \
  --veraison-url https://WDL101_HOST:8443 \
  --client-cert /etc/fs-attest/client.crt --client-key /etc/fs-attest/client.key \
  --server-pin <hex sha256 of server SPKI> \
  --pcrs sha256:0,1,4,15 --ak-ctx 0x81010002 --tpm device:/dev/tpmrm0
```

## Offline (quote only)

```bash
fs-tpm-agent --node-id og-cm8100-0001 --nonce "<base64 nonce>" \
  --pcrs sha256:0,1,4,15 --ak-ctx 0x81010002 --out /tmp/evidence.cbor
```

### Notes

- **Nonce, always the verifier's.** The agent quotes with the session nonce (online)
  or the nonce it is handed (offline) and never invents one. The scheme fails closed
  if the quote's `ExtraData` is not the session nonce.
- **Server trust.** `--server-pin` (SPKI SHA-256) is the "no other trust" path;
  `--server-ca` verifies by CA bundle instead. Pick one.
- **Persisted AK.** `--ak-ctx` is a persistent handle (`tpm2_evictcontrol` the AK
  there at enrollment) or a context file, so the agent survives reboots without
  re-creating the key — and without touching the privacy-sensitive EK.
- **PCR selection** feeds both the quote (`-l`) and the register read, so every
  quoted PCR is in the bundle; the scheme re-derives the signed composite digest
  from those values and fails binding if they disagree.
- The agent only reads the TPM, so running it from the unmeasured overlay shifts no
  PCR.
