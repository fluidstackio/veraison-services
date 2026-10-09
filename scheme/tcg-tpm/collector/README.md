# TCG-TPM collector

The conveyer role: `fs-tpm-collector` carries a device's TPM evidence to Veraison
over mutual TLS. It is deliberately separate from the [attestor](../attestor) that
produces the evidence — the collector holds the network identity and knows where
Veraison is; the attestor holds only the TPM.

What it does, in order:

1. open a challenge-response session (the verifier mints the nonce);
2. run `--attestor-cmd` with the nonce in `$FS_NONCE` to obtain the evidence bundle
   on that command's stdout;
3. submit the bundle over mutual TLS, authenticating with the **per-device,
   EK-bound client certificate** the public side pins (see [../admission](../admission));
4. return the EAR.

The attestor is reached through an opaque command, so "how do I reach the device"
stays out of the collector and the attestor keeps no network role:

```bash
fs-tpm-collector \
  --veraison-url https://WDL101:8443 \
  --client-cert  ./pki/og-cm8100-0001.crt \   # the per-device credential, here on the collector
  --client-key   ./pki/og-cm8100-0001.key \
  --server-pin   <hex sha256 of server SPKI> \  # or --server-ca <pem>
  --attestor-cmd 'ssh root@cm8100 fs-tpm-attestor --node-id og-cm8100-0001 --nonce "$FS_NONCE" --out -' \
  --out ./evidence.cbor --ear-out ./result.jwt
```

## Build

```bash
make              # build for this host (the conveyer side)
make GOOS=linux GOARCH=amd64   # or target the gateway explicitly
```

### Where the credential lives

With the collector and attestor separated, the per-device mTLS credential lives
with the **collector**, not the device: the collector conveys on the device's
behalf. The binding still holds end to end — the cert is bound to the device's EK,
the public side pins node-id → cert → EK, and it rejects (and reports a detection
for) any channel whose certificate does not match the EK, or any bundle whose
`node_id` does not match the channel identity. The evidence itself is endorsed by
the device's TPM regardless of who conveys it.

`--server-pin` (SPKI SHA-256) is the "no other trust" path; `--server-ca` verifies
by CA bundle instead.
