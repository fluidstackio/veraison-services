# TCG-TPM channel admission

The public-side control for the attestation channel. The TPM endorses the
evidence end to end; the one thing it cannot speak for is the network channel the
evidence arrives over. So the channel is **mutual TLS**, the device's client
certificate is **minted at enrollment and bound to that device's EK**, and the
public side **pins** each device's credential and EK and **fires a detection** on
any mismatch.

## The binding

The client certificate carries two URI SANs, so any X.509 tool can read the
binding and nothing needs a private-OID (PEN) allocation:

```
urn:fluidstack:tpm:node-id:<device id>
urn:fluidstack:tpm:ek-sha256:<hex SHA-256 of the EK SubjectPublicKeyInfo>
```

The EK fingerprint is the SHA-256 over the EK's DER `SubjectPublicKeyInfo` — the
same value `openssl pkey -pubin -in ek.pub -outform DER | sha256sum` produces, so
an operator can verify it independently.

## Enrollment (mint + pin)

`fs-enroll-cert` issues the per-device credential and records the pin. Run it once
per device, after the EK is validated and the AK bound:

```bash
go run ./scheme/tcg-tpm/cmd/fs-enroll-cert \
  --ca-cert enrollment-ca.crt --ca-key enrollment-ca.key \
  --ek-pub  ek_ecc_p256.der   --node-id og-cm8100-0001 \
  --days 90 --pin-file pins.json
```

It writes `client-<node>.crt` / `.key` (the key is the **device's** — provision it
to the box and do not retain it centrally) and upserts `pins.json` with the exact
client-cert fingerprint and the EK fingerprint.

## Runtime (pin + detect)

`Verifier.ServerTLSConfig` builds the gateway's mTLS listener: it requires a
client cert chaining to the enrollment CA, then applies the pin and EK checks.
Standard TLS handles chain/validity/client-auth; the verifier adds, in order:

| Check | Detection on failure |
|---|---|
| cert has node-id + EK SANs | `malformed-client-cert` |
| node-id is enrolled | `unpinned-client` |
| cert fingerprint == pinned | `credential-mismatch` |
| cert's EK SAN == pinned EK | **`ek-mismatch`** |

Every failure both **rejects the connection** and calls the detection sink
(`NewVerifier(reg, onDetect)`) — wire that to logging / alerting / your SIEM.

`CheckEvidenceChannel` adds the submission-time check that the bundle's `node_id`
matches the channel's authenticated identity (`channel-identity-mismatch`), so a
genuine device cannot submit another device's evidence over its own channel.

## Where this runs

This is the admission (PEP) front door, kept separate from the Veraison verifier
so the upstream TLS server is not forked. The mTLS client is the **collector**
(`../collector`), which holds the per-device credential and conveys evidence on the
device's behalf; the **attestor** (`../attestor`) only produces evidence and holds
no network credential. The collector presents the per-device cert, pins the server,
opens the session and submits — needing no trust beyond that cert and the server's
identity. The remaining PEP work (verify the returned EAR, drive the foundry ZTP
transition) sits on top of this layer.
