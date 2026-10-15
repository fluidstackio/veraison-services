# TCG-TPM collector

`fs-tpm-collector` is the connect-back gateway: an **mTLS server** that enrolls
Opengear CM8100 devices and relays their TPM evidence to Veraison. Devices dial
*in*; the collector holds the enrollment authority and the pin registry, and knows
where Veraison is. The device holds only its TPM and its own key.

See [`../docs/connect-back-protocol.md`](../docs/connect-back-protocol.md) for the
wire protocol and [`../docs/device-identity-and-enrollment.md`](../docs/device-identity-and-enrollment.md)
for the trust model.

## What it does

One HTTPS listener, two client-cert tiers authorized per route (see
[../admission](../admission)):

**Enrollment** (`/v1/enroll/*`, bootstrap / IDevID client cert):
1. `POST /v1/enroll/ek` — chain the device's EK cert to the ST TPM CA, optionally
   check the EK against the endorsement inventory, and return a
   [credential-activation](../credactivation) challenge.
2. `POST /v1/enroll/activate` — verify the recovered secret (the AK is live on that
   EK), sign the device's CSR into a per-device EK-bound cert, and pin it.

**Attestation** (`/v1/attest/*`, per-device client cert, pinned):
3. `GET /v1/attest/challenge` — open a Veraison session, return its nonce.
4. `POST /v1/attest/evidence` — bind the bundle to the channel, relay the quote,
   return the EAR.
5. `POST /v1/attest/renew` — re-sign a fresh per-device cert from a new CSR; no
   credential activation, because the live mTLS channel already proves the device
   holds its key.

`enroll_id` / `attest_id` are single-use, short-lived, and bound to the connection
they were issued on. Every failure is fail-closed and emits a detection.

## Run

```bash
fs-tpm-collector \
  --listen             :9443 \
  --server-cert        ./pki/collector.crt  --server-key ./pki/collector.key \
  --enrollment-ca-cert ./pki/enroll-ca.crt  --enrollment-ca-key ./pki/enroll-ca.key \
  --bootstrap-ca-cert  ./pki/bootstrap-ca.crt \   # accepted on /v1/enroll
  --st-ca-cert         ./pki/st-tpm-ca.crt \      # chains device EKs
  --ek-allowlist       ./endorsed-eks.txt \       # the ODM/foundry inventory (omit = lab)
  --pin-file           ./pins.json \
  --veraison-url       https://WDL101:8443 \
  --veraison-client-cert ./pki/collector-to-veraison.crt \
  --veraison-client-key  ./pki/collector-to-veraison.key \
  --veraison-pin       <hex sha256 of Veraison server SPKI> \  # or --veraison-ca <pem>
  --provision-url      https://WDL101:9443 \   # provision AK anchors at enrolment
  --cert-validity      72h
```

Without `--ek-allowlist`, EK endorsement checking is **disabled** (lab only) and the
collector logs a warning: a genuine ST TPM enrolls without the supply-chain check.
`--veraison-pin` (SPKI SHA-256) is the "no other trust" path to Veraison;
`--veraison-ca` verifies by CA bundle instead.

## Provisioning at enrolment

With `--provision-url`, `enroll/activate` builds the device's **AK trust-anchor
CoRIM** (keyed by node-id and the reported platform class, carrying the AK public
key) and submits it to Veraison's provisioning service over the collector's mTLS
identity, **before** issuing the credential — so the device can be appraised on its
first attestation. It is fail-closed: a provisioning failure means no certificate
and no pin, and a device that reports no platform is rejected because the anchor
cannot be keyed. Golden PCR reference values stay a separate per-firmware step
([`../provisioning`](../provisioning)). Omit `--provision-url` to disable it (lab:
provision anchors manually); the collector logs a warning.

## Dashboard feed

With `--events-file`, the collector appends every interaction (enrol, attest,
renew, and each detection) to an append-only JSONL log, with the EAR verdict tier
recorded on attestations. [`cmd/fs-dash-export`](../cmd/fs-dash-export) turns that
log — joined with the pin registry for credential expiry — into the five datasets
the attestation dashboard reads:

```bash
fs-tpm-collector ... --events-file ./events.jsonl
fs-dash-export --events ./events.jsonl --pins ./pins.json --out ./dash/
# then upload the five JSON files in ./dash/ to the dashboard
```

The log is also kept in memory (a bounded ring) for a future operator endpoint.

## Services API (endorsement query)

The collector relays each EAR to the device, but other services — a PEP, foundry,
or the tailnet controller — need to ask "is device *N* currently attested, and
what's its endorsement?". With `--services-listen` it serves a small **mTLS REST
API** for exactly that, on its **own listener and port**, guarded by its **own
client CA** (`--services-ca-cert`). The separate listener keeps the services blast
radius isolated from the device-facing one: a services consumer never shares a
handshake surface with devices, and the two can be firewalled apart. The latest EAR
per device is kept in an in-memory store, optionally persisted to JSON with
`--endorsement-file` (loaded on start).

```bash
fs-tpm-collector ... \
  --services-listen   :9444 \
  --services-ca-cert  ./pki/services-ca.crt \   # clients must chain to this CA
  --endorsement-file  ./endorsements.json        # optional; in-memory otherwise
```

- `GET /v1/devices/{node}/endorsement` — the latest stored EAR for a device,
  **verbatim and signed**, plus `{node_id, tier, platform, at}`. Returning the
  signed EAR lets the consumer verify it **independently** (zero-trust) rather than
  trust the collector's say-so — the design's PEP boundary
  ([`../docs/connect-back-protocol.md`](../docs/connect-back-protocol.md) §5, §9).
  `404` if the device has never attested. The `ear` field is passed through: a JSON
  EAR is embedded as-is, a bare JWT is embedded as a JSON string.
- `GET /v1/devices` — a `{"devices": [...]}` summary (`node_id`, `tier`, `at`) of
  every device with a recorded attestation, for a dashboard or PEP.

Envelopes are JSON. Clients must present a certificate chaining to the services CA;
the device bootstrap/enrollment CAs are not trusted on this listener.

## Build

```bash
make                            # build for this host
make GOOS=linux GOARCH=amd64    # or target the gateway explicitly
```

## Where the credential lives

The per-device, EK-bound mTLS credential is generated **on the device** and the
device keeps the key — the collector only signs the CSR and pins the resulting cert
and EK fingerprints, so it never holds a device private key. The binding holds end to
end: the public side pins node-id → cert → EK and rejects (with a detection) any
channel whose certificate does not match the pinned EK, or any bundle whose
`node_id` does not match the channel identity. The credential is disposable — revoke
it and the device re-enrolls off its hardware root of trust.
