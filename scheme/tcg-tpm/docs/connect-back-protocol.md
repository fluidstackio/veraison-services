# TCG-TPM connect-back protocol (design, for review)

Status: **draft for review** — no code changes yet. This specifies the
device↔collector connect-back model before we build it, per the decision to lock
the interface first.

Decisions this encodes:
- **Credential activation runs at enrollment only.** Routine attestation trusts
  the AK trust anchor provisioned at enrollment and does quote→verify.
- **EK is verified by ST-CA chain + pinned hash** (two independent checks).
- **The device is the mTLS client and dials the collector.** The per-device,
  EK-bound client certificate and its key live **on the device**; the collector
  holds the server cert, the enrollment CA, the ST TPM CA, and the pin registry.

## 1. Roles and trust

```
  device (attestor)                     collector (gateway)                 Veraison
  ────────────────                      ───────────────────                 ────────
  TPM: EK (ST-certified),               mTLS SERVER                         provisioning :9443
       AK (persistent handle)           enrollment CA (signs client certs)  verification  :8443
  per-device client cert + key          ST TPM CA (to chain EKs)
       (EK-bound; on device)            pin registry (node→certFP,EK hash)
  tpm2-tools                            server cert + key
  mTLS CLIENT (dials out)               client-to-Veraison
```

Trust assumptions:
- The **EK** is the root of device identity: an ST-certified key whose cert
  chains to the STMicro TPM CA. Verifying that chain proves a genuine ST TPM.
- The **AK** signs quotes. Credential activation at enrollment proves the AK
  resides on the same TPM as the EK; after that, the AK public key provisioned to
  Veraison is the trust anchor and the EK is not needed per-attestation.
- The **client certificate** authenticates the *channel*. It is bound to the EK
  (via the `urn:fluidstack:tpm:ek-sha256:` SAN) and pinned, so a channel can be
  tied to a device identity without re-running credential activation.
- The TPM endorses the evidence end to end; the collector only has to establish
  that it is talking to the enrolled device and relay the quote to Veraison.

## 2. Credentials and where they live

| Credential | Held by | Issued / rooted at | Used for |
|---|---|---|---|
| EK cert + EK | device TPM | STMicro (factory) | identity root; AK binding; enrollment auth |
| AK (persistent) | device TPM | device, bound to EK at enrollment | signing quotes |
| per-device client cert | device | collector's enrollment CA, EK-bound SANs | mTLS client auth (attestation) |
| client key | device (generated on device) | device | mTLS client auth; never leaves the device |
| server cert | collector | an infra CA or self-signed, pinned by devices | mTLS server auth |
| enrollment CA | collector | offline/root | signs client certs |
| ST TPM CA | collector | STMicro | chain EK certs |
| pin registry | collector | written at enrollment | node→certFP + known-good EK hash |
| AK trust anchor + golden PCRs | Veraison | CoRIM at enrollment | quote appraisal |

Key point: the client **key is generated on the device** and the device sends a
CSR; the collector signs it and sets the EK-bound SANs itself (never trusting SANs
in the CSR). The private key never leaves the device.

## 3. Transport

HTTP/1.1 over TLS 1.3, device = HTTP client (dials the collector). Bodies:
- control messages: JSON
- certificates/CSRs: PEM
- evidence bundle: CBOR (`application/vnd.fluidstack.tcg-tpm-evidence+cbor`)

Two phases on two different TLS postures:

- **Enrollment** — one-way TLS (device verifies the collector by **server pin**;
  the device has no client cert yet). Authentication of the *device* comes from
  EK-chain validation + credential activation, gated by a human approval for a
  first-seen device. Endpoints under `/v1/enroll/`.
- **Attestation** — mutual TLS; the device presents its per-device client cert and
  the collector runs the `admission` checks (pin + EK-binding, detections).
  Endpoints under `/v1/attest/`.

## 4. Enrollment flow (once per device)

```
 device                                   collector                         Veraison
   │                                          │                                 │
   │ 1. POST /v1/enroll/ek                     │                                 │
   │    {ek_cert, ak_pub, ak_name}            │                                 │
   │─────────────────────────────────────────▶ 2. chain ek_cert → ST CA        │
   │                                          │    (fail → detection, 403)      │
   │                                          │    new EK? → HUMAN GATE          │
   │                                          │ 3. makecredential(ek_pub,ak_name)│
   │   {enroll_id, cred_blob, secret_blob}    │    → challenge bound to AK+EK    │
   │◀─────────────────────────────────────────│                                 │
   │ 4. tpm2_activatecredential               │                                 │
   │    → recovered_secret                     │                                 │
   │    generate client keypair → CSR          │                                 │
   │ 5. POST /v1/enroll/activate               │                                 │
   │    {enroll_id, recovered_secret, csr}     │                                 │
   │─────────────────────────────────────────▶ 6. recovered_secret == secret ?  │
   │                                          │    (fail → detection, 403)      │
   │                                          │ 7. provision CoRIM ─────────────▶ submit
   │                                          │    (AK anchor + golden PCRs)     │ 200
   │                                          │ 8. sign CSR → client cert        │
   │                                          │    (EK-bound SANs, set by us)    │
   │                                          │    write pin (certFP, EK hash)   │
   │   {client_cert}                          │                                 │
   │◀─────────────────────────────────────────│                                 │
   │ 9. store client_cert beside its key       │                                 │
```

Notes:
- **Step 2 EK verification = ST-CA chain + record the known-good EK hash.** The
  hash becomes the pinned value for the device; from here on the pin is the
  known-good, so later checks need no CA walk.
- **Step 2 human gate**: a first-seen EK is held for human approval before any
  cert is issued (anti-rogue; runbook §07). A re-enrollment of a known EK can be
  automatic.
- **Credential activation (3–6)** is the only place the EK is *used*. `make`
  side is pure crypto over the EK public key (e.g. go-tpm `credactivation`), so
  the collector needs no TPM.
- **Golden PCRs** (step 7) may instead be provisioned per firmware release by the
  existing `provisioning/provision.sh`; enrollment then provisions only the AK
  anchor. Either way Veraison holds them before first attestation.

## 5. Attestation flow (every admission)

```
 device                                   collector                         Veraison
   │ mTLS connect (per-device client cert) │                                 │
   │─────────────────────────────────────▶│ A. admission checks:            │
   │                                       │    chain→enrollment CA, pin,     │
   │                                       │    EK-SAN == pinned EK           │
   │                                       │    (any mismatch → detection,    │
   │                                       │     abort handshake)             │
   │ B. GET /v1/attest/challenge           │                                 │
   │──────────────────────────────────────▶ C. newSession ─────────────────▶ │
   │   {attest_id, nonce}                   │   ◀───────────── 201 {nonce}    │
   │◀──────────────────────────────────────│                                 │
   │ D. tpm2_quote over nonce              │                                 │
   │    build CBOR bundle                   │                                 │
   │ E. POST /v1/attest/evidence           │                                 │
   │    {attest_id} + bundle (CBOR)         │                                 │
   │──────────────────────────────────────▶ F. CheckEvidenceChannel:         │
   │                                       │    bundle.node_id == channel id  │
   │                                       │    (mismatch → detection, 409)   │
   │                                       │ G. submit evidence ────────────▶ session
   │                                       │    ◀──────────────── 200 EAR     │
   │   {ear, tier}                         │ H. (PEP: verify EAR, decide)    │
   │◀──────────────────────────────────────│                                 │
```

Notes:
- **No credential activation here.** The channel's client cert is EK-bound and
  pinned, so step A already ties the channel to the device's EK; the quote is
  signed by the AK anchored at enrollment.
- **Step F** is the existing `admission.CheckEvidenceChannel`: the bundle's
  `node_id` must equal the node-id in the channel's client cert, so a genuine
  device cannot submit another device's evidence over its own channel.
- The quote itself is what the TCG-TPM scheme appraises (nonce freshness, PCR
  binding, golden match) — unchanged.

## 6. Endpoints

Enrollment (one-way TLS, server pinned by device):
- `POST /v1/enroll/ek` → body `{ek_cert_pem, ak_pub_pem, ak_name_b64}`;
  resp `{enroll_id, cred_blob_b64, secret_blob_b64}` or `403 {detection}`.
- `POST /v1/enroll/activate` → body `{enroll_id, recovered_secret_b64, csr_pem}`;
  resp `{client_cert_pem}` or `403 {detection}`.

Attestation (mTLS, per-device client cert):
- `GET  /v1/attest/challenge` → resp `{attest_id, nonce_b64}`.
- `POST /v1/attest/evidence` (query `attest_id`), body = CBOR bundle;
  resp `{ear, tier}` or `409 {detection}`.

All failures are **fail-closed**: no cert issued, no EAR returned, a detection
emitted. `enroll_id` / `attest_id` are short-lived, single-use, and bound to the
connection they were issued on.

## 7. Detections

Reuse `admission.Detection`, plus enrollment-phase kinds:

| Kind | Where | Meaning |
|---|---|---|
| `ek-chain-invalid` | enroll §2 | EK cert does not chain to the ST TPM CA |
| `ek-unknown` (gated) | enroll §2 | first-seen EK — held for human approval, not a failure |
| `credential-activation-failed` | enroll §6 | recovered secret ≠ challenge → AK not on this EK |
| `malformed-client-cert` | attest A | no node-id / EK SAN |
| `unpinned-client` | attest A | client cert for an un-enrolled node |
| `credential-mismatch` | attest A | not the pinned client credential |
| `ek-mismatch` | attest A | client cert's EK SAN ≠ pinned EK |
| `channel-identity-mismatch` | attest F | bundle node_id ≠ channel identity |
| `quote-rejected` | attest G | Veraison appraisal non-affirming (drift/replay/bad sig) |

## 8. What this changes vs. the committed code

Reused as-is:
- `scheme/` (the verifier appraisal), `bundle/` (wire format), `provisioning/`
  (CoRIM), `cmd/fs-enroll-cert` (cert minting — adapted to sign a CSR instead of
  generating the key), `admission/` (mTLS server config, pin registry, detections,
  `CheckEvidenceChannel`).

New / changed:
- **collector** becomes an **mTLS server** (HTTP service) exposing §6, built on
  `admission.ServerTLSConfig`; it keeps its Veraison client for session/submit and
  gains the enrollment endpoints + credential-activation (`make` side). It is no
  longer an ssh-driven, Veraison-client CLI.
- **attestor** becomes a **connect-back client**: dials the collector, presents
  the client cert (attestation) or runs the enroll handshake, and answers
  `tpm2_quote` / `tpm2_activatecredential` requests. It gains client-key +
  CSR generation at enrollment.
- **credential activation** is new (`make` on the collector via go-tpm
  `credactivation`; `activate` on the device via tpm2-tools).
- `attest.sh` is retired in favour of the two daemons (a thin dev harness can
  remain for lab use).

## 9. Open questions

1. **Enrollment transport**: one-way TLS + EK/credential-activation auth + human
   gate (as speced), or a short-lived **bootstrap client cert** so even enrollment
   is mTLS? The former avoids a bootstrap PKI; the latter is uniform.
2. **Server pin distribution**: how does the device learn the collector's server
   SPKI pin at factory/ZTP time? (Baked into the overlay config, presumably.)
3. **Golden PCRs**: provision at enrollment, or keep them a separate per-firmware
   CI step (`provision.sh`) and have enrollment do only the AK anchor?
4. **attest_id/session lifetime** and re-attestation cadence (credential TTL <
   re-attest interval so a silent device ages out).
5. **PEP boundary**: does the collector itself make the admission decision (verify
   EAR, flip foundry/tailnet state), or hand the EAR to a separate PEP? This spec
   stops at returning the EAR.
