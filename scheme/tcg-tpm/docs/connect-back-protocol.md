# TCG-TPM connect-back protocol (design)

Status: **decisions locked** — interface settled; depends on a separate foundry-side
ODM endorsement-artifact spec (§9). This specifies the device↔collector connect-back
model before we build it, per the decision to lock the interface first.

Decisions this encodes:
- **mTLS throughout**, in two cert tiers: a **bootstrap cert** (bootstrap CA,
  enroll endpoints only) carries the device from ZTP into enrollment; a
  **per-device EK-bound cert** (enrollment CA, attest endpoints only) carries it
  through routine attestation. The device **pins the collector's server SPKI**.
- **Credential activation runs at enrollment only.** Routine attestation trusts
  the AK trust anchor provisioned at enrollment and does quote→verify. The
  bootstrap cert does **not** replace it — EK chain + credential activation remain
  the only proof of TPM residency.
- **EK is verified by ST-CA chain + pinned hash** (two independent checks).
- **The server holds the binding** `node-id → {client certFP, EK hash}` (the
  `admission` pin registry), written at enrollment and enforced on every channel.
- **The device is the mTLS client and dials the collector.** Its client keys live
  **on the device**; the collector holds the server cert, the bootstrap and
  enrollment CAs, the ST TPM CA, and the pin registry.

## 1. Roles and trust

```
  device (attestor)                     collector (gateway)                 Veraison
  ────────────────                      ───────────────────                 ────────
  TPM: EK (ST-certified),               mTLS SERVER                         provisioning :9443
       AK (persistent handle)           bootstrap CA (signs enroll certs)   verification  :8443
  bootstrap client cert (ZTP)           enrollment CA (signs device certs)
  per-device client cert + key          ST TPM CA (to chain EKs)
       (EK-bound; on device)            pin registry (node→certFP,EK hash)
  tpm2-tools                            server cert + key
  mTLS CLIENT (dials out)               client-to-Veraison
```

Trust assumptions:
- The **EK** is the root of device identity: an ST-certified key whose cert
  chains to the STMicro TPM CA. Verifying that chain proves a genuine ST TPM.
- The **bootstrap cert** is foundry's per-device assertion that node X is expected
  to enroll. It is a bearer credential, **not** TPM-bound: on its own it opens the
  enroll channel and nothing more. The device's TPM identity is still established
  by the EK chain + credential activation inside that channel.
- The **ODM endorsement** is the second manufacturer root, independent of ST: a
  digital artifact signed by the ODM binding each shipped TPM's **EK → chassis
  serial → model**. Foundry verifies the ODM signature against a pinned ODM key and
  populates its expected inventory from it, so a device is authorized by
  supply-chain provenance, not by a human. ST proves *"a genuine TPM with this EK"*;
  the ODM proves *"a TPM in a box we built and shipped to you."*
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
| bootstrap client cert + key | device | collector's bootstrap CA (rendered from foundry at ZTP) | mTLS client auth (enrollment only) |
| per-device client cert | device | collector's enrollment CA, EK-bound SANs | mTLS client auth (attestation) |
| client key | device (generated on device) | device | mTLS client auth; never leaves the device |
| server cert | collector | an infra CA or self-signed, pinned by devices (SPKI) | mTLS server auth |
| bootstrap CA | collector | offline/root | signs bootstrap certs; accepted only on enroll endpoints |
| enrollment CA | collector | offline/root | signs per-device certs; accepted only on attest endpoints |
| ST TPM CA | collector | STMicro | chain EK certs |
| ODM endorsement artifact | foundry | ODM signing key (pinned) | authorize EKs with no human: EK↔serial↔model; populates expected inventory |
| ODM signing key / CA | foundry | ODM (out-of-band key ceremony) | verify the endorsement artifact |
| pin registry | collector | written at enrollment | node→certFP + known-good EK hash |
| AK trust anchor + golden PCRs | Veraison | CoRIM at enrollment | quote appraisal |

Key point: the client **key is generated on the device** and the device sends a
CSR; the collector signs it and sets the EK-bound SANs itself (never trusting SANs
in the CSR). The private key never leaves the device.

## 3. Transport

HTTP/1.1 over TLS 1.3 (the collector accepts nothing older, and speaks only
TLS 1.3 to Veraison), device = HTTP client (dials the collector). Bodies:
- control messages: JSON
- certificates/CSRs: PEM
- evidence bundle: CBOR (`application/vnd.fluidstack.tcg-tpm-evidence+cbor`)

**mTLS throughout** — the device always presents a client cert and always pins the
collector's server SPKI. Two cert tiers, told apart by **issuing CA and endpoint**;
the collector's `ServerTLSConfig` trusts both CAs and authorizes each route by
which CA signed the presented leaf:

- **Enrollment** — the device presents its **bootstrap cert** (bootstrap CA),
  accepted only under `/v1/enroll/`. The bootstrap cert authenticates the *channel*
  as a foundry-expected device; the device's *TPM identity* is still established by
  EK-chain validation + credential activation inside the channel.
- **Attestation** — the device presents its **per-device EK-bound cert**
  (enrollment CA), accepted only under `/v1/attest/`; the collector runs the
  `admission` checks (pin + EK-binding, detections).

## 4. Enrollment flow (once per device)

```
 device                                   collector                         Veraison
   │ mTLS connect (bootstrap client cert)     │                                 │
   │─────────────────────────────────────────▶ 0. chain bootstrap cert →        │
   │                                          │    bootstrap CA; read node-id    │
   │                                          │    SAN (fail → detection, 403)   │
   │ 1. POST /v1/enroll/ek                     │                                 │
   │    {ek_cert, ak_pub, ak_name, ak_public} │                                 │
   │─────────────────────────────────────────▶ 2. chain ek_cert → ST CA        │
   │                                          │    (fail → detection, 403)      │
   │                                          │    EK ∉ ODM inventory → reject   │
   │                                          │    ak_name ≠ name(ak_public) or  │
   │                                          │    ak_public ∌ ak_pub → reject   │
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
   │                                          │    bound bootstrap credential   │
   │                                          │    unspent? claim it (reuse →   │
   │                                          │    detection, 403)              │
   │                                          │ 7. provision CoRIM: AK anchor ──▶ submit
   │                                          │    (refvals already present)     │ 200
   │                                          │ 8. sign CSR → client cert        │
   │                                          │    (EK-bound SANs, set by us)    │
   │                                          │    write pin (certFP, EK hash)   │
   │   {client_cert}                          │                                 │
   │◀─────────────────────────────────────────│                                 │
   │ 9. store client_cert; drop the bootstrap  │                                 │
   │    cert for all future attestation        │                                 │
```

Notes:
- **Step 0 bootstrap channel**: the device opens enrollment over mTLS with its
  foundry-rendered bootstrap cert; the collector accepts bootstrap-CA leaves only
  on `/v1/enroll/` and reads the node-id from its SAN. This authenticates the
  *channel*, not the TPM.
- **Step 2 EK verification = ST-CA chain + record the known-good EK hash.** The
  hash becomes the pinned value for the device; from here on the pin is the
  known-good, so later checks need no CA walk.
- **Step 2 EK authorization is the ODM endorsement, not a human.** The EK must be
  present in foundry's ODM-sourced inventory for this node's serial; an EK that is
  not endorsed is rejected (`ek-not-endorsed`). This replaces the first-seen human
  gate — see §9. A human approval survives only as an exception path for units with
  no manifest entry (lab, RMA-before-update).
- **Step 6 EK/node cross-check**: the presented EK must equal the EK foundry holds
  for this node (from the ODM manifest), and the bootstrap cert's node-id must match
  it — so a genuine-but-wrong EK, or an EK on the wrong node's channel, is rejected.
- **Credential activation (3–6)** is the only place the EK is *used*. `make`
  side is pure crypto over the EK public key (e.g. go-tpm `credactivation`), so
  the collector needs no TPM.
- **Golden PCRs**: provisioned per firmware release by `provisioning/provision.sh`
  (a property of the firmware class, shared fleet-wide); enrollment provisions only
  the per-device AK anchor and **fail-closes if the target class has no reference
  values yet**, so no device onboards straight into `warning`.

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
- **Cert renewal, not re-enrollment.** The per-device cert has a finite TTL; the
  device refreshes it over its live mTLS channel via `POST /v1/attest/renew`
  (a lightweight re-CSR for the EK already bound to the channel), so routine
  renewal never re-runs credential activation or touches the EK. See §9 lifetimes.

## 6. Endpoints

Enrollment (mTLS, **bootstrap** client cert; server SPKI pinned by device):
- `POST /v1/enroll/ek` → body `{ek_cert_pem, ak_pub_pem, ak_name_b64,
  ak_public_b64?, platform?}`; resp `{enroll_id, cred_blob_b64, secret_blob_b64}`
  or `403 {detection}`. `ak_public_b64` is the AK's TPM2B_PUBLIC (or
  TPMT_PUBLIC); the collector requires it unless started with
  `--require-ak-public=false` (lab only).
- `POST /v1/enroll/activate` → body `{enroll_id, recovered_secret_b64, csr_pem}`;
  resp `{client_cert_pem}` or `403 {detection}`.

Attestation (mTLS, **per-device** client cert):
- `GET  /v1/attest/challenge` → resp `{attest_id, nonce_b64}`.
- `POST /v1/attest/evidence` (query `attest_id`), body = CBOR bundle;
  resp `{ear, tier}` or `409 {detection}`.
- `POST /v1/attest/renew` → body `{csr_pem, attestor?}`; resp
  `{client_cert_pem, attestor?}` or `403 {detection}`. Re-signs a fresh
  per-device cert for the EK already bound to this channel; no credential
  activation.
- `GET  /v1/attest/binary?arch=` → the attestor build for that architecture
  (`X-Attestor-Version`, `X-Attestor-SHA256`), see §11.

All failures are **fail-closed**: no cert issued, no EAR returned, a detection
emitted. `enroll_id` / `attest_id` are short-lived, single-use, and bound to the
connection they were issued on.

## 7. Detections

Reuse `admission.Detection`, plus enrollment-phase kinds:

| Kind | Where | Meaning |
|---|---|---|
| `bootstrap-cert-invalid` | enroll §0 | client cert does not chain to the bootstrap CA |
| `ek-chain-invalid` | enroll §2 | EK cert does not chain to the ST TPM CA |
| `ek-not-endorsed` | enroll §2 | EK not in foundry's ODM-signed inventory for this serial/node |
| `credential-activation-failed` | enroll §6 | recovered secret ≠ challenge → AK not on this EK |
| `node-id-claim-mismatch` | enroll §6 | bootstrap cert node-id ≠ node-id bound to the EK |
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
  `admission.ServerTLSConfig` extended to **trust two client CAs and authorize per
  endpoint by issuing CA** (bootstrap → `/v1/enroll/`, enrollment → `/v1/attest/`).
  It keeps its Veraison client for session/submit and gains the enrollment
  endpoints + credential-activation (`make` side) and `/v1/attest/renew`. It is no
  longer an ssh-driven, Veraison-client CLI.
- **attestor** becomes a **connect-back client**: dials the collector over mTLS
  (bootstrap cert at enrollment, per-device cert at attestation), runs the enroll
  handshake, and answers `tpm2_quote` / `tpm2_activatecredential`. It gains
  client-key + CSR generation at enrollment and re-CSR at renewal.
- **credential activation** is new (`make` on the collector via go-tpm
  `credactivation`; `activate` on the device via tpm2-tools).
- **bootstrap PKI** is new: a bootstrap CA on the collector, and per-device
  bootstrap certs minted at ZTP (foundry-rendered overlay). The node-id
  cross-check (§4 step 6) ties the bootstrap identity to the enrolled EK.
- `attest.sh` is retired in favour of the two daemons (a thin dev harness can
  remain for lab use).

## 9. Decisions and the open question

Resolved:
1. **Transport** — mTLS throughout, with a **bootstrap cert** for enrollment and a
   per-device EK-bound cert for attestation (§3). We accept running a bootstrap CA
   for the uniform posture and a server-authoritative client↔device binding from
   first contact.
2. **Server pin** — the device pins the collector's server **SPKI** (survives leaf
   rotation), baked into the ZTP overlay. Carry two pins across a key rotation:
   ship the new pin in the overlay *before* rotating the key.
3. **Golden PCRs** — provisioned per firmware release by `provisioning/provision.sh`
   (they are a property of the firmware class, shared fleet-wide). Enrollment
   provisions only the per-device AK anchor and **fail-closes if the target class
   has no reference values yet**, so no device onboards straight into `warning`.
4. **Lifetimes** — `enroll_id`/`attest_id` are single-use, connection-bound,
   60–120 s. The per-device cert TTL is **a small multiple of the re-attest
   interval** (e.g. re-attest 15 min, cert TTL 24–72 h): one missed attestation
   never drops a healthy device, but sustained silence ages it out. Routine refresh
   is `POST /v1/attest/renew` (re-CSR over the live channel, no EK). The bootstrap
   cert TTL is finite and foundry-renewable, sized to the ZTP→enroll window.
   *(This supersedes the earlier "credential TTL < re-attest interval" note, which
   had the inequality backwards — a cert expiring faster than the re-attest cycle
   would always be expired.)*
5. **PEP boundary** — the collector stays a pure PDP/relay: it returns the signed
   EAR + tier and nothing more. A **separate PEP** independently verifies the EAR
   signature and owns the foundry/tailnet state writes. This spec stops at the EAR.

**Bootstrap cert granularity** — per-device, rendered from foundry (not a single
fleet-shared cert): foundry already renders the overlay per device, and it lets the
collector reject an EK presented on the wrong node's channel (§4 step 6).

### Resolved: the human gate is replaced by an ODM endorsement

Foundry is populated from a **digital artifact signed by the ODM** that binds each
shipped TPM's EK to its chassis serial and model. Foundry verifies the ODM
signature against a pinned ODM key and populates its expected inventory with **no
human interaction**; enrollment then authorizes a first-seen EK iff it is in that
inventory for its own serial/node (§4 step 2). This roots first-enrollment trust in
supply-chain provenance — strictly stronger than TOFU, and automatic. A human
approval survives only as an **exception path** for units with no manifest entry
(lab devices, RMA replacements before the manifest is updated).

This introduces one new dependency, speced separately (foundry-side, not this
protocol):

- **ODM artifact format & content** — proposed COSE_Sign1 over CBOR (matches the
  evidence bundle), carrying per device `{serial, model, ek_pub | ek_cert}` plus the
  ODM signature; final shape is bounded by what the ODM (Opengear) can actually
  emit.
- **ODM trust-root bootstrap** — how foundry obtains and pins the ODM signing
  key/CA (a one-time out-of-band key ceremony).
- **Lifecycle** — per-order/-shipment delivery, RMA/replacement updates, and
  revocation of a returned or compromised device.

Also deferred to implementation (not blocking the interface): bootstrap key storage
on the device (overlay file vs TPM-resident) and bootstrap cert revocation/rotation
mechanics.

## 10. Onboarding: issuing the connect-back bundle

A new box needs four things to connect back: the attestor binary, the
first-boot runner, a rendered config (collector URL, server SPKI pin) and a
bootstrap credential. The collector's **services listener** (operator CA, its
own port) issues all four as one download:

```
POST /v1/onboard            {"node_id": "...", "ek_sha256": "<64 hex>", "platform": "...",
                             "validity": "72h", "arch": "arm64", "format": "tar"|"json"}
  → 201 application/gzip    og-<node>.tar.gz  (X-Onboard-Fingerprint, X-Onboard-Not-After)
  → 201 application/json    the pieces, for an integrator that renders its own overlay
GET  /v1/onboard            every issued credential and its status
DELETE /v1/onboard/{fp}     revoke one before it is used
```

The bundle is the same layout `packaging/package-device.sh` produces, built
from the same `first-boot.sh` and config template, so the two are
interchangeable on the device.

### The credential

The bootstrap credential an onboarding bundle carries differs from the legacy
ZTP one in three ways, each enforced by the collector on `/v1/enroll/`:

| Property | Enforcement |
|---|---|
| **EK-bound** -- carries `urn:fluidstack:tpm:ek-sha256:<hash>` | `enroll/ek` compares the SAN with the EK the device offers; any other EK is refused with `bootstrap-ek-mismatch`. The hash comes from the ODM/foundry inventory or from `fs-tpm-attestor provision` on the box; with `--ek-allowlist` loaded, issuing for an EK outside the inventory is refused. |
| **Short-lived** -- at most 7 days (`admission.MaxBoundBootstrapValidity`) | minted with that cap; `enroll/ek` refuses a bound credential minted elsewhere with a longer life (`bootstrap-cert-invalid`); the chain check refuses it after `notAfter`. |
| **Single-use** -- enrols one device | consumed (by certificate fingerprint, persisted in `--onboard-file`, whether or not this collector issued it) just before `enroll/activate` pins the device; presented again it is refused with `bootstrap-credential-reused`. `enroll/activate` holds the credential for the length of the request, so two racing enrolments cannot both succeed. Issuing a second credential for the same node supersedes the first; an operator can revoke one outright. |

Stolen from a bundle, the credential is therefore worth one enrolment of one
specific TPM within one week -- and only until that TPM enrols. It still
authenticates only the *channel*: EK chain validation and credential
activation inside the channel are unchanged (§4).

Unbound credentials (`fs-bootstrap-cert` without `--ek-sha256`, the existing
ZTP overlays) keep working unless the collector runs with
`--require-bound-bootstrap`, which reports them as `bootstrap-unbound`.

### Detections added

`bootstrap-ek-mismatch` (critical), `bootstrap-credential-reused` (high),
`bootstrap-unbound` (medium) and `ak-not-bound` (critical), all in the enrol
phase; the dashboard's severity
table and `fs-dash-export` carry the same mapping. Issuance itself is recorded
as the event `enroll.onboard` / `issued` for the node.


## 11. Attestor delivery and the attestation schedule

**Delivery.** `enroll/activate` (and `attest/renew`) carry what the device is
running -- `attestor: {version, arch, sha256}` of its own executable -- and the
reply carries an `attestor` offer: the build the collector ships for that
architecture (`--attestor-bin arch=path`, hashed at startup) with `required`
true when the hashes differ or the device reported none. The device fetches it
from `GET /v1/attest/binary?arch=` with the per-device credential it was just
issued, verifies size and sha-256 against the offer, and with
`--install-attestor` renames it over its own executable (`first-boot.sh` does
this). A bring-up bundle can therefore carry any attestor that can enrol; the
box ends up running the build the collector expects, delivered over the same
pinned mTLS channel its evidence travels on. The collector never pushes: devices
dial out, the collector answers. Each delivery is the event `enroll.attestor`.

**Schedule.** After enrolment `first-boot.sh` runs
`fs-tpm-attestor schedule install --config fs-attestor.conf --every 60m`,
which installs a systemd oneshot service + timer (`OnUnitActiveSec=1h`,
persistent, randomised start) where systemd runs, a `/etc/cron.d/fs-tpm-attest`
entry where it does not, or prints the loop command
(`attest --config CONF --every 60m`) for a box with neither. Every run is
`attest --config CONF`: it reads the bundle's config, renews the credential
first when it is within 24 h of expiry (`--renew-before`), then attests. A
failed round is logged and the next one runs; the collector's record of missed
attestations is the finding, not a stopped device.
