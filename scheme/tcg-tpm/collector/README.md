# TCG-TPM collector

`fs-tpm-collector` is the connect-back gateway: an **mTLS server** that enrolls
Opengear CM8100 devices and relays their TPM evidence to Veraison, and does the
same for fsattest SPDM hosts (see [fsattest hosts](#fsattest-hosts-spdm)). Devices dial
*in*; the collector holds the enrollment authority and the pin registry, and knows
where Veraison is. The device holds only its TPM and its own key.

See [`../docs/connect-back-protocol.md`](../docs/connect-back-protocol.md) for the
wire protocol and [`../docs/device-identity-and-enrollment.md`](../docs/device-identity-and-enrollment.md)
for the trust model.

## What it does

One HTTPS listener, two client-cert tiers authorized per route (see
[../admission](../admission)):

**Enrollment** (`/v1/enroll/*`, bootstrap / IDevID client cert):
1. `POST /v1/enroll/ek` — chain the device's EK cert to the ST TPM CA, check an
   EK-bound bootstrap credential names this EK and is unspent, optionally check
   the EK against the endorsement inventory, check the AK name against the AK's
   TPM public area, and return a [credential-activation](../credactivation)
   challenge.
2. `POST /v1/enroll/activate` — verify the recovered secret (the AK is live on that
   EK), sign the device's CSR into a per-device EK-bound cert, spend a bound
   bootstrap credential, and pin the device.
3. `POST /v1/enroll/log` — store the device's signed enrollment transcript, if
   it is signed by the credential just pinned for that node.

**Attestation** (`/v1/attest/*`, per-device client cert, pinned):
4. `GET /v1/attest/challenge` — open a Veraison session, return its nonce.
5. `POST /v1/attest/evidence` — bind the bundle to the channel, relay the quote,
   return the EAR.
6. `POST /v1/attest/renew` — re-sign a fresh per-device cert from a new CSR; no
   credential activation, because the live mTLS channel already proves the device
   holds its key.
7. `GET /v1/attest/binary?arch=` — the attestor build offered at activate/renew.

`enroll_id` / `attest_id` are single-use, short-lived (`--enroll-ttl`,
`--attest-ttl`, at most 1h), and bound to the client certificate they were
issued to; at most 10,000 of each are open at once. Every failure is fail-closed
and security failures emit a detection.

### Binding the AK

Credential activation proves the TPM holds an object with the AK *name* the
device sent. When the device also sends the AK's TPM public area
(`ak_public_b64`), the collector checks that the name is that area's name, that
the area holds the offered `ak_pub_pem`, and that the key is a restricted,
TPM-resident signing key; a mismatch is an `ak-not-bound` detection. Without
the public area the name is not tied to the offered key, so the collector
refuses such an enrolment (`ak-not-bound`). `--require-ak-public=false` accepts
it, for a lab running an older attestor; the collector logs a warning when it is
off.

### Bootstrap credentials

A bootstrap credential that carries an `ek-sha256` SAN is EK-bound: it enrols
only the TPM it names (by EK public key or EK certificate hash) and only once.
Use is recorded in `--onboard-file` whoever minted the credential; without the
file, single use does not survive a restart. A bound credential valid for more
than seven days is refused. `--require-bound-bootstrap` refuses unbound ones.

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
  --provision-signing-key ./pki/corim-signer.key \  # COSE_Sign1 (rim+cose); or --provision-unsigned
  --provision-signing-cert ./pki/corim-signer.crt \
  --cert-validity      72h
```

Without `--ek-allowlist`, EK endorsement checking is **disabled** (lab only) and the
collector logs a warning: a genuine ST TPM enrolls without the supply-chain check.
The allowlist holds one 64-hex SHA-256 per line; a malformed line stops startup.
`--veraison-pin` (SPKI SHA-256) is the "no other trust" path to Veraison;
`--veraison-ca` verifies by CA bundle instead; with both, the server must pass
both. Session URLs Veraison returns must stay on the `--veraison-url` host, and
redirects are not followed.

The bootstrap CA must not contain the enrollment CA (startup refuses it): the
tiers are told apart by CA alone. Every listener, and the client the collector
dials Veraison and provisioning with, is TLS 1.3 only. Each listener bounds header, body and response
times (10s / 1m / 5m), request bodies are capped at 1 MiB, and JSON bodies must
be one object with no unknown fields.

## fsattest hosts (SPDM)

A node with no TPM proof, an fsattest host collecting SPDM measurements from
its BMCs, uses the same two tiers without credential activation. The contract,
shared with the fsattest client, is
[`../docs/fsattest-callback.md`](../docs/fsattest-callback.md).

Its credentials carry the node-id SAN and `urn:fluidstack:kind:spdm-host`, never
an EK SAN; a certificate with both is refused everywhere. TPM routes refuse a
host credential and host routes refuse a TPM one, with a `host-kind-mismatch`
detection; a host cannot enrol over a node pinned as a TPM device, nor the
reverse.

1. `POST /v1/enroll/host` (host bootstrap cert) signs the host's CSR. The
   bootstrap credential lasts at most 7 days and is single-use whoever minted
   it: it is claimed for the request, refused if spent or revoked
   (`bootstrap-credential-reused`), and consumed before the certificate is
   returned. The host is pinned by certificate fingerprint alone.
2. `POST /v1/spdm/renew` re-signs from a fresh CSR; the pin moves to the new cert.
3. `GET /v1/spdm/challenge` opens one Veraison session (one per target) and
   returns `{attest_id, nonce_b64, expires_at}`. The nonce must be 32 bytes.
   SPDM `attest_id`s are a separate table from TPM ones.
4. `POST /v1/spdm/evidence?attest_id=` takes the fsattest CBOR bundle
   (`Content-Type: application/vnd.fluidstack.spdm-evidence+cbor`, at most
   1 MiB, else 415 / 413). The collector reads keys 3 (`node_id`), 4
   (`target_id`) and 9 (`nonce`) from a map with untagged integer keys and no
   duplicates; a `node_id` other than the channel's is `spdm-node-mismatch`, a
   nonce other than the session's `spdm-nonce-mismatch` (409). It relays the
   bundle with the same media type and returns `{ear, tier, target_id}`.

Mint a lab host bootstrap credential with
`fs-bootstrap-cert --host --node-id <host> ...` (7 days unless `--days` is lower).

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

The CoRIM is signed as COSE_Sign1 with `--provision-signing-key` and
`--provision-signing-cert` (the certificate, then any intermediates, chaining to
a CoRIM CA Veraison trusts) and posted as `application/rim+cose`; a Veraison with
`require-signed-corim` takes nothing else. `--provision-unsigned` posts it bare
instead, for a Veraison that accepts that; one of the two is required with
`--provision-url`. `--provision-user` and `--provision-password-file` add HTTP
basic auth; `--provision-pin` / `--provision-ca` trust the provisioning service
separately from verification. Each enrolment submits the anchor under a fresh
manifest ID, because Veraison's store refuses a second CoRIM under an existing
one and has no withdraw; the scheme finds anchors by node id, and the pin decides
which AK is current. `--replace-anchor-on-reenroll` keys the ID by node instead
and needs the store's `force` option.

## Onboarding

With `--bootstrap-ca-key`, the services listener also serves `POST /v1/onboard`,
`GET /v1/onboard` and `DELETE /v1/onboard/{fingerprint}`: an operator asks for a
bring-up bundle (attestor, `first-boot.sh`, rendered config and an EK-bound
bootstrap credential) for one node and EK, lists issued credentials, or revokes
one. Issuing for a node supersedes its previous credential. The node id,
platform and collector URL are rendered into a shell-sourced config, so they are
restricted to characters that are inert there. Needs `--public-url`,
`--packaging-dir` and at least one `--attestor-bin arch=path`; validity
defaults to `--onboard-default-validity` and is capped by
`--onboard-max-validity` (at most 168h).

The request body is `{"node_id", "ek_sha256", "platform", "arch", "validity",
"collector_url", "format"}`. `arch` picks the `--attestor-bin` build (default
`arm64`; Linux compute nodes take `amd64`). `format` is one of:

- `tar` (default): `og-<node>.tar.gz`, the bundle for an Opengear-style box.
- `script`: `enroll-<node>.sh`, the same bundle (rooted at `<node>/`) behind a
  POSIX `sh` header (`packaging/enroll-header.sh.in`) that checks root, the TPM
  device, tpm2-tools and the payload's sha-256, unpacks to
  `<prefix>/<node>`, refuses an enrolled node unless `--force`, and runs
  `first-boot.sh`. `--check` stops after `provision`, which compares the TPM's
  EK with the credential's binding, so nothing is spent. `spdmprobe bundle`
  (fsattest) asks for this format with the EK hash from Foundry. See
  [`../docs/node-bundle-and-spire.md`](../docs/node-bundle-and-spire.md).
- `json`: the credential and settings, for an integrator that builds its own.

Every format records the credential before it is returned and sets
`X-Onboard-Fingerprint` and `X-Onboard-Not-After`.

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
- `GET /v1/devices/{node}/spdm` — `{"targets": [...]}`, the latest stored EAR
  for each SPDM target of an fsattest host (same record shape plus `target_id`).
  Each target is kept separately, so one host's targets never overwrite each
  other. `404` if the host has none.
- `GET /v1/devices` — a `{"devices": [...]}` summary (`node_id`, `target_id` for
  an SPDM target, `tier`, `at`) of every recorded attestation, for a dashboard
  or PEP.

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
