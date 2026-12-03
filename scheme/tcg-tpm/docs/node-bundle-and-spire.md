# Node enrollment bundle and SPIRE node attestation

A Linux node with a TPM is registered by running one file on it. After that,
SPIRE issues the node its identity only on a fresh TPM quote that Veraison has
appraised. Both halves reuse the TCG-TPM collector: the bundle is an onboarding
credential, and SPIRE asks the collector to appraise each quote.

```
operator ──spdmprobe bundle──► Foundry (ek_cert_hash)
    │                     └──► collector POST /v1/onboard (format "script")
    ▼                            records {bootstrap cert sha256, node, EK}
enroll-<node>.sh ──sudo sh──► node: fs-tpm-attestor provision + enroll
                                  └► per-node cert (enrollment CA, EK SAN)
SPIRE agent (veraison plugin) ──► SPIRE server (veraison plugin)
    quote(nonce) ◄── challenge ◄── collector POST /v1/spire/challenge
    evidence ─────────────────────► collector POST /v1/spire/evidence ─► Veraison
                                   ◄── tier, node, EK ─── agent SVID
```

## 1. Generating the bundle

`spdmprobe bundle` (fsattest, Go and Python) builds one bundle for one node:

```sh
FOUNDRY_TOKEN=... spdmprobe bundle --node <hostname> --site <site> \
  --collector https://collector:9444 --services-cert svc.crt --services-key svc.key \
  --collector-pin <hex SPKI sha-256> [--arch amd64] [--platform <class>] [--validity 72h] \
  [--ek-sha256 <hex>] [--out enroll-<node>.sh]
```

1. Reads the machine from Foundry (`MachineByHostname`, site-scoped, then the
   machine by id, because the list view may leave fields out). The EK hash is
   the machine's `ek_cert_hash` (sha-256 of the EK certificate DER). No
   `ek_cert_hash` means no bundle: the command fails and names the node.
   `--ek-sha256` may be given as well; it must equal Foundry's value. Foundry
   auth comes from the environment, never a flag: `FOUNDRY_TOKEN` (a bearer
   token), or `FOUNDRY_CLIENT_ID` and `FOUNDRY_CLIENT_SECRET` for a
   client-credentials token.
2. Calls the collector's services listener, `POST /v1/onboard` with
   `{"node_id", "ek_sha256", "platform", "arch", "validity", "format": "script"}`,
   over mTLS (TLS 1.3) with a services client cert, the collector pinned by
   SPKI and redirects refused. `--arch` defaults to `amd64`; the collector
   needs a matching `--attestor-bin amd64=...`.
3. Writes the returned script with mode 0700 (default
   `enroll-<node>.sh`, never over an existing file) and prints the node, EK
   hash, bootstrap cert fingerprint and `not_after`, which the collector
   returns in the `X-Onboard-Fingerprint` and `X-Onboard-Not-After` headers.

The collector records the bootstrap cert fingerprint against the node and EK
before it returns, so Veraison's side knows both the bundle's TLS credential
and the target's EK before the node calls in. Issuing a new bundle for a node
supersedes the old one; `DELETE /v1/onboard/{fingerprint}` revokes one.

## 2. The script

`format: "script"` returns `enroll-<node>.sh` (`Content-Type:
text/x-shellscript`): a POSIX `sh` header (`packaging/enroll-header.sh.in`)
followed by a gzip tar of the existing bundle, rooted at `<node>/` (attestor
for `arch`, `first-boot.sh`, config, bootstrap cert and key). The header
carries the payload's sha-256 and its byte offset.

```sh
sudo sh enroll-<node>.sh [--prefix /opt/fs-tpm] [--check] [--force] [--tpm-device /dev/tpmrm0]
```

It runs, failing closed at each step:

1. Root, the TPM device (`/dev/tpmrm0` unless `--tpm-device`) and tpm2-tools
   present; the bootstrap credential not expired (`--check` only warns).
2. Refuses a node that is already enrolled (`<prefix>/<node>/state/client.crt`
   exists) unless `--force`. Copies the payload once, checks its sha-256, and
   unpacks that copy to `<prefix>/<node>` (default `/opt/fs-tpm`): dirs 0700,
   the bootstrap key and config 0600, owned by root.
3. `first-boot.sh` runs `provision --bootstrap-cert`. The EK certificate's hash
   (certificate DER or SPKI, either may be the bound value) must equal the one
   the bootstrap credential is bound to; this is checked before any persistent
   handle is written, so a bundle for another node changes nothing on the TPM
   and never presents its credential. A persistent handle already holding this
   TPM's EK, or a restricted signing key at the AK handle, is reused; a handle
   holding anything else is an error that says how to free it.
4. `enroll`, then `schedule install`.

`--check` stops after step 3 and spends nothing: the credential is not
presented (the EK and AK are persisted, which a later run reuses). The
bootstrap key is the only secret in the file; it is single-use, bound to the
EK, and lasts at most 7 days.

## 3. SPIRE node attestation (`veraison` plugin)

A SPIRE NodeAttestor pair. The agent proves the TPM afresh on every
attestation; the server decides nothing itself and asks the collector.

The plugins are their own Go module, `scheme/tcg-tpm/spire` (binaries
`veraison-agent` and `veraison-server`, SDK `spire-plugin-sdk` v1.16.0), which
shares the `wire`, `bundle` and `admission` packages with the collector.

Agent plugin config: `client_cert`, `client_key` (the enrolled per-node
credential, re-read on every attestation so a renewal is picked up), `tpm`
(default `device:/dev/tpmrm0`), `ak_ctx` (default `0x81010002`), `pcrs`
(default `sha256:0,1,4,15`), `attestor` (default
`/usr/local/bin/fs-tpm-attestor`, which makes the quote) and `readpublic`
(default `tpm2_readpublic`, which reads the AK public key).

```hcl
NodeAttestor "veraison" {
  plugin_cmd = "/opt/spire/plugins/veraison-agent"
  plugin_data {
    client_cert = "/opt/fs-tpm/<node>/client.crt"
    client_key  = "/opt/fs-tpm/<node>/client.key"
    tpm         = "device:/dev/tpmrm0"
    ak_ctx      = "0x81010002"
    pcrs        = "sha256:0,1,4,7"
    attestor    = "/opt/fs-tpm/<node>/fs-tpm-attestor"
  }
}
```

Server plugin config: `collector_url` (the services listener),
`collector_pins` (list of hex SPKI sha-256; the collector is trusted by pin
alone), `services_cert`, `services_key`, `enrollment_ca` (bundle), `ear_key`
(required), `min_tier` (`affirming`, the default, or `warning`) and `timeout`
(default `60s`).

`ear_key` is Veraison's EAR verification key, pinned: the
`ear-verification-key` member of `GET /.well-known/veraison/verification`. It
is either an inline JWK on one line (SPIRE re-serializes `plugin_data`, so a
multi-line heredoc does not survive) or the path of a file holding a JWK, a
copy of the whole well-known document, or a PEM public key. EC P-256 (ES256),
P-384, P-521 and Ed25519 keys are accepted; a private key is refused.

```hcl
NodeAttestor "veraison" {
  plugin_cmd = "/opt/spire/plugins/veraison-server"
  plugin_data {
    collector_url  = "https://collector:9445"
    collector_pins = ["<hex SPKI sha-256>"]
    services_cert  = "/etc/spire/veraison/services.crt"
    services_key   = "/etc/spire/veraison/services.key"
    enrollment_ca  = "/etc/spire/veraison/enrollment-ca.crt"
    ear_key        = "/etc/spire/veraison/verification-well-known.json"
    min_tier       = "affirming"
  }
}
```

Exchange (one SPIRE attestation stream; every message is JSON, decoded
strictly):

1. Agent sends `{"cert_chain_pem": "..."}`, leaf first.
2. Server checks the leaf chains to `enrollment_ca` as a client certificate,
   is a TPM cert (node-id and EK SANs, no kind SAN) and is unexpired, then
   calls `POST /v1/spire/challenge {"node_id", "cert_sha256"}`. The collector
   refuses unless that cert is the one pinned for the node and the node is a
   TPM device (`unpinned-client`, `credential-mismatch`, `host-kind-mismatch`).
   It opens a Veraison session; response `{"attest_id", "nonce_b64",
   "expires_at"}`.
3. Server sends the challenge `{"attest_id", "nonce_b64"}`.
4. Agent runs `fs-tpm-attestor quote` over `pcrs` with the nonce as
   `ExtraData`, reads the AK public key, and replies
   `{"evidence_b64": "<TCG-TPM bundle CBOR>", "signature_b64": "...",
   "ak_pub_pem": "..."}`, where the signature is by the client key over
   `"fluidstack-spire-v1\0" || attest_id || "\0" || nonce` (ECDSA over its
   SHA-256, ASN.1; RSA-PSS over its SHA-256; or Ed25519 over the message).
5. Server verifies that signature with the leaf's key, then calls
   `POST /v1/spire/evidence?attest_id=<id>` with
   `{"evidence_b64", "ak_pub_pem"}`. The collector re-checks the pin (it may
   have moved since the challenge), then checks the bundle's node is the
   challenge's (`spire-node-mismatch`), the quote's `ExtraData` is the session
   nonce (`spire-nonce-mismatch`), and the AK is the one bound to the EK: the
   offered key's SPKI sha-256 equals the AK fingerprint pinned at enrollment
   and the quote verifies under it (`spire-ak-mismatch`). It then relays the
   CBOR to Veraison, records the EAR as the node's latest endorsement, and
   returns `{"tier", "ear", "node_id", "ek_sha256", "platform"}` with `node_id`,
   `ek_sha256` and `platform` from the pin.
6. Server checks `node_id` and `ek_sha256` are the certificate's, then takes
   the verdict from the EAR, not from `tier`. `ear` is Veraison's answer
   verbatim (its session object, or the bare JWT); the server extracts the
   JWT and checks that
   - its signature verifies under `ear_key`;
   - its `eat_nonce` (base64url) is the nonce of step 2, the session nonce
     the quote was made over;
   - it has at least one submodule, each with a status.

   Every submodule's status must be at or above `min_tier`; one below fails
   attestation. Otherwise the agent ID is
   `spiffe://<trust domain>/spire/agent/veraison/<node_id>`, `can_reattest` is
   set, and a reattestation repeats the whole exchange.

Selectors (type `veraison`; the format of each is fixed, and registration
entries depend on it):

| Selector | Value |
|---|---|
| `veraison:node_id:<id>` | node id from the per-node certificate |
| `veraison:ek_sha256:<hex>` | EK fingerprint from the certificate, lower-case hex |
| `veraison:tier:<tier>` | the lowest status of any EAR submodule: `affirming` or, under `min_tier = "warning"`, `warning` |
| `veraison:platform:<class>` | the platform class pinned at enrollment; present when the pin has one |
| `veraison:submod:<name>:<tier>` | one per EAR submodule, for example `veraison:submod:TCG-TPM:affirming` |

Node and workload SPIFFE IDs beyond the agent ID come from registration
entries that select on these selectors, for example a node alias
`-node -selector veraison:tier:affirming`.

### Provisioning to a Veraison that takes only signed CoRIMs

A Veraison with `require-signed-corim` refuses `application/rim+cbor` with
415. The collector (AK anchors at enrollment), `fs-tpm-baseline` (golden
PCRs) and `fs-attestz-bridge` (through `verifier.Client`) therefore sign
every CoRIM as COSE_Sign1, as `corimtool sign-corim` does, and post it as
`application/rim+cose; profile="tag:fluidstack.io,2026:veraison/tcg-tpm"`:

- `--provision-signing-key`, `--provision-signing-cert`: the signer (package
  `corimsign`; any `crypto.Signer`, so a KMS- or HSM-held key fits behind the
  same interface; the file key is the one wired today). The certificate,
  followed by any intermediates, travels in `x5chain` and must chain to a
  CoRIM CA Veraison trusts.
- `--provision-unsigned`: post unsigned, only to a Veraison that accepts it.
  With `--provision-url` set, one of the two is required.
- `--provision-user`, `--provision-password-file`: HTTP basic auth, when the
  provisioning service asks for it (the lab chart's `provisioner`).
- Collector only: `--provision-pin` / `--provision-ca` trust the
  provisioning service separately from verification (default: the
  `--veraison-*` values).

A refused CoRIM comes back as HTTP 200 with `{"status":"failed"}`; every
client treats anything but success as failure, so enrollment and baselining
fail closed.

Re-enrollment: Veraison's store keeps the first CoRIM under a manifest ID and
refuses a second one, identical or not, unless its `force` option is on, and
the provisioning API has no withdraw. AK anchors are therefore submitted under
a fresh manifest ID per enrollment (the default). The scheme finds a node's
anchors by its instance (the node id), not by manifest ID, and verifies
against any of them, so a re-enrolled node resolves as before; which AK is
current is decided by the collector's pin, which every `/v1/spire/evidence`
and attest checks. `--replace-anchor-on-reenroll` (one manifest ID per node)
is only for a store with `force` on; against any other it fails with that
explanation.

Both `/v1/spire/*` routes are on the services listener (services client certs
only). `attest_id` is single-use, lives `--attest-ttl` (default 2m), is bound
to the node and cert it was issued for and to the services client that asked,
and is not accepted on any other route. Detections are recorded as
`spire.challenge` / `spire.evidence` events; a successful appraisal is a
`spire.evidence` event with its tier.

`scheme/tcg-tpm/spire/e2e/run.sh` runs the exchange in containers: SPIRE
1.16.0 and swtpm nodes enrolled through the collector, appraised by the lab
Veraison running the TCG-TPM scheme (signed CoRIMs, pinned EAR key), or with
`VERAISON=fake` by a stand-in verifier. It shows an enrolled node accepted, an
unpinned certificate refused, a node whose PCR moved after baselining refused
below `min_tier`, and a node re-enrolled on the same TPM still accepted.
