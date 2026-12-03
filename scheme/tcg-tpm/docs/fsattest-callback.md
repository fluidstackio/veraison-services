# fsattest connect-back

fsattest collects SPDM signed measurements from a node's BMCs. In connect-back
mode it dials the TCG-TPM collector the way the Opengear attestor does: mTLS to
a pinned collector, a nonce from a Veraison session, the evidence relayed to
Veraison's SPDM scheme, and the EAR returned. Both sides implement this page.

## Identity

An fsattest host has no TPM proof. It uses the same two credential tiers as an
Opengear device, without credential activation:

| Credential | Issued by | SANs | Accepted on |
|---|---|---|---|
| host bootstrap cert | bootstrap CA | `urn:fluidstack:tpm:node-id:<host>`, `urn:fluidstack:kind:spdm-host` | `POST /v1/enroll/host` only |
| per-host cert | enrollment CA | `urn:fluidstack:tpm:node-id:<host>`, `urn:fluidstack:kind:spdm-host` | `/v1/spdm/*` only |

- The host generates its key; the collector signs a CSR and sets the SANs
  itself, ignoring any in the CSR.
- A host bootstrap credential is single-use and lasts at most 7 days, always
  (it has no EK to bind to). Enrollment consumes it before the cert is issued.
- A bootstrap or client cert carrying both the kind SAN and an EK SAN is
  refused. TPM routes refuse kind `spdm-host`; `/v1/spdm/*` and
  `/v1/enroll/host` refuse anything else.
- The per-host cert is pinned in the registry (node id to cert fingerprint, no
  EK), and checked on every `/v1/spdm/*` request.

## Transport

TLS 1.3 (the collector refuses anything older), the host is the client and pins the collector's SPKI SHA-256 (one or
more pins, for rotation), optionally also checking a CA. Redirects are refused.
Control request bodies are JSON (one value, no unknown fields); a client
ignores response fields it does not know, so a response can gain fields.
Evidence is the
fsattest CBOR bundle, `application/vnd.fluidstack.spdm-evidence+cbor`.
Errors are `{"error": "...", "detection": {...}?}` with a 4xx or 5xx status.

## Endpoints

`POST /v1/enroll/host` (host bootstrap cert)
: request `{"csr_pem": "...", "agent": "fsattest/<version>"}`. `agent` is
  optional, logged only, and 1-128 of `[A-Za-z0-9._:/+-]` starting
  alphanumeric.
: response `{"client_cert_pem": "..."}`
: A spent, revoked or in-use credential is `403` with
  `bootstrap-credential-reused`; a node already pinned as a TPM device is `403`
  with `host-kind-mismatch`. A refused request does not spend the credential.

`POST /v1/spdm/renew` (per-host cert)
: request `{"csr_pem": "..."}` (no other fields)
: response `{"client_cert_pem": "..."}`. Same node, new key; the pin moves to
  the new cert.

`GET /v1/spdm/challenge` (per-host cert)
: response `{"attest_id": "...", "nonce_b64": "<32 bytes, standard base64>", "expires_at": "<RFC 3339, UTC>"}`.
  One Veraison session per target. `attest_id` is single-use, expires within
  minutes, and is bound to the cert that asked for it.

`POST /v1/spdm/evidence?attest_id=<id>` (per-host cert, CBOR body, at most 1 MiB)
: `Content-Type` must be `application/vnd.fluidstack.spdm-evidence+cbor`
  (else `415`); a larger body is `413`. An unknown, used, expired or
  other-connection `attest_id` is `403`; the id is spent whatever the outcome.
: The bundle must be one CBOR map whose keys are untagged integers, with no
  duplicate keys and nothing after it; key 3 `node_id` a non-empty text string,
  key 4 `target_id` a text string of 1-256 of `[A-Za-z0-9._:/+@-]`, key 9
  `nonce` a non-empty byte string; every value must be valid CBOR (UTF-8 text
  included). Otherwise `400`.
: The collector then checks, before relaying: `node_id` equals the channel's
  node id; `nonce` equals the session nonce. Any mismatch is a detection and a
  409.
: response `{"ear": <EAR as returned by Veraison>, "tier": "affirming|warning|contraindicated|none", "target_id": "..."}`

## Detections

| Kind | Severity | When |
|---|---|---|
| `spdm-node-mismatch` | high | bundle `node_id` is not the channel's node |
| `spdm-nonce-mismatch` | high | bundle nonce is not the session nonce |
| `host-kind-mismatch` | high | a host cert on a TPM route, or a TPM cert on an SPDM route |

The existing bootstrap detections (`bootstrap-credential-reused`, …) apply to
host bootstrap credentials too.

## fsattest configuration

One JSON document, version 1:

```json
{
  "version": 1,
  "node_id": "wdl101-b300-mach1",
  "collector": {
    "url": "https://collector.example:9443",
    "server_pins": ["<hex sha-256 of SPKI>"],
    "ca_pem": ""
  },
  "state_dir": "/var/lib/fsattest",
  "bootstrap": {"cert_pem": "...", "key_pem": "..."},
  "bmcs": [
    {"address": "fd00::1", "pin_sha256": ["<hex>"], "ca_pem": "", "server_name": "",
     "insecure": false, "targets": [], "secret_path": "/etc/fsattest/bmc"}
  ],
  "every": "60m",
  "not_after": "2027-01-01T00:00:00Z",
  "config_keys": ["<base64 Ed25519 public key>"],
  "remote": {"url": "https://config.example/fsattest/wdl101-b300-mach1.json"}
}
```

BMC passwords never appear in the config; `secret_path` names a directory
holding `username` and `password`, as `--secret-path` does today.

### Sources, in order

Each later source overrides the fields it sets.

1. **Embedded.** A config appended to the binary:
   `<document><uint64 little-endian length of document><"FSATTCFG">`. Trusted as
   the binary is. Made with `spdmprobe callback embed`.
2. **Local file** (`--config PATH`). Plain JSON or a signed envelope; an
   envelope is verified.
3. **Remote** (`remote.url`, or `--config https://…`). HTTPS only. Must be a
   signed envelope, verified against `config_keys` from sources 1–2 or
   `--config-key`. Must carry `not_after` in the future. May not set
   `bootstrap`, `config_keys`, `state_dir` or `remote`: a remote document can
   redirect collection, never take over the host's identity or its trust.

### Signed envelope

```json
{"payload": "<base64 of the config JSON bytes>", "signature": "<base64 Ed25519 over those bytes>", "key_id": "<hex sha-256 of the public key, first 16 chars>"}
```

The signature covers the exact payload bytes; nothing is canonicalised.
`spdmprobe callback sign` makes one, `callback keygen` makes a key pair.
