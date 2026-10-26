# Enrollment packages: dashboard ↔ bridge contract

The Bare Metal Security dashboard (hosted, internet) cannot reach the
management network, and never initiates a connection toward it. So "generate
the enrollment package for a device" is a worklist item: an operator requests
it in the dashboard, `fs-attestz-bridge worklist` (on a host that reaches the
devices, the collector and Veraison) polls, builds or fetches the package, and
pushes it back; the dashboard then serves the download to a signed-in
operator. Same shape as the SCV worklist.

The page covers devices that hold a TPM 2.0 but expose no BMC/Redfish: a TPM
quote is the only hardware-rooted evidence they can give. Three **kinds**, two
directions of travel (**transport**):

| kind | transport | who serves what | package |
|---|---|---|---|
| `arista-eos` | `attestz-native` | EOS 4.36.0F+ serves enrollz/attestz on :9339; the bridge dials in | EOS config snippet + owner CA + `verify.sh` |
| `linux-tpm` | `attestz-device` | `fs-attestz-device` runs on the box and serves attestz; the bridge dials in | static binary + `install.sh` + config + single-use issuance token |
| `linux-tpm` | `connect-back` | `fs-tpm-attestor` on the box dials the TCG-TPM collector | the collector's onboarding bundle: attestor + `first-boot.sh` + EK-bound single-use bootstrap credential |
| `opengear-cm8100` | `connect-back` | as above (the CM8100 is arm64 and dials out) | as above |

Transport is per device row; kind constrains it (`arista-eos` is always
`attestz-native`, `opengear-cm8100` always `connect-back`, `linux-tpm` either).

```
operator ──▶ dashboard  /enrollment  "Generate package"
                 │  enroll_packages(status=requested)
   bridge ──GET──┤  /api/enroll/worklist        (bearer ingest token)
   bridge ──GET──┤  /api/enroll/inventory       (bearer; attestz devices, the bridge's inventory)
   bridge ──POST─┤  /api/enroll/package         (bearer; the built tar.gz)
operator ◀──GET──┘  /api/enroll/<package id>/package   (session; download)
```

For `connect-back` the bridge does not build anything: it calls the collector's
onboarding API (`POST /v1/onboard` on the services listener, mTLS with an
operator credential) with the row's `node_id`, `ek_sha256`, `platform` and
`arch`, and relays the bundle it returns. The bootstrap credential inside is
bound to that EK and single-use; the collector records its fingerprint.

## Dashboard tables

`enroll_devices` — the devices to enroll (operator-entered now, dcfab/foundry
import later). `node_id` is the attestation identity (= Veraison instance =
`attest_devices.node_id`); `class` keys golden PCRs (`attest_golden_rims.class`).

| column | type | notes |
|---|---|---|
| id | uuid pk | |
| site_id | uuid → sites | |
| node_id | text unique | |
| kind | text | `arista-eos` \| `opengear-cm8100` \| `linux-tpm` |
| transport | text | `attestz-native` \| `attestz-device` \| `connect-back`; see the kind rule above |
| serial | text | control-card / chassis serial (attestz: what the IAK/IDevID bind to) |
| addr | text | `host:port` the bridge dials; required for attestz transports, null for connect-back |
| model, os_version | text | |
| class | text | default `<kind>/<model>/<os_version>` |
| arch | text | `amd64` \| `arm64`; default `arm64` for opengear-cm8100, else `amd64` |
| hash | text | `sha384` default |
| pcrs | int[] | default `{0,1,2,3,4,5,6,7}` |
| ssl_profile_id | text | attestz-native: passed to RotateOIakCert |
| server_name | text | attestz: TLS SNI / IDevID SAN override |
| ek_sha256 | text | connect-back: 64-hex sha-256 of the device EK public key (required) |
| platform | text | connect-back: recorded on the credential; default = kind |
| notes, created_by, created_at, updated_at | | |

`enroll_packages` — one row per request.

| column | type | notes |
|---|---|---|
| id | uuid pk | the `request_id` the bridge sees |
| device_id | uuid → enroll_devices cascade | |
| node_id | text | denormalised for history |
| status | text | `requested` → `built` \| `failed`; an older `requested` becomes `superseded` on a new request |
| requested_at, requested_by | | |
| built_at, builder_version | | |
| transport, arch | text | as built |
| filename, sha256, byte_size | | |
| s3_bucket, s3_key | text | when SCV_S3_BUCKET is set, prefix `enroll-packages/` |
| blob | bytea | fallback when no S3 |
| credential_expires_at | timestamptz | the single-use credential inside: issuance token (attestz-device) or bootstrap cert notAfter (connect-back) |
| fingerprint | text | connect-back: sha-256 fingerprint of the bootstrap cert (`X-Onboard-Fingerprint`), for revocation |
| notes, error | text | |

## Bearer routes (ingest token; outside the session wall)

Token scoping as `/api/worklist`: a site-scoped token sees only its site; an
unscoped token sees all and may pass `?site=<slug>`.

**GET `/api/enroll/inventory`** → the bridge inventory file shape (attestz
transports only; `mode` is derived: `attestz-native` → `native`,
`attestz-device` → `device`):
```json
{"switches":[{"node_id":"wdl2-leaf1a","addr":"[fc00::11]:9339","serial":"JPE22340123",
  "class":"arista-eos/DCS-7280CR3-32P4/4.36.2F","pcrs":[0,1,2,3,4,5,6,7],"hash":"sha384",
  "ssl_profile_id":"","server_name":"","mode":"native","kind":"arista-eos","transport":"attestz-native"}]}
```

**GET `/api/enroll/worklist`** → requests awaiting a build, all transports:
```json
{"packages":[{"request_id":"<uuid>","node_id":"...","kind":"linux-tpm","transport":"attestz-device",
  "mode":"device","serial":"...","addr":"...","class":"...","arch":"amd64","hash":"sha384",
  "pcrs":[0,1,2,3,4,5,6,7],"ssl_profile_id":"","server_name":"",
  "ek_sha256":"","platform":"","site":"wdl2","requested_at":"<iso>"}]}
```
(`mode` is `""` for connect-back; `addr` is `""` for connect-back.)

**POST `/api/enroll/package`** — the bridge's result for one request:
```json
{"request_id":"<uuid>","node_id":"...","status":"built","transport":"attestz-device","arch":"amd64",
 "builder_version":"fs-attestz-bridge/0.1.0","filename":"enroll-wdl2-leaf1a-attestz-device.tar.gz",
 "sha256":"<hex of the tar.gz>","package_b64":"<base64 tar.gz>",
 "credential_expires_at":"<iso>|null","fingerprint":"<hex>|null","notes":"..."}
```
or `{"request_id":..., "node_id":..., "status":"failed", "transport":"...", "error":"..."}`.
Response `200 {"stored":true,"package_id":"<uuid>"}`; a repeat for the same
request with the same sha256 is a no-op 200. Max body 48 MB. 404 for an
unknown request_id, 403 if the token's site is not the request's site, 409 if
the request is no longer `requested`.

## Session routes

- `/enrollment` — list, add, request/re-request, download.
- `GET /api/enroll/<package_id>/package` — the tar.gz, `Content-Disposition:
  attachment; filename="<filename>"`; S3 presigned redirect or bytea.
- `GET /enrollment/inventory.json` — same body as the bearer inventory route.

## Package contents

**attestz transports** (built by the bridge): root dir `enroll-<node_id>/`,
filename `enroll-<node_id>-<transport>.tar.gz`. Both carry `README.md`,
`owner-ca.crt` and `inventory-entry.json`.
- `attestz-native`: `eos-config.txt`, `verify.sh`.
- `attestz-device`: `fs-attestz-device` (static, for `arch`), `install.sh`,
  `fs-attestz-device.conf`, `bridge-services-ca.crt`, `issue-token` (0600,
  single use, ≤7 days). `install.sh` runs `fs-attestz-device init --issue-url
  ...`: the device generates its IAK (TPM or soft) and IDevID key, posts the
  public halves, and receives certs from the bridge's self-vendor CA. No CA
  private key ships. `RUN_FOREGROUND=1` execs the service instead of
  installing a unit.

**connect-back** (minted by the collector, relayed unchanged): root dir
`og-<node_id>/`, filename `og-<node_id>.tar.gz`: `fs-tpm-attestor`,
`first-boot.sh`, `fs-attestor.conf`, `bootstrap/bootstrap.{crt,key}` (the
EK-bound single-use credential; the only secret), `ek/`, `state/`. See
`scheme/tcg-tpm/packaging/README.md`.

## Bridge issuance API (attestz-device only)

`fs-attestz-bridge serve --issue-listen :9446 --issue-cert/--issue-key
--self-vendor-ca-cert/--self-vendor-ca-key --package-file packages.json`

**POST `/v1/issue`** `{"token":"...","serial":"...","iak_pub_pem":"...",
"idevid_pub_pem":"...","chassis_manufacturer":"...","chassis_part_number":"..."}`
→ `{"iak_cert_pem":"...","idevid_cert_pem":"...","vendor_ca_pem":"..."}`.
Token: random 32 bytes, base64url, stored by sha256 in packages.json with
node_id, serial, expiry, status (issued/consumed/revoked). One use.

## Collector onboarding API (connect-back only)

The bridge's `worklist` needs `--onboard-url https://collector.lab:9445
--onboard-ca <server CA> --onboard-client-cert/--onboard-client-key <services
operator credential>`; `--onboard-validity` (default the collector's). It
POSTs `{"node_id","ek_sha256","platform","arch","format":"tar"}` and relays
the `201 application/gzip` body, taking `credential_expires_at` from
`X-Onboard-Not-After` and `fingerprint` from `X-Onboard-Fingerprint`.
