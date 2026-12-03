# attestz: switch attestation into the TCG-TPM scheme

TPM-rooted remote attestation for network switches, using the OpenConfig
[attestz](https://github.com/openconfig/attestz) gRPC API that Arista EOS
implements natively from 4.36.0F (`enrollz`/`attestz`, served on the gNOI port
9339). The verifier side here is the attestz "switch owner"; the evidence it
collects is appraised by the existing [TCG-TPM scheme](../README.md) with no
scheme changes: a switch quote is a `TPM2_Quote` like any other, and the
bundle, trust-anchor and reference-value shapes are the ones the Opengear
connect-back path already uses.

```
                 enroll: GetIakCert / RotateOIakCert            provision AK anchor (CoRIM)
  switch  ◀──── gRPC :9339, mTLS (IDevID → oIDevID) ────  fs-attestz-bridge  ────▶  Veraison :9443
  (EOS attestz,                                                 │  ▲
   or fs-attestz-device)   attest: Attest(nonce, sha384, PCRs)  │  │ nonce / EAR
         ◀────────────────────────────────────────────────────  ▼  │
                                                      TPM2B_ATTEST → tcg-tpm bundle (CBOR)  ──▶  Veraison :8443
```

Why a bridge and not a collector mode: attestz devices never dial out; the
owner dials in. The Opengear collector is the opposite (devices connect back).
Same scheme, same Veraison, different direction, so a separate binary.

## Pieces

| path | what |
|---|---|
| `third_party/github.com/openconfig/attestz/` | the upstream protos, pinned; see `UPSTREAM.md` to bump |
| `gen.sh`, `pb/` | stub generation (Go committed; `./gen.sh python` for a Python switch agent) |
| `*.go` (package `attestz`) | verifier-side library: dial, enroll, attest, convert quote → bundle, local pre-verification |
| `certutil/` | X.509 helpers shared by both sides (issue over an existing key, serial binding, chain checks) |
| `device/` | switch-side reference server: both services, `Signer` interface, soft signer + tpm2-tools backend |
| `cmd/fs-attestz-bridge` | the verifier-side daemon/CLI (`enroll`, `attest`, `baseline`, `run`, `list`, `package`, `worklist`, `serve`, `packages`) |
| `cmd/fs-attestz-device` | the switch-side binary (lab sim, or an EOS extension on a switch without native attestz) |
| `packaging/` | per-device enrollment packages (attestz-native: config + trust material; attestz-device: binary + installer + one-shot issuance token) |
| `docs/dashboard-contract.md` | how the dashboard's Enrollment page requests packages and the bridge delivers them (incl. connect-back via the collector) |
| `sim/` | swtpm bring-up (`tpm-up.sh`) and the factory-style sim container |
| `deploy/` | the lab in containers: bridge image, package-runner "switch" image, compose file, PKI script ([deploy/README.md](deploy/README.md)) |
| `Makefile` | every build, test and lab step, each in a container; nothing runs on the host |
| `../verifier/` | Veraison client + CoRIM builders, shared with (eventually) the collector and baseline |

## Running it (containers only)

Nothing in this directory is built or run on the workstation. `make test`,
`make lint` and `make gen` run in a `golang` container with the repository
bind-mounted; `make build` produces the images; the bridge, the stand-in
switches and the one-shot commands run from `deploy/docker-compose.yml`
(`make up`, `make switch`, `make enroll NODES=...`, `make attest`, ...). See
[deploy/README.md](deploy/README.md) for the lab walk-through that was run end
to end against the dashboard and the lab Veraison.

## Trust model, in attestz terms

- **Vendor roots prove TPM residency.** The IAK and IDevID certs the switch
  presents chain to the vendor's device CA (Arista's). That chain is the only
  evidence the IAK lives in that switch's TPM; there is no EK credential
  activation in the vendor-cert flow. The bridge refuses to enroll without
  `--vendor-ca`.
- **Serial agreement.** IAK, IDevID and the reported `control_card_id` must
  all name the same control-card serial, and it must match the inventory.
- **Owner certs over the same keys.** oIAK and oIDevID are issued by our owner
  CA over the very public keys the vendor certified. The switch checks that
  before persisting them (`RotateOIakCert`); the bridge checks it before
  trusting a later quote. After enrollment the switch presents oIDevID for
  TLS, so our trust root for the fleet is our CA, not the vendor's.
- **The oIAK public key is the Veraison trust anchor**, provisioned at
  enrollment as the AK anchor CoRIM keyed by `node_id` + class, identical in
  shape to the collector's. Veraison does not know or care that the quote came
  from a switch.
- **Freshness is verifier-issued.** The nonce comes from the Veraison
  challenge-response session and must appear as the quote's qualifying data
  (`TPMS_ATTEST.ExtraData`). The scheme fails closed on a mismatch.
- **Pre-verification.** Before anything is relayed the bridge runs the
  scheme's three gates itself (signature by the enrolled oIAK, nonce, PCR
  binding) plus "the presented oIAK is the enrolled one". So an RMA'd
  supervisor shows up as "re-enroll", not as a verifier rejection.
- **Golden PCRs are per class** (model + EOS image), set by `baseline` under
  TOFU or from vendor reference values when Arista publishes them.

## Operator flow

```sh
# One owner CA for the fleet (lab: certutil.NewCA via fs-attestz-device init
# makes a vendor CA too). Production: an offline CA; only its cert is needed
# for `attest`, the key only for `enroll`.

# 1. Inventory (export from foundry/dcfab); see cmd/fs-attestz-bridge/inventory.go
cat switches.json
# 2. Enroll: verify vendor certs, issue owner certs, provision the AK anchor
fs-attestz-bridge enroll --inventory switches.json --state-dir ./state \
  --vendor-ca arista-device-ca.pem --owner-ca-cert owner.crt --owner-ca-key owner.key \
  --client-cert bridge.crt --client-key bridge.key \
  --provision-url https://veraison:9443 --veraison-ca veraison-root.pem \
  --veraison-client-cert v.crt --veraison-client-key v.key --replace-anchor-on-reenroll \
  --provision-signing-key corim-signer.key --provision-signing-cert corim-signer.crt  # or --provision-unsigned
# 3. Baseline a known-good switch of each class (TOFU; re-run per EOS upgrade)
fs-attestz-bridge baseline --force wdl2-leaf1a ... (same Veraison flags)
# 4. Attest on a schedule; EAR tiers go to --events-file for fs-dash-export
fs-attestz-bridge run --interval 1h --veraison-url https://veraison:8443 ... --events-file events.jsonl
```

`fs-attestz-bridge list` shows enrollment state per switch, including an
anchor that was never provisioned.

## Switch side

**Arista EOS 4.36.0F+**: nothing to install. Enable Measured Boot (Aboot
`securebootctl measuredboot`), the gRPC management API with an SSL profile,
and the enrollz/attestz services per the EOS 4.36.0F TOI "Support for
Enrollment and Attestation" (arista.com login). Point the inventory at
`[mgmt-addr]:9339`. The vendor CA bundle is Arista's device CA.

**Anything else** (an older EOS as an extension, a whitebox switch, the lab):
`fs-attestz-device` implements both services over a `Signer`:

- `--soft`: an in-process ECDSA P-384 key and deterministic PCR banks. Tests
  and the sim. Not a TPM.
- `--tpm <tcti> --ak-ctx <handle>`: tpm2-tools against the switch's TPM (or
  swtpm), the same way the Opengear attestor quotes. The AK must be an ECC
  P-384 restricted signing key; `sim/run-sim.sh` shows the creation commands.

`fs-attestz-device init` mints the vendor-style IAK/IDevID certs from a CA you
hold. That is a **lab stand-in** for the factory: on a real switch those certs
are provisioned at manufacture and the private keys never exist outside the
TPM. The device server persists owner certs to its state dir, which is what
`RotateOIakCert` means by "non-volatile".

To build a switch agent in another language, `./gen.sh python` emits gRPC
stubs from the same pinned protos; the server behaviour to match is in
`device/server.go`, and `device/server_test.go` is the conformance test.

## Enrollment packages from the dashboard

The Bare Metal Security dashboard's `/enrollment` page lists devices that hold
a TPM but expose no BMC/Redfish, and lets an operator request "the package to
run on this device" and download it once produced. The dashboard never reaches
the management network, so the bridge polls for requests and pushes the result
([docs/dashboard-contract.md](docs/dashboard-contract.md)). Three transports:

| transport | device | package | produced by |
|---|---|---|---|
| `attestz-native` | Arista EOS 4.36.0F+ | EOS config + owner CA + `verify.sh` | the bridge |
| `attestz-device` | a Linux box with a TPM 2.0 | `fs-attestz-device` + `install.sh` + single-use issuance token | the bridge |
| `connect-back` | Opengear CM8100, or any box running `fs-tpm-attestor` | the collector's onboarding bundle (EK-bound single-use bootstrap credential) | the TCG-TPM collector's `POST /v1/onboard`, relayed by the bridge |

```sh
# Issuance API: attestz-device packages obtain their IAK/IDevID here with the
# single-use token in their package. The bridge is their "vendor".
fs-attestz-bridge serve --issue-listen :9446 --issue-cert issue.crt --issue-key issue.key   --self-vendor-ca-cert self-vendor.crt --self-vendor-ca-key self-vendor.key --package-file packages.json

# Poll the dashboard, produce each requested package, push it back.
fs-attestz-bridge worklist --dashboard-url https://dashboard --token-file ingest.tok --site wdl2   --owner-ca-cert owner.crt --device-bin amd64=/opt/attestz-device/linux-amd64/fs-attestz-device --device-bin arm64=/opt/attestz-device/linux-arm64/fs-attestz-device   --issue-url https://bridge.lab:9446 --issue-ca issue-ca.crt --package-file packages.json   --onboard-url https://collector.lab:9445 --onboard-ca server-ca.crt   --onboard-client-cert services-operator.crt --onboard-client-key services-operator.key [--once]

# Or build one by hand from a local inventory (connect-back entries carry ek_sha256).
fs-attestz-bridge package --inventory switches.json --transport attestz-native --owner-ca-cert owner.crt --out ./packages wdl2-leaf1a
fs-attestz-bridge packages --package-file packages.json     # issuance tokens minted, used, expired
```

`--device-bin` takes `<arch>=<path>` entries (a bare path applies to `--arch`),
and each request is built for the arch on its device row; the bridge image
carries both Linux builds under `/opt/attestz-device/`. The `--onboard-*`
flags are read only when a connect-back request arrives; a collector that
cannot be reached leaves the request open for the next poll, while a refusal
(unknown EK, no attestor for the arch) is reported as failed. With
`--dashboard-url` + `--token-file`, every subcommand reads its inventory from
the dashboard instead of `--inventory` (attestz devices only: connect-back
devices are never dialled). Enrolling an attestz-device box needs
`--self-vendor-ca-cert` beside (or instead of) `--vendor-ca`.

## Known gaps (confirm against a real switch)

- **Nonce placement.** The spec says only "random nonce to be used for PCR
  quotes". This bridge requires it in `TPMS_ATTEST.ExtraData`, the natural
  `TPM2_Quote` qualifying data, and fails closed otherwise. Confirm on EOS.
- **Event log.** `eventlog_bytes` is carried but not used: the scheme
  appraises final PCR values against golden ones. Replaying the log would let
  us pinpoint which measurement drifted; that is a scheme extension.
- **EAT formats.** `ATTESTATION_FORMAT_EAT_JWT/CWT` are refused; only
  `TPM_RAW`. Veraison has EAT paths; wiring one is straightforward if a vendor
  only speaks EAT.
- **Standby supervisors.** Only the active card is enrolled and attested.
  The standby is reached through the active one in the spec; add a second
  inventory entry with a `slot` selection when needed.
- **Reference values.** No public Arista source of per-image PCR values was
  found. `baseline` (TOFU after Secure Boot verified the image) is the
  interim; swap in vendor CoRIMs when available.
- **HMAC-challenge enrollment** (switches without vendor certs) is not
  implemented; the device server returns `Unimplemented` for it.
