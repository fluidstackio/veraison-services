# Device packaging (CM8100 bring-up bundle)

`package-device.sh` builds a **per-device bundle** so an Opengear CM8100 ships
ready to provision its TPM and enrol against the [collector](../collector) with a
single command on the device. It is step 2 of the Opengear onboarding: foundry
renders the inputs, this packager assembles them, and `first-boot.sh` runs the
attestor on the box.

It is a **bundle packager, not an embed step**: the bootstrap credential and the
server pin ride *alongside* the binary as a config overlay, never baked into it
(see [Overlay model](#overlay-model) below).

## Bundle contents

```
og-<node-id>/
├── fs-tpm-attestor          # cross-compiled device attestor (0755)
├── first-boot.sh            # one-command provision + enroll runner (0755)
├── fs-attestor.conf         # rendered per-device config overlay (0600)
├── bootstrap/
│   ├── bootstrap.crt        # per-device bootstrap cert, PEM (0644)
│   └── bootstrap.key        # per-device bootstrap key, PEM (0600)  <-- the only secret
├── ek/
│   └── ek.crt               # device EK cert: pre-staged, or written here by `provision`
└── state/
    ├── client.crt           # issued EK-bound client cert (written on the device at enroll)
    └── client.key           # device-held client key (generated on the device; 0600)
```

Emitted as `og-<node-id>.tar.gz` (and the staging directory), or just the
directory with `--no-tar`. The bootstrap key and the rendered config are kept
`0600`; `tar` preserves those modes.

## Inputs

Flags, or the matching environment variable:

| Flag | Env | Required | Meaning |
|---|---|---|---|
| `--node-id` | `NODE_ID` | yes | stable device identity (foundry node-id / chassis serial); becomes the bundle name |
| `--collector-url` | `COLLECTOR_URL` | yes | collector base URL, e.g. `https://collector:9443` |
| `--server-pin` | `SERVER_PIN` | yes | collector server SPKI, hex sha-256 (64 hex chars) |
| `--bootstrap-cert` | `BOOTSTRAP_CERT` | yes | per-device bootstrap cert PEM, from `cmd/fs-bootstrap-cert` |
| `--bootstrap-key` | `BOOTSTRAP_KEY` | yes | per-device bootstrap key PEM, from `cmd/fs-bootstrap-cert` |
| `--attestor-bin` | `ATTESTOR_BIN` | yes | cross-compiled `fs-tpm-attestor` (built with `make GOARCH=arm64` in `../attestor`) |
| `--platform` | `PLATFORM` | no | firmware class, e.g. `opengear-cm8100/25.11.2` |
| `--ek-cert` | `EK_CERT` | no | pre-extracted device EK cert to stage; omit and `provision` extracts it on the device |
| `--out-dir` | `OUT_DIR` | no | output directory (default: current directory) |
| `--no-tar` | — | no | leave the staging directory, skip the tarball |

Missing required inputs, a malformed pin (not 64 hex), an unknown node-id
charset, or a missing input file each fail with a clear message before anything
is staged.

## End to end

Build the device binary (owned by `../attestor`, not this directory):

```bash
make -C ../attestor GOARCH=arm64          # => ../attestor/bin/fs-tpm-attestor
```

Package one device:

```bash
./package-device.sh \
  --node-id        og-cm8100-0001 \
  --platform       opengear-cm8100/25.11.2 \
  --collector-url  https://collector.example:9443 \
  --server-pin     3b1f...<64 hex>...a9c2 \
  --bootstrap-cert ./og-cm8100-0001.bootstrap.crt \
  --bootstrap-key  ./og-cm8100-0001.bootstrap.key \
  --attestor-bin   ../attestor/bin/fs-tpm-attestor \
  --out-dir        ./out
# => ./out/og-cm8100-0001.tar.gz
```

On the device, unpack and run one command:

```bash
tar -xzf og-cm8100-0001.tar.gz
cd og-cm8100-0001
./first-boot.sh
```

`first-boot.sh` (POSIX `sh`) sources `fs-attestor.conf` and runs, with the
overlay's values:

1. `fs-tpm-attestor provision --bootstrap-cert ...` — TPM setup: check the EK
   certificate against the EK the bootstrap credential is bound to, persist (or
   reuse) the EK/AK handles (`0x81010001` / `0x81010002`) and extract the EK
   cert to `ek/ek.crt`.
2. `fs-tpm-attestor enroll ...` — present the bootstrap credential, prove the
   TPM by credential activation, and receive the per-device EK-bound client cert
   into `state/`.

`./first-boot.sh --check` stops after step 1, without presenting the credential.

After that the device attests routinely on its own (the client cert + key in
`state/`), which `first-boot.sh` prints as the follow-up command. Re-running is
safe: provision is idempotent and a re-enrol just re-earns a fresh credential.

## Overlay model

This bundle is the **ZTP config overlay** described in
[`../docs/connect-back-protocol.md`](../docs/connect-back-protocol.md) §9 and
[`../docs/device-identity-and-enrollment.md`](../docs/device-identity-and-enrollment.md):

- The **bootstrap credential** (`bootstrap/`) is foundry's per-device assertion
  that this node is expected to enrol. It is a bearer credential that opens the
  `/v1/enroll/` channel and nothing more — the device's TPM identity is still
  established by the EK chain + credential activation *inside* that channel.
- The **server pin** (`SERVER_PIN`) is the collector's server SPKI, pinned by the
  device so it needs no CA. It survives server-leaf rotation; to roll the key,
  ship a new overlay with the new pin *before* rotating.
- **`node-id` and `platform`** ride in the overlay and are passed straight to
  `enroll`, so the collector can tie the bootstrap identity to the enrolled EK
  and foundry can pick the right reference-value class.

Everything here is **config, not secrets baked into the binary**. The attestor
binary is identical across devices; only the overlay differs. The sole on-disk
secret is the bootstrap key, kept `0600`; the device's *own* client key is
generated on the device at enroll and never appears in this bundle.

### If you truly need a single self-contained binary

Embedding the overlay (bootstrap cred + pin) *into* the attestor binary would
make a device-specific executable with the secret compiled in. That is a
deliberate non-goal here and would be a **follow-up that modifies the attestor**
(a Go `embed` step in `../attestor`, owned by that component) — not something
this packager does. The overlay model is preferred: one binary, per-device
config, and no secret inside the artifact that ships to every device.

## Notes

- The packager does not build Go or talk to the TPM; it only assembles files.
  Validate the shell with `bash -n package-device.sh` and
  `sh -n first-boot.sh enroll-header.sh.in`.
- `enroll-header.sh.in` is the header of the collector's `format: "script"`
  bundle (`enroll-<node>.sh` for Linux nodes); the collector renders it and
  appends the bundle. `testdata/faketpm.sh` stands in for tpm2-tools in tests.
- `provision` and its `--platform` flag are provided by the attestor
  (`../attestor`); this bundle drives them from `fs-attestor.conf`. If the
  attestor's provision flag surface differs, adjust the config/overlay — no
  packager change is needed for value-only differences.

## Bundles from the collector (onboarding API)

The collector can build this same bundle itself: `POST /v1/onboard` on its
services listener returns `og-<node-id>.tar.gz` with a bootstrap credential
that is **bound to the device's TPM EK, valid at most 7 days, and single-use**
(consumed when the device enrols). It renders from this directory's
`first-boot.sh` and `templates/fs-attestor.conf.in` (`--packaging-dir`), so
nothing here changes for a device; only the issuing moves server-side.

```bash
curl --cert services-operator.crt --key services-operator.key --cacert server-ca.crt \
     -H 'Content-Type: application/json' \
     -d '{"node_id":"og-cm8100-0042","ek_sha256":"<64 hex>","platform":"opengear-cm8100/25.11.2","validity":"72h"}' \
     -o og-cm8100-0042.tar.gz https://collector:9445/v1/onboard
```

The EK hash is what `fs-tpm-attestor provision` prints as `ek_sha256=` on the
box, or the ODM/foundry inventory value. `package-device.sh` remains the
offline path; give `fs-bootstrap-cert --ek-sha256 ...` to get the same bound,
single-use credential for it.

## After enrolment: delivery and schedule

`first-boot.sh` now runs three steps: provision, enroll (with
`--install-attestor`, so if the collector ships a different attestor build for
this architecture the box fetches it over its new credential, verifies the
hash and installs it over itself), and `schedule install`, which makes the box
attest every `ATTEST_EVERY` (default 60m) via a systemd timer or a cron.d
entry, renewing the credential before it expires. See
`docs/connect-back-protocol.md` §11.
