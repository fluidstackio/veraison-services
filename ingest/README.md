# fs-rim-ingest — bringing vendor CoRIMs into Veraison

Vendors publish the reference values for their firmware in different ways.
NVIDIA ships CoRIMs inside the firmware bundle and also serves them from a RIM
service; Dell signs a package that carries the firmware but no reference
values; others hand over a CoRIM file. This tool gives all of them one path
into a Veraison deployment, with the same gates in the same order whatever the
entry point:

```
  entry point            every CoRIM, in order
  ───────────────        ───────────────────────────────────────────────────
  package  ─ sandbox ─┐  1 verify   vendor signature, chain to a pinned root
  corim files ────────┼─ 2 canon    #6.501 + #6.506 CoMIDs + scheme profile
  rim-service ────────┘  3 sign     under the deployment CoRIM CA (or unsigned, lab)
                         4 deliver  submit to provisioning, or stage for offline signing
                         5 report   JSON: every decision, every digest
```

## Why a sandbox

A firmware package is the least trusted input a verifier will ever take: a
hundred megabytes of vendor-controlled bytes in formats written for Windows
installers, read by a decompressor with a long CVE history. The ingester
never executes anything from a package, but even *reading* it is an attack
surface, so extraction runs under limits (file count, total and per-file size,
nesting depth, wall time; no symlinks, devices or path traversal) and, with
`--sandbox docker`, inside a container with no network, no capabilities, a
read-only root and memory/pid ceilings. A package that is a zip bomb or a
libarchive exploit ends its own container and nothing else.

Pure-Go unpackers handle zip, tar, gzip and bzip2. Self-extracting vendor
packages (Dell DUP `.EXE`) are read by `bsdtar` — libarchive parsing the PE
container as an archive, not Windows running it.

## Trust: what is verified and what is merely admitted

| Material | How it is authenticated | If it cannot be |
|---|---|---|
| CoRIM with COSE signature and `x5chain` | chain to `--vendor-root`, then signature | refused |
| CoRIM signed with `kid` only (NVIDIA NIC CoRIMs) | chain built from `--vendor-cert` leaf/ICA obtained out of band, then signature | refused |
| unsigned CoRIM (`#6.501` or bare map) | nothing | refused, unless `--allow-unsigned`; then reported as **unsigned**, never as verified |
| Dell Update Package | OpenPGP signature over `package.xml` by the pinned Dell key (`--dell-key`), payload bound by hash-of-hash | reported as not checked; fatal with `--require-package-signature` |
| any other package format | nothing — the CoRIMs inside carry the only authentication | reported as such |

Roots and out-of-band certificates are never taken from the package or the
CoRIM. NVIDIA's CoRIM root comes from nvtrust, its CX8 signing chain from
`docs.ndis.nvidia.com/certs/corim/`; copies live in `testdata/nvidia/`.

## Why normalise

Veraison's VTS parses exactly one shape: `#6.501(corim-map)` with each CoMID
as `#6.506(bstr)` and a profile that names the consuming scheme. NVIDIA's RIM
service emits an untagged map with bare byte-string CoMIDs and no profile, so
the vendor's bytes are rejected as-is. After the signature is verified the
CoMIDs are re-emitted canonically with `--profile` set, and the result is
signed under the deployment's own CoRIM CA (`--sign-cert`/`--sign-key`),
which is the key VTS validates `application/rim+cose` against. The vendor's
signature is recorded in the report; the deployment's is what Veraison sees.

The consuming scheme still validates the CoMIDs: a scheme that keys reference
values by PCR index will refuse NIC CoRIMs keyed by measurement index. That is
the scheme's call, surfaced as a submit failure in the report, not something
the ingester papers over.

## Usage

```sh
# NVIDIA-style bundle: CoRIMs travel with the firmware. Verify against NVIDIA's
# PKI, re-sign under the cluster corimCA, submit.
fs-rim-ingest package nvfw-bundle.tar.gz \
    --sandbox docker \
    --vendor-root  nvidia-rim-root.pem \
    --vendor-cert  nvidia-corim-signing-cx8-ica.pem \
    --vendor-cert  nvidia-corim-signer-cx8-id-1.pem \
    --profile 'tag:fluidstack.io,2026:spdm-redfish' \
    --sign-cert corimCA.crt --sign-key corimCA.key \
    --submit https://provisioning:9443 --submit-ca rootCA.crt \
    --submit-user provisioner --submit-password-file ./pw

# Dell DUP: authenticate the package itself; it carries no CoRIMs today, so
# the report lists the signed firmware components and zero candidates.
fs-rim-ingest package Accelerators_Firmware_32HCT_WN64_20.26.06.16_A00.EXE \
    --dell-key dell-pgre-2012.asc --require-package-signature \
    --allow-unsigned --stage ./staged

# CoRIM files already in hand (or a directory of them).
fs-rim-ingest corim ./rims/ --vendor-root ... --profile ... --stage ./staged

# NVIDIA RIM service, by id.
fs-rim-ingest rim-service NV_NIC_FIRMWARE_CX8_40.47.2682-LTS_900-9X81E-00EX-DT0 \
    --vendor-root ... --vendor-cert ... --profile ... --stage ./staged
```

`--stage DIR` writes the produced CoRIMs (`.cose` when signed, `.cbor` when
not) for review or for the production path, where the corimCA key is held
offline: stage here, sign there, add the files to the chart's `extraCorims`.
With neither `--stage` nor `--submit` the run is a dry run and says so.

## The report

`--report` (default `fs-rim-ingest-report.json`) records the package digest,
format, signature result and PLDM components; every candidate's path, form,
digest, CoRIM id, profile, CoMID count, signer and chain; the digest of what
was produced; and its fate: `submitted`, `staged`, `dry-run`, `refused`
(policy) or `error`. The exit status is non-zero if anything errored or if
every candidate was refused.

## Tests

```sh
go test ./ingest/...
```

Fixtures are real: two NVIDIA ConnectX-8 CoRIMs from the RIM service and the
public certificates that verify them. The tests prove the oob-chain
verification, tamper detection, the canonical rewrite parsing under
Veraison's own parser, the re-signed output passing the exact checks VTS
makes, zip-slip and symlink refusal, every extraction limit, nested archives,
Dell package authentication (good, wrong key, swapped payload, bad signature)
and all three entry points end to end against an in-process provisioning
server.
