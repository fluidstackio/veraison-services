# Resume here — TCG-TPM connect-back POC

_Updated 2026-10-19. Everything below is left running; this is a cold-resume note, not a setup guide._

## State you're walking back into

- Branch: `bp/tcg-tpm-scheme` (in `~/git/remote/veraison-services`). **All local — nothing pushed.**
- Working tree clean except two **intentional** local-lab files: `deployments/docker/deployment.cfg`, `deployments/docker/src/config.yaml.template`. Leave them modified. (`scheme/tcg-tpm/deploy/pki/` is gitignored — lab keys, never committed.)
- Containers up: `vts-service`, `provisioning-service`, `verification-service`, `coserv-service`, `keycloak-service`, `tcg-tpm-collector-1` (host **:19443**→9443), `tcg-tpm-baseline-1` (**:9444**), `tcg-tpm-sim-1` (compose-managed now, idle, swtpm alive).
- Proven through compose, no AWS/k8s: enroll → baseline → attest = **`ear.status: affirming`** (executables 2, instance-identity 2). Device `og-cm8100-sim-0001`, class `opengear-cm8100/25.11.2`, golden PCRs `[0 1 4 7]`.

Constants you'll reuse:
- Server SPKI pin (hex): `36bf7377e2029ad142d5d190d37e86c2c46ec482a0dbeb50d806c9b29500ec8e`
- Collector (from inside `tcg-tpm_tcg` net): `https://collector.lab:9443` · Baseline: `https://baseline.lab:9444`
- Sim node-id: `og-cm8100-sim-0001`; its creds are on the sim at `/tmp/client.crt` + `/tmp/client.key`; AK at `/tmp/ak.pub`.
- **TCTI:** the sim is swtpm over a socket — `--tpm swtpm:host=127.0.0.1,port=2321` (NOT `device:/dev/tpmrm0`).
- **PCR set:** golden baseline was over `sha256:0,1,4,7` — attest MUST use the same set, or you get `warning`/executables 32 (not a regression, just a mismatch). The flag default `sha256:0,1,4,15` is wrong here.

## New since 2026-10-18: signed enrollment transcripts

Both sides record every enrollment step and sign the transcript on completion (commit `feat: signed per-enrollment audit transcripts`):
- device signs with the key it just enrolled, writes `enroll-log.json`, and uploads to the collector (`/v1/enroll/log`);
- collector signs its own with the enrollment CA key and, via `--enroll-log-dir=/registry/enroll-logs` (set in compose), stores both: `<node>-{server,client}.json` on the shared volume.

Inspect / re-verify them:
```sh
docker compose -f scheme/tcg-tpm/deploy/docker-compose.yml exec collector ls -la /registry/enroll-logs/
# both verify offline against their embedded signer cert; any edited step fails the hash check.
```

## The sim is now a proper, reproducible image

No more ad-hoc `tpm-sim` with a copied-in binary. The sim builds from source under [`../sim`](../sim) (attestor baked in, PKI mounted from `./pki/sim`). To rebuild / bring up:
```sh
cd ~/git/remote/veraison-services/scheme/tcg-tpm/deploy
./gen-sim-pki.sh                                  # writes ./pki/sim (non-destructive)
SERVER_PIN=36bf7377…ec8e docker compose --profile sim up -d --build sim
```

## 60-second sanity check (run first)

```sh
cd ~/git/remote/veraison-services
docker ps --format '{{.Names}}\t{{.Status}}' | grep -iE 'vts|provisioning|verification|collector|baseline|tcg-tpm-sim'
git rev-parse --abbrev-ref HEAD                 # expect bp/tcg-tpm-scheme
```
If Veraison is down: `cd deployments/docker && source env.bash && veraison start`.
If collector/baseline are down: `docker compose -f scheme/tcg-tpm/deploy/docker-compose.yml up -d`.

## Re-run the sim flow (proves the stack is still green)

```sh
PIN=36bf7377e2029ad142d5d190d37e86c2c46ec482a0dbeb50d806c9b29500ec8e
cd ~/git/remote/veraison-services/scheme/tcg-tpm/deploy

# attest with the existing per-device cert — expect ear.status: affirming
# NOTE: swtpm TCTI (not /dev/tpmrm0), and PCRs 0,1,4,7 to match the golden baseline.
docker compose exec -T sim fs-tpm-attestor attest \
  --collector https://collector.lab:9443 --server-pin "$PIN" \
  --node-id og-cm8100-sim-0001 --tpm "swtpm:host=127.0.0.1,port=2321" \
  --ak-ctx 0x81010002 --pcrs sha256:0,1,4,7 \
  --client-cert /tmp/client.crt --client-key /tmp/client.key
```
(Baseline is already set for this class; re-baselining needs the baseline service run with `--force`.)

**Re-enroll piles up AK anchors — now handled in the scheme.** Re-running the sim re-enrolls the same node-id, so Veraison holds >1 AK trust anchor for it. The scheme now **tolerates this** (commit `fix: tolerate multiple AK anchors per node`): it appraises against whichever AK verifies the quote, so attest stays `affirming` with N anchors. Proven live with 2 anchors.

The fix is **baked into the `veraison/vts` image** (rebuilt via `deployments/docker: make vts`, DEPLOY_DEST plugin replaced with the committed build), so it survives container recreation / `veraison start`. The store (anchors + baseline) lives on the `veraison-stores` volume and persists across the rebuild; Veraison's certs are static files, so the collector's trust and the pin are unaffected.

To rebuild the vts plugin again after a scheme change:
```sh
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath \
  -o ~/git/.veraison/deploy/plugins/scheme-tcg-tpm.plugin ./scheme/tcg-tpm/plugin
cd deployments/docker && rm -f .built/vts-image .built/vts-container && make vts && docker start vts-service
```
(go-plugin = a plain ELF subprocess, so a normal cross-build works; must be linux/arm64 for Colima.)

**Replace-on-re-enroll is now implemented** (commit `feat: replace a node's AK anchor on re-enrollment`). The collector runs with `--replace-anchor-on-reenroll` and keys each node's anchor by a deterministic CoRIM tag ID; the Veraison store runs with `store.force: true`, so a re-enroll **replaces** the node's prior anchor — one live anchor per node. Proven live: re-enrolling the sim (fresh TPM, new AK) keeps the node at exactly 1 anchor, attest `affirming`. The multi-anchor tolerance remains as a backstop for any legacy duplicates.

This required another **vts image rebuild** (the `force` option is new vts-service code): `deployments/docker: rm .built/build .built/deploy && make deploy`, prune `DEPLOY_DEST/plugins` to tcg-tpm, `rm .built/vts-image .built/vts-container && make vts && docker start vts-service`. The store (volume) and the collector's trust/pin were unaffected.

Surgical anchor cleanup if ever needed: delete stale `key_triples` rows (type `attest`) in vts `stores/vts/store.sql`, then fix ownership back to the `veraison` user (docker cp writes it as another uid → `CANTOPEN` / read-only).

## The actual next step: the real CM8100

The sim proved the protocol. The real device is the one unproven leg. Recommended order:

1. **Pre-flight the device.** EK cert readable from NV (`0x01c00002` on the sim — confirm the real index) and chains somewhere we trust; device can reach the collector host port; its `tpm2-tools` is 5.x (we fixed for 5.4 syntax — older/newer may differ).
2. **First real run with the trust loose, to prove the wire:** unsigned CoRIM + `--ek-allowlist` off (both already the lab default). Same steps — enroll against `:19443` (host) or `collector.lab:9443` (on-net), baseline once (its first baseline = the real firmware class's golden PCRs under TOFU), then attest.
3. **Then tighten:** add the device EK to `--ek-allowlist`, turn on signed-CoRIM provisioning, re-run. The code and trust model don't change — only where keys/registry live (see [README.md](README.md) "Production notes").

Decision before step 2: first real baseline **unsigned** (fast, proves physical path) or wire the offline CoRIM-signing step first. My rec: unsigned first, sign second.

## Loose ends (cheap, optional)

- **~~Retire `~/src/veraison-services`~~ — DONE 2026-10-19.** Removed. It held four
  local branches; three (`fluidstack/{kubernetes-manifests,libnvat-ubuntu-base,require-signed-corim}`)
  are on the fork at matching SHAs, recoverable with a fetch. The fourth,
  `fluidstack/spdm-scheme` (tip `2fa000f`, the older tcg-tpm/spdm lineage), was on
  no remote and only a dangling object in `~/git`, so before deleting I tagged it
  here as **`archive/src-spdm-scheme`** (gc-safe). Delete that tag if the old
  lineage is confirmed disposable.
- **Pushing:** when you want this off the laptop, name the remote/target. It's
  `veraison-services`, *not* `systems`, so outside the standing hold — but I won't
  push until you say where.

## Dashboard (2026-10-21): the idrac-audit `/attestation` pages, not an artifact

The collector runs with `--events-file=/registry/events.jsonl` (compose). The
dashboard is the idrac-audit web app (`~/git/idrac-audit/web`, localhost:3100),
pages `/attestation` and `/attestation/<node>`, fed by `fs-dash-export --push`:

```sh
go build -o ~/bin/fs-dash-export ./scheme/tcg-tpm/cmd/fs-dash-export
DASH_URL=http://localhost:3100/api/attest TOKEN_FILE=<600-mode token file> ./push-dash.sh
# or, signed, to a site export service (pull topology; see cmd/fs-dash-export/README.md):
SITE=wdl2 SITE_URL=http://localhost:9470 SITE_TOKEN_FILE=<token file> SITE_COLLECTOR_KEY=<key.pem> ./push-dash.sh
```

The token is site-scoped (`lab`), minted on the dashboard side with
`docker compose run --rm -T tools npm run mint-token -- --label "tcg-tpm collector lab" --site lab`.
Pushing the whole log every time is the design: events dedup by content hash.

### Golden RIMs + trust anchors (2026-10-21, later)

`push-dash.sh` now also copies the baseline's `tofu.json` (`--tofu`) and passes the
five public `.crt` files in `./pki` as `--anchor <kind>=<file>` (enrollment,
bootstrap, st-ca as EK root, server-ca, veraison-rootCA). `fs-dash-export` refuses
any file with a PRIVATE KEY block. Pages: `/attestation/golden-rims`,
`/attestation/trust-anchors`. The baseline's `tofuRecord` gained `pcr_values`
and `corim_sha256`; the lab's existing record predates that, so the dashboard
shows it as "composite only" until the baseline image is rebuilt and the sim
class re-baselined with `--force` (an operator decision, not done).

## CoRIM ingester (2026-10-21): `ingest/` + `fs-rim-ingest`

New top-level package `ingest/` in veraison-services (uncommitted) with the CLI
`ingest/cmd/fs-rim-ingest`: `package <firmware-package>` (sandboxed extraction,
CoRIM discovery by content), `corim <files|dirs>`, `rim-service <ids>`. Every
CoRIM: vendor signature verified (x5chain or out-of-band chain to a pinned root;
unsigned refused unless `--allow-unsigned`) -> canonical #6.501 with `--profile`
-> signed under `--sign-cert/--sign-key` (deployment corimCA) or unsigned ->
`--submit` provisioning and/or `--stage DIR`; JSON `--report` always.
Sandbox: `--sandbox process` (pure Go zip/tar/gz/bz2 + bsdtar for PE DUPs, hard
limits) or `--sandbox docker` (image `fluidstack/fs-rim-ingest:local`, built
from `ingest/deploy/Dockerfile.ingest`; --network none, cap-drop ALL, read-only,
memory/pids). Colima cannot mount the scratchpad: put packages under ~/git.
Dell DUPs: OpenPGP v3 signature verified in pure Go (`source/pgpv3.go`),
payload bound by hash-of-hash, PLDM components listed; the HGX B300 DUP carries
no CoRIMs (0 candidates, honest). Verified today: real Dell DUP authenticates;
51 NVIDIA CX8 CoRIMs verified + re-signed; lab Veraison accepted an unsigned
and a corimCA-signed tcg-tpm CoRIM via the tool (test class
`fs-rim-ingest-test/0.0` is now in the lab store) and refused a wrong profile.
`go test ./ingest/...` is 6/6. README: `ingest/README.md`.

### Lab vts now loads tcg-tpm + spdm (2026-10-21)

`~/git/.veraison/deploy/plugins` holds linux/arm64 cross-builds of
`scheme-tcg-tpm.plugin` and `scheme-spdm.plugin` only; vts image rebuilt
(`deployments/docker: rm -f .built/vts-image .built/vts-container && make vts &&
docker start vts-service`). Gotcha hit today: a go.mod change makes `make vts`
re-run the builder + deploy, which re-copies **every** plugin from `scheme/bin`
into DEPLOY_DEST -- including a stale Mach-O `scheme-spdm.plugin`, so vts dies
with `exec format error` and the nvidia plugin complains about a service token.
After any such re-deploy: prune DEPLOY_DEST/plugins again and re-cross-build.
Proven: `fs-rim-ingest` submitted a real NVIDIA CX8 CoRIM (verified against
NVIDIA's chain, re-signed under lab corimCA, profile spdm-redfish) and the lab
accepted it; the tcg-tpm profile still accepts too.

### Onboarding API (2026-10-21): EK-bound single-use bootstrap credentials

Collector services listener (`:9445`, host `19445`, client CA `pki/services-ca.crt`,
operator cred `pki/services-operator.{crt,key}` from `gen-services-pki.sh`) now
serves `POST /v1/onboard` -> `og-<node>.tar.gz` (attestor for the requested arch
+ first-boot.sh + rendered conf + bootstrap cert/key bound to `ek_sha256`, max
168h, single-use), `GET /v1/onboard`, `DELETE /v1/onboard/{fp}`. Enrol path
enforces: EK SAN must equal the offered EK (`bootstrap-ek-mismatch`), consumed
after activate (`bootstrap-credential-reused`, persisted in
`/registry/onboard.json`), `--require-bound-bootstrap` refuses legacy unbound.
Collector image now ships `/opt/attestor/linux-{arm64,amd64}/fs-tpm-attestor` and
`/opt/packaging`. Docs: docs/connect-back-protocol.md §10, packaging/README.md.

### Attestor delivery + 60-minute schedule (2026-10-22)

`enroll/activate` and `attest/renew` now carry `attestor:{version,arch,sha256}`
of the device's own binary; the reply carries an offer for the collector's
build for that arch (`--attestor-bin`, hashed at startup; `required` when the
hashes differ). The device fetches `GET /v1/attest/binary?arch=` with its new
credential, verifies size+sha256, and `--install-attestor` renames it over
itself (first-boot.sh and run-sim.sh pass it). Event `enroll.attestor`.
Version now `wire.AttestorVersion` = fs-tpm-attestor/0.2.0 (shared with the
collector). Schedule: `fs-tpm-attestor schedule install --config CONF --every
60m` writes a systemd service+timer, or /etc/cron.d/fs-tpm-attest, or prints the
loop command; every run is `attest --config CONF` (reads fs-attestor.conf,
renews when <24h left). `attest --config CONF --every 60m [--rounds N]` is the
loop mode. Template gained ATTEST_EVERY/SCHEDULE_MODE; first-boot is 3 steps.
Proven in the lab: sim received the collector's build at enrol (hash differed
because the sim image is a separate build), bundle-enrol reported "current",
`attest --config --every 5s --rounds 2` -> affirming twice. Sim conf needs
TPM=swtpm:... and PCRS=sha256:0,1,4,7 (the bundle template assumes a real TPM).

### SPDM live run 2026-10-21/22 (iah1 R770 r1 + wdl2 B300s), lab appraisal

Bundles in `$SCRATCHPAD/spdm/bundles/` (lost on /tmp purge). Lab appraisal:
`$SCRATCHPAD/spdm/appraise-lab.sh <bundle.json>` (verification via LAN IP; localhost:8443 is
the wdl2 BMC relay). Lab provisioned with the NVIDIA device-identity TA + wdl101 refvals
via fs-rim-ingest. Results:
- iah1 R770 cpu1-5, CPU.Socket.0/1 (10): all **contraindicated, "could not establish
  identity"** -- the iDRAC's SPDMCert-29-0 for the CPU has an EMPTY CertificateString.
- wdl2 B300 mach1/mach2: GPU_0, GPU_1, ConnectX_0, ERoT_BMC_0, ERoT_NVSwitch, SXM_SMA_0
  (mach2 only; mach1's SXM_SMA_0 failed retrieval TWICE: the iDRAC's reading post returns a payload for an earlier nonce -- recurring, not a race) all **affirming**, matched 50-60
  blocks, 0 mismatched vs the wdl101 refvals -> same class/firmware as wdl101.
  CPU.Socket.0 (Intel DICE Root CA, "S3M GNR") and iDRAC.Embedded.1 (Dell PowerEdge
  Factory Certificate Root V3, SPDM 1.2) -> **no trust anchor** in the lab (Intel/Dell
  roots not provisioned; iDRAC 1.2 is unverifiable via Redfish anyway). NIC.Slot.6
  (CX8 PCIe card, NVIDIA root) -> signature fails over the reconstructed transcript.
Next: decide whether to pin Intel DICE Root CA / Dell Factory Root V3 as anchors (from an
authoritative source, not from the evidence) -- then CPU targets appraise; NIC.Slot.6
transcript reconstruction needs investigation; ask Dell why R770 iDRAC10 publishes no
CPU SPDM certificate.
