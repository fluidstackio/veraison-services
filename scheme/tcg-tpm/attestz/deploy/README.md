# attestz lab, in containers

Everything the bridge needs, and two stand-in switches, as one compose
project. Nothing runs on the workstation: images are built in Docker, Go
tests run in a `golang` container (`make test` in `..`), and every bridge
command is `docker compose run`. The Makefile in `..` wraps all of it.

| service | profile | what |
|---|---|---|
| `serve` | default | issuance API on `bridge.lab:9446` (published as `ISSUE_PORT`, default 9446): device-mode switches trade their package's single-use token for IAK/IDevID certs from the self-vendor CA |
| `worklist` | default | polls the dashboard's `/enrollment` requests: builds attestz packages, relays connect-back bundles from the collector's onboarding API (`ONBOARD_URL`, default `https://collector.lab:9445`, operator credential from `../../deploy/pki`), pushes back (`DASHBOARD_URL`, default `http://app:3000` on the dashboard's compose network) |
| `attest` | `attest` | `fs-attestz-bridge run` on `ATTEST_INTERVAL` (1h) for the enrolled fleet |
| `bridge` | `tools` | one-shot commands: `make enroll / baseline / attest / list / packages` |
| `pki` | `pki` | `make pki`: lab PKI into `./pki` (no network) |
| `switch` | `e2e` | **package runner**: swtpm + whatever `./packages/*.tar.gz` installs, served as `sim-leaf1.lab:9339`. This is the downloaded attestz-device package, unmodified, including the Linux `fs-attestz-device` it carries |
| `device` | `e2e` | a second runner of the same image for `./packages-dev/*.tar.gz`, served as `sim-dev1.lab:9339`, so two attestz-device packages can be exercised side by side. Runners only apply to attestz-device packages: a connect-back bundle carries `fs-tpm-attestor` and dials the collector (see `../../deploy`, profile `sim`) |
| `sim` | `sim` | factory-style sim (`../sim/`): certs minted from `./pki/vendor-ca`, served as `attestz-sim.lab:9339` |

Networks: `attestz` (private, the devices), `veraison-net` (external, the
Veraison docker deployment), the dashboard's `bare-metal-dashboard_default`
(external; override with `DASHBOARD_NETWORK`), and the collector's `tcg-tpm_tcg`
(external; `TCG_NETWORK`), which only the worklist joins for onboarding. Veraison's lab client credential
is read from `../../deploy/pki` (the collector's `gen-pki.sh`).

## Walk-through (what was run on 2026-10-26)

```sh
cd scheme/tcg-tpm/attestz
make build                                 # fs-attestz-bridge, -switch, -sim images
make pki                                   # ./pki: owner CA, self-vendor CA, issuance TLS, bridge client cert
install -m 0600 <ingest token file> deploy/secrets/ingest.tok
make up                                    # serve + worklist

# dashboard: /enrollment -> add sim-leaf1 (kind linux-tpm, transport
# attestz-device, addr sim-leaf1.lab:9339, serial SIM0000001, arch arm64 on
# Apple-silicon Docker, server name sim-leaf1.lab) -> Generate package ->
# Download (GET /api/enroll/<package id>/package)
mv ~/Downloads/enroll-sim-leaf1-attestz-device.tar.gz deploy/packages/
make switch                                # unpacks, install.sh, certs issued, serving

make enroll NODES=sim-leaf1                # oIAK/oIDevID installed, AK anchor provisioned
make baseline NODES=sim-leaf1              # TOFU golden PCRs for the class
make attest NODES=sim-leaf1                # -> affirming
docker compose -f deploy/docker-compose.yml --profile e2e exec switch bash -c \
  'TPM2TOOLS_TCTI=swtpm:host=127.0.0.1,port=2321 tpm2 pcrextend 7:sha384=<96 hex>'
make attest NODES=sim-leaf1                # -> warning (PCR 7 drifted)
make packages                              # the token: consumed by dashboard:<request id>
make down

# connect-back (Opengear): add og-cm8100-0001 with kind opengear-cm8100 and its
# EK sha-256 -> Generate package: the worklist asks the lab collector
# (POST /v1/onboard) and the download is the collector's og-<node>.tar.gz
# bundle, credential expiry and bootstrap fingerprint shown on the page.
```

The package's `install.sh` honours `RUN_FOREGROUND=1` (exec the service in the
foreground) which is how the `switch` container runs it; on a device it installs
a systemd unit or prints the EOS `daemon` stanza as before.

After pulling bridge changes: `make build && make up` (compose recreates `serve`
and `worklist` with the new image and flags).

## Real switches

- `ISSUE_SANS="DNS:<bridge name switches dial>,IP:<its address>" make pki` before
  the first `make up`, and set `ISSUE_URL` to match; `serve` publishes 9446.
- Drop `--tpm=...` from `worklist` (the default is `/dev/tpmrm0`) or set
  `DEVICE_TPM`; set `CHASSIS_MFR` / `CHASSIS_PART`.
- Connect-back: point `ONBOARD_URL` at the production collector's services
  listener and mount a real operator credential in place of the lab one; the
  collector enforces its EK allowlist, so the row's `ek_sha256` must be in the
  endorsed inventory.
- Native-mode switches (EOS 4.36.0F+) need nothing from `serve`; their package is
  config plus the owner CA, and `--vendor-ca` must be Arista's device CA instead
  of `vendor-bundle.crt`.
- State (`packages.json`, per-switch enrollment, `events.jsonl`) is the `state`
  volume; back it up with the PKI.
