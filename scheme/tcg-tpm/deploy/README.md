# TCG-TPM connect-back deployment (local POC)

Brings up the two TCG-TPM connect-back services -- the enrollment/attestation
[collector](../collector) and the TOFU golden-measurement [baseline](../cmd/fs-tpm-baseline)
-- against a local Veraison, wired the way they run in production:

- **one shared pin registry.** The collector writes a device's pin at enrollment; the
  baseline reads it (live, reloaded when it changes) to authenticate that same device.
  Here that is a shared Docker volume (`registry`); in production it is whatever
  durable store both processes mount.
- **separate processes, separate ports, separate trust models.** The collector (9443)
  runs always-on and appraises; the baseline (9444) sets golden values under TOFU and
  is gated by `--force`. They are deployed together but isolated.
- **Veraison reached by service name** over the `veraison-net` the Veraison deployment
  created; golden values and AK anchors are provisioned there.

```
device ──mTLS──▶ collector :9443 ──┐
         └─────▶ baseline  :9444 ──┤ shared registry volume
                                   └──▶ Veraison (vts/provisioning/verification)
```

## Prerequisites

1. **Veraison up**, from `deployments/docker`:
   ```sh
   cd ../../../deployments/docker && make && source env.bash && veraison start
   ```
   This creates the `veraison-net` network and runs provisioning (9443) and
   verification (8443) in-cluster. The services here reach them by name.
2. **PKI generated:**
   ```sh
   ./gen-pki.sh          # writes ./pki and prints the server SPKI pin
   ```
   Note the printed **server SPKI pin** -- devices pin it with `--server-pin`.

## Bring up

```sh
docker compose up -d --build
docker compose logs -f          # collector + baseline startup
```

The collector creates `pins.json` on the shared volume on first enrollment; the
baseline tolerates it being absent until then.

## Run a device (the swtpm sim)

The device images live under [`../sim`](../sim) in the lab (swtpm + tpm2-tools +
the attestor). Attach the device to this project's `tcg-tpm_tcg` network so it can
resolve `collector.lab` / `baseline.lab`, or point it at the published host ports.
The flow:

```sh
PIN=<server SPKI pin from gen-pki.sh>

# 1. enrol (device earns its per-device credential; collector provisions the AK anchor)
fs-tpm-attestor enroll   --collector https://collector.lab:9443 --server-pin $PIN ...

# 2. baseline (TOFU: record this device's PCRs as the firmware class's golden values)
fs-tpm-attestor baseline --collector https://baseline.lab:9444  --server-pin $PIN ...

# 3. attest (now appraised against the golden PCRs -> affirming)
fs-tpm-attestor attest   --collector https://collector.lab:9443 --server-pin $PIN ...
```

A second baseline of the same class is refused unless the baseline is run with
`--force` (a firmware update is deliberate).

## Signed enrollment transcripts

Each side records every enrollment step and its result, then hashes and signs the
transcript when enrollment completes:

- the **device** signs its transcript with the per-device key it just enrolled and
  carries the issued cert, then writes it to `--enroll-log` (default
  `enroll-log.json`) and uploads it to `--log-upload-url` -- by default the
  collector's `/v1/enroll/log` (use `none` to skip, or point it anywhere else);
- the **collector** signs its own transcript with the enrollment CA key and, if
  `--enroll-log-dir` is set, writes both its own and the device's uploaded,
  verified transcript there. In this compose that is `/registry/enroll-logs` on the
  shared volume, as `<node>-server.json` and `<node>-client.json`.

The commitment is sha-256 over the transcript's canonical form and the signature is
over that hash, so a verifier needs only the public key; any edited step fails the
check. The collector verifies a device's uploaded log against the cert it issued for
that node before storing it. A failed enrollment still leaves a transcript (signed,
on the server; unsigned, on the device) for the audit trail.

## Replace-on-re-enroll (one AK anchor per node)

Re-enrolling a device (or a TPM reset) provisions a new AK trust anchor. By default
Veraison provisioning is append-only, so anchors accumulate for a node; the scheme
tolerates that (it appraises against whichever AK verifies the quote), but the anchors
pile up.

With `--replace-anchor-on-reenroll` the collector keys each node's anchor
deterministically (a stable, node-derived CoRIM tag ID), so a re-enrollment resubmits
under the same ID and **replaces** the prior anchor -- one live anchor per node. This
requires the Veraison store to replace duplicates instead of rejecting them, set with
`store.force: true` in its config (both are enabled in this deployment). Proven here:
re-enrolling the sim (fresh TPM, new AK) keeps the node at exactly one anchor, and
attest stays `affirming`.

Leave the flag off (the default) against a stock Veraison: the collector then uses
random anchor IDs, which never collide, and the scheme's multi-anchor tolerance keeps
attestation working.

## Production notes

This is a POC: the lab CAs are generated locally, Veraison runs `auth: none`, and EK
endorsement checking is off. For production: keep the bootstrap/enrollment/CoRIM CA
keys offline, mount the ODM/foundry EK inventory and set `--ek-allowlist`, put Veraison
behind its real auth, and back the shared registry with a durable store. The service
code and the trust model do not change -- only where the keys and the registry live.
