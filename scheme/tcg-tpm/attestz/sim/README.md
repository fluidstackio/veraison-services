# attestz switch sim

A container that answers enrollz/attestz the way an Arista EOS 4.36+ supervisor
does, so the bridge can be run end to end without a switch. A software TPM
(swtpm) holds an ECC P-384 IAK; `fs-attestz-device` serves the two gRPC services
on `:9339` and persists owner certificates in `/state`.

The vendor CA that signs the IAK/IDevID is a **lab stand-in for Arista's device
CA**: `../deploy/pki/vendor-ca.{crt,key}` from `make pki`. Nothing is baked into
the image.

```sh
# from ../ (attestz/); the compose project is deploy/docker-compose.yml
make build && make pki
make sim                       # attestz-sim.lab:9339, serial SIM0000002, mTLS from the bridge
```

Add it to the dashboard (or a local inventory) as addr `attestz-sim.lab:9339`,
serial `SIM0000002`, server name `attestz-sim.lab`, mode `native`, then
`make enroll NODES=<node>`.

- `tpm-up.sh` is the shared swtpm bring-up (also used by `../deploy/Dockerfile.switch`,
  which runs a dashboard-built package instead of minting certs here). It
  activates the sha256 and sha384 banks and persists the IAK at `0x81010003`.
- `SOFT=1` skips swtpm and uses the deterministic in-process signer.
- State survives restarts in the `sim-tpm` and `sim-state` volumes; remove
  them to re-manufacture.
- PCR values: `docker compose -f ../deploy/docker-compose.yml --profile sim exec sim tpm2 pcrread sha384:0,1,2,3,4,5,6,7`.
  Extend one with `tpm2 pcrextend 7:sha384=<96 hex>` to see a drift verdict.
