# fs-bootstrap-cert

Mints a **per-device bootstrap credential**: an ECDSA key and a client
certificate signed by the bootstrap CA, carrying only the device's node-id SAN.

This is what a device presents at `/v1/enroll` to open the enrollment channel. It
is a bearer credential and **not EK-bound**: it carries no `ek-sha256` SAN and
asserts nothing about the TPM. The collector's `enrollOnly` middleware only
checks that it chains to the bootstrap CA (`admission.ChainsTo`) and reads the
node-id from its SAN; the device's TPM identity is established inside the channel
by EK-chain validation and credential activation.

The node-id SAN uses the same `urn:fluidstack:tpm:node-id:` prefix that
`admission.NodeIDFromCert` reads, so the collector can extract the node identity —
but, unlike `admission.ClientSANs` (which is EK-bound), no EK SAN is added.

In production these are rendered per device from foundry into the ZTP overlay;
this command is the lab / dev stand-in for that step.

## Usage

```sh
go run ./scheme/tcg-tpm/cmd/fs-bootstrap-cert \
    --ca-cert pki/bootstrap-ca.crt \
    --ca-key  pki/bootstrap-ca.key \
    --node-id og-cm8100-0042 \
    --days 30
```

Flags: `--ca-cert` (required), `--ca-key` (required), `--node-id` (required),
`--days` (default 30), `--out-cert` (default `bootstrap-<node>.crt`),
`--out-key` (default `bootstrap-<node>.key`).

The key is written once, for the device, and must not be retained centrally.
