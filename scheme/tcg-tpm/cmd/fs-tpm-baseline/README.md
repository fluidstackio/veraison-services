# fs-tpm-baseline

`fs-tpm-baseline` is the **TOFU golden-measurement ingester**: a connect-back mTLS
server an already-enrolled device dials to record its *own* current PCRs as the
golden reference values for its firmware class. It is the fallback for firmware with
no vendor-published reference values — trust on first use.

It does **not** judge the measurements for correctness. It accepts whatever the TPM
signs. What it *does* prove, before accepting anything, is that the measurements are
a genuine, fresh TPM signature from the enrolled device:

1. the device authenticates with its per-device credential (the same pin/EK-binding
   the collector's attest listener enforces);
2. the quote is signed by the AK **pinned at enrollment** (the device sends its AK
   pub; the server cross-checks its fingerprint against the pin registry);
3. the quote is over a **nonce this server issued** (freshness); and
4. the submitted PCRs are the ones that quote committed to (`CheckBinding`).

The authenticated PCRs are then provisioned to Veraison as reference values **keyed
by the device's firmware class** — because the scheme shares golden PCRs across every
device of a class and rejects instance-keyed reference values. So the first device of
a class to baseline establishes the reference every later device of that class is held
to.

## Trust on first use

A class is baselined once. A second baseline of the same class is **refused** unless
`--force` is given — a firmware update is a deliberate act, not a race between devices.
The record of what was baselined (class, device, registers, the composite PCR digest,
when) persists in `--tofu-file` so the guarantee survives a restart; the authoritative
golden values live in Veraison.

## Run

```bash
fs-tpm-baseline \
  --listen             :9444 \
  --server-cert        ./pki/server.crt --server-key ./pki/server.key \
  --enrollment-ca-cert ./pki/enrollment-ca.crt \   # devices present the cert it signed
  --pin-file           ./pki/pins.json \           # the registry the collector writes
  --provision-url      https://VERAISON:9443 \     # Veraison provisioning
  --veraison-ca        ./pki/veraison-ca.crt \     # or --veraison-pin <hex spki>
  --veraison-client-cert ./pki/vclient.crt --veraison-client-key ./pki/vclient.key \
  --provision-signing-key ./pki/corim-signer.key \  # signs CoRIMs (rim+cose); or --provision-unsigned
  --provision-signing-cert ./pki/corim-signer.crt \
  [--provision-user provisioner --provision-password-file ./provisioner.password] \
  --tofu-file          ./tofu.json \
  [--force]            # re-baseline a class that already has golden PCRs
```

The pin registry is the one the [collector](../../collector) writes at enrollment:
the baseline server reads it to authenticate devices and to learn each device's
firmware class and pinned AK. Share it (a common volume, or a copy) between the two.

## Device side

The device runs the attestor's `baseline` subcommand, which connects back exactly as
`attest` does (same per-device credential, same pinned server — here `--collector` is
the baseline server's URL):

```bash
fs-tpm-attestor baseline \
  --tpm         swtpm:host=…  \         # or device:/dev/tpmrm0 on real hardware
  --collector   https://BASELINE:9444 --server-pin <hex spki of the baseline server> \
  --client-cert ./client.crt --client-key ./client.key \
  --node-id     og-cm8100-0001 --pcrs sha256:0,1,4,7 --ak-ctx 0x81010002
```

After a successful baseline, the device's next `attest` appraises its PCRs against the
golden values it just set: a matching quote is `affirming` (`executables` affirming),
a drifted one is a warning naming the PCR that moved.

## Why a separate process

Setting golden values is a privileged, deliberate act with a different trust model
from routine attestation (TOFU acceptance vs. appraisal against a known reference), so
it is its own daemon on its own port, authorized by the device credential but gated by
the operator's `--force` and TOFU record — not folded into the always-on collector.
