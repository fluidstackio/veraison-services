# Device sim (swtpm)

A software TPM (swtpm) standing in for an Opengear CM8100, with the attestor
([`../attestor`](../attestor)) built from source and baked into the image. It lets
the connect-back pipeline be exercised end to end with no hardware: it creates an
emulated TPM whose EK cert chains to the lab ST-TPM CA, provisions the EK/AK, and
enrolls against the collector over mTLS.

The lab PKI is **not** baked into the image. It is mounted at `/pki`
(`st-ca.{crt,key}` to sign the emulated EK cert, and a bootstrap credential for the
node), so no key material lives in the image. [`../deploy/gen-sim-pki.sh`](../deploy/gen-sim-pki.sh)
derives it from the deployment's CAs.

## Run it (via the deploy compose)

From [`../deploy`](../deploy), with Veraison and the collector/baseline already up and
the PKI generated:

```sh
./gen-sim-pki.sh                       # writes ./pki/sim (once; ./gen-pki.sh also calls it)
SERVER_PIN=<server SPKI pin> docker compose --profile sim up -d --build sim
docker compose logs -f sim             # provision -> enroll -> (idle)
```

On enroll the device seals and uploads its signed enrollment transcript (see the
deploy [README](../deploy/README.md)). The container then idles with swtpm alive, so
attestation can be driven against it:

```sh
PIN=<server SPKI pin>
docker compose exec -T sim fs-tpm-attestor attest \
  --collector https://collector.lab:9443 --server-pin "$PIN" \
  --node-id og-cm8100-sim-0001 --tpm swtpm:host=127.0.0.1,port=2321 \
  --ak-ctx 0x81010002 --pcrs sha256:0,1,4,7 \
  --client-cert /tmp/client.crt --client-key /tmp/client.key
```

Notes:
- the TCTI is swtpm over a socket (`swtpm:host=127.0.0.1,port=2321`), not a hardware
  `/dev/tpmrm0`; a real CM8100 uses the device TCTI;
- attest over the same PCR set the class was baselined on (`sha256:0,1,4,7` here), or
  the verdict is `warning` for want of matching reference values;
- re-running the sim re-enrolls the same node-id, which adds another AK trust anchor
  in Veraison; the scheme expects exactly one per node, so a repeated bring-up needs
  the node's prior anchor cleared (a collector-side replace-on-re-enroll is future
  work).

## Files

- [`Dockerfile`](Dockerfile) — multi-stage: build the attestor from source, then a
  slim runtime with swtpm + tpm2-tools and the scripts below.
- [`run-sim.sh`](run-sim.sh) — the device flow (swtpm_setup -> swtpm -> provision ->
  enroll), then idle when `KEEP_ALIVE=1`.
- `swtpm_setup.conf`, `swtpm-localca.conf`, `swtpm-localca.options` — point swtpm's
  local CA at the lab ST-TPM CA so the emulated EK cert chains exactly as a real one.
