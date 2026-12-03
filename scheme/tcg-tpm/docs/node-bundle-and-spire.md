# Node enrollment bundle and SPIRE node attestation

A Linux node with a TPM is registered by running one file on it. After that,
SPIRE issues the node its identity only on a fresh TPM quote that Veraison has
appraised. Both halves reuse the TCG-TPM collector: the bundle is an onboarding
credential, and SPIRE asks the collector to appraise each quote.

```
operator ──spdmprobe bundle──► Foundry (ek_cert_hash)
    │                     └──► collector POST /v1/onboard (format "script")
    ▼                            records {bootstrap cert sha256, node, EK}
enroll-<node>.sh ──sudo sh──► node: fs-tpm-attestor provision + enroll
                                  └► per-node cert (enrollment CA, EK SAN)
SPIRE agent (veraison plugin) ──► SPIRE server (veraison plugin)
    quote(nonce) ◄── challenge ◄── collector POST /v1/spire/challenge
    evidence ─────────────────────► collector POST /v1/spire/evidence ─► Veraison
                                   ◄── tier, node, EK ─── agent SVID
```

## 1. Generating the bundle

`spdmprobe bundle` (fsattest, Go and Python) builds one bundle for one node:

```sh
FOUNDRY_TOKEN=... spdmprobe bundle --node <hostname> --site <site> \
  --collector https://collector:9444 --services-cert svc.crt --services-key svc.key \
  --collector-pin <hex SPKI sha-256> [--arch amd64] [--platform <class>] [--validity 72h] \
  [--ek-sha256 <hex>] [--out enroll-<node>.sh]
```

1. Reads the machine from Foundry (`MachineByHostname`, site-scoped, then the
   machine by id, because the list view may leave fields out). The EK hash is
   the machine's `ek_cert_hash` (sha-256 of the EK certificate DER). No
   `ek_cert_hash` means no bundle: the command fails and names the node.
   `--ek-sha256` may be given as well; it must equal Foundry's value. Foundry
   auth comes from the environment, never a flag: `FOUNDRY_TOKEN` (a bearer
   token), or `FOUNDRY_CLIENT_ID` and `FOUNDRY_CLIENT_SECRET` for a
   client-credentials token.
2. Calls the collector's services listener, `POST /v1/onboard` with
   `{"node_id", "ek_sha256", "platform", "arch", "validity", "format": "script"}`,
   over mTLS (TLS 1.3) with a services client cert, the collector pinned by
   SPKI and redirects refused. `--arch` defaults to `amd64`; the collector
   needs a matching `--attestor-bin amd64=...`.
3. Writes the returned script with mode 0700 (default
   `enroll-<node>.sh`, never over an existing file) and prints the node, EK
   hash, bootstrap cert fingerprint and `not_after`, which the collector
   returns in the `X-Onboard-Fingerprint` and `X-Onboard-Not-After` headers.

The collector records the bootstrap cert fingerprint against the node and EK
before it returns, so Veraison's side knows both the bundle's TLS credential
and the target's EK before the node calls in. Issuing a new bundle for a node
supersedes the old one; `DELETE /v1/onboard/{fingerprint}` revokes one.

## 2. The script

`format: "script"` returns `enroll-<node>.sh` (`Content-Type:
text/x-shellscript`): a POSIX `sh` header (`packaging/enroll-header.sh.in`)
followed by a gzip tar of the existing bundle, rooted at `<node>/` (attestor
for `arch`, `first-boot.sh`, config, bootstrap cert and key). The header
carries the payload's sha-256 and its byte offset.

```sh
sudo sh enroll-<node>.sh [--prefix /opt/fs-tpm] [--check] [--force] [--tpm-device /dev/tpmrm0]
```

It runs, failing closed at each step:

1. Root, the TPM device (`/dev/tpmrm0` unless `--tpm-device`) and tpm2-tools
   present; the bootstrap credential not expired (`--check` only warns).
2. Refuses a node that is already enrolled (`<prefix>/<node>/state/client.crt`
   exists) unless `--force`. Copies the payload once, checks its sha-256, and
   unpacks that copy to `<prefix>/<node>` (default `/opt/fs-tpm`): dirs 0700,
   the bootstrap key and config 0600, owned by root.
3. `first-boot.sh` runs `provision --bootstrap-cert`. The EK certificate's hash
   (certificate DER or SPKI, either may be the bound value) must equal the one
   the bootstrap credential is bound to; this is checked before any persistent
   handle is written, so a bundle for another node changes nothing on the TPM
   and never presents its credential. A persistent handle already holding this
   TPM's EK, or a restricted signing key at the AK handle, is reused; a handle
   holding anything else is an error that says how to free it.
4. `enroll`, then `schedule install`.

`--check` stops after step 3 and spends nothing: the credential is not
presented (the EK and AK are persisted, which a later run reuses). The
bootstrap key is the only secret in the file; it is single-use, bound to the
EK, and lasts at most 7 days.
