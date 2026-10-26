# fs-dash-export

Ships the collector's interaction log to the attestation dashboard (the
`/attestation` pages of the idrac-audit dashboard, beside SCV).

```bash
fs-dash-export \
  --events ./events.jsonl \         # the collector's --events-file
  --pins   ./pins.json \            # pin registry: credential expiry + pinned identities
  --push   https://dash/api/attest \
  --token-file ingest.tok \         # or $FS_DASH_TOKEN
  --site   lab                      # only needed if the token is not site-scoped
```

It POSTs the raw log and the registry as one JSON document (`schema: 1`). The
dashboard stores the events append-only, deduplicated by a content hash, and
does its own aggregation in SQL — so this pushes the **whole** log every run,
and only new lines land. A missed run loses nothing; a double run changes
nothing. Run it from cron on the host that holds the collector's events file
(or mount the registry volume into a one-shot container; see
[`../../deploy/push-dash.sh`](../../deploy/push-dash.sh)).

Tokens are minted on the dashboard side (`npm run mint-token`, site-scoped),
stored hashed there, and shown once. Keep the token in a 600-mode file; the
`--token-file` form keeps it out of the process list.

Nothing secret crosses: the log holds node ids, timestamps and verdicts; the
registry holds sha256 fingerprints of public key material.

## Site push (signed, for the pull topology)

In the central-pull design (`bare-metal-dashboard/docs/design-central-pull.md`,
wire format in `docs/site-export-contract.md`) nothing at a site holds a
credential into central. The same payload goes instead to the site's export
service, signed with the site collector key, and central pulls and verifies it:

```bash
SITE_COLLECTOR_KEY=/etc/site/wdl2-collector.key \
fs-dash-export --events events.jsonl --pins pins.json \
    --site wdl2 \
    --site-push http://site-export:9470 \      # base URL or .../ingest/attest
    --site-token-file site-ingest.tok          # or $SITE_INGEST_TOKEN
```

- `--site` is required: the body names its site and the service refuses one
  naming another.
- `--site-key` (else `$SITE_COLLECTOR_KEY`) is the PKCS#8 PEM Ed25519 private
  key; `--site-kid` (else the `<key>.kid` sidecar, first line) is sent as
  `X-Site-Key-Id`. `X-Site-Signature` is base64 Ed25519 over the body bytes
  exactly as sent: the JSON is serialised once, signed, and those bytes are the
  request body. No canonicalisation anywhere.
- `X-Site-Record-Id` carries the producer's id, the hex sha256 of the body.
  Unchanged log, same bytes, same id, and the service answers `200 {dup:true}`;
  one new line is a new record. It is an idempotency key, not signed material.
- `--push` and `--site-push` may be given together during migration; one
  payload goes to both.

Each `attest.evidence` event carries the verifier's EAR under `events[].ear`:
the compact JWT exactly as Veraison signed it (cut out of the session reply by
`events.JWTFromEAR`). Central verifies that token against the Veraison key it
pins for the site and reads `ear.status` / the submods' status from the token
itself; `tier` on the event is the collector's convenience reading and is not a
trust input. Events written by a collector older than this field have no `ear`
and cannot be verified that way.

A key for a lab or a simulation (the production key comes from
`site-export keygen` or `idrac-audit --gen-site-key`, same format):

```bash
openssl genpkey -algorithm ed25519 -out wdl2-collector.key && chmod 600 wdl2-collector.key
echo "wdl2-collector-$(date -u +%Y%m%d)" > wdl2-collector.key.kid
# public half, as central pins it (base64 of the raw 32 bytes):
openssl pkey -in wdl2-collector.key -pubout -outform DER | tail -c 32 | base64
```

## File export

`--out ./dash/` still writes the five aggregated datasets (`activity_daily`,
`tiers`, `detections`, `devices`, `events`) as plain JSON arrays, for anything
that consumes files rather than the dashboard's database. `--days` and
`--recent` size that export; they do not affect a push.

**Note.** `platform` is device-reported at enrolment (informational), so a
device shows no platform until it has enrolled against a collector built with
platform support.

## Golden RIMs and trust anchors

The same push can carry two more things, both optional:

```sh
fs-dash-export --events events.jsonl --pins pins.json \
    --tofu tofu.json \
    --anchor tpm_enrollment_ca=pki/enrollment-ca.crt \
    --anchor tpm_bootstrap_ca=pki/bootstrap-ca.crt \
    --anchor tpm_ek_root=pki/st-ca.crt \
    --push https://dashboard/api/attest --token-file ingest.tok
```

- `--tofu` is the baseline's `--tofu-file`: the golden PCRs per firmware class
  (`pcr_values` and `corim_sha256` on records written by a current baseline;
  older records carry only the composite digest). The dashboard keeps one row
  per class and replaces it on a forced re-baseline.
- `--anchor kind=path`, repeatable, is a public CA certificate the collector
  trusts, by role. Kinds must start with `tpm_`. A file holding a private key
  is refused outright, and a file must hold exactly one certificate. The
  dashboard parses the PEM, keys the anchor by fingerprint, and never
  re-activates an anchor an operator has retired.

`deploy/push-dash.sh` assembles all of this from the running containers and the
PKI directory, for the dashboard (`DASH_URL`), the site service (`SITE_URL`),
or both.
