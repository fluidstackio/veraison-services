# fs-dash-export

Turns the collector's interaction log into the five datasets the Veraison
attestation dashboard reads.

```bash
fs-dash-export \
  --events ./events.jsonl \   # the collector's --events-file
  --pins   ./pins.json \      # pin registry, for credential expiry (optional)
  --out    ./dash/ \          # writes activity_daily/tiers/detections/devices/events.json
  --days   14 --recent 20
```

It aggregates the raw events into: daily activity, EAR verdict tiers, detections by
kind and severity, per-device state (last verdict, credential expiry, detection
count, and the device-reported platform), and the recent-interactions feed.

## Two dashboards, two outputs

- **`--out`** writes five plain arrays — the attached-file datasets the
  **Dashboard-type** artifact reads. Upload the files to its datasets to refresh.
- **`--db-out`** writes six `{rows, updated}` documents (one per collection, plus
  `meta`) for the **database-backed** dashboard. `dash-bridge.sh` pushes these into
  the artifact's `data` collection via Claude's ArtifactData tool, so the page
  updates live through `onSnapshot` with no file re-upload:

  ```bash
  EVENTS=./events.jsonl PINS=./pins.json \
  ART=https://claude.ai/artifact/XXXX ./dash-bridge.sh
  ```

  Run it from cron on the host holding the collector's events file. The push uses
  Claude Code headless (the database is writable only through Claude), so that host
  needs Claude Code authenticated with access to the dashboard — adapt the `claude`
  invocation to your environment.

**Note.** `platform` is device-reported at enrolment (informational), so a device
shows `—` until it has enrolled against a collector built with platform support.
