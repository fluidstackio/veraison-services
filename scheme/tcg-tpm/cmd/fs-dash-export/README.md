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
count), and the recent-interactions feed. Upload the five JSON files to the
dashboard's datasets to refresh it.

**Limitations.** `platform` (firmware class) is not in the collector's view — it
lives in Veraison/provisioning — so devices show `—` for it until that join is
added. Run it on a schedule (cron) to keep the dashboard current.
