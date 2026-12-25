# Running Ward continuously

Use one saved workspace per organization. The foreground `run` command serves the browser and
starts the monitoring workers. Choose this process or the separate watch, sync and review
services in [Horus](horus.md). Running both can duplicate work.

## Test a missed check-in

Use a fresh test organization and an unused port. From the repository root run the following.

```sh
python3 -I scripts/horus.py --org trial init
python3 -I scripts/horus.py --org trial assign app-01 studio operations
python3 -I scripts/horus.py --org trial grant probe sensor studio local
python3 -I scripts/horus.py --org trial expect app-01 60
python3 -I scripts/horus.py --org trial --port 8766 run
```

In a second terminal, send a check-in with the local test identity.

```sh
echo '{"asset":"app-01"}' | python3 -I scripts/horus.py --org trial --port 8766 heartbeat probe
python3 -I scripts/horus.py --org trial health
```

Open http://127.0.0.1:8766 and follow the browser approval instructions. After 60 seconds of
silence the next three-second check opens one case. Send another check-in. Look for recovery
in the case history, then acknowledge and resolve with a review reference. Another outage
opens another case. The sensor can report only within its project. Its grant expires in one
day. A real deployment needs a supervised sender, grant renewal and a tested alert path.

## Choose a source

- `run --digest-state /absolute/path/to/alerts.json` reads the local Ward alert summary every
  15 seconds. Supply a trusted local summary as described below. It contains a rolling
  24-hour count of level 10+ alerts. Each new last-seen timestamp for a rule contributes one
  observation. A group spanning machines has no per-machine attribution. Machine health still
  needs a separate check. A 20-minute gap opens a case. Recovery requires fresh data and
  human review. A healthy file cannot prove that all endpoints are reporting.
- `run --wazuh` uses the configured indexer connection once a minute instead. See
  [the setup guide](wazuh.md) for credentials and source limitations.
- The sensor API can be used with either source. Send a bearer-authenticated JSON POST to
  `/api/heartbeat` with the same asset object shown above. Configure expectations only for
  machines with a sender. A deadline can be 15 to 86400 seconds.

## Review and escalation

Add `--review` for local Horus assessments or `--deliver` for configured signed webhooks.
Both are off by default. Check pending cases before enabling delivery. Untouched open cases
queue a fallback after 15 minutes. A webhook response records transport status.
A human must acknowledge ownership. Test the primary, backup, recovery and closure paths
with synthetic data before relying on them.

Use **Connections → Monitoring** or the JSON `health` command. Exit 2 means coverage gaps.
Run that command from an independent supervisor and monitor the host separately. A stopped
host cannot send its own alerts. Foreground workers stop when the process exits.
A staffed service needs agreed hours, named people, response targets and a tested handoff.

## Local summary format

Use a separate trusted writer to atomically replace the JSON file. Each rule needs a numeric
ID, level, positive count, list of agent aliases and the timestamp of its latest occurrence.
Use current timezone-aware timestamps. The following example illustrates the structure.

```json
{"updated":"2026-12-01T09:30:00Z","day":[{"rule":"521","level":11,"count":3,"agents":["app-01"],"last":"2026-12-01T09:29:00Z"}]}
```

## Optional Linux service

The [user unit](../deploy/horus/ward@.service) expects the checkout and Python virtual environment
under `~/projects/ormus-ward-community`. Adapt both paths before installation if needed.
Initialize the workspace first. Stop its foreground server. The template enables only the base
workers by default. For the sandbox instance, set `WARD_OPTIONS=--wazuh` in
`~/.config/ormus-ward/sandbox.env` after verifying the reader. Choose a distinct HORUS_PORT per instance.

```sh
install -Dm644 deploy/horus/ward@.service "$HOME/.config/systemd/user/ward@.service"
systemctl --user daemon-reload
systemctl --user enable --now ward@sandbox.service
python3 -I scripts/horus.py --org sandbox health
```

Check that your user service manager stays available when you sign out.
Use `systemctl --user disable --now ward@sandbox.service` to stop this instance and disable startup.
