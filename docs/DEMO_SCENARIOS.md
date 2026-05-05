# Scenario-driven demonstrations

These four scenarios map directly to **generator behaviour**, **log fields**, and **detector rules**. Use them in vivas so the story is always *scenario → logs → alert → dashboard*.

## Scenario 1 — Normal traffic (baseline)

**Intent:** Show the system under benign load: heartbeats, successful auth mix, network noise.

**Logs:** `scenario_mode: normal` on auth and device lines; no deliberate inactivity window.

**How to run (Docker):** Default `scripts/run_generators_docker_entry.sh` already mixes normal traffic with periodic threat injections. For a **cleaner baseline** demo, run generators locally with threats off:

```bash
export AUTH_ENABLE_BRUTE_FORCE=false AUTH_ENABLE_ABNORMAL_TIME=false
export DEVICE_ENABLE_INACTIVITY=false
python3 generator/auth_log_generator.py --output ./logs/auth-logs.jsonl
# (separate terminals for device + network if not using Compose)
```

**What to show:** Academic SOC overview counts stable; auth success vs failure line mostly success; no new high-severity alerts in the chosen window.

---

## Scenario 2 — Brute-force attack

**Intent:** Many failed logins for the same **user + IP** inside the rule window → `BRUTE_FORCE_001`.

**Logs:** `scenario_mode: brute_force`; `success: false` burst.

**How to run:** With Compose, auth generator already enables `--enable-brute-force`. For a **timed** demo, watch **Academic SOC → Auth → Top failed usernames** and **Success vs failure over time**, then **alerts-* / saved search “Alert evidence”** for `BRUTE_FORCE_001`.

**Rule anchor:** `detector/rules.json` → `failure_threshold`, `window_seconds`.

**Optional deterministic spike:** `python3 scripts/replay_backtest.py` (injects a tight burst while stack + detector run).

---

## Scenario 3 — Off-hours login

**Intent:** **Successful** login whose **event timestamp** lies in the configured UTC dead-night band → `ABNORMAL_TIME_001`.

**Logs:** `scenario_mode: off_hours_access`; `success: true`; timestamp in `[off_hours_start, off_hours_end)` UTC (see `AUTH_OFF_HOURS_*` in generator and `off_hours_*` in `rules.json`).

**How to run:** Enable `--enable-abnormal-time` (default in Docker entry script).

**What to show:** **Acad — Auth — Off-hours login rows** metric; alert with `investigate_kuery` pointing at the same user/IP success line; `off_hours_window_utc` on alert if present.

---

## Scenario 4 — Device outage / inactivity

**Intent:** One device stops heartbeats long enough → `DEVICE_INACTIVITY_001`; recovery line may show `scenario_mode: device_failure`.

**Logs:** Gap in `device-logs-*` for a `device_id`; recovery events tagged `device_failure`.

**How to run:** `--enable-inactivity` on device generator (Docker entry script default).

**What to show:** **Device heartbeat volume** drop for that period; **Offline devices** table / metric when `status: offline` appears in synthetic heartbeats; alert list filtered by `DEVICE_INACTIVITY_001`.

---

## Cross-scenario (advanced)

**Correlated attack:** When brute-force + off-hours + **network burst** align on one `source_ip` within the correlation window → `CORRELATED_ATTACK_001`. Easiest to trigger with `replay_backtest.py`.

## Talking points (one sentence each)

| Scenario | One-liner |
|----------|-----------|
| Normal | “This is our baseline noise model for the mini-SIEM.” |
| Brute-force | “Threshold and window are fixed in JSON and enforced in code, not tuned by ML.” |
| Off-hours | “Policy-based time band in UTC, aligned between generator and detector.” |
| Device outage | “We treat missing heartbeats as a detectable condition with explicit seconds threshold.” |
