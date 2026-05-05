# Rule Design Justification

This document explains why each detection rule in `detector/rules.json` uses its current thresholds/windows, plus the main trade-offs and tuning path.

Use it in report/viva when examiners ask: "Why these numbers?"

## Method used to choose thresholds

- Start with conservative, explainable defaults suitable for synthetic OT/ICS-style traffic.
- Align to common SOC heuristics from practitioner guidance (e.g., NCSC incident guidance, Elastic SIEM rule design patterns, MITRE ATT&CK style behavior detection).
- Prefer values that trigger reliably in demos/backtests without flooding alerts during normal baseline.
- Keep all tunables in `detector/rules.json` so the model is explicit and auditable.

## Rule-by-rule rationale

### 1) `BRUTE_FORCE_001` — Brute-Force Attack Detection

- **Configured values**
  - `failure_threshold`: `5`
  - `window_seconds`: `120`
  - `cooldown_seconds`: `300`
  - Entity scope: `source_ip + user`
- **Why this choice**
  - Repeated failures from one IP to one user in 2 minutes is a strong credential-attack signal in this dataset.
  - Threshold 5 is sensitive enough to catch attacks quickly but not so low that normal typo behavior dominates.
- **Trade-offs**
  - Too low (e.g., 2-3) increases false positives from normal mistakes.
  - Too high (e.g., 10+) may miss short burst attacks.
- **Tuning notes**
  - Increase threshold if analysts report noise.
  - Reduce window for stricter high-speed burst detection.

### 2) `ABNORMAL_TIME_001` — Abnormal Access Time Detection

- **Configured values**
  - `detection_style`: `off_hours_band`
  - `off_hours_start_hour`: `0`
  - `off_hours_end_hour`: `6`
  - `window_seconds`: `900`
  - `cooldown_seconds`: `900`
- **Why this choice**
  - Successful access in a dead-night UTC band is a meaningful anomaly in the academic OT scenario.
  - Off-hours band (00:00-05:59 UTC) is easy to explain and reproduce in demos.
- **Trade-offs**
  - Legitimate maintenance or on-call access during off-hours can be flagged.
  - Very narrow windows can miss real abuse just outside the configured band.
- **Tuning notes**
  - Adjust off-hours band per organization shift pattern.
  - Add allowlist/context (service accounts, maintenance windows) for production hardening.

### 3) `DEVICE_INACTIVITY_001` — Device Inactivity Detection

- **Configured values**
  - `inactivity_threshold_seconds`: `120`
  - `search_window_seconds`: `3600`
  - `cooldown_seconds`: `900`
  - Entity scope: `device_id`
- **Why this choice**
  - A 2-minute heartbeat gap is long enough to indicate telemetry disruption in this synthetic stream cadence.
  - 1-hour search window provides stable context to identify latest seen heartbeat robustly.
- **Trade-offs**
  - Short threshold may alert during temporary network jitter.
  - Long threshold delays detection of real outages.
- **Tuning notes**
  - Increase threshold if environment has known intermittent connectivity.
  - Lower threshold for stricter uptime/SLA monitoring.

### 4) `CORRELATED_ATTACK_001` — Correlated Multi-Step Attack

- **Configured values**
  - `window_seconds`: `600`
  - `network_burst_bytes_threshold`: `7000`
  - `cooldown_seconds`: `600`
  - Entity scope: `source_ip`
- **Why this choice**
  - Combines three signals (brute-force + off-hours + network burst) for high-confidence multi-step attack behavior.
  - 10-minute correlation window keeps temporal linkage strong while allowing practical sequencing.
- **Trade-offs**
  - Strict correlation can miss attacks where steps are spread too far apart.
  - Burst threshold too low can capture benign data transfer spikes.
- **Tuning notes**
  - Increase window for slower attacker playbooks.
  - Raise burst threshold if benign backup traffic causes noise.

### 5) `PIPELINE_HEALTH_001` — Ingestion Pipeline Health Degradation

- **Configured values**
  - Uses detector setting `DETECTOR_PIPELINE_STALL_THRESHOLD_SECONDS` (default `120`)
  - `cooldown_seconds`: `600`
- **Why this choice**
  - SIEM trust depends on pipeline freshness; stale streams must raise operational alerts quickly.
  - 120 seconds balances quick detection with tolerance for short transient delays.
- **Trade-offs**
  - Very short stall threshold causes operational noise during brief restarts.
  - Very long threshold can hide blind spots for too long.
- **Tuning notes**
  - Tighten for high-criticality environments.
  - Relax for low-frequency telemetry sources.

## Validation approach used

- Scenario-driven checks from `docs/DEMO_SCENARIOS.md`.
- Deterministic replay from `scripts/replay_backtest.py`.
- Metric evidence from `scripts/evaluation_metrics_report.py` (FP proxy, latency stats, scenario pass-style checks).

## Improvement path (for higher marks)

- Add per-rule confusion analysis from replay labels (TP/FP/FN proxies by rule).
- Add documented "before vs after threshold tuning" experiment table.
- Add environment-specific profiles (strict / balanced / lenient) in `rules.json`.
