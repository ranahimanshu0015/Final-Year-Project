# Evaluation evidence: what to measure and how to record it

Use this rubric so evaluation is **repeatable** and **honest** (synthetic data = proxies, not production ground truth).

## 1. Detection correctness (proxy)

**Definition for this project:** After a **known** injection (live generators or `scripts/replay_backtest.py`), the expected `rule_id` appears in `alerts-*` within an agreed time window.

| Check | Pass criterion | Evidence to save |
|-------|----------------|------------------|
| Brute-force | `BRUTE_FORCE_001` appears after burst | Screenshot or `_id` + timestamp from Discover |
| Off-hours | `ABNORMAL_TIME_001` after off-hours success line | Same |
| Device inactivity | `DEVICE_INACTIVITY_001` after gap | Same |
| Correlation | `CORRELATED_ATTACK_001` when replay script used | `replay_backtest.py` stdout |

**Script:** `python3 scripts/replay_backtest.py` → capture exit code and printed counts.

## 2. False alerts (proxy)

**Operational definition:** `false_positive: true` on alerts, or analyst-marked false positive via `update_alert_lifecycle.py --status false_positive`.

| Metric | How | Evidence |
|--------|-----|----------|
| FP rate proxy | `evaluation_metrics_report.py` | Line “False-positive proxy rate” |
| Manual adjudication | Move a sample of alerts through lifecycle | Notes + optional Discover filter `status: false_positive` |

There is **no** labelled “attack / benign” corpus; state that limitation explicitly in the report.

## 3. Alert latency

**Definition:** Time from **event / condition** to **alert document timestamp**, approximated by `detection_latency_seconds` on the alert (set in the detector when the alert is built).

| Metric | How | Evidence |
|--------|-----|----------|
| Summary stats | `python3 scripts/evaluation_metrics_report.py` | Mean / p50 / p95 lines |
| Raw inspection | Discover on `alerts-*`, column `detection_latency_seconds` | Export or screenshot |

Latency includes **detector interval** (default 10s) and OpenSearch query time.

## 4. Dashboard usability (task-based)

Perform these **timed** tasks on **Academic SOC (Structured)** (or note if you used another dashboard). Record pass/fail and time (seconds).

| ID | Task | Pass criterion |
|----|------|----------------|
| U1 | Find **auth failures today** | Locate overview or auth failure metric / line |
| U2 | Find **top failed user** | Top failed usernames viz or Discover equivalent |
| U3 | Open **one alert** with rule name + severity | Alert evidence saved search or panel |
| U4 | **Pivot to logs** using saved search or `investigate_kuery` | Open auth/device stream with query applied |
| U5 | Explain **one alert** using `reason` + `supporting_events` | Verbal or written 2–3 sentences |

**Template (copy to your appendix):**

| Task ID | Operator | Date | Time (s) | Pass? | Notes |
|---------|----------|------|-----------|-------|-------|
| U1 | | | | | |
| … | | | | | |

## 5. One-command metrics bundle

```bash
python3 scripts/evaluation_metrics_report.py
# optional machine-readable bundle:
python3 scripts/evaluation_metrics_report.py --json-out evaluation/summary.json
```

Attach stdout (and JSON if generated) to the submission or viva pack.
