#!/usr/bin/env python3
"""
Generate evaluation metrics from alerts-* and detector-metrics-*.
Useful for viva/report evidence: precision proxy, MTTR, dedup impact, rule volumes,
detection_latency_seconds distribution, optional JSON bundle.
"""

import argparse
import json
import os
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple


def _percentile(sorted_vals: List[float], p: float) -> Optional[float]:
    if not sorted_vals:
        return None
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * (p / 100.0)
    lo = int(k)
    hi = min(lo + 1, len(sorted_vals) - 1)
    w = k - lo
    return sorted_vals[lo] * (1 - w) + sorted_vals[hi] * w


def os_search(host: str, index: str, body: Dict[str, Any]) -> Dict[str, Any]:
    url = f"{host.rstrip('/')}/{index}/_search"
    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), method="POST")
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def parse_iso(raw: str):
    if not raw:
        return None
    dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def calculate_detection_metrics(
    alerts: Sequence[Dict[str, Any]],
    ground_truth_alerts: Sequence[Dict[str, Any]],
) -> Tuple[float, float]:
    """
    Precision/false-positive proxy using alert keys.
    Key = (rule_id, minute bucket of timestamp) so deterministic replay windows match.
    """
    def _key(row: Dict[str, Any]) -> Tuple[str, str]:
        rid = str(row.get("rule_id", "UNKNOWN"))
        ts = row.get("timestamp")
        minute = ""
        dt = parse_iso(ts) if isinstance(ts, str) else None
        if dt is not None:
            minute = dt.replace(second=0, microsecond=0).isoformat()
        return rid, minute

    gt_keys = {_key(r) for r in ground_truth_alerts}
    if not alerts:
        return 0.0, 0.0
    true_positive = sum(1 for a in alerts if _key(a) in gt_keys)
    false_positive = len(alerts) - true_positive
    precision = true_positive / len(alerts)
    false_positive_rate = false_positive / len(alerts)
    return precision, false_positive_rate


def evaluate_latency(alerts: Sequence[Dict[str, Any]]) -> Tuple[Optional[float], Optional[float]]:
    """
    Evaluate detection latency p50/p95 from detection_latency_seconds on alerts.
    """
    latencies = [
        float(a["detection_latency_seconds"])
        for a in alerts
        if isinstance(a.get("detection_latency_seconds"), (int, float))
    ]
    if not latencies:
        return None, None
    latencies.sort()
    return _percentile(latencies, 50), _percentile(latencies, 95)


def scenario_pass_rate(expected_rule_ids: Sequence[str], counts_by_rule: Dict[str, int]) -> Tuple[float, int, int]:
    if not expected_rule_ids:
        return 0.0, 0, 0
    passed = sum(1 for rid in expected_rule_ids if counts_by_rule.get(rid, 0) > 0)
    total = len(expected_rule_ids)
    return passed / total, passed, total


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluation metrics from OpenSearch")
    parser.add_argument(
        "--opensearch",
        default=os.getenv("OPENSEARCH_HOST", "http://localhost:9200"),
        help="OpenSearch base URL",
    )
    parser.add_argument(
        "--json-out",
        default=None,
        help="Write machine-readable summary to this path (directories must exist)",
    )
    parser.add_argument(
        "--scenario-window",
        default="now-60m",
        help="Lookback window for scenario-pass checks (OpenSearch range expression).",
    )
    parser.add_argument(
        "--expected-rules",
        default="BRUTE_FORCE_001,ABNORMAL_TIME_001,DEVICE_INACTIVITY_001,CORRELATED_ATTACK_001",
        help="Comma-separated expected rule IDs for scenario pass rate.",
    )
    parser.add_argument(
        "--ground-truth-file",
        default=None,
        help="Optional JSON file path containing expected alert objects for precision proxy matching.",
    )
    args = parser.parse_args()
    host = args.opensearch

    alerts = os_search(
        host,
        "alerts-*",
        {
            "size": 10000,
            "query": {"match_all": {}},
            "_source": [
                "rule_id",
                "status",
                "status_display",
                "severity_band",
                "timestamp",
                "resolution_time",
                "false_positive",
                "detection_latency_seconds",
            ],
            "sort": [{"timestamp": {"order": "desc"}}],
        },
    )
    rows: List[Dict[str, Any]] = [h["_source"] for h in alerts.get("hits", {}).get("hits", [])]
    total = len(rows)
    by_rule: Dict[str, int] = {}
    resolved_durations: List[float] = []
    false_pos = 0
    latencies: List[float] = []

    for r in rows:
        rid = r.get("rule_id", "UNKNOWN")
        by_rule[rid] = by_rule.get(rid, 0) + 1
        if r.get("false_positive") is True:
            false_pos += 1
        if r.get("status") in ("resolved", "false_positive") and r.get("resolution_time"):
            t0 = parse_iso(r.get("timestamp"))
            t1 = parse_iso(r.get("resolution_time"))
            if t0 and t1 and t1 >= t0:
                resolved_durations.append((t1 - t0).total_seconds())
        dl = r.get("detection_latency_seconds")
        if dl is not None and isinstance(dl, (int, float)):
            latencies.append(float(dl))

    mttr_s = sum(resolved_durations) / len(resolved_durations) if resolved_durations else None
    fp_proxy = (false_pos / total) if total else 0.0
    latencies.sort()
    lat_mean = sum(latencies) / len(latencies) if latencies else None
    lat_p50 = _percentile(latencies, 50) if latencies else None
    lat_p95 = _percentile(latencies, 95) if latencies else None
    helper_lat_p50, helper_lat_p95 = evaluate_latency(rows)

    expected_rules = [x.strip() for x in args.expected_rules.split(",") if x.strip()]
    scenario_counts = os_search(
        host,
        "alerts-*",
        {
            "size": 0,
            "query": {"range": {"timestamp": {"gte": args.scenario_window}}},
            "aggs": {"rules": {"terms": {"field": "rule_id", "size": 50}}},
        },
    )
    buckets = scenario_counts.get("aggregations", {}).get("rules", {}).get("buckets", [])
    counts_by_rule = {b["key"]: int(b["doc_count"]) for b in buckets}
    scen_rate, scen_passed, scen_total = scenario_pass_rate(expected_rules, counts_by_rule)

    precision_proxy = None
    fp_proxy_from_gt = None
    if args.ground_truth_file:
        gt_path = Path(args.ground_truth_file)
        gt_rows = json.loads(gt_path.read_text(encoding="utf-8"))
        if not isinstance(gt_rows, list):
            raise ValueError("--ground-truth-file must contain a JSON list of alert-like objects")
        precision_proxy, fp_proxy_from_gt = calculate_detection_metrics(rows, gt_rows)

    metrics = os_search(
        host,
        "detector-metrics-*",
        {
            "size": 10000,
            "query": {"match_all": {}},
            "_source": ["duplicates_skipped_count", "alerts_written_count", "errors_count"],
        },
    )
    mrows = [h["_source"] for h in metrics.get("hits", {}).get("hits", [])]
    dup_skipped = sum(int(x.get("duplicates_skipped_count", 0)) for x in mrows)
    written = sum(int(x.get("alerts_written_count", 0)) for x in mrows)
    errors = sum(int(x.get("errors_count", 0)) for x in mrows)

    print("=== Evaluation Metrics ===")
    print(f"Total alerts: {total}")
    print(f"Alerts written across cycles: {written}")
    print(f"Duplicates prevented: {dup_skipped}")
    print(f"Detector cycle errors: {errors}")
    print(f"False-positive proxy rate: {fp_proxy:.3f}")
    if precision_proxy is not None:
        print(f"Precision proxy (ground-truth matched): {precision_proxy:.3f}")
        print(f"False-positive proxy (ground-truth matched): {fp_proxy_from_gt:.3f}")
    print(f"MTTR (seconds): {mttr_s:.1f}" if mttr_s is not None else "MTTR (seconds): N/A")
    if latencies:
        print(
            f"Alert detection_latency_seconds — n={len(latencies)}, "
            f"mean={lat_mean:.2f}, p50={lat_p50:.2f}, p95={lat_p95:.2f}"
        )
        if helper_lat_p50 is not None and helper_lat_p95 is not None:
            print(
                f"Latency helper check (same source) — p50={helper_lat_p50:.2f}, "
                f"p95={helper_lat_p95:.2f}"
            )
    else:
        print("Alert detection_latency_seconds: N/A (no values on documents)")
    print(
        f"Scenario pass rate ({args.scenario_window}) — "
        f"{scen_passed}/{scen_total} = {scen_rate:.3f}"
    )
    print("\nAlerts by rule:")
    for rid, cnt in sorted(by_rule.items(), key=lambda kv: kv[1], reverse=True):
        print(f"  {rid}: {cnt}")
    print("\n--- Usability & correctness evidence ---")
    print("Task-based dashboard usability: see docs/EVALUATION_RUBRIC.md (record times + pass/fail).")
    print("Scenario demos: docs/DEMO_SCENARIOS.md")
    print("Deterministic rule firing: python3 scripts/replay_backtest.py")

    if args.json_out:
        out_doc = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "opensearch": host,
            "total_alerts": total,
            "alerts_by_rule": by_rule,
            "false_positive_proxy_rate": fp_proxy,
            "precision_proxy_ground_truth": precision_proxy,
            "false_positive_proxy_ground_truth": fp_proxy_from_gt,
            "mttr_seconds_mean": mttr_s,
            "detection_latency_seconds": {
                "count": len(latencies),
                "mean": lat_mean,
                "p50": lat_p50,
                "p95": lat_p95,
                "helper_p50": helper_lat_p50,
                "helper_p95": helper_lat_p95,
            },
            "scenario_pass_rate": {
                "window": args.scenario_window,
                "expected_rules": expected_rules,
                "passed": scen_passed,
                "total": scen_total,
                "rate": scen_rate,
            },
            "detector_metrics": {
                "alerts_written_sum": written,
                "duplicates_skipped_sum": dup_skipped,
                "errors_sum": errors,
                "cycles_returned": len(mrows),
            },
        }
        p = Path(args.json_out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(out_doc, indent=2), encoding="utf-8")
        print(f"\nWrote JSON summary → {args.json_out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
