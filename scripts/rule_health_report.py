#!/usr/bin/env python3
"""
Rule health metrics report.

Outputs per-rule:
- alert_volume
- false_positive_proxy
- precision_proxy (1 - false_positive_proxy)
- top_noisy_entities
"""

import argparse
import json
import os
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List


def os_search(host: str, index: str, body: Dict[str, Any]) -> Dict[str, Any]:
    url = f"{host.rstrip('/')}/{index}/_search"
    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), method="POST")
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description="Rule health metrics from alerts-*")
    parser.add_argument(
        "--opensearch",
        default=os.getenv("OPENSEARCH_HOST", "http://localhost:9200"),
        help="OpenSearch base URL",
    )
    parser.add_argument(
        "--window",
        default="now-24h",
        help="Lookback window for rule health (OpenSearch range expression).",
    )
    parser.add_argument(
        "--json-out",
        default=None,
        help="Optional JSON output path.",
    )
    args = parser.parse_args()

    body = {
        "size": 10000,
        "query": {"range": {"timestamp": {"gte": args.window}}},
        "_source": ["rule_id", "entity", "false_positive", "severity", "risk_score", "timestamp"],
        "sort": [{"timestamp": {"order": "desc"}}],
    }
    out = os_search(args.opensearch, "alerts-*", body)
    rows: List[Dict[str, Any]] = [h.get("_source", {}) for h in out.get("hits", {}).get("hits", [])]

    by_rule: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        rid = str(row.get("rule_id", "UNKNOWN"))
        st = by_rule.setdefault(
            rid,
            {
                "alert_volume": 0,
                "false_positive_count": 0,
                "entity_counts": {},
                "risk_scores": [],
            },
        )
        st["alert_volume"] += 1
        if row.get("false_positive") is True:
            st["false_positive_count"] += 1
        ent = str(row.get("entity", "unknown"))
        st["entity_counts"][ent] = st["entity_counts"].get(ent, 0) + 1
        rs = row.get("risk_score")
        if isinstance(rs, (int, float)):
            st["risk_scores"].append(float(rs))

    summary: Dict[str, Any] = {}
    for rid, st in sorted(by_rule.items(), key=lambda kv: kv[1]["alert_volume"], reverse=True):
        vol = st["alert_volume"]
        fp = st["false_positive_count"]
        fp_proxy = (fp / vol) if vol else 0.0
        precision_proxy = 1.0 - fp_proxy
        entities_sorted = sorted(st["entity_counts"].items(), key=lambda kv: kv[1], reverse=True)
        top_noisy = [{"entity": ent, "count": cnt} for ent, cnt in entities_sorted[:5]]
        risk_vals = st["risk_scores"]
        avg_risk = (sum(risk_vals) / len(risk_vals)) if risk_vals else None
        summary[rid] = {
            "alert_volume": vol,
            "false_positive_proxy": fp_proxy,
            "precision_proxy": precision_proxy,
            "avg_risk_score": avg_risk,
            "top_noisy_entities": top_noisy,
        }

    print("=== Rule Health Metrics ===")
    print(f"Window: {args.window}")
    print(f"Total alerts scanned: {len(rows)}")
    for rid, m in summary.items():
        noisy = ", ".join(f"{x['entity']} ({x['count']})" for x in m["top_noisy_entities"]) or "n/a"
        ars = f"{m['avg_risk_score']:.2f}" if isinstance(m["avg_risk_score"], (int, float)) else "n/a"
        print(
            f"- {rid}: volume={m['alert_volume']}, precision_proxy={m['precision_proxy']:.3f}, "
            f"fp_proxy={m['false_positive_proxy']:.3f}, avg_risk={ars}"
        )
        print(f"    noisy_entities: {noisy}")

    if args.json_out:
        payload = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "window": args.window,
            "total_alerts": len(rows),
            "rules": summary,
        }
        p = Path(args.json_out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"\nWrote JSON summary → {args.json_out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

