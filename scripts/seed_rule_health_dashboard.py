#!/usr/bin/env python3
"""
Seed a dedicated Rule Health dashboard.

Panels focus on:
- Rule alert volume
- Rule risk profile
- Noisy entities
- Recent rule-health evidence table
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

_ROOT = Path(__file__).resolve().parent
_SPEC = importlib.util.spec_from_file_location("ssd", _ROOT / "seed_stakeholder_dashboards.py")
ssd = importlib.util.module_from_spec(_SPEC)
assert _SPEC.loader is not None
_SPEC.loader.exec_module(ssd)

DASHBOARD_TITLE = "Rule Health Dashboard"


def _create_vis_terms_avg(base: str, title: str, index_id: str, terms_field: str, avg_field: str, size: int = 10) -> str:
    vis_state = {
        "title": title,
        "type": "histogram",
        "aggs": [
            {"id": "1", "enabled": True, "type": "avg", "params": {"field": avg_field}, "schema": "metric"},
            {
                "id": "2",
                "enabled": True,
                "type": "terms",
                "schema": "segment",
                "params": {
                    "field": terms_field,
                    "size": size,
                    "orderBy": "1",
                    "order": "desc",
                    "otherBucket": False,
                    "missingBucket": False,
                },
            },
        ],
        "params": ssd._histogram_params(),
    }
    search_source = {
        "version": True,
        "query": {"language": "kuery", "query": ""},
        "filter": [],
        "highlightAll": True,
        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
    }
    body = {
        "attributes": {
            "title": title,
            "visState": json.dumps(vis_state),
            "uiStateJSON": "{}",
            "description": "Seeded by scripts/seed_rule_health_dashboard.py",
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(search_source)},
        },
        "references": [
            {
                "name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                "type": "index-pattern",
                "id": index_id,
            }
        ],
    }
    out = ssd._post_saved_object(base, "visualization", body)
    return out["id"]


def _create_dashboard(base: str, title: str, panel_specs: List[Tuple[str, str, str, int, int, int, int]]) -> str:
    panels: List[Dict[str, Any]] = []
    references: List[Dict[str, str]] = []
    for idx, (ref_name, so_type, so_id, x, y, w, h) in enumerate(panel_specs):
        ikey = f"rh-{idx}"
        panels.append(
            {
                "version": "2.11.0",
                "gridData": {"x": x, "y": y, "w": w, "h": h, "i": ikey},
                "panelIndex": ikey,
                "embeddableConfig": {},
                "panelRefName": ref_name,
            }
        )
        references.append({"name": ref_name, "type": so_type, "id": so_id})
    body = {
        "attributes": {
            "title": title,
            "description": "Rule quality view: precision proxy support, alert volume, and noisy entities.",
            "panelsJSON": json.dumps(panels),
            "optionsJSON": json.dumps({"hidePanelTitles": False, "useMargins": True}),
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({"query": {"language": "kuery", "query": ""}, "filter": []})
            },
            "timeRestore": True,
            "timeFrom": "now-24h",
            "timeTo": "now",
            "refreshInterval": {"pause": False, "value": 30000},
        },
        "references": references,
    }
    out = ssd._post_saved_object(base, "dashboard", body)
    return out["id"]


def main() -> int:
    parser = argparse.ArgumentParser(description="Seed Rule Health dashboard")
    parser.add_argument("--dashboards-url", default="http://localhost:5601")
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    base = args.dashboards_url.rstrip("/")

    if not args.force:
        existing = ssd._find_dashboard_id_by_title(base, DASHBOARD_TITLE)
        if existing:
            print(f'Dashboard "{DASHBOARD_TITLE}" already exists (id={existing}). Skipping.')
            print(f"  Open: {base}/app/dashboards#/view/{existing}")
            print("  Re-run with --force to create a fresh copy.")
            return 0

    alerts_id = ssd._find_index_pattern_id(base, "alerts-*")
    if not alerts_id:
        print("Missing `alerts-*` data view. Create it first (time field: timestamp).", file=sys.stderr)
        return 1

    v_total = ssd._create_vis_metric(base, "Rule Health — Total alerts", alerts_id, "")
    v_fp = ssd._create_vis_metric(base, "Rule Health — False positives (count)", alerts_id, "false_positive: true")
    v_rules = ssd._create_vis_histogram(base, "Rule Health — Alert volume by rule", alerts_id, "rule_id", 12)
    v_noisy = ssd._create_vis_histogram(
        base, "Rule Health — Top noisy entities", alerts_id, "entity.keyword", 12
    )
    v_risk = _create_vis_terms_avg(base, "Rule Health — Avg risk score by rule", alerts_id, "rule_id", "risk_score", 12)
    s_recent = ssd._create_saved_search(
        base,
        "Rule Health — Recent rule evidence",
        alerts_id,
        "",
        [
            "timestamp",
            "rule_id",
            "severity",
            "risk_score",
            "false_positive",
            "entity",
            "mitre_primary_technique",
            "business_impact",
            "reason",
        ],
    )

    dash_id = _create_dashboard(
        base,
        DASHBOARD_TITLE,
        [
            ("p0", "visualization", v_total, 0, 0, 24, 8),
            ("p1", "visualization", v_fp, 24, 0, 24, 8),
            ("p2", "visualization", v_rules, 0, 8, 24, 14),
            ("p3", "visualization", v_risk, 24, 8, 24, 14),
            ("p4", "visualization", v_noisy, 0, 22, 48, 12),
            ("p5", "search", s_recent, 0, 34, 48, 18),
        ],
    )
    print("Done.")
    print(f"  Dashboard id: {dash_id}")
    print(f"  Open: {base}/app/dashboards#/view/{dash_id}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(2)

