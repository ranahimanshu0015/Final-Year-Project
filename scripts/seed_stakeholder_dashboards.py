#!/usr/bin/env python3
"""
Seed OpenSearch Dashboards with a Management / Executive Summary dashboard.

Prerequisites:
  - OpenSearch Dashboards reachable (default http://localhost:5601)
  - Data views (index patterns) already exist with exact titles:
      alerts-*, device-logs-*

Saved objects created here use **Kuery** in ``searchSourceJSON`` (Dashboards API convention).
That is independent of what analysts paste in Discover: alert documents include both
``investigate_dql`` and ``investigate_kuery`` (see README).

Idempotency:
  - If a dashboard titled **Management Summary (Executive)** already exists, the script
    exits without creating duplicates unless you pass ``--force``.

Usage:
  python3 scripts/seed_stakeholder_dashboards.py
  python3 scripts/seed_stakeholder_dashboards.py --dashboards-url http://127.0.0.1:5601
  python3 scripts/seed_stakeholder_dashboards.py --force
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple


def _request(
    url: str,
    method: str = "GET",
    data: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[Any, int]:
    h = {
        "osd-xsrf": "true",
        "Content-Type": "application/json",
    }
    if headers:
        h.update(headers)
    body = json.dumps(data).encode("utf-8") if data is not None else None
    req = urllib.request.Request(url, data=body, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=45) as resp:
            raw = resp.read().decode("utf-8")
            if not raw:
                return None, resp.status
            return json.loads(raw), resp.status
    except urllib.error.HTTPError as e:
        err = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {e.code} for {url}: {err}") from e


def _find_index_pattern_id(base: str, exact_title: str) -> Optional[str]:
    url = f"{base}/api/saved_objects/_find?type=index-pattern&per_page=1000"
    payload, status = _request(url)
    if status != 200 or not payload:
        return None
    for obj in payload.get("saved_objects", []):
        if obj.get("attributes", {}).get("title") == exact_title:
            return obj.get("id")
    return None


def _find_dashboard_id_by_title(base: str, exact_title: str) -> Optional[str]:
    url = f"{base}/api/saved_objects/_find?type=dashboard&per_page=1000"
    payload, status = _request(url)
    if status != 200 or not payload:
        return None
    for obj in payload.get("saved_objects", []):
        if obj.get("attributes", {}).get("title") == exact_title:
            return obj.get("id")
    return None


def _histogram_params() -> Dict[str, Any]:
    return {
        "type": "histogram",
        "grid": {"categoryLines": False},
        "categoryAxes": [
            {
                "id": "CategoryAxis-1",
                "type": "category",
                "position": "bottom",
                "show": True,
                "style": {},
                "scale": {"type": "linear"},
                "labels": {"show": True, "filter": True, "truncate": 100},
                "title": {},
            }
        ],
        "valueAxes": [
            {
                "id": "ValueAxis-1",
                "name": "LeftAxis-1",
                "type": "value",
                "position": "left",
                "show": True,
                "style": {},
                "scale": {"type": "linear", "mode": "normal"},
                "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100},
                "title": {"text": "Count"},
            }
        ],
        "seriesParams": [
            {
                "show": True,
                "type": "histogram",
                "mode": "stacked",
                "data": {"label": "Count", "id": "1"},
                "valueAxis": "ValueAxis-1",
                "drawLinesBetweenPoints": True,
                "lineWidth": 2,
                "showCircles": True,
            }
        ],
        "addTooltip": True,
        "addLegend": True,
        "legendPosition": "right",
        "times": [],
        "addTimeMarker": False,
        "labels": {"show": False},
        "thresholdLine": {
            "show": False,
            "value": 10,
            "width": 1,
            "style": "full",
            "color": "#E7664C",
        },
    }


def _metric_params() -> Dict[str, Any]:
    return {
        "addTooltip": True,
        "addLegend": False,
        "type": "metric",
        "metric": {
            "percentageMode": False,
            "useRanges": False,
            "colorSchema": "Green to Red",
            "metricColorMode": "None",
            "colorsRange": [{"from": 0, "to": 100000}],
            "labels": {"show": True},
            "invertColors": False,
            "style": {
                "bgFill": "#000",
                "bgColor": False,
                "labelColor": False,
                "subText": "",
                "fontSize": 48,
            },
        },
    }


def _line_params() -> Dict[str, Any]:
    return {
        "type": "line",
        "grid": {"categoryLines": False},
        "categoryAxes": [
            {
                "id": "CategoryAxis-1",
                "type": "category",
                "position": "bottom",
                "show": True,
                "style": {},
                "scale": {"type": "linear"},
                "labels": {"show": True, "filter": True, "truncate": 100},
                "title": {},
            }
        ],
        "valueAxes": [
            {
                "id": "ValueAxis-1",
                "name": "LeftAxis-1",
                "type": "value",
                "position": "left",
                "show": True,
                "style": {},
                "scale": {"type": "linear", "mode": "normal"},
                "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100},
                "title": {"text": "Count"},
            }
        ],
        "seriesParams": [
            {
                "show": True,
                "type": "line",
                "mode": "normal",
                "data": {"label": "Count", "id": "1"},
                "valueAxis": "ValueAxis-1",
                "drawLinesBetweenPoints": True,
                "lineWidth": 2,
                "interpolate": "linear",
                "showCircles": True,
            }
        ],
        "addTooltip": True,
        "addLegend": True,
        "legendPosition": "right",
        "times": [],
        "addTimeMarker": False,
        "labels": {},
        "thresholdLine": {
            "show": False,
            "value": 10,
            "width": 1,
            "style": "full",
            "color": "#E7664C",
        },
    }


def _post_saved_object(base: str, so_type: str, body: Dict[str, Any]) -> Dict[str, Any]:
    url = f"{base}/api/saved_objects/{so_type}"
    payload, status = _request(url, method="POST", data=body)
    if status not in (200, 201):
        raise RuntimeError(f"Unexpected status {status} creating {so_type}")
    return payload


def _create_vis_histogram(
    base: str,
    title: str,
    index_id: str,
    terms_field: str,
    size: int = 5,
) -> str:
    vis_state = {
        "title": title,
        "type": "histogram",
        "aggs": [
            {"id": "1", "enabled": True, "type": "count", "params": {}, "schema": "metric"},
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
        "params": _histogram_params(),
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
            "description": "Seeded by scripts/seed_stakeholder_dashboards.py",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps(search_source),
            },
        },
        "references": [
            {
                "name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                "type": "index-pattern",
                "id": index_id,
            }
        ],
    }
    out = _post_saved_object(base, "visualization", body)
    return out["id"]


def _create_vis_metric(
    base: str,
    title: str,
    index_id: str,
    kuery_filter: str,
) -> str:
    vis_state = {
        "title": title,
        "type": "metric",
        "aggs": [{"id": "1", "enabled": True, "type": "count", "params": {}, "schema": "metric"}],
        "params": _metric_params(),
    }
    search_source = {
        "version": True,
        "query": {"language": "kuery", "query": kuery_filter},
        "filter": [],
        "highlightAll": True,
        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
    }
    body = {
        "attributes": {
            "title": title,
            "visState": json.dumps(vis_state),
            "uiStateJSON": "{}",
            "description": "Seeded by scripts/seed_stakeholder_dashboards.py",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps(search_source),
            },
        },
        "references": [
            {
                "name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                "type": "index-pattern",
                "id": index_id,
            }
        ],
    }
    out = _post_saved_object(base, "visualization", body)
    return out["id"]


def _create_vis_line_alerts_over_time(base: str, title: str, index_id: str) -> str:
    vis_state = {
        "title": title,
        "type": "line",
        "aggs": [
            {"id": "1", "enabled": True, "type": "count", "params": {}, "schema": "metric"},
            {
                "id": "2",
                "enabled": True,
                "type": "date_histogram",
                "schema": "segment",
                "params": {
                    "field": "timestamp",
                    "timeRange": {"from": "now-24h", "to": "now"},
                    "useNormalizedOpenSearchInterval": True,
                    "scaleMetricValues": False,
                    "interval": "auto",
                    "drop_partials": False,
                    "min_doc_count": 1,
                    "extended_bounds": {},
                },
            },
        ],
        "params": _line_params(),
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
            "description": "Seeded by scripts/seed_stakeholder_dashboards.py",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps(search_source),
            },
        },
        "references": [
            {
                "name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                "type": "index-pattern",
                "id": index_id,
            }
        ],
    }
    out = _post_saved_object(base, "visualization", body)
    return out["id"]


def _create_saved_search(
    base: str,
    title: str,
    index_id: str,
    kuery: str,
    columns: List[str],
) -> str:
    search_source = {
        "version": True,
        "query": {"language": "kuery", "query": kuery},
        "filter": [],
        "highlightAll": True,
        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
    }
    body = {
        "attributes": {
            "title": title,
            "description": "Seeded by scripts/seed_stakeholder_dashboards.py — for executives / Priya-style review.",
            "columns": columns,
            "sort": [["timestamp", "desc"]],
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
    out = _post_saved_object(base, "search", body)
    return out["id"]


def _create_dashboard(
    base: str,
    title: str,
    panel_specs: List[Tuple[str, str, int, int, int, int]],
) -> str:
    """
    panel_specs: list of (ref_name, saved_object_type, id, x, y, h) w fixed width 24
    """
    panels: List[Dict[str, Any]] = []
    references: List[Dict[str, str]] = []
    for idx, (ref_name, so_type, so_id, x, y, h) in enumerate(panel_specs):
        ikey = f"panel-{idx}"
        panels.append(
            {
                "version": "2.11.0",
                "gridData": {"x": x, "y": y, "w": 24, "h": h, "i": ikey},
                "panelIndex": ikey,
                "embeddableConfig": {},
                "panelRefName": ref_name,
            }
        )
        references.append({"name": ref_name, "type": so_type, "id": so_id})
    body = {
        "attributes": {
            "title": title,
            "description": "Management summary: alert volume, severity, device status, recent alerts with drill-down hints.",
            "panelsJSON": json.dumps(panels),
            "optionsJSON": json.dumps({"hidePanelTitles": False, "useMargins": True}),
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps(
                    {"query": {"language": "kuery", "query": ""}, "filter": []}
                )
            },
            "timeRestore": True,
            "timeFrom": "now-24h",
            "timeTo": "now",
            "refreshInterval": {"pause": False, "value": 30000},
        },
        "references": references,
    }
    out = _post_saved_object(base, "dashboard", body)
    return out["id"]


DASHBOARD_TITLE = "Management Summary (Executive)"


def main() -> int:
    parser = argparse.ArgumentParser(description="Seed executive / management dashboard assets")
    parser.add_argument(
        "--dashboards-url",
        default="http://localhost:5601",
        help="OpenSearch Dashboards base URL",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Create assets even if the executive dashboard title already exists",
    )
    args = parser.parse_args()
    base = args.dashboards_url.rstrip("/")

    if not args.force:
        existing = _find_dashboard_id_by_title(base, DASHBOARD_TITLE)
        if existing:
            print(f'Dashboard "{DASHBOARD_TITLE}" already exists (id={existing}). Skipping seed.')
            print(f"  Open: {base}/app/dashboards#/view/{existing}")
            print("  Pass --force to create another copy (you may want to delete old Mgmt objects later).")
            return 0

    alerts_id = _find_index_pattern_id(base, "alerts-*")
    device_id = _find_index_pattern_id(base, "device-logs-*")
    if not alerts_id or not device_id:
        print(
            "Missing data views. Create index patterns titled exactly `alerts-*` and `device-logs-*` "
            "(time field `timestamp`) in Dashboards, then re-run this script.",
            file=sys.stderr,
        )
        return 1

    print("Creating visualizations and saved search…")
    v_total = _create_vis_metric(
        base, "Mgmt — Active alerts (count)", alerts_id, ""
    )
    # Use `severity` (not `severity.keyword`): alert mapping uses keyword at top level;
    # `.keyword` only exists for text + multi-fields and is absent for plain keyword.
    v_high = _create_vis_metric(
        base, "Mgmt — High severity alerts", alerts_id, 'severity: "high"'
    )
    v_sev = _create_vis_histogram(
        base, "Mgmt — Alerts by severity", alerts_id, "severity", 5
    )
    # device-logs template maps `status` as keyword (no .keyword subfield)
    v_dev = _create_vis_histogram(
        base, "Mgmt — Device status mix", device_id, "status", 5
    )
    v_trend = _create_vis_line_alerts_over_time(
        base, "Mgmt — Alerts over time", alerts_id
    )
    s_recent = _create_saved_search(
        base,
        "Mgmt — Recent alerts (with investigation fields)",
        alerts_id,
        "",
        [
            "timestamp",
            "rule_id",
            "severity",
            "rule_name",
            "reason",
            "investigate_data_view",
            "investigate_dql",
            "investigate_kuery",
            "investigate_url",
            "investigate_steps",
        ],
    )

    print("Creating dashboard…")
    dash_id = _create_dashboard(
        base,
        DASHBOARD_TITLE,
        [
            ("p0", "visualization", v_total, 0, 0, 8),
            ("p1", "visualization", v_high, 24, 0, 8),
            ("p2", "visualization", v_sev, 0, 8, 15),
            ("p3", "visualization", v_dev, 24, 8, 15),
            ("p4", "visualization", v_trend, 0, 23, 12),
            ("p5", "search", s_recent, 0, 35, 20),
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
