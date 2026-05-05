#!/usr/bin/env python3
"""
Seed a structured "Academic SOC" dashboard aligned to mentor expectations:
Overview (today scope), Authentication, Device, Alert investigation, Manager / health.

Requires data views titled exactly:
  auth-logs-*, device-logs-*, network-logs-*, alerts-*
(time field: timestamp)

Optional (system health): detector-metrics-* — create this data view to enable detector cycle panels.

Idempotent by dashboard title unless --force.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_ROOT = Path(__file__).resolve().parent
_SPEC = importlib.util.spec_from_file_location("ssd", _ROOT / "seed_stakeholder_dashboards.py")
ssd = importlib.util.module_from_spec(_SPEC)
assert _SPEC.loader is not None
_SPEC.loader.exec_module(ssd)


def _date_histogram_segment_params() -> Dict[str, Any]:
    """Histogram buckets follow the dashboard time picker (today = now/d … now)."""
    return {
        "field": "timestamp",
        "useNormalizedOpenSearchInterval": True,
        "scaleMetricValues": False,
        "interval": "auto",
        "drop_partials": False,
        "min_doc_count": 0,
        "extended_bounds": {},
    }


def _create_vis_line_count_over_time(
    base: str,
    title: str,
    index_id: str,
    kuery: str = "",
    group_agg: Optional[Dict[str, Any]] = None,
) -> str:
    aggs: List[Dict[str, Any]] = [
        {"id": "1", "enabled": True, "type": "count", "params": {}, "schema": "metric"},
        {
            "id": "2",
            "enabled": True,
            "type": "date_histogram",
            "schema": "segment",
            "params": _date_histogram_segment_params(),
        },
    ]
    if group_agg is not None:
        aggs.append(group_agg)
    vis_state = {
        "title": title,
        "type": "line",
        "aggs": aggs,
        "params": ssd._line_params(),
    }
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
            "visState": json.dumps(vis_state),
            "uiStateJSON": "{}",
            "description": "Seeded by scripts/seed_academic_dashboard.py",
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


def _create_vis_line_auth_success_failure(base: str, title: str, index_id: str) -> str:
    group = {
        "id": "3",
        "enabled": True,
        "type": "filters",
        "schema": "group",
        "params": {
            "filters": [
                {
                    "input": {"query": "success: true", "language": "kuery"},
                    "label": "Success",
                },
                {
                    "input": {"query": "success: false", "language": "kuery"},
                    "label": "Failure",
                },
            ]
        },
    }
    return _create_vis_line_count_over_time(base, title, index_id, "", group)


def _create_vis_histogram_kuery(
    base: str,
    title: str,
    index_id: str,
    terms_field: str,
    kuery: str,
    size: int = 8,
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
        "params": ssd._histogram_params(),
    }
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
            "visState": json.dumps(vis_state),
            "uiStateJSON": "{}",
            "description": "Seeded by scripts/seed_academic_dashboard.py",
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


def _create_vis_metric_sum_field(
    base: str,
    title: str,
    index_id: str,
    field: str,
    kuery: str = "",
) -> str:
    vis_state = {
        "title": title,
        "type": "metric",
        "aggs": [
            {
                "id": "1",
                "enabled": True,
                "type": "sum",
                "params": {"field": field},
                "schema": "metric",
            }
        ],
        "params": ssd._metric_params(),
    }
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
            "visState": json.dumps(vis_state),
            "uiStateJSON": "{}",
            "description": "Seeded by scripts/seed_academic_dashboard.py",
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


def _create_saved_search(
    base: str, title: str, index_id: str, kuery: str, columns: List[str]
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
            "description": "Seeded by scripts/seed_academic_dashboard.py",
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
    out = ssd._post_saved_object(base, "search", body)
    return out["id"]


def _create_dashboard(
    base: str,
    title: str,
    panel_specs: List[Tuple[str, str, str, int, int, int, int]],
    time_from: str = "now/d",
    time_to: str = "now",
) -> str:
    """
    panel_specs: (ref_name, saved_object_type, id, x, y, w, h)
    Grid width is 48 in OpenSearch Dashboards 2.x (two legacy w=24 columns = full width).
    """
    panels: List[Dict[str, Any]] = []
    references: List[Dict[str, str]] = []
    for idx, (ref_name, so_type, so_id, x, y, w, h) in enumerate(panel_specs):
        ikey = f"acad-{idx}"
        embeddable_config: Dict[str, Any] = {}
        if so_type == "search":
            # Hide Discover histogram in embedded saved searches to keep tables clean
            # and avoid chart-like visuals appearing inside table panels.
            embeddable_config["hideChart"] = True
        panels.append(
            {
                "version": "2.11.0",
                "gridData": {"x": x, "y": y, "w": w, "h": h, "i": ikey},
                "panelIndex": ikey,
                "embeddableConfig": embeddable_config,
                "panelRefName": ref_name,
            }
        )
        references.append({"name": ref_name, "type": so_type, "id": so_id})
    body = {
        "attributes": {
            "title": title,
            "description": (
                "Academic layout: Overview (today) → Authentication → Device → "
                "Alert investigation → Manager / system health. "
                "Default time range is start of current UTC day through now. "
                "Pair with detector/rules.json for explicit measurable criteria."
            ),
            "panelsJSON": json.dumps(panels),
            "optionsJSON": json.dumps({"hidePanelTitles": False, "useMargins": True}),
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({"query": {"language": "kuery", "query": ""}, "filter": []})
            },
            "timeRestore": True,
            "timeFrom": time_from,
            "timeTo": time_to,
            "refreshInterval": {"pause": False, "value": 30000},
        },
        "references": references,
    }
    out = ssd._post_saved_object(base, "dashboard", body)
    return out["id"]


DASHBOARD_TITLE = "Academic SOC (Structured)"

def _delete_saved_object(base: str, so_type: str, so_id: str) -> None:
    url = f"{base}/api/saved_objects/{so_type}/{so_id}"
    req = urllib.request.Request(
        url,
        method="DELETE",
        headers={"osd-xsrf": "true", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=45) as resp:
            if resp.status not in (200, 204):
                raise RuntimeError(f"DELETE {so_type}/{so_id} returned HTTP {resp.status}")
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"DELETE {url}: {e.read().decode('utf-8', errors='replace')}") from e


def main() -> int:
    parser = argparse.ArgumentParser(description="Seed academic structured dashboard")
    parser.add_argument("--dashboards-url", default="http://localhost:5601")
    parser.add_argument("--force", action="store_true")
    parser.add_argument(
        "--replace",
        action="store_true",
        help="Delete existing Academic SOC dashboard with same title, then create fresh layout.",
    )
    args = parser.parse_args()
    base = args.dashboards_url.rstrip("/")

    existing = ssd._find_dashboard_id_by_title(base, DASHBOARD_TITLE)
    if existing and args.replace:
        print(f'Removing existing dashboard "{DASHBOARD_TITLE}" (id={existing})...')
        _delete_saved_object(base, "dashboard", existing)
    elif existing and not args.force:
        print(f'Dashboard "{DASHBOARD_TITLE}" already exists (id={existing}). Skipping.')
        print(f"  Open: {base}/app/dashboards#/view/{existing}")
        print("  Re-run with --replace to rebuild in place (recommended) or --force for another copy.")
        return 0

    auth_id = ssd._find_index_pattern_id(base, "auth-logs-*")
    dev_id = ssd._find_index_pattern_id(base, "device-logs-*")
    net_id = ssd._find_index_pattern_id(base, "network-logs-*")
    alerts_id = ssd._find_index_pattern_id(base, "alerts-*")
    metrics_id: Optional[str] = ssd._find_index_pattern_id(base, "detector-metrics-*")

    if not all([auth_id, dev_id, net_id, alerts_id]):
        print(
            "Missing one or more data views. Create: auth-logs-*, device-logs-*, network-logs-*, alerts-* "
            "(time field timestamp), then re-run.",
            file=sys.stderr,
        )
        return 1

    if not metrics_id:
        print(
            "Note: No data view titled `detector-metrics-*` — skipping detector cycle / sum(errors) panels. "
            "Create that data view (time field: timestamp) after the detector has written metrics.",
        )

    # --- Overview (today via dashboard time picker) ---
    ov_auth = ssd._create_vis_metric(base, "Acad — Overview — Total auth events", auth_id, "")
    ov_dev = ssd._create_vis_metric(base, "Acad — Overview — Total device events", dev_id, "")
    ov_net = ssd._create_vis_metric(base, "Acad — Overview — Total network events", net_id, "")
    ov_fail = ssd._create_vis_metric(base, "Acad — Overview — Auth failures", auth_id, "success: false")
    ov_alerts = ssd._create_vis_metric(base, "Acad — Overview — Active alerts", alerts_id, "")
    ov_offline = ssd._create_vis_metric(
        base,
        "Acad — Overview — Offline devices",
        dev_id,
        "status: offline",
    )

    # --- Authentication ---
    auth_line = _create_vis_line_count_over_time(
        base,
        "Acad — Authentication Failure Trend",
        auth_id,
        "success: false",
    )
    ah1 = _create_vis_histogram_kuery(
        base, "Acad — Auth — Top failed usernames", auth_id, "user", "success: false", 8
    )
    ah2 = ssd._create_vis_metric(
        base,
        "Acad — Auth — Off-hours login rows",
        auth_id,
        'scenario_mode: "off_hours_access"',
    )

    # --- Device ---
    dv_line = _create_vis_line_count_over_time(
        base, "Acad — Device — Heartbeat volume over time", dev_id, ""
    )
    dv1 = ssd._create_vis_histogram(base, "Acad — Device Availability Status", dev_id, "status", 8)
    dv2 = ssd._create_vis_histogram(base, "Acad — Device — Events by site", dev_id, "site.keyword", 8)

    # --- Alerts / investigation ---
    al_sev = ssd._create_vis_histogram(
        base,
        "Acad — Security Posture Overview (Alerts by severity)",
        alerts_id,
        "severity",
        6,
    )
    al_status = ssd._create_vis_histogram(base, "Acad — Alerts — By status", alerts_id, "status_display", 6)
    al1 = ssd._create_vis_histogram(
        base,
        "Acad — Top Risk Sources (source_ip)",
        alerts_id,
        "source_ip",
        10,
    )
    al2 = _create_vis_line_count_over_time(base, "Acad — Threat Timeline", alerts_id, "")

    s_al = _create_saved_search(
        base,
        "Acad — Alert Evidence Table (Academic)",
        alerts_id,
        "",
        [
            "timestamp",
            "status_display",
            "severity",
            "severity_band",
            "rule_name",
            "explain_summary",
            "reason",
            "entity",
            "source_ip",
            "user",
            "device_id",
            "mitre_primary_technique",
            "risk_score",
            "detection_latency_seconds",
            "status",
            "owner",
            "sla_due_at",
            "rule_id",
            "alert_correlation_id",
            "investigate_kuery",
            "investigate_url",
        ],
    )
    ph_trend: Optional[str] = None

    s_metrics: Optional[str] = None
    vis_err_sum: Optional[str] = None
    if metrics_id:
        s_metrics = _create_saved_search(
            base,
            "Acad — Detector cycle metrics",
            metrics_id,
            "",
            [
                "timestamp",
                "errors_count",
                "alerts_written_count",
                "alerts_generated_count",
                "duplicates_skipped_count",
                "detector_interval_seconds",
            ],
        )
        vis_err_sum = _create_vis_metric_sum_field(
            base,
            "Acad — Health — Sum of detector errors_count",
            metrics_id,
            "errors_count",
            "",
        )
        # Use detector-metrics as the default health diagram source so the panel
        # remains populated even when no PIPELINE_HEALTH alerts were raised.
        ph_trend = _create_vis_line_count_over_time(
            base,
            "Acad — Pipeline/Detector Health Trend",
            metrics_id,
            "",
        )
    else:
        # Fallback: show overall alerts trend rather than an empty pipeline-only chart.
        ph_trend = _create_vis_line_count_over_time(
            base,
            "Acad — Alert Activity Trend (fallback)",
            alerts_id,
            "",
        )

    # --- Manager-style rollups ---
    mg1 = ssd._create_vis_histogram(base, "Acad — Manager — Alerts by severity", alerts_id, "severity", 5)
    mg2 = ssd._create_vis_metric(
        base,
        "Acad — Manager — High + critical alerts",
        alerts_id,
        "(severity: high) or (severity: critical)",
    )
    mg3 = ssd._create_vis_metric(base, "Acad — Manager — Critical alerts", alerts_id, "severity: critical")
    mg4 = ssd._create_vis_metric(base, "Acad — Manager — Failed auth (scope)", auth_id, "success: false")
    ti_count = ssd._create_vis_metric(
        base,
        "Acad — Manager — Threat intel matched alerts",
        alerts_id,
        "threat_intel_match: true",
    )
    ti_trend = _create_vis_line_count_over_time(
        base,
        "Acad — Threat Intel Matches Over Time",
        alerts_id,
        "threat_intel_match: true",
    )
    s_ti = _create_saved_search(
        base,
        "Acad — Threat Intel Matches",
        alerts_id,
        "threat_intel_match: true",
        [
            "timestamp",
            "severity",
            "rule_id",
            "rule_name",
            "entity",
            "source_ip",
            "user",
            "threat_intel_tags",
            "confidence_score",
            "reason",
        ],
    )

    # Strict vertical layout to guarantee no visual overlap.
    # Every panel sits on its own row band with explicit spacing.
    specs: List[Tuple[str, str, str, int, int, int, int]] = [
        # Overview KPIs (top)
        ("o1", "visualization", ov_auth, 0, 0, 16, 8),
        ("o2", "visualization", ov_dev, 16, 0, 16, 8),
        ("o3", "visualization", ov_net, 32, 0, 16, 8),
        ("o4", "visualization", ov_fail, 0, 10, 16, 8),
        ("o5", "visualization", ov_alerts, 16, 10, 16, 8),
        ("o6", "visualization", ov_offline, 32, 10, 16, 8),

        # Authentication block
        ("a0", "visualization", auth_line, 0, 22, 48, 14),
        ("a1", "visualization", ah1, 0, 38, 24, 12),
        ("a2", "visualization", ah2, 24, 38, 24, 12),

        # Device block
        ("d0", "visualization", dv_line, 0, 54, 48, 14),
        ("d1", "visualization", dv1, 0, 70, 24, 12),
        ("d2", "visualization", dv2, 24, 70, 24, 12),

        # Alerts charts block
        ("l1", "visualization", al_sev, 0, 86, 24, 12),
        ("l2", "visualization", al_status, 24, 86, 24, 12),
        ("l3", "visualization", al2, 0, 100, 48, 12),
        ("l4", "visualization", al1, 0, 114, 48, 12),

        # Manager/health block
        ("m1", "visualization", mg1, 0, 128, 24, 12),
        ("m2", "visualization", mg2, 24, 128, 12, 10),
        ("m3", "visualization", mg3, 36, 128, 12, 10),
        ("m4", "visualization", mg4, 0, 142, 24, 10),
        ("ph", "visualization", ph_trend, 24, 142, 24, 10),
        ("ti1", "visualization", ti_count, 0, 154, 12, 10),
        ("ti3", "visualization", ti_trend, 12, 154, 36, 10),
    ]

    next_y = 166
    if metrics_id and vis_err_sum and s_metrics:
        specs.extend(
            [
                ("mh1", "visualization", vis_err_sum, 0, next_y, 16, 12),
                ("mh2", "search", s_metrics, 16, next_y, 32, 14),
            ]
        )
        next_y += 16

    # Place bottom tables using flowing Y coordinates so they never overlap optional blocks.
    ti_table_y = next_y + 2
    specs.append(("ti2", "search", s_ti, 0, ti_table_y, 48, 12))

    # Keep the main alert evidence table at the very end only, with extra gap.
    alert_table_y = ti_table_y + 14
    specs.append(("e3", "search", s_al, 0, alert_table_y, 48, 18))

    dash_id = _create_dashboard(base, DASHBOARD_TITLE, specs, time_from="now/d", time_to="now")
    print("Done.")
    print(f"  Dashboard id: {dash_id}")
    print(f"  Open: {base}/app/dashboards#/view/{dash_id}")
    print("  Default time: start of UTC day → now (adjust in Dashboards if you need local midnight).")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(2)
