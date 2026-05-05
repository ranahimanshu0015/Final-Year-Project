#!/usr/bin/env python3
"""
Seed the Real-Time Threat Monitoring dashboard with the requested operational layout.
"""

from __future__ import annotations

import argparse
import copy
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

DASHBOARD_TITLE = "Real-Time Threat Monitoring Dashboard for Critical Infrastructure"
SEVERITY_TERMS_FIELD = "severity"


def _table_params() -> Dict[str, Any]:
    return {
        "perPage": 20,
        "showPartialRows": False,
        "showMetricsAtAllLevels": False,
        "sort": {"columnIndex": None, "direction": None},
        "showTotal": False,
        "totalFunc": "sum",
        "percentageCol": "",
    }


def _pie_params(*, donut: bool = True) -> Dict[str, Any]:
    return {
        "type": "pie",
        "addTooltip": True,
        "addLegend": True,
        "legendPosition": "right",
        "isDonut": donut,
        "labels": {"show": False, "values": True, "last_level": True, "truncate": 100},
    }


def _area_params() -> Dict[str, Any]:
    p = copy.deepcopy(ssd._line_params())
    p["type"] = "area"
    if p.get("seriesParams"):
        sp = dict(p["seriesParams"][0])
        sp["type"] = "area"
        sp["mode"] = "normal"
        p["seriesParams"] = [sp]
    return p


def _date_hist_params(interval: str) -> Dict[str, Any]:
    return {
        "field": "timestamp",
        "timeRange": {"from": "now-24h", "to": "now"},
        "useNormalizedOpenSearchInterval": True,
        "scaleMetricValues": False,
        "interval": interval,
        "drop_partials": False,
        "min_doc_count": 0,
        "extended_bounds": {},
    }


def _post_vis(
    base: str,
    title: str,
    vis_type: str,
    vis_state: Dict[str, Any],
    index_id: str,
    description: str,
    kuery: str = "",
    ui_state: Optional[Dict[str, Any]] = None,
) -> str:
    body = {
        "attributes": {
            "title": title,
            "visState": json.dumps(vis_state),
            "uiStateJSON": json.dumps(ui_state or {}),
            "description": description,
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps(
                    {
                        "version": True,
                        "query": {"language": "kuery", "query": kuery},
                        "filter": [],
                        "highlightAll": True,
                        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
                    }
                ),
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
    out = ssd._post_saved_object(base, "visualization", body)
    return out["id"]


def _top_hit_metric(
    mid: str,
    field: str,
    *,
    label: Optional[str] = None,
) -> Dict[str, Any]:
    params: Dict[str, Any] = {
        "field": field,
        "aggregate": "concat",
        "size": 1,
        "sortField": "timestamp",
        "sortOrder": "desc",
        "highlightAll": False,
    }
    if label:
        params["customLabel"] = label
    return {
        "id": mid,
        "enabled": True,
        "type": "top_hits",
        "schema": "metric",
        "params": params,
    }


def _create_vis_data_table_active_alerts(base: str, title: str, index_id: str) -> str:
    aggs: List[Dict[str, Any]] = [
        {
            "id": "1",
            "enabled": True,
            "type": "max",
            "schema": "metric",
            "params": {"field": "timestamp", "customLabel": "timestamp (latest)"},
        },
        {
            "id": "2",
            "enabled": True,
            "type": "terms",
            "schema": "bucket",
            "params": {
                "field": "alert_correlation_id",
                "size": 100,
                "order": "desc",
                "orderBy": "1",
                "otherBucket": False,
                "missingBucket": True,
            },
        },
        _top_hit_metric("3", "severity", label="severity"),
        _top_hit_metric("4", "rule_name", label="rule_name"),
        _top_hit_metric("5", "reason", label="reason"),
        _top_hit_metric("6", "source_ip", label="source_ip"),
        _top_hit_metric("7", "user", label="user"),
        _top_hit_metric("8", "device_id", label="device_id"),
        _top_hit_metric("9", "risk_score", label="risk_score"),
        _top_hit_metric("10", "mitre_primary_technique", label="mitre_technique"),
        _top_hit_metric("11", "status", label="status"),
        _top_hit_metric("12", "owner", label="owner"),
        _top_hit_metric("13", "sla_due_at", label="sla_due_at"),
        _top_hit_metric("14", "investigate_url", label="investigate_url"),
    ]
    vis_state = {
        "title": title,
        "type": "table",
        "aggs": aggs,
        "params": _table_params(),
    }
    return _post_vis(
        base,
        title,
        "table",
        vis_state,
        index_id,
        "RTM active alerts table with lifecycle and ATT&CK context.",
    )


def _create_vis_donut_alerts_by_severity(base: str, title: str, index_id: str) -> str:
    vis_state = {
        "title": title,
        "type": "pie",
        "aggs": [
            {"id": "1", "enabled": True, "type": "count", "params": {}, "schema": "metric"},
            {
                "id": "2",
                "enabled": True,
                "type": "terms",
                "schema": "segment",
                "params": {
                    "field": SEVERITY_TERMS_FIELD,
                    "size": 4,
                    "orderBy": "1",
                    "order": "desc",
                    "otherBucket": False,
                    "missingBucket": False,
                },
            },
        ],
        "params": _pie_params(donut=True),
    }
    return _post_vis(
        base,
        title,
        "pie",
        vis_state,
        index_id,
        "RTM donut by severity.",
        "",
        {
            "vis": {
                "colors": {
                    "critical": "#8B0000",
                    "high": "#FF8C00",
                    "medium": "#FFD700",
                    "low": "#1E90FF",
                }
            }
        },
    )


def _create_vis_line_auth_failures(
    base: str,
    title: str,
    index_id: str,
    split_field: str,
) -> str:
    aggs: List[Dict[str, Any]] = [
        {"id": "1", "enabled": True, "type": "count", "params": {}, "schema": "metric"},
    ]
    aggs.append(
        {
            "id": "3",
            "enabled": True,
            "type": "terms",
            "schema": "group",
            "params": {
                "field": split_field,
                "size": 6,
                "orderBy": "1",
                "order": "desc",
                "otherBucket": False,
                "missingBucket": False,
            },
        }
    )
    aggs.append(
        {
            "id": "2",
            "enabled": True,
            "type": "date_histogram",
            "schema": "segment",
            "params": _date_hist_params("1m"),
        }
    )
    vis_state = {
        "title": title,
        "type": "line",
        "aggs": aggs,
        "params": ssd._line_params(),
    }
    vis_state["params"]["thresholdLine"] = {
        "show": True,
        "value": 5,
        "width": 2,
        "style": "full",
        "color": "#E7664C",
    }
    return _post_vis(
        base,
        title,
        "line",
        vis_state,
        index_id,
        "RTM authentication failures with brute-force threshold line.",
        "success: false",
    )


def _create_vis_area_network(
    base: str,
    title: str,
    index_id: str,
    metric_field: str,
    split_field: str,
) -> str:
    vis_state = {
        "title": title,
        "type": "area",
        "aggs": [
            {
                "id": "1",
                "enabled": True,
                "type": "sum",
                "schema": "metric",
                "params": {"field": metric_field, "customLabel": metric_field},
            },
            {
                "id": "3",
                "enabled": True,
                "type": "terms",
                "schema": "group",
                "params": {
                    "field": split_field,
                    "size": 5,
                    "orderBy": "1",
                    "order": "desc",
                    "otherBucket": False,
                    "missingBucket": False,
                },
            },
            {
                "id": "2",
                "enabled": True,
                "type": "date_histogram",
                "schema": "segment",
                "params": _date_hist_params("1m"),
            },
        ],
        "params": _area_params(),
    }
    return _post_vis(
        base,
        title,
        "area",
        vis_state,
        index_id,
        f"RTM network area chart: sum({metric_field}) split by {split_field}.",
    )


def _create_vis_metric(base: str, title: str, index_id: str, agg_type: str, field: str, kuery: str = "") -> str:
    vis_state = {
        "title": title,
        "type": "metric",
        "aggs": [
            {
                "id": "1",
                "enabled": True,
                "type": agg_type,
                "schema": "metric",
                "params": ({"field": field} if field else {}),
            }
        ],
        "params": ssd._metric_params(),
    }
    return _post_vis(base, title, "metric", vis_state, index_id, "RTM metric panel.", kuery)


def _create_vis_data_table_device_snapshot(base: str, title: str, index_id: str) -> str:
    aggs: List[Dict[str, Any]] = [
        {
            "id": "1",
            "enabled": True,
            "type": "max",
            "schema": "metric",
            "params": {"field": "last_seen", "customLabel": "last_seen"},
        },
        {
            "id": "2",
            "enabled": True,
            "type": "terms",
            "schema": "bucket",
            "params": {
                "field": "device_id",
                "size": 30,
                "order": "desc",
                "orderBy": "1",
                "otherBucket": False,
                "missingBucket": False,
            },
        },
        _top_hit_metric("3", "device_type", label="device_type"),
        _top_hit_metric("4", "status", label="status"),
        _top_hit_metric("5", "last_seen", label="last_seen"),
        _top_hit_metric("6", "cpu_usage", label="cpu_usage"),
        _top_hit_metric("7", "memory_usage", label="memory_usage"),
        _top_hit_metric("8", "network_latency_ms", label="network_latency_ms"),
    ]
    vis_state = {
        "title": title,
        "type": "table",
        "aggs": aggs,
        "params": _table_params(),
    }
    return _post_vis(
        base,
        title,
        "table",
        vis_state,
        index_id,
        "RTM device heartbeat snapshot.",
    )


def _create_vis_top_source_ips(base: str, title: str, index_id: str) -> str:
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
                    "field": "source_ip",
                    "size": 10,
                    "orderBy": "1",
                    "order": "desc",
                    "otherBucket": False,
                    "missingBucket": False,
                },
            },
        ],
        "params": {
            "type": "histogram",
            "grid": {"categoryLines": False},
            "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "left", "show": True, "style": {}, "scale": {"type": "linear"}, "labels": {"show": True, "filter": True, "truncate": 100}, "title": {}}],
            "valueAxes": [{"id": "ValueAxis-1", "name": "BottomAxis-1", "type": "value", "position": "bottom", "show": True, "style": {}, "scale": {"type": "linear", "mode": "normal"}, "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100}, "title": {"text": "Count"}}],
            "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked", "data": {"label": "Count", "id": "1"}, "valueAxis": "ValueAxis-1", "drawLinesBetweenPoints": True, "lineWidth": 2, "showCircles": True}],
            "addTooltip": True,
            "addLegend": False,
            "legendPosition": "right",
            "times": [],
            "addTimeMarker": False,
            "labels": {"show": False},
            "thresholdLine": {"show": False, "value": 10, "width": 1, "style": "full", "color": "#E7664C"},
        },
    }
    return _post_vis(base, title, "histogram", vis_state, index_id, "RTM top source IPs.")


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


def _create_dashboard(
    base: str, title: str, panel_specs: List[Tuple[str, str, str, int, int, int, int]]
) -> str:
    panels: List[Dict[str, Any]] = []
    references: List[Dict[str, str]] = []
    for idx, (ref_name, so_type, so_id, x, y, w, h) in enumerate(panel_specs):
        ikey = f"rtm-{idx}"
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
            "description": "Spec-aligned RTM dashboard: lifecycle-aware alert table, donut severity posture, thresholded auth trends, device metrics/table, and network activity areas.",
            "panelsJSON": json.dumps(panels),
            "optionsJSON": json.dumps({"hidePanelTitles": False, "useMargins": True}),
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({"query": {"language": "kuery", "query": ""}, "filter": []})
            },
            "timeRestore": True,
            "timeFrom": "now-24h",
            "timeTo": "now",
            "refreshInterval": {"pause": False, "value": 10000},
        },
        "references": references,
    }
    out = ssd._post_saved_object(base, "dashboard", body)
    return out["id"]


def main() -> int:
    parser = argparse.ArgumentParser(description="Seed Real-Time Threat Monitoring dashboard")
    parser.add_argument("--dashboards-url", default="http://localhost:5601")
    parser.add_argument(
        "--replace",
        action="store_true",
        help="Remove an existing dashboard with this title, then create a fresh one.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Alias for --replace.",
    )
    parser.add_argument("--auth-split", choices=["source_ip", "user"], default="source_ip", help="Split auth failure series by source_ip or user.")
    args = parser.parse_args()
    base = args.dashboards_url.rstrip("/")
    do_replace = args.replace or args.force

    existing = ssd._find_dashboard_id_by_title(base, DASHBOARD_TITLE)
    if existing and not do_replace:
        print(f'Dashboard "{DASHBOARD_TITLE}" already exists (id={existing}). Skipping.')
        print(f"  Open: {base}/app/dashboards#/view/{existing}")
        print("  Re-run with --replace to delete it and recreate with the latest layout.")
        return 0
    if existing and do_replace:
        print(f"Removing existing dashboard id={existing} …")
        _delete_saved_object(base, "dashboard", existing)

    auth_id = ssd._find_index_pattern_id(base, "auth-logs-*")
    dev_id = ssd._find_index_pattern_id(base, "device-logs-*")
    net_id = ssd._find_index_pattern_id(base, "network-logs-*")
    alerts_id = ssd._find_index_pattern_id(base, "alerts-*")
    if not all([auth_id, dev_id, net_id, alerts_id]):
        print(
            "Missing data views. Create: auth-logs-*, device-logs-*, network-logs-*, alerts-* "
            "(time field: timestamp), then re-run.",
            file=sys.stderr,
        )
        return 1

    tbl_alerts = _create_vis_data_table_active_alerts(base, "RTM — Active security alerts", alerts_id)
    donut_sev = _create_vis_donut_alerts_by_severity(base, "RTM — Alerts by severity", alerts_id)
    m_total_alerts = _create_vis_metric(base, "RTM — Total alerts", alerts_id, "count", "")
    m_offline = _create_vis_metric(base, "RTM — Offline devices", dev_id, "count", "", 'status: "error" or status: "offline"')
    m_avg_risk = _create_vis_metric(base, "RTM — Avg risk score", alerts_id, "avg", "risk_score")

    split_field = "source_ip" if args.auth_split == "source_ip" else "user"
    line_auth = _create_vis_line_auth_failures(base, "RTM — Authentication failure trends", auth_id, split_field)

    m_total_devices = _create_vis_metric(base, "RTM — Total devices", dev_id, "cardinality", "device_id")
    m_warning = _create_vis_metric(base, "RTM — Warning devices", dev_id, "count", "", 'status: "warning"')
    m_error = _create_vis_metric(base, "RTM — Error devices", dev_id, "count", "", 'status: "error"')
    m_cpu_avg = _create_vis_metric(base, "RTM — Avg CPU usage", dev_id, "avg", "cpu_usage")
    tbl_devices = _create_vis_data_table_device_snapshot(base, "RTM — Device heartbeat status", dev_id)

    area_tx = _create_vis_area_network(base, "RTM — Network activity over time (bytes_sent)", net_id, "bytes_sent", "protocol")
    area_rx = _create_vis_area_network(base, "RTM — Network activity over time (bytes_received)", net_id, "bytes_received", "connection_status")
    top_src = _create_vis_top_source_ips(base, "RTM — Top source IPs", net_id)

    dash_id = _create_dashboard(
        base,
        DASHBOARD_TITLE,
        [
            ("k0", "visualization", m_total_alerts, 0, 0, 16, 8),
            ("k1", "visualization", m_offline, 16, 0, 16, 8),
            ("k2", "visualization", m_avg_risk, 32, 0, 16, 8),
            ("p0", "visualization", donut_sev, 0, 8, 16, 14),
            ("d0", "visualization", m_total_devices, 16, 8, 8, 8),
            ("d1", "visualization", m_warning, 24, 8, 8, 8),
            ("d2", "visualization", m_error, 32, 8, 8, 8),
            ("d3", "visualization", m_cpu_avg, 40, 8, 8, 8),
            ("l0", "visualization", line_auth, 0, 22, 48, 16),
            ("n0", "visualization", area_tx, 0, 38, 24, 14),
            ("n1", "visualization", area_rx, 24, 38, 24, 14),
            ("n2", "visualization", top_src, 0, 52, 48, 10),
            ("t0", "visualization", tbl_devices, 0, 62, 48, 16),
            ("t1", "visualization", tbl_alerts, 0, 78, 48, 24),
        ],
    )
    print("Done.")
    print(f"  Dashboard id: {dash_id}")
    print(f"  Open: {base}/app/dashboards#/view/{dash_id}")
    print("  Auto-refresh: 10s. Threshold line set at 5 failed logins/min.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(2)
