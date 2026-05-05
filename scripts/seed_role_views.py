#!/usr/bin/env python3
"""
Seed role-based saved searches for analyst / manager / auditor.
"""

import argparse
import json
import urllib.request
from typing import Any, Dict, Optional, Tuple


def request_json(url: str, method: str = "GET", data: Optional[Dict[str, Any]] = None) -> Tuple[Any, int]:
    body = json.dumps(data).encode("utf-8") if data is not None else None
    req = urllib.request.Request(
        url,
        data=body,
        method=method,
        headers={"osd-xsrf": "true", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        raw = resp.read().decode("utf-8")
        return (json.loads(raw) if raw else {}), resp.status


def find_index_pattern_id(base: str, title: str) -> Optional[str]:
    payload, _ = request_json(f"{base}/api/saved_objects/_find?type=index-pattern&per_page=1000")
    for obj in payload.get("saved_objects", []):
        if obj.get("attributes", {}).get("title") == title:
            return obj.get("id")
    return None


def find_saved_search_id(base: str, title: str) -> Optional[str]:
    payload, _ = request_json(f"{base}/api/saved_objects/_find?type=search&per_page=1000")
    for obj in payload.get("saved_objects", []):
        if obj.get("attributes", {}).get("title") == title:
            return obj.get("id")
    return None


def delete_saved_search_if_exists(base: str, title: str) -> None:
    sid = find_saved_search_id(base, title)
    if not sid:
        return
    request_json(f"{base}/api/saved_objects/search/{sid}", method="DELETE")


def create_saved_search(
    base: str,
    title: str,
    index_id: str,
    columns,
    query: str,
    description: str = "Seeded role-based view",
) -> str:
    delete_saved_search_if_exists(base, title)
    body = {
        "attributes": {
            "title": title,
            "description": description,
            "columns": columns,
            "sort": [["timestamp", "desc"]],
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps(
                    {
                        "version": True,
                        "query": {"language": "kuery", "query": query},
                        "filter": [],
                        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
                    }
                )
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
    out, _ = request_json(f"{base}/api/saved_objects/search", method="POST", data=body)
    return out["id"]


def main() -> int:
    parser = argparse.ArgumentParser(description="Seed role-based saved searches")
    parser.add_argument("--dashboards-url", default="http://localhost:5601")
    args = parser.parse_args()
    base = args.dashboards_url.rstrip("/")

    alerts_id = find_index_pattern_id(base, "alerts-*")
    auth_id = find_index_pattern_id(base, "auth-logs-*")
    device_id = find_index_pattern_id(base, "device-logs-*")
    network_id = find_index_pattern_id(base, "network-logs-*")
    metrics_id = find_index_pattern_id(base, "detector-metrics-*")

    if not alerts_id:
        print("Missing alerts-* data view")
        return 1

    analyst = create_saved_search(
        base,
        "Role View — Analyst Queue",
        alerts_id,
        ["timestamp", "severity", "rule_id", "status", "owner", "reason", "investigate_data_view", "investigate_kuery"],
        'status: ("new" or "triaged" or "investigating")',
    )
    manager = create_saved_search(
        base,
        "Role View — Manager Overview",
        alerts_id,
        ["timestamp", "severity", "rule_name", "status", "owner"],
        "",
    )
    auditor = create_saved_search(
        base,
        "Role View — Auditor (Resolved/FP)",
        alerts_id,
        ["timestamp", "rule_id", "rule_name", "status", "false_positive", "owner", "resolution_time"],
        'status: ("resolved" or "false_positive")',
    )

    discover_auth = None
    if auth_id:
        discover_auth = create_saved_search(
            base,
            "01 - Discover — Auth Investigation (High Value Fields)",
            auth_id,
            [
                "timestamp",
                "user",
                "source_ip",
                "device",
                "success",
                "status",
                "reason",
                "failure_reason",
                "scenario_mode",
                "highlight_level",
                "analyst_summary",
                "analyst_action",
                "session_id",
            ],
            "",
            "Systematic auth investigation view with core identity and access fields.",
        )
        create_saved_search(
            base,
            "02 - Discover — Auth Suspicious Events (Priority View)",
            auth_id,
            [
                "timestamp",
                "user",
                "source_ip",
                "device",
                "status",
                "reason",
                "failure_reason",
                "scenario_mode",
                "highlight_level",
                "analyst_summary",
                "analyst_action",
            ],
            'success: false or scenario_mode: ("brute_force" or "abnormal_time")',
            "Highlights failed and abnormal authentication events first for fast triage.",
        )

    discover_device = None
    if device_id:
        discover_device = create_saved_search(
            base,
            "03 - Discover — Device Monitoring (High Value Fields)",
            device_id,
            [
                "timestamp",
                "device_id",
                "device_type",
                "site",
                "location",
                "status",
                "scenario_mode",
                "highlight_level",
                "analyst_summary",
                "analyst_action",
                "cpu_usage",
                "memory_usage",
                "network_latency_ms",
                "last_seen",
            ],
            "",
            "Systematic device monitoring view for heartbeat, status, and telemetry.",
        )
        create_saved_search(
            base,
            "04 - Discover — Device Risk States (Priority View)",
            device_id,
            [
                "timestamp",
                "device_id",
                "site",
                "status",
                "scenario_mode",
                "highlight_level",
                "analyst_summary",
                "analyst_action",
                "network_latency_ms",
                "last_seen",
            ],
            'status: ("offline" or "error" or "warning") or scenario_mode: "inactivity"',
            "Highlights offline/error/warning and inactivity-related device events.",
        )

    discover_network = None
    if network_id:
        discover_network = create_saved_search(
            base,
            "05 - Discover — Network Monitoring (High Value Fields)",
            network_id,
            [
                "timestamp",
                "source_ip",
                "destination_ip",
                "protocol",
                "port",
                "service_name",
                "connection_status",
                "direction",
                "is_external_destination",
                "bytes_sent",
                "bytes_received",
                "bytes_total",
                "risk_score",
                "severity",
                "scenario_mode",
                "highlight_level",
                "analyst_summary",
                "analyst_action",
                "reason",
            ],
            "",
            "Systematic network monitoring view with protocol, flow, and traffic context.",
        )
        create_saved_search(
            base,
            "06 - Discover — Network Suspicious Activity (Priority View)",
            network_id,
            [
                "timestamp",
                "source_ip",
                "destination_ip",
                "protocol",
                "port",
                "service_name",
                "connection_status",
                "direction",
                "is_external_destination",
                "bytes_sent",
                "bytes_received",
                "bytes_total",
                "risk_score",
                "severity",
                "scenario_mode",
                "highlight_level",
                "analyst_summary",
                "analyst_action",
            ],
            'connection_status: ("blocked" or "reset" or "failed") or scenario_mode: ("anomaly" or "burst")',
            "Highlights connection failures/blocks and anomalous network scenarios.",
        )

    discover_metrics = None
    if metrics_id:
        discover_metrics = create_saved_search(
            base,
            "07 - Discover — Detector Cycle Health (High Value Fields)",
            metrics_id,
            [
                "timestamp",
                "detector_interval_seconds",
                "alerts_generated_count",
                "alerts_written_count",
                "duplicates_skipped_count",
                "errors_count",
                "health_status",
                "highlight_level",
                "analyst_summary",
                "analyst_action",
            ],
            "",
            "Systematic detector health view to evaluate detection cycle performance.",
        )
        create_saved_search(
            base,
            "08 - Discover — Detector Errors & Drops (Priority View)",
            metrics_id,
            [
                "timestamp",
                "alerts_generated_count",
                "alerts_written_count",
                "duplicates_skipped_count",
                "errors_count",
                "health_status",
                "highlight_level",
                "analyst_summary",
                "analyst_action",
            ],
            "errors_count >= 1 or duplicates_skipped_count >= 1",
            "Highlights detector errors and duplicate-heavy cycles for reliability checks.",
        )

    print("Created role views:")
    print("  Analyst:", analyst)
    print("  Manager:", manager)
    print("  Auditor:", auditor)
    if discover_auth:
        print("  Discover auth:", discover_auth)
    if discover_device:
        print("  Discover device:", discover_device)
    if discover_network:
        print("  Discover network:", discover_network)
    if discover_metrics:
        print("  Discover detector metrics:", discover_metrics)
    if not metrics_id:
        print("  Note: detector-metrics-* data view not found; skipped detector health discover view.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
