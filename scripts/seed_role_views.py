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


def create_saved_search(base: str, title: str, index_id: str, columns, query: str) -> str:
    body = {
        "attributes": {
            "title": title,
            "description": "Seeded role-based view",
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

    print("Created role views:")
    print("  Analyst:", analyst)
    print("  Manager:", manager)
    print("  Auditor:", auditor)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
