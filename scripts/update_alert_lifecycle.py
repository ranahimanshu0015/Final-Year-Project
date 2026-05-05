#!/usr/bin/env python3
"""
Update alert lifecycle fields in OpenSearch.

Examples:
  python3 scripts/update_alert_lifecycle.py --alert-id abc123 --status triaged --owner analyst1
  python3 scripts/update_alert_lifecycle.py --alert-id abc123 --status resolved --notes "contained" --resolution-time now
"""

import argparse
import json
import urllib.request
from datetime import datetime, timezone
from typing import Dict, Optional

OPENSEARCH = "http://localhost:9200"

_STATUS_DISPLAY = {
    "new": "New",
    "triaged": "Under review",
    "investigating": "Under review",
    "resolved": "Resolved",
    "false_positive": "False positive (closed)",
}


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_iso(raw: Optional[str]) -> Optional[datetime]:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except (TypeError, ValueError):
        return None


def _search_alert(alert_id: str) -> Optional[Dict]:
    url = f"{OPENSEARCH}/alerts-*/_search"
    body = {"size": 1, "query": {"ids": {"values": [alert_id]}}}
    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), method="POST")
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=10) as resp:
        result = json.loads(resp.read().decode("utf-8"))
    hits = result.get("hits", {}).get("hits", [])
    return hits[0] if hits else None


def _update_doc(index: str, alert_id: str, doc: Dict) -> None:
    url = f"{OPENSEARCH}/{index}/_update/{alert_id}"
    body = {"doc": doc}
    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), method="POST")
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=10):
        pass


def main() -> int:
    parser = argparse.ArgumentParser(description="Update alert lifecycle fields")
    parser.add_argument("--alert-id", required=True, help="Alert _id from alerts-* index")
    parser.add_argument(
        "--status",
        required=True,
        choices=["new", "triaged", "investigating", "resolved", "false_positive"],
        help="Target lifecycle status",
    )
    parser.add_argument("--owner", default=None, help="Analyst owner")
    parser.add_argument("--notes", default=None, help="Notes text")
    parser.add_argument("--resolution-time", default=None, help="'now' or explicit ISO-8601")
    args = parser.parse_args()

    hit = _search_alert(args.alert_id)
    if not hit:
        print(f"Alert {args.alert_id} not found")
        return 1

    doc = {
        "status": args.status,
        "alert_status": args.status,
        "status_display": _STATUS_DISPLAY.get(
            args.status, args.status.replace("_", " ").title()
        ),
    }
    now_iso = _iso_now()
    now_dt = _parse_iso(now_iso)
    src = hit.get("_source", {})

    if args.owner is not None:
        doc["owner"] = args.owner
    if args.notes is not None:
        doc["notes"] = args.notes
    if args.status in ("triaged", "investigating"):
        ack_at = src.get("acknowledged_at") or now_iso
        doc["acknowledged_at"] = ack_at
        t0 = _parse_iso(src.get("timestamp"))
        t_ack = _parse_iso(ack_at)
        if t0 and t_ack and t_ack >= t0:
            doc["time_to_ack_seconds"] = (t_ack - t0).total_seconds()
    if args.status in ("resolved", "false_positive"):
        if args.resolution_time == "now" or args.resolution_time is None:
            doc["resolution_time"] = now_iso
        else:
            doc["resolution_time"] = args.resolution_time
        doc["false_positive"] = args.status == "false_positive"
        t0 = _parse_iso(src.get("timestamp"))
        t_res = _parse_iso(doc.get("resolution_time"))
        if t0 and t_res and t_res >= t0:
            doc["time_to_resolve_seconds"] = (t_res - t0).total_seconds()

    sla_due = _parse_iso(src.get("sla_due_at"))
    effective_now = now_dt or _parse_iso(_iso_now())
    if sla_due and effective_now:
        is_closed = args.status in ("resolved", "false_positive")
        doc["sla_breached"] = (effective_now > sla_due) and (not is_closed)

    _update_doc(hit["_index"], args.alert_id, doc)
    print(f"Updated {args.alert_id} in {hit['_index']} -> {doc}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
