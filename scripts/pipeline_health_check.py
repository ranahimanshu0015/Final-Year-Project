#!/usr/bin/env python3
"""
One-shot pipeline lag health check (for demos/ops).
"""

import json
import urllib.request
from datetime import datetime, timezone

OPENSEARCH = "http://localhost:9200"
THRESHOLD_SECONDS = 120


def fetch_latest(index_pattern: str):
    body = {"size": 1, "sort": [{"timestamp": {"order": "desc"}}], "_source": ["timestamp"]}
    req = urllib.request.Request(
        f"{OPENSEARCH}/{index_pattern}/_search",
        data=json.dumps(body).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        out = json.loads(resp.read().decode("utf-8"))
    hits = out.get("hits", {}).get("hits", [])
    if not hits:
        return None
    raw = hits[0]["_source"].get("timestamp")
    dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def main() -> int:
    now = datetime.now(timezone.utc)
    streams = [("auth", "auth-logs-*"), ("device", "device-logs-*"), ("network", "network-logs-*")]
    bad = []
    for name, pattern in streams:
        latest = fetch_latest(pattern)
        if latest is None:
            bad.append((name, "no docs"))
            continue
        lag = (now - latest).total_seconds()
        print(f"{name}: lag={lag:.1f}s latest={latest.isoformat()}")
        if lag > THRESHOLD_SECONDS:
            bad.append((name, f"lag {lag:.1f}s"))

    if bad:
        print("UNHEALTHY:")
        for item in bad:
            print(" ", item[0], "-", item[1])
        return 1
    print("HEALTHY")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
