#!/usr/bin/env python3
"""
Rule-based threat detector.

This module keeps the detection logic deliberately simple and explicit:

- Each rule has a configuration entry (ID, name, severity, description, thresholds, cooldowns).
- Detection functions only encapsulate *how* to calculate evidence; they do not hide thresholds.
- Alerts are written into date-based indices: alerts-YYYY.MM.DD.
- Basic deduplication is implemented per (rule, entity) over a configurable cooldown window.

This structure is intended to be explainable for assessment: you can point to one place
to see *why* each alert fires and how aggressively it deduplicates.
"""

import argparse
import json
import os
import time
import urllib.error
import urllib.request
from base64 import b64encode
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

# OpenSearch configuration
OPENSEARCH_HOST = os.getenv("DETECTOR_OPENSEARCH_HOST", "http://localhost:9200")
OPENSEARCH_USER = os.getenv("DETECTOR_OPENSEARCH_USER") or None
OPENSEARCH_PASS = os.getenv("DETECTOR_OPENSEARCH_PASS") or None


def _int_env(name: str, default: int) -> int:
    """Parse integer config from environment with a safe default."""
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _utc_now() -> datetime:
    """Convenience helper for getting timezone-aware UTC timestamps."""
    return datetime.now(timezone.utc)


# Detection rule configuration
# All thresholds, windows, and cooldowns are defined here to avoid magic numbers.
RULES: Dict[str, Dict[str, Any]] = {
    "BRUTE_FORCE_001": {
        "name": "Brute-Force Attack Detection",
        "severity": "high",
        "description": (
            "Fires when the same source IP repeatedly fails to authenticate "
            "against the same user account within a short time window."
        ),
        "index_pattern": "auth-logs-*",
        "window_seconds": _int_env("DETECTOR_BRUTE_FORCE_WINDOW_SECONDS", 60),
        "failure_threshold": _int_env("DETECTOR_BRUTE_FORCE_THRESHOLD", 10),
        # Deduplicate per (source_ip, user) for this cooldown window
        "cooldown_seconds": _int_env("DETECTOR_BRUTE_FORCE_COOLDOWN_SECONDS", 300),
        "entity_fields": ["source_ip", "user"],
    },
    "ABNORMAL_TIME_001": {
        "name": "Abnormal Access Time Detection",
        "severity": "medium",
        "description": (
            "Fires for successful logins that occur outside the configured business hours "
            "window, helping highlight suspicious out-of-hours access."
        ),
        "index_pattern": "auth-logs-*",
        # We look back over this window for recent successful logins.
        "window_seconds": _int_env("DETECTOR_ABNORMAL_TIME_WINDOW_SECONDS", 600),
        # Business hours are configurable to match the environment being simulated.
        "business_hour_start": _int_env("DETECTOR_BUSINESS_HOUR_START", 8),
        "business_hour_end": _int_env("DETECTOR_BUSINESS_HOUR_END", 18),
        # Deduplicate per (user, source_ip) to avoid spamming similar alerts.
        "cooldown_seconds": _int_env("DETECTOR_ABNORMAL_TIME_COOLDOWN_SECONDS", 900),
        "entity_fields": ["user", "source_ip"],
    },
    "DEVICE_INACTIVITY_001": {
        "name": "Device Inactivity Detection",
        "severity": "high",
        "description": (
            "Fires when a device stops sending heartbeat events for longer than "
            "the configured inactivity threshold."
        ),
        "index_pattern": "device-logs-*",
        # How long we consider a device inactive.
        "inactivity_threshold_seconds": _int_env("DETECTOR_DEVICE_INACTIVITY_THRESHOLD_SECONDS", 300),
        # How far back in time we search for device heartbeats.
        "search_window_seconds": _int_env("DETECTOR_DEVICE_SEARCH_WINDOW_SECONDS", 3600),
        # Deduplicate per device ID to avoid repeated alerts while still inactive.
        "cooldown_seconds": _int_env("DETECTOR_DEVICE_INACTIVITY_COOLDOWN_SECONDS", 900),
        "entity_fields": ["device_id"],
    },
}


def make_request(url: str, method: str = "GET", data: Dict = None, auth=None):
    """Make HTTP request using urllib."""
    req_data = None
    if data:
        req_data = json.dumps(data).encode('utf-8')
    
    request = urllib.request.Request(url, data=req_data, method=method)
    request.add_header('Content-Type', 'application/json')
    
    if auth:
        username, password = auth
        credentials = b64encode(f"{username}:{password}".encode()).decode('ascii')
        request.add_header('Authorization', f'Basic {credentials}')
    
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.loads(response.read().decode('utf-8')), response.status
    except urllib.error.HTTPError as e:
        error_body = e.read().decode('utf-8') if e.fp else ""
        return None, e.code
    except Exception as e:
        raise e


def query_opensearch(index_pattern: str, query: Dict[str, Any], size: int = 1000) -> List[Dict]:
    """Query OpenSearch and return results."""
    url = f"{OPENSEARCH_HOST}/{index_pattern}/_search"
    
    search_body = {
        "size": size,
        "query": query,
        "sort": [{"timestamp": {"order": "desc"}}]
    }
    
    try:
        auth = (OPENSEARCH_USER, OPENSEARCH_PASS) if OPENSEARCH_USER and OPENSEARCH_PASS else None
        result, status = make_request(url, method="POST", data=search_body, auth=auth)
        if result and status == 200:
            hits = result.get("hits", {}).get("hits", [])
            return [hit["_source"] for hit in hits]
        return []
    except Exception as e:
        print(f"Error querying OpenSearch: {e}")
        return []


def write_alert(alert: Dict[str, Any]) -> bool:
    """Write an alert document to OpenSearch."""
    index_suffix = _utc_now().strftime("%Y.%m.%d")
    url = f"{OPENSEARCH_HOST}/alerts-{index_suffix}/_doc"

    try:
        auth = (OPENSEARCH_USER, OPENSEARCH_PASS) if OPENSEARCH_USER and OPENSEARCH_PASS else None
        _, status = make_request(url, method="POST", data=alert, auth=auth)
        return status in (200, 201)
    except Exception as e:
        print(f"Error writing alert: {e}")
        return False


def detect_brute_force() -> List[Dict[str, Any]]:
    """Detect brute-force attacks (multiple failed logins from same IP/user pair)."""
    rule = RULES["BRUTE_FORCE_001"]
    window_start = _utc_now() - timedelta(seconds=rule["window_seconds"])
    
    query = {
        "bool": {
            "must": [
                {"term": {"success": False}},
                {"range": {"timestamp": {"gte": window_start.isoformat()}}}
            ]
        }
    }
    
    events = query_opensearch(rule["index_pattern"], query)
    
    # Group by source_ip and user
    ip_user_counts = {}
    ip_user_events = {}
    
    for event in events:
        ip = event.get("source_ip")
        user = event.get("user")
        key = f"{ip}:{user}"
        
        if key not in ip_user_counts:
            ip_user_counts[key] = 0
            ip_user_events[key] = []
        
        ip_user_counts[key] += 1
        ip_user_events[key].append(event.get("timestamp"))
    
    alerts: List[Dict[str, Any]] = []
    for key, count in ip_user_counts.items():
        if count >= rule["failure_threshold"]:
            ip, user = key.split(":")
            alert = {
                "timestamp": _utc_now().isoformat(),
                "rule_id": "BRUTE_FORCE_001",
                "rule_name": rule["name"],
                "severity": rule["severity"],
                "reason": (
                    f"Detected {count} failed login attempts from IP {ip} targeting user {user} "
                    f"within {rule['window_seconds']} seconds "
                    f"(threshold: {rule['failure_threshold']})."
                ),
                "description": rule["description"],
                "entity": f"user:{user}@{ip}",
                "source_ip": ip,
                "user": user,
                "event_count": count,
                "window_seconds": rule["window_seconds"],
                "raw_event_timestamps": ip_user_events[key][:10]  # First 10 timestamps
            }
            alerts.append(alert)
    
    return alerts


def detect_abnormal_time_access() -> List[Dict[str, Any]]:
    """Detect logins outside business hours."""
    rule = RULES["ABNORMAL_TIME_001"]
    window_start = _utc_now() - timedelta(seconds=rule["window_seconds"])
    current_hour = _utc_now().hour
    
    # Only check if current time is outside business hours
    if rule["business_hour_start"] <= current_hour < rule["business_hour_end"]:
        return []
    
    query = {
        "bool": {
            "must": [
                {"term": {"success": True}},
                {"range": {"timestamp": {"gte": window_start.isoformat()}}}
            ]
        }
    }
    
    events = query_opensearch(rule["index_pattern"], query)
    
    alerts: List[Dict[str, Any]] = []
    for event in events:
        # Events are written as UTC ISO-8601; normalise any naive timestamps.
        raw_ts = event.get("timestamp")
        event_time = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
        if event_time.tzinfo is None:
            event_time = event_time.replace(tzinfo=timezone.utc)
        event_hour = event_time.hour
        
        if not (rule["business_hour_start"] <= event_hour < rule["business_hour_end"]):
            alert = {
                "timestamp": _utc_now().isoformat(),
                "rule_id": "ABNORMAL_TIME_001",
                "rule_name": rule["name"],
                "severity": rule["severity"],
                "reason": (
                    "Login detected outside business hours "
                    f"({rule['business_hour_start']}:00-{rule['business_hour_end']}:00). "
                    f"Event occurred at {event_time.strftime('%H:%M:%S')} UTC."
                ),
                "description": rule["description"],
                "entity": f"user:{event.get('user')}@{event.get('source_ip')}",
                "user": event.get("user"),
                "source_ip": event.get("source_ip"),
                "device": event.get("device"),
                "event_timestamp": raw_ts,
                "event_hour": event_hour,
                "business_hours": f"{rule['business_hour_start']}:00-{rule['business_hour_end']}:00"
            }
            alerts.append(alert)
    
    return alerts


def detect_device_inactivity() -> List[Dict[str, Any]]:
    """Detect devices that have stopped sending heartbeats."""
    rule = RULES["DEVICE_INACTIVITY_001"]
    threshold_time = _utc_now() - timedelta(seconds=rule["inactivity_threshold_seconds"])
    
    # Get all unique devices from recent heartbeats within search window
    recent_window = _utc_now() - timedelta(seconds=rule["search_window_seconds"])
    query = {
        "range": {"timestamp": {"gte": recent_window.isoformat()}}
    }
    
    all_events = query_opensearch(rule["index_pattern"], query)
    
    # Get unique devices and their last heartbeat time
    device_last_seen: Dict[str, datetime] = {}
    for event in all_events:
        device_id = event.get("device_id")
        raw_ts = event.get("timestamp")
        event_time = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
        if event_time.tzinfo is None:
            event_time = event_time.replace(tzinfo=timezone.utc)
        
        if device_id not in device_last_seen or event_time > device_last_seen[device_id]:
            device_last_seen[device_id] = event_time
    
    alerts: List[Dict[str, Any]] = []
    for device_id, last_seen in device_last_seen.items():
        if last_seen < threshold_time:
            inactive_seconds = (_utc_now() - last_seen).total_seconds()
            alert = {
                "timestamp": _utc_now().isoformat(),
                "rule_id": "DEVICE_INACTIVITY_001",
                "rule_name": rule["name"],
                "severity": rule["severity"],
                "reason": (
                    f"Device {device_id} has not sent heartbeat for {inactive_seconds:.0f} "
                    f"seconds (threshold: {rule['inactivity_threshold_seconds']}s)."
                ),
                "description": rule["description"],
                "entity": f"device:{device_id}",
                "device_id": device_id,
                "last_seen": last_seen.isoformat(),
                "inactive_seconds": inactive_seconds,
                "threshold_seconds": rule["inactivity_threshold_seconds"]
            }
            alerts.append(alert)
    
    return alerts


def check_duplicate_alert(alert: Dict[str, Any]) -> bool:
    """
    Check if a similar alert was already created recently.

    Deduplication is rule-driven: each rule specifies a cooldown window and
    the entity fields that identify "the same problem" (for example user+IP).
    """
    rule = RULES.get(alert["rule_id"])
    if not rule:
        return False

    cooldown = rule["cooldown_seconds"]
    window_start = _utc_now() - timedelta(seconds=cooldown)

    must_clauses: List[Dict[str, Any]] = [
        {"term": {"rule_id": alert["rule_id"]}},
        {"range": {"timestamp": {"gte": window_start.isoformat()}}},
    ]

    # Add entity equality constraints so we only deduplicate for the same entity.
    for field in rule["entity_fields"]:
        if field in alert and alert[field] is not None:
            must_clauses.append({"term": {field: alert[field]}})

    query = {"bool": {"must": must_clauses}}

    existing_alerts = query_opensearch("alerts-*", query, size=1)
    return len(existing_alerts) > 0


def run_detection_cycle():
    """Run one detection cycle for all rules."""
    print(f"[{_utc_now().strftime('%Y-%m-%d %H:%M:%S')}] Running detection cycle...")
    
    all_alerts = []
    
    # Run all detection rules
    brute_force_alerts = detect_brute_force()
    abnormal_time_alerts = detect_abnormal_time_access()
    device_inactivity_alerts = detect_device_inactivity()
    
    all_alerts.extend(brute_force_alerts)
    all_alerts.extend(abnormal_time_alerts)
    all_alerts.extend(device_inactivity_alerts)
    
    # Write alerts (avoid duplicates)
    new_alerts_count = 0
    for alert in all_alerts:
        if not check_duplicate_alert(alert):
            if write_alert(alert):
                new_alerts_count += 1
                print(f"  [ALERT] {alert['rule_name']}: {alert['reason']}")
    
    if new_alerts_count == 0:
        print("  No new alerts generated")
    else:
        print(f"  Generated {new_alerts_count} new alert(s)")


def main():
    global OPENSEARCH_HOST, OPENSEARCH_USER, OPENSEARCH_PASS
    
    parser = argparse.ArgumentParser(description="Rule-based threat detector")
    parser.add_argument("--interval", type=int, default=10, help="Detection cycle interval in seconds")
    parser.add_argument("--opensearch-host", default=OPENSEARCH_HOST, help="OpenSearch host URL")
    parser.add_argument("--opensearch-user", default=OPENSEARCH_USER, help="OpenSearch username")
    parser.add_argument("--opensearch-pass", default=OPENSEARCH_PASS, help="OpenSearch password")
    
    args = parser.parse_args()
    
    OPENSEARCH_HOST = args.opensearch_host
    OPENSEARCH_USER = args.opensearch_user
    OPENSEARCH_PASS = args.opensearch_pass
    
    print(f"Starting threat detector")
    print(f"OpenSearch: {OPENSEARCH_HOST}")
    print(f"Detection interval: {args.interval}s")
    print("Detection rules:")
    print("  - Brute-force attacks (>=10 failed logins in 60s)")
    print("  - Abnormal access times (outside 08:00-18:00)")
    print("  - Device inactivity (no heartbeat for 5 minutes)")
    print("\nPress Ctrl+C to stop\n")
    
    try:
        while True:
            run_detection_cycle()
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nStopping detector...")


if __name__ == "__main__":
    main()
