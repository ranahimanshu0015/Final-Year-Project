#!/usr/bin/env python3
"""
Replay/backtest helper:
- Inject deterministic synthetic events into the ingest volume.
- Wait for detector cycles.
- Verify expected rule IDs appeared.

Run while docker compose stack + detector are running.
"""

import json
import argparse
import subprocess
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Dict, List

OPENSEARCH = "http://localhost:9200"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def docker_exec_python(code: str) -> None:
    cmd = ["docker", "compose", "exec", "-T", "log-generators", "python3", "-c", code]
    subprocess.check_call(cmd)


def replay_jsonl_file(workspace_path: str, target_log_path: str) -> None:
    """
    Replay historical JSONL lines from /workspace/<path> into /logs/<target>.
    The log-generators container mounts repo root at /workspace.
    """
    code = f"""
import json
from pathlib import Path
src = Path('/workspace/{workspace_path}')
dst = Path('{target_log_path}')
if not src.exists():
    raise SystemExit(f"Source file not found in container: {{src}}")
dst.parent.mkdir(parents=True, exist_ok=True)
count = 0
with src.open('r', encoding='utf-8') as fsrc, dst.open('a', encoding='utf-8') as fdst:
    for line in fsrc:
        s = line.strip()
        if not s:
            continue
        # Validate it's JSON to avoid poisoning replay with malformed rows.
        json.loads(s)
        fdst.write(s + '\\n')
        count += 1
print(f"Replayed {{count}} lines from {{src}} -> {{dst}}")
"""
    docker_exec_python(code)


def inject_bruteforce() -> None:
    code = r"""
import json
from datetime import datetime, timezone
t=datetime.now(timezone.utc).isoformat()
with open('/logs/auth-logs.jsonl','a') as f:
    for i in range(12):
        f.write(json.dumps({
            'timestamp': t, 'event_type': 'authentication',
            'user': 'backtest_user', 'source_ip': '10.88.88.10', 'device': 'hmi-01',
            'success': False, 'failure_reason': 'invalid_password', 'session_id': f'bt-bf-{i}'
        }) + '\n')
"""
    docker_exec_python(code)


def inject_abnormal() -> None:
    code = r"""
import json
from datetime import datetime, timezone, timedelta
import random
with open('/logs/auth-logs.jsonl','a') as f:
    now = datetime.now(timezone.utc)
    # Force event timestamp into dead-night UTC window.
    # Use next-day timestamp so it still passes detector's recent-window filter in daytime demos.
    off_hour = random.choice([0, 1, 2, 3, 4, 5])
    ts = (now + timedelta(days=1)).replace(
        hour=off_hour, minute=random.randint(0, 59), second=random.randint(0, 59), microsecond=0
    ).isoformat()
    f.write(json.dumps({
        'timestamp': ts,
        'event_type': 'authentication', 'user': 'backtest_user',
        'source_ip': '10.88.88.10', 'device': 'scada-01',
        'success': True, 'failure_reason': None, 'session_id': 'bt-abnormal-1'
    }) + '\n')
"""
    docker_exec_python(code)


def inject_network_burst() -> None:
    code = r"""
import json
from datetime import datetime, timezone
with open('/logs/network-logs.jsonl','a') as f:
    f.write(json.dumps({
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'event_type': 'network_connection', 'source_ip': '10.88.88.10',
        'destination_ip': '203.0.113.10', 'protocol': 'TCP', 'port': 443,
        'bytes_sent': 12000, 'bytes_received': 2000, 'connection_status': 'established'
    }) + '\n')
"""
    docker_exec_python(code)


def inject_inactive_device() -> None:
    old = (datetime.now(timezone.utc) - timedelta(minutes=20)).isoformat()
    code = f"""
import json
with open('/logs/device-logs.jsonl','a') as f:
    f.write(json.dumps({{
        'timestamp': '{old}', 'event_type': 'device_heartbeat',
        'device_id': 'backtest-device-01', 'device_type': 'sensor', 'location': 'lab',
        'status': 'online', 'cpu_usage': 10, 'memory_usage': 20, 'network_latency_ms': 1,
        'disk_usage_percent': 30, 'last_seen': '{old}'
    }}) + '\\n')
"""
    docker_exec_python(code)


def fetch_rule_counts() -> Dict[str, int]:
    body = {
        "size": 0,
        "query": {"range": {"timestamp": {"gte": "now-30m"}}},
        "aggs": {"rules": {"terms": {"field": "rule_id", "size": 20}}},
    }
    req = urllib.request.Request(f"{OPENSEARCH}/alerts-*/_search", data=json.dumps(body).encode("utf-8"), method="POST")
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=20) as resp:
        out = json.loads(resp.read().decode("utf-8"))
    buckets = out.get("aggregations", {}).get("rules", {}).get("buckets", [])
    return {b["key"]: int(b["doc_count"]) for b in buckets}


def main() -> int:
    parser = argparse.ArgumentParser(description="Replay/backtest detector rules")
    parser.add_argument(
        "--wait-seconds",
        type=int,
        default=45,
        help="Wait time for detector cycles after replay (Fluent Bit flush + two-phase correlation).",
    )
    parser.add_argument(
        "--window",
        default="now-30m",
        help="OpenSearch lookback window for expected-rule verification.",
    )
    parser.add_argument(
        "--expected-rules",
        default="BRUTE_FORCE_001,ABNORMAL_TIME_001,DEVICE_INACTIVITY_001,CORRELATED_ATTACK_001",
        help="Comma-separated expected rule IDs to verify.",
    )
    parser.add_argument(
        "--auth-log-file",
        default=None,
        help="Optional historical auth JSONL file path relative to repo root.",
    )
    parser.add_argument(
        "--device-log-file",
        default=None,
        help="Optional historical device JSONL file path relative to repo root.",
    )
    parser.add_argument(
        "--network-log-file",
        default=None,
        help="Optional historical network JSONL file path relative to repo root.",
    )
    args = parser.parse_args()

    if args.auth_log_file or args.device_log_file or args.network_log_file:
        if args.auth_log_file:
            replay_jsonl_file(args.auth_log_file, "/logs/auth-logs.jsonl")
        if args.device_log_file:
            replay_jsonl_file(args.device_log_file, "/logs/device-logs.jsonl")
        if args.network_log_file:
            replay_jsonl_file(args.network_log_file, "/logs/network-logs.jsonl")
        print("Replayed historical JSONL logs into ingest volume. Waiting for detector...")
    else:
        inject_bruteforce()
        inject_abnormal()
        inject_network_burst()
        inject_inactive_device()
        print("Injected deterministic replay events. Waiting for detector...")

    time.sleep(args.wait_seconds)

    # Query rule counts in requested window
    global fetch_rule_counts
    def fetch_rule_counts_window(window: str) -> Dict[str, int]:
        body = {
            "size": 0,
            "query": {"range": {"timestamp": {"gte": window}}},
            "aggs": {"rules": {"terms": {"field": "rule_id", "size": 20}}},
        }
        req = urllib.request.Request(f"{OPENSEARCH}/alerts-*/_search", data=json.dumps(body).encode("utf-8"), method="POST")
        req.add_header("Content-Type", "application/json")
        with urllib.request.urlopen(req, timeout=20) as resp:
            out = json.loads(resp.read().decode("utf-8"))
        buckets = out.get("aggregations", {}).get("rules", {}).get("buckets", [])
        return {b["key"]: int(b["doc_count"]) for b in buckets}

    counts = fetch_rule_counts_window(args.window)
    expected = [x.strip() for x in args.expected_rules.split(",") if x.strip()]
    failures: List[str] = [rid for rid in expected if counts.get(rid, 0) == 0]
    print(f"Rule counts ({args.window}):")
    for rid in expected:
        print(f"  {rid}: {counts.get(rid, 0)}")
    if failures:
        print("BACKTEST FAIL. Missing:", ", ".join(failures))
        return 1
    print("BACKTEST PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
