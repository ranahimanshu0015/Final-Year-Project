#!/usr/bin/env python3
"""
Rule-based threat detector with FYP extensions:
- External rule configuration (JSON)
- Correlation rule (multi-step attack chain)
- Alert lifecycle fields
- Pipeline health monitoring
- Webhook notifications with throttling
- Detection metrics documents for evaluation dashboards
"""

import argparse
import json
import os
import time
import uuid
import socket
import urllib.error
import urllib.parse
import urllib.request
from base64 import b64encode
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# OpenSearch configuration
OPENSEARCH_HOST = os.getenv("DETECTOR_OPENSEARCH_HOST", "http://localhost:9200")
OPENSEARCH_USER = os.getenv("DETECTOR_OPENSEARCH_USER") or None
OPENSEARCH_PASS = os.getenv("DETECTOR_OPENSEARCH_PASS") or None

RULES_PATH = Path(os.getenv("DETECTOR_RULES_PATH", "detector/rules.json"))
THREAT_INTEL_PATH = Path(os.getenv("DETECTOR_THREAT_INTEL_PATH", "detector/threat_intel.json"))
WEBHOOK_URL = os.getenv("DETECTOR_WEBHOOK_URL", "").strip()
WEBHOOK_MIN_INTERVAL_SECONDS = int(os.getenv("DETECTOR_WEBHOOK_MIN_INTERVAL_SECONDS", "120"))
NOTIFY_MIN_SEVERITY = os.getenv("DETECTOR_NOTIFY_MIN_SEVERITY", "high").strip().lower()
PIPELINE_STALL_THRESHOLD_SECONDS = int(os.getenv("DETECTOR_PIPELINE_STALL_THRESHOLD_SECONDS", "120"))
INVESTIGATE_DASHBOARDS_URL = os.getenv("DETECTOR_DASHBOARDS_URL", "http://localhost:5601").rstrip("/")
REQUEST_RETRIES = int(os.getenv("DETECTOR_REQUEST_RETRIES", "3"))
REQUEST_RETRY_BACKOFF_SECONDS = float(os.getenv("DETECTOR_REQUEST_RETRY_BACKOFF_SECONDS", "0.5"))
SLA_LOW_HOURS = int(os.getenv("DETECTOR_SLA_LOW_HOURS", "24"))
SLA_MEDIUM_HOURS = int(os.getenv("DETECTOR_SLA_MEDIUM_HOURS", "8"))
SLA_HIGH_HOURS = int(os.getenv("DETECTOR_SLA_HIGH_HOURS", "2"))
SLA_CRITICAL_HOURS = int(os.getenv("DETECTOR_SLA_CRITICAL_HOURS", "1"))

_NOTIFY_CACHE: Dict[str, datetime] = {}
_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
_SEVERITY_BY_RANK = {v: k for k, v in _SEVERITY_RANK.items()}
MAX_EVIDENCE_EVENTS = 5


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _dql_quote(value: Any) -> str:
    if value is None:
        return ""
    return str(value).replace("\\", "\\\\").replace('"', '\\"')


def _parse_iso(raw: Any) -> Optional[datetime]:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except (TypeError, ValueError):
        return None


def _rison_quote(raw: str) -> str:
    # Basic quote escape for rison string literals in Dashboards URL state.
    return raw.replace("\\", "\\\\").replace("'", "\\'")


def _build_discover_url(kuery: str, time_from: str, time_to: str) -> str:
    q = _rison_quote(kuery or "")
    f = _rison_quote(time_from)
    t = _rison_quote(time_to)
    rison = f"_g=(time:(from:'{f}',to:'{t}'))&_a=(query:(language:kuery,query:'{q}'))"
    safe_chars = "():,'!"
    return f"{INVESTIGATE_DASHBOARDS_URL}/app/discover#/?{urllib.parse.quote(rison, safe=safe_chars)}"


def load_rules(path: Path) -> Dict[str, Dict[str, Any]]:
    if not path.exists():
        raise FileNotFoundError(f"Rules file not found: {path}")
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or "rules" not in payload:
        raise ValueError(f"Invalid rules file format in {path}")
    rules = payload["rules"]
    if not isinstance(rules, dict):
        raise ValueError("rules must be an object keyed by rule_id")
    return rules


def load_threat_intel(path: Path) -> Dict[str, Dict[str, set]]:
    """
    Load optional allow/deny lists for contextual enrichment.
    Expected shape:
    {
      "deny": {"source_ips": [], "users": [], "device_ids": []},
      "allow": {"source_ips": [], "users": [], "device_ids": []}
    }
    """
    empty = {
        "deny": {"source_ips": set(), "users": set(), "device_ids": set()},
        "allow": {"source_ips": set(), "users": set(), "device_ids": set()},
    }
    if not path.exists():
        return empty
    payload = json.loads(path.read_text(encoding="utf-8"))
    for scope in ("deny", "allow"):
        section = payload.get(scope) or {}
        for key in ("source_ips", "users", "device_ids"):
            vals = section.get(key) or []
            empty[scope][key] = {str(v).strip().lower() for v in vals if str(v).strip()}
    return empty


def make_request(url: str, method: str = "GET", data: Dict[str, Any] = None, auth=None, timeout: int = 10):
    """
    HTTP helper with retry/backoff for transient network failures.
    This improves detector resilience during OpenSearch/service restarts.
    """
    attempts = max(1, REQUEST_RETRIES)
    last_status = None
    for attempt in range(1, attempts + 1):
        req_data = json.dumps(data).encode("utf-8") if data else None
        request = urllib.request.Request(url, data=req_data, method=method)
        request.add_header("Content-Type", "application/json")
        if auth:
            username, password = auth
            credentials = b64encode(f"{username}:{password}".encode()).decode("ascii")
            request.add_header("Authorization", f"Basic {credentials}")
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read().decode("utf-8")
                return (json.loads(raw) if raw else {}), response.status
        except urllib.error.HTTPError as e:
            last_status = e.code
            # 5xx can be transient during restarts; retry those only.
            if 500 <= e.code < 600 and attempt < attempts:
                time.sleep(REQUEST_RETRY_BACKOFF_SECONDS * attempt)
                continue
            return None, e.code
        except (urllib.error.URLError, TimeoutError, socket.timeout):
            if attempt < attempts:
                time.sleep(REQUEST_RETRY_BACKOFF_SECONDS * attempt)
                continue
            return None, last_status or 0


def query_opensearch(index_pattern: str, query: Dict[str, Any], size: int = 1000) -> List[Dict[str, Any]]:
    url = f"{OPENSEARCH_HOST}/{index_pattern}/_search"
    search_body = {"size": size, "query": query, "sort": [{"timestamp": {"order": "desc"}}]}
    try:
        auth = (OPENSEARCH_USER, OPENSEARCH_PASS) if OPENSEARCH_USER and OPENSEARCH_PASS else None
        result, status = make_request(url, method="POST", data=search_body, auth=auth)
        if result and status == 200:
            return [hit["_source"] for hit in result.get("hits", {}).get("hits", [])]
    except Exception as exc:
        print(f"Error querying OpenSearch ({index_pattern}): {exc}")
    return []


def query_single_agg(index_pattern: str, agg_body: Dict[str, Any]) -> Dict[str, Any]:
    url = f"{OPENSEARCH_HOST}/{index_pattern}/_search"
    body = {"size": 0, "aggs": agg_body}
    try:
        auth = (OPENSEARCH_USER, OPENSEARCH_PASS) if OPENSEARCH_USER and OPENSEARCH_PASS else None
        result, status = make_request(url, method="POST", data=body, auth=auth)
        if result and status == 200:
            return result.get("aggregations", {})
    except Exception as exc:
        print(f"Error running agg query on {index_pattern}: {exc}")
    return {}


def query_search_agg(
    index_pattern: str,
    query: Dict[str, Any],
    agg_body: Dict[str, Any],
    timeout: int = 45,
) -> Dict[str, Any]:
    """Run query + aggregations (full bucket counts, not limited to top-N hits)."""
    url = f"{OPENSEARCH_HOST}/{index_pattern}/_search"
    body = {"size": 0, "track_total_hits": False, "query": query, "aggs": agg_body}
    try:
        auth = (OPENSEARCH_USER, OPENSEARCH_PASS) if OPENSEARCH_USER and OPENSEARCH_PASS else None
        result, status = make_request(url, method="POST", data=body, auth=auth, timeout=timeout)
        if result and status == 200:
            return result.get("aggregations") or {}
    except Exception as exc:
        print(f"Error running query+agg on {index_pattern}: {exc}")
    return {}


def write_document(index_prefix: str, doc: Dict[str, Any]) -> bool:
    index_suffix = _utc_now().strftime("%Y.%m.%d")
    url = f"{OPENSEARCH_HOST}/{index_prefix}-{index_suffix}/_doc"
    try:
        auth = (OPENSEARCH_USER, OPENSEARCH_PASS) if OPENSEARCH_USER and OPENSEARCH_PASS else None
        _, status = make_request(url, method="POST", data=doc, auth=auth)
        return status in (200, 201)
    except Exception as exc:
        print(f"Error writing {index_prefix} doc: {exc}")
        return False


def notify_webhook(alert: Dict[str, Any]) -> None:
    if not WEBHOOK_URL:
        return
    sev = str(alert.get("severity", "low")).lower()
    min_rank = _SEVERITY_RANK.get(NOTIFY_MIN_SEVERITY, 3)
    sev_rank = _SEVERITY_RANK.get(sev, 1)
    if sev_rank < min_rank:
        return
    entity = alert.get("entity", "global")
    key = f"{alert.get('rule_id')}::{entity}"
    now = _utc_now()
    last = _NOTIFY_CACHE.get(key)
    if last and (now - last).total_seconds() < WEBHOOK_MIN_INTERVAL_SECONDS:
        return

    generic_payload = {
        "type": "siem_alert",
        "timestamp": now.isoformat(),
        "rule_id": alert.get("rule_id"),
        "rule_name": alert.get("rule_name"),
        "severity": alert.get("severity"),
        "reason": alert.get("reason"),
        "entity": entity,
        "risk_score": alert.get("risk_score"),
        "mitre_primary_technique": alert.get("mitre_primary_technique"),
        "business_impact": alert.get("business_impact"),
        "status": alert.get("status"),
        "status_display": alert.get("status_display"),
        "owner": alert.get("owner"),
        "next_action": alert.get("next_action"),
    }
    if "hooks.slack.com/services/" in WEBHOOK_URL:
        payload = {
            "text": (
                f"SIEM Alert: {alert.get('rule_name')}\\n"
                f"Severity: {alert.get('severity')} (risk={alert.get('risk_score')})\\n"
                f"Reason: {alert.get('reason')}\\n"
                f"Entity: {entity}\\n"
                f"MITRE: {alert.get('mitre_primary_technique') or 'n/a'}\\n"
                f"Next action: {alert.get('next_action') or 'n/a'}"
            )
        }
    else:
        payload = generic_payload
    try:
        req = urllib.request.Request(
            WEBHOOK_URL,
            data=json.dumps(payload).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=5):
            pass
        _NOTIFY_CACHE[key] = now
    except Exception as exc:
        print(f"Warning: webhook notify failed: {exc}")


def with_lifecycle_fields(alert: Dict[str, Any]) -> Dict[str, Any]:
    # Default lifecycle used by analyst workflow scripts.
    created_at = _parse_iso(alert.get("timestamp")) or _utc_now()
    sev = str(alert.get("severity", "")).lower()
    if sev == "critical":
        sla_hours = SLA_CRITICAL_HOURS
    elif sev == "high":
        sla_hours = SLA_HIGH_HOURS
    elif sev == "medium":
        sla_hours = SLA_MEDIUM_HOURS
    else:
        sla_hours = SLA_LOW_HOURS
    due_at = created_at + timedelta(hours=max(1, sla_hours))

    alert.setdefault("status", "new")
    # Alias for report wording / external rubric expectations.
    alert.setdefault("alert_status", alert.get("status", "new"))
    alert.setdefault("owner", "unassigned")
    alert.setdefault("notes", "")
    alert.setdefault("resolution_time", None)
    alert.setdefault("false_positive", False)
    alert.setdefault("acknowledged_at", None)
    alert.setdefault("sla_policy_name", f"{sev or 'low'}_{max(1, sla_hours)}h")
    alert.setdefault("sla_due_at", due_at.isoformat())
    alert.setdefault("sla_breached", False)
    alert.setdefault("time_to_ack_seconds", None)
    alert.setdefault("time_to_resolve_seconds", None)
    return alert


def enrich_alert_presentation(alert: Dict[str, Any]) -> Dict[str, Any]:
    """
    Roll rule severity to a three-band UI (Low/Medium/High) and attach a human-readable lifecycle label.
    See docs/SEVERITY_AND_LIFECYCLE.md.
    """
    sev = str(alert.get("severity", "")).lower()
    if sev in ("critical", "high"):
        alert["severity_band"] = "high"
    elif sev == "medium":
        alert["severity_band"] = "medium"
    else:
        alert["severity_band"] = "low"
    raw_status = str(alert.get("status", "new"))
    alert["alert_status"] = raw_status
    display_map = {
        "new": "New",
        "triaged": "Under review",
        "investigating": "Under review",
        "resolved": "Resolved",
        "false_positive": "False positive (closed)",
    }
    alert["status_display"] = display_map.get(raw_status, raw_status.replace("_", " ").title())
    return alert


def attach_explainability_fields(alert: Dict[str, Any]) -> None:
    """
    Ensure every alert carries clear analyst-facing explainability fields:
    what happened, why flagged, evidence, and next action.
    """
    rule_name = str(alert.get("rule_name") or alert.get("rule_id") or "Unknown rule")
    entity = str(alert.get("entity") or "unknown entity")
    ts = str(alert.get("timestamp") or "")
    reason = str(alert.get("reason") or "").strip()
    summary = str(alert.get("explain_summary") or "").strip()
    steps = str(alert.get("investigate_steps") or "").strip()
    evidence = alert.get("supporting_events")
    if not isinstance(evidence, list):
        evidence = []

    alert["what_happened"] = (
        f"{rule_name} triggered for {entity}" + (f" at {ts}." if ts else ".")
    )
    alert["why_flagged"] = summary or reason or f"Rule logic for {rule_name} matched configured thresholds."
    # Keep explainability evidence concise in _source to avoid very long duplicated payloads.
    alert["evidence"] = evidence[:MAX_EVIDENCE_EVENTS]
    alert["evidence_summary"] = (
        f"{len(evidence)} supporting raw event(s) attached for investigation."
        if evidence
        else "No supporting raw events attached."
    )
    # Keep existing next_action if present; otherwise derive a clear action from investigate_steps.
    alert.setdefault(
        "next_action",
        steps or "Open the linked data view and validate the supporting events before triage.",
    )


def _bump_severity(sev: str, steps: int = 1) -> str:
    rank = _SEVERITY_RANK.get(str(sev).lower(), 1)
    return _SEVERITY_BY_RANK.get(min(4, rank + max(1, steps)), "critical")


def attach_threat_intel_fields(alert: Dict[str, Any], intel: Dict[str, Dict[str, set]]) -> None:
    """Tag alerts with allow/deny-list context and confidence boost."""
    deny = intel.get("deny") or {}
    allow = intel.get("allow") or {}
    src_ip = str(alert.get("source_ip") or "").strip().lower()
    user = str(alert.get("user") or "").strip().lower()
    device_id = str(alert.get("device_id") or "").strip().lower()

    tags: List[str] = []
    deny_hit = False
    allow_hit = False

    if src_ip and src_ip in (deny.get("source_ips") or set()):
        tags.append("deny:source_ip")
        deny_hit = True
    if user and user in (deny.get("users") or set()):
        tags.append("deny:user")
        deny_hit = True
    if device_id and device_id in (deny.get("device_ids") or set()):
        tags.append("deny:device_id")
        deny_hit = True

    if src_ip and src_ip in (allow.get("source_ips") or set()):
        tags.append("allow:source_ip")
        allow_hit = True
    if user and user in (allow.get("users") or set()):
        tags.append("allow:user")
        allow_hit = True
    if device_id and device_id in (allow.get("device_ids") or set()):
        tags.append("allow:device_id")
        allow_hit = True

    if not tags:
        alert["threat_intel_match"] = False
        return

    alert["threat_intel_match"] = True
    alert["threat_intel_tags"] = tags
    alert["threat_intel_source"] = "local_lists"

    # Default confidence if model/rule doesn't provide one
    try:
        base_conf = float(alert.get("confidence_score", 0.7))
    except (TypeError, ValueError):
        base_conf = 0.7

    if deny_hit:
        alert["confidence_score"] = min(1.0, base_conf + 0.2)
        alert["severity"] = _bump_severity(str(alert.get("severity", "low")), steps=1)
        reason = str(alert.get("reason", ""))
        suffix = f" Threat intel deny-list match ({', '.join([t for t in tags if t.startswith('deny:')])})."
        if suffix.strip() not in reason:
            alert["reason"] = (reason + suffix).strip()
    elif allow_hit:
        alert["confidence_score"] = max(0.0, base_conf - 0.1)


def investigation_hints_for_alert(alert: Dict[str, Any], rules: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    now = _utc_now()
    rid = alert.get("rule_id")
    hints: Dict[str, Any] = {"investigation_playbook_version": "2"}

    if rid == "BRUTE_FORCE_001":
        rule = rules["BRUTE_FORCE_001"]
        window_s = int(alert.get("window_seconds") or rule["window_seconds"])
        start = now - timedelta(seconds=window_s + 120)
        user_q = _dql_quote(alert.get("user"))
        ip_q = _dql_quote(alert.get("source_ip"))
        dql = f'user: "{user_q}" AND source_ip: "{ip_q}" AND success: false'
        kuery = f'user: "{user_q}" and source_ip: "{ip_q}" and success: false'
        hints.update(
            {
                "explain_summary": (
                    f"Rule {rid}: repeated failed logins for the same user and source IP within "
                    f"{window_s}s (see rules.json failure_threshold / window_seconds)."
                ),
                "investigate_data_view": "auth-logs-*",
                "investigate_dql": dql,
                "investigate_kuery": kuery,
                "investigate_time_from": start.isoformat(),
                "investigate_time_to": now.isoformat(),
                "investigate_steps": (
                    "Dashboards: Academic SOC → Auth panels, or Discover → auth-logs-* → paste "
                    "investigate_kuery; narrow time to investigate_time_from/to. "
                    "Compare supporting_events on this alert with raw rows."
                ),
            }
        )
    elif rid == "ABNORMAL_TIME_001":
        user_q = _dql_quote(alert.get("user"))
        ip_q = _dql_quote(alert.get("source_ip"))
        dql = f'user: "{user_q}" AND source_ip: "{ip_q}" AND success: true'
        kuery = f'user: "{user_q}" and source_ip: "{ip_q}" and success: true'
        ev = _parse_iso(alert.get("event_timestamp")) or now
        hints.update(
            {
                "explain_summary": (
                    f"Rule {rid}: successful authentication whose event timestamp falls in the configured "
                    f"UTC off-hours band (rules.json off_hours_*; generator AUTH_OFF_HOURS_*)."
                ),
                "investigate_data_view": "auth-logs-*",
                "investigate_dql": dql,
                "investigate_kuery": kuery,
                "investigate_time_from": (ev - timedelta(minutes=30)).isoformat(),
                "investigate_time_to": (ev + timedelta(minutes=30)).isoformat(),
                "investigate_steps": (
                    "Discover → auth-logs-* → filter with investigate_kuery; confirm success:true and "
                    "timestamp in dead-night window; cross-check scenario_mode: off_hours_access on raw logs."
                ),
            }
        )
    elif rid == "DEVICE_INACTIVITY_001":
        did = _dql_quote(alert.get("device_id"))
        dql = f'device_id: "{did}"'
        kuery = dql
        ls = _parse_iso(alert.get("last_seen")) or now
        hints.update(
            {
                "explain_summary": (
                    f"Rule {rid}: no heartbeat for device_id longer than the inactivity threshold "
                    f"(rules.json inactivity_threshold_seconds)."
                ),
                "investigate_data_view": "device-logs-*",
                "investigate_dql": dql,
                "investigate_kuery": kuery,
                "investigate_time_from": (ls - timedelta(hours=2)).isoformat(),
                "investigate_time_to": now.isoformat(),
                "investigate_steps": (
                    "Academic SOC → Device heartbeat / site table, or Discover → device-logs-* → "
                    "investigate_kuery; verify gap between last_seen and next heartbeat."
                ),
            }
        )
    elif rid == "CORRELATED_ATTACK_001":
        ip_q = _dql_quote(alert.get("source_ip"))
        dql = f'source_ip: "{ip_q}"'
        kuery = dql
        hints.update(
            {
                "explain_summary": (
                    f"Rule {rid}: same source_ip shows brute-force + off-hours alerts within the correlation "
                    f"window plus a large network egress burst (rules.json network_burst_bytes_threshold)."
                ),
                "investigate_data_view": "network-logs-*",
                "investigate_dql": dql,
                "investigate_kuery": kuery,
                "investigate_time_from": (now - timedelta(minutes=15)).isoformat(),
                "investigate_time_to": now.isoformat(),
                "investigate_steps": (
                    "Open network-logs-* with investigate_kuery; then auth-logs-* for same source_ip; "
                    "read supporting_events and linked BRUTE_FORCE / ABNORMAL_TIME alerts."
                ),
            }
        )
    elif rid == "CORRELATED_ATTACK_DEVICE_001":
        ip_q = _dql_quote(alert.get("source_ip"))
        dql = f'source_ip: "{ip_q}"'
        kuery = dql
        hints.update(
            {
                "explain_summary": (
                    f"Rule {rid}: same source_ip shows brute-force + off-hours + network burst and also "
                    "coincident device degradation events (warning/error/offline) in correlation window."
                ),
                "investigate_data_view": "device-logs-*",
                "investigate_dql": dql,
                "investigate_kuery": kuery,
                "investigate_time_from": (now - timedelta(minutes=20)).isoformat(),
                "investigate_time_to": now.isoformat(),
                "investigate_steps": (
                    "Open device-logs-* for degraded statuses, then auth-logs-* and network-logs-* for same source_ip; "
                    "confirm multi-signal chain in supporting_events."
                ),
            }
        )
    elif rid == "PIPELINE_HEALTH_001":
        stale = alert.get("stale_streams") or []
        hints.update(
            {
                "explain_summary": (
                    "Pipeline health: latest indexed timestamp for one or more streams is older than the "
                    "stall threshold (ingestion lag or generator stopped)."
                ),
                "investigate_data_view": "auth-logs-*",
                "investigate_dql": "",
                "investigate_kuery": "",
                "investigate_time_from": (now - timedelta(hours=6)).isoformat(),
                "investigate_time_to": now.isoformat(),
                "investigate_steps": (
                    f"Streams flagged: {', '.join(stale)}. Check docker log-generators + fluent-bit; "
                    "Discover max(timestamp) per stream; optional data view detector-metrics-* for errors_count."
                ),
            }
        )
    elif rid in ("PARSER_FAILURE_001", "MISSING_REQUIRED_FIELDS_001"):
        hints.update(
            {
                "explain_summary": (
                    "Data quality guardrail detected malformed or incomplete ingested documents in recent windows."
                ),
                "investigate_data_view": "auth-logs-*",
                "investigate_dql": "",
                "investigate_kuery": "",
                "investigate_time_from": (now - timedelta(hours=2)).isoformat(),
                "investigate_time_to": now.isoformat(),
                "investigate_steps": (
                    "Open Discover for affected stream, inspect missing field counts and parser output; "
                    "check fluent-bit parser config and generator payload schema."
                ),
            }
        )
    else:
        hints["explain_summary"] = f"Rule {rid}: see rule_name, reason, and entity on this alert."
        hints["investigate_steps"] = "Open alerts-* in Discover and filter by rule_id + entity."
    kuery = str(hints.get("investigate_kuery") or "").strip()
    t_from = str(hints.get("investigate_time_from") or "").strip()
    t_to = str(hints.get("investigate_time_to") or "").strip()
    if t_from and t_to:
        hints["investigate_url"] = _build_discover_url(kuery, t_from, t_to)
    return hints


def detect_brute_force(rules: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    rule = rules["BRUTE_FORCE_001"]
    window_start = _utc_now() - timedelta(seconds=int(rule["window_seconds"]))
    query = {
        "bool": {"must": [{"term": {"success": False}}, {"range": {"timestamp": {"gte": window_start.isoformat()}}}]}
    }
    # Aggregations count every matching doc — query_opensearch(top 1000) misses replay injections under load.
    aggs = query_search_agg(
        rule["index_pattern"],
        query,
        {
            "by_ip": {
                "terms": {"field": "source_ip", "size": 5000},
                "aggs": {"by_user": {"terms": {"field": "user", "size": 500}}},
            }
        },
    )
    alerts: List[Dict[str, Any]] = []
    threshold = int(rule["failure_threshold"])
    for ip_bucket in aggs.get("by_ip", {}).get("buckets", []):
        ip = ip_bucket.get("key")
        if ip is None:
            continue
        for user_bucket in ip_bucket.get("by_user", {}).get("buckets", []):
            user = user_bucket.get("key")
            count = int(user_bucket.get("doc_count", 0))
            if not user or count < threshold:
                continue
            pair_q = {
                "bool": {
                    "must": [
                        {"term": {"success": False}},
                        {"term": {"source_ip": ip}},
                        {"term": {"user": user}},
                        {"range": {"timestamp": {"gte": window_start.isoformat()}}},
                    ]
                }
            }
            evs = query_opensearch(rule["index_pattern"], pair_q, size=12)
            ts_list = [str(e.get("timestamp")) for e in evs if e.get("timestamp")]
            alerts.append(
                {
                    "timestamp": _utc_now().isoformat(),
                    "rule_id": "BRUTE_FORCE_001",
                    "rule_name": rule["name"],
                    "severity": rule["severity"],
                    "description": rule["description"],
                    "reason": f"Detected {count} failed logins for user {user} from IP {ip} in {rule['window_seconds']}s.",
                    "entity": f"user:{user}@{ip}",
                    "source_ip": ip,
                    "user": user,
                    "event_count": count,
                    "window_seconds": int(rule["window_seconds"]),
                    "raw_event_timestamps": ts_list[:MAX_EVIDENCE_EVENTS],
                }
            )
    return alerts


def detect_abnormal_time_access(rules: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    rule = rules["ABNORMAL_TIME_001"]
    window_start = _utc_now() - timedelta(seconds=int(rule["window_seconds"]))
    query = {
        "bool": {"must": [{"term": {"success": True}}, {"range": {"timestamp": {"gte": window_start.isoformat()}}}]}
    }
    events = query_opensearch(rule["index_pattern"], query)
    alerts: List[Dict[str, Any]] = []
    style = rule.get("detection_style", "outside_business_hours")

    if style == "off_hours_band":
        oh0 = int(rule.get("off_hours_start_hour", 0))
        oh1 = int(rule.get("off_hours_end_hour", 6))
        for ev in events:
            event_time = _parse_iso(ev.get("timestamp"))
            if not event_time:
                continue
            h = event_time.hour
            if not (oh0 <= h < oh1):
                continue
            alerts.append(
                {
                    "timestamp": _utc_now().isoformat(),
                    "rule_id": "ABNORMAL_TIME_001",
                    "rule_name": rule["name"],
                    "severity": rule["severity"],
                    "description": rule["description"],
                    "reason": (
                        f"Successful login during dead-night window UTC "
                        f"[{oh0:02d}:00–{oh1:02d}:00) (event hour={h})."
                    ),
                    "entity": f"user:{ev.get('user')}@{ev.get('source_ip')}",
                    "user": ev.get("user"),
                    "source_ip": ev.get("source_ip"),
                    "device": ev.get("device"),
                    "event_timestamp": ev.get("timestamp"),
                    "event_hour": h,
                    "off_hours_window_utc": f"{oh0:02d}:00–{oh1:02d}:00",
                }
            )
        return alerts

    # Legacy: only evaluate when *now* is outside business hours (older demo behaviour).
    current_hour = _utc_now().hour
    start_h = int(rule.get("business_hour_start", 8))
    end_h = int(rule.get("business_hour_end", 18))
    if start_h <= current_hour < end_h:
        return []

    for ev in events:
        event_time = _parse_iso(ev.get("timestamp"))
        if not event_time:
            continue
        if start_h <= event_time.hour < end_h:
            continue
        alerts.append(
            {
                "timestamp": _utc_now().isoformat(),
                "rule_id": "ABNORMAL_TIME_001",
                "rule_name": rule["name"],
                "severity": rule["severity"],
                "description": rule["description"],
                "reason": f"Successful login outside business hours ({start_h}:00-{end_h}:00).",
                "entity": f"user:{ev.get('user')}@{ev.get('source_ip')}",
                "user": ev.get("user"),
                "source_ip": ev.get("source_ip"),
                "device": ev.get("device"),
                "event_timestamp": ev.get("timestamp"),
                "event_hour": event_time.hour,
                "business_hours": f"{start_h}:00-{end_h}:00",
            }
        )
    return alerts


def detect_device_inactivity(rules: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    rule = rules["DEVICE_INACTIVITY_001"]
    now = _utc_now()
    threshold_time = now - timedelta(seconds=int(rule["inactivity_threshold_seconds"]))
    recent_window = now - timedelta(seconds=int(rule["search_window_seconds"]))
    query = {"range": {"timestamp": {"gte": recent_window.isoformat()}}}
    aggs = query_search_agg(
        rule["index_pattern"],
        query,
        {"devices": {"terms": {"field": "device_id", "size": 20000}, "aggs": {"last_seen": {"max": {"field": "timestamp"}}}}},
    )
    alerts: List[Dict[str, Any]] = []
    for bucket in aggs.get("devices", {}).get("buckets", []):
        did = bucket.get("key")
        max_ms = (bucket.get("last_seen") or {}).get("value")
        if not did or max_ms is None:
            continue
        try:
            last_seen = datetime.fromtimestamp(max_ms / 1000.0, tz=timezone.utc)
        except (TypeError, ValueError, OSError):
            continue
        if last_seen < threshold_time:
            inactive_seconds = (now - last_seen).total_seconds()
            alerts.append(
                {
                    "timestamp": now.isoformat(),
                    "rule_id": "DEVICE_INACTIVITY_001",
                    "rule_name": rule["name"],
                    "severity": rule["severity"],
                    "description": rule["description"],
                    "reason": f"Device {did} heartbeat missing for {inactive_seconds:.0f}s.",
                    "entity": f"device:{did}",
                    "device_id": did,
                    "last_seen": last_seen.isoformat(),
                    "inactive_seconds": inactive_seconds,
                    "threshold_seconds": int(rule["inactivity_threshold_seconds"]),
                }
            )
    return alerts


def detect_pipeline_health(rules: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    if "PIPELINE_HEALTH_001" not in rules:
        return []
    now = _utc_now()
    stale_streams: List[str] = []
    lag_map: Dict[str, float] = {}
    streams = [("auth-logs-*", "auth"), ("device-logs-*", "device"), ("network-logs-*", "network")]
    for idx, label in streams:
        aggs = query_single_agg(idx, {"latest_ts": {"max": {"field": "timestamp"}}})
        latest_value = aggs.get("latest_ts", {}).get("value")
        if latest_value is None:
            stale_streams.append(label)
            lag_map[label] = float("inf")
            continue
        latest_dt = datetime.fromtimestamp(latest_value / 1000.0, tz=timezone.utc)
        lag = (now - latest_dt).total_seconds()
        lag_map[label] = lag
        if lag > PIPELINE_STALL_THRESHOLD_SECONDS:
            stale_streams.append(label)

    if not stale_streams:
        return []

    rule = rules["PIPELINE_HEALTH_001"]
    reason = "Ingestion lag detected for streams: " + ", ".join(stale_streams)
    return [
        {
            "timestamp": now.isoformat(),
            "rule_id": "PIPELINE_HEALTH_001",
            "rule_name": rule["name"],
            "severity": rule["severity"],
            "description": rule["description"],
            "reason": reason,
            "entity": "pipeline:ingestion",
            "stale_streams": stale_streams,
            "ingestion_lag_seconds": lag_map,
        }
    ]


def detect_parser_failures(rules: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    if "PARSER_FAILURE_001" not in rules:
        return []
    rule = rules["PARSER_FAILURE_001"]
    now = _utc_now()
    window_start = now - timedelta(seconds=int(rule.get("window_seconds", 900)))
    ratio_threshold = float(rule.get("missing_ratio_threshold", 0.2))

    stream_specs = [
        ("auth-logs-*", "auth", ["event_type", "user", "source_ip"]),
        ("device-logs-*", "device", ["event_type", "device_id", "status"]),
        ("network-logs-*", "network", ["event_type", "source_ip", "destination_ip"]),
    ]
    alerts: List[Dict[str, Any]] = []
    for index_pattern, label, core_fields in stream_specs:
        aggs = query_search_agg(
            index_pattern,
            {"range": {"timestamp": {"gte": window_start.isoformat()}}},
            {
                "total_docs": {"value_count": {"field": "timestamp"}},
                "missing_any_core": {
                    "filter": {
                        "bool": {
                            "should": [{"bool": {"must_not": {"exists": {"field": f}}}} for f in core_fields],
                            "minimum_should_match": 1,
                        }
                    }
                },
            },
        )
        total_docs = int((aggs.get("total_docs") or {}).get("value") or 0)
        missing_docs = int((aggs.get("missing_any_core") or {}).get("doc_count") or 0)
        if total_docs <= 0:
            continue
        ratio = missing_docs / total_docs
        if ratio < ratio_threshold:
            continue
        alerts.append(
            {
                "timestamp": now.isoformat(),
                "rule_id": "PARSER_FAILURE_001",
                "rule_name": rule["name"],
                "severity": rule["severity"],
                "description": rule["description"],
                "reason": (
                    f"Parser/schema drift suspected in {label}: {missing_docs}/{total_docs} "
                    f"recent docs missing at least one core field ({', '.join(core_fields)})."
                ),
                "entity": f"pipeline:{label}",
                "missing_fields": core_fields,
                "missing_docs_count": missing_docs,
                "total_docs_count": total_docs,
                "missing_ratio": round(ratio, 4),
            }
        )
    return alerts


def detect_missing_required_fields(rules: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    if "MISSING_REQUIRED_FIELDS_001" not in rules:
        return []
    rule = rules["MISSING_REQUIRED_FIELDS_001"]
    now = _utc_now()
    window_start = now - timedelta(seconds=int(rule.get("window_seconds", 900)))
    missing_threshold = int(rule.get("missing_count_threshold", 5))
    stream_specs = [
        ("auth-logs-*", "auth", ["event_type", "user", "source_ip", "success"]),
        ("device-logs-*", "device", ["event_type", "device_id", "status", "last_seen"]),
        ("network-logs-*", "network", ["event_type", "source_ip", "destination_ip", "protocol"]),
    ]
    alerts: List[Dict[str, Any]] = []
    for index_pattern, label, required_fields in stream_specs:
        missing_counts: Dict[str, int] = {}
        for field in required_fields:
            aggs = query_search_agg(
                index_pattern,
                {"range": {"timestamp": {"gte": window_start.isoformat()}}},
                {"missing_field": {"filter": {"bool": {"must_not": {"exists": {"field": field}}}}}},
            )
            missing_counts[field] = int((aggs.get("missing_field") or {}).get("doc_count") or 0)

        # Timestamp-missing docs cannot be time-filtered by timestamp range; check recent ingest via _id sort.
        ts_missing_query = {"bool": {"must_not": {"exists": {"field": "timestamp"}}}}
        ts_missing_hits = query_opensearch(index_pattern, ts_missing_query, size=200)
        missing_counts["timestamp"] = len(ts_missing_hits)

        bad = {k: v for k, v in missing_counts.items() if v >= missing_threshold}
        if not bad:
            continue
        alerts.append(
            {
                "timestamp": now.isoformat(),
                "rule_id": "MISSING_REQUIRED_FIELDS_001",
                "rule_name": rule["name"],
                "severity": rule["severity"],
                "description": rule["description"],
                "reason": (
                    f"Missing required fields in {label} stream above threshold: "
                    + ", ".join([f"{k}={v}" for k, v in bad.items()])
                ),
                "entity": f"pipeline:{label}",
                "missing_field_counts": bad,
                "window_seconds": int(rule.get("window_seconds", 900)),
            }
        )
    return alerts


def detect_correlated_attack(rules: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    if "CORRELATED_ATTACK_001" not in rules:
        return []
    rule = rules["CORRELATED_ATTACK_001"]
    now = _utc_now()
    window_start = now - timedelta(seconds=int(rule["window_seconds"]))

    # Step1: brute-force + abnormal alert in same window for same source_ip.
    alert_query = {
        "bool": {
            "must": [
                {"terms": {"rule_id": ["BRUTE_FORCE_001", "ABNORMAL_TIME_001"]}},
                {"range": {"timestamp": {"gte": window_start.isoformat()}}},
            ]
        }
    }
    recent_alerts = query_opensearch("alerts-*", alert_query, size=500)
    ip_to_rules: Dict[str, set] = {}
    for al in recent_alerts:
        ip = al.get("source_ip")
        rid = al.get("rule_id")
        if not ip or not rid:
            continue
        ip_to_rules.setdefault(ip, set()).add(rid)
    candidate_ips = [ip for ip, rset in ip_to_rules.items() if {"BRUTE_FORCE_001", "ABNORMAL_TIME_001"}.issubset(rset)]
    if not candidate_ips:
        return []

    # Step2: network burst evidence for same source IP.
    burst_threshold = int(rule["network_burst_bytes_threshold"])
    alerts: List[Dict[str, Any]] = []
    for ip in candidate_ips:
        net_query = {
            "bool": {
                "must": [
                    {"term": {"source_ip": ip}},
                    {"range": {"timestamp": {"gte": window_start.isoformat()}}},
                    {"range": {"bytes_sent": {"gte": burst_threshold}}},
                ]
            }
        }
        burst_events = query_opensearch("network-logs-*", net_query, size=10)
        if not burst_events:
            continue
        peak = max(int(ev.get("bytes_sent", 0)) for ev in burst_events)
        alerts.append(
            {
                "timestamp": now.isoformat(),
                "rule_id": "CORRELATED_ATTACK_001",
                "rule_name": rule["name"],
                "severity": rule["severity"],
                "description": rule["description"],
                "reason": f"Multi-step chain: brute-force + abnormal-time + network burst for source_ip {ip}.",
                "entity": f"source_ip:{ip}",
                "source_ip": ip,
                "event_count": len(burst_events),
                "peak_bytes_sent": peak,
                "window_seconds": int(rule["window_seconds"]),
            }
        )
    return alerts


def detect_correlated_attack_with_device(rules: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    if "CORRELATED_ATTACK_DEVICE_001" not in rules:
        return []
    rule = rules["CORRELATED_ATTACK_DEVICE_001"]
    now = _utc_now()
    window_start = now - timedelta(seconds=int(rule["window_seconds"]))

    # Step1: Need existing brute-force + abnormal-time alerts on same source_ip.
    alert_query = {
        "bool": {
            "must": [
                {"terms": {"rule_id": ["BRUTE_FORCE_001", "ABNORMAL_TIME_001"]}},
                {"range": {"timestamp": {"gte": window_start.isoformat()}}},
            ]
        }
    }
    recent_alerts = query_opensearch("alerts-*", alert_query, size=500)
    ip_to_rules: Dict[str, set] = {}
    for al in recent_alerts:
        ip = al.get("source_ip")
        rid = al.get("rule_id")
        if not ip or not rid:
            continue
        ip_to_rules.setdefault(ip, set()).add(rid)
    candidate_ips = [ip for ip, rset in ip_to_rules.items() if {"BRUTE_FORCE_001", "ABNORMAL_TIME_001"}.issubset(rset)]
    if not candidate_ips:
        return []

    # Step2: Need network burst and degraded device status in same time window.
    burst_threshold = int(rule["network_burst_bytes_threshold"])
    degraded_statuses = [str(s).lower() for s in rule.get("device_statuses", ["warning", "error", "offline"])]
    alerts: List[Dict[str, Any]] = []
    for ip in candidate_ips:
        net_query = {
            "bool": {
                "must": [
                    {"term": {"source_ip": ip}},
                    {"range": {"timestamp": {"gte": window_start.isoformat()}}},
                    {"range": {"bytes_sent": {"gte": burst_threshold}}},
                ]
            }
        }
        burst_events = query_opensearch("network-logs-*", net_query, size=10)
        if not burst_events:
            continue
        dev_query = {
            "bool": {
                "must": [
                    {"terms": {"status": degraded_statuses}},
                    {"range": {"timestamp": {"gte": window_start.isoformat()}}},
                ]
            }
        }
        degraded_events = query_opensearch("device-logs-*", dev_query, size=20)
        if not degraded_events:
            continue
        peak = max(int(ev.get("bytes_sent", 0)) for ev in burst_events)
        alerts.append(
            {
                "timestamp": now.isoformat(),
                "rule_id": "CORRELATED_ATTACK_DEVICE_001",
                "rule_name": rule["name"],
                "severity": rule["severity"],
                "description": rule["description"],
                "reason": (
                    f"Multi-signal chain for source_ip {ip}: brute-force + abnormal-time + network burst "
                    f"and {len(degraded_events)} device degradation events."
                ),
                "entity": f"source_ip:{ip}",
                "source_ip": ip,
                "event_count": len(burst_events) + len(degraded_events),
                "peak_bytes_sent": peak,
                "window_seconds": int(rule["window_seconds"]),
            }
        )
    return alerts


def check_duplicate_alert(alert: Dict[str, Any], rules: Dict[str, Dict[str, Any]]) -> bool:
    rule = rules.get(alert["rule_id"])
    if not rule:
        return False
    cooldown = int(rule.get("cooldown_seconds", 300))
    window_start = _utc_now() - timedelta(seconds=cooldown)
    must = [{"term": {"rule_id": alert["rule_id"]}}, {"range": {"timestamp": {"gte": window_start.isoformat()}}}]
    for field in rule.get("entity_fields", []):
        if field in alert and alert[field] is not None:
            must.append({"term": {field: alert[field]}})
    existing = query_opensearch("alerts-*", {"bool": {"must": must}}, size=1)
    return len(existing) > 0


def _clip_log_fields(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Keep supporting evidence compact for indexing and dashboards."""
    out: Dict[str, Any] = {}
    for key in (
        "timestamp",
        "event_type",
        "user",
        "username",
        "source_ip",
        "device",
        "device_id",
        "success",
        "status",
        "reason",
        "scenario_mode",
        "site",
        "location",
        "bytes_sent",
        "bytes_received",
        "protocol",
        "connection_status",
    ):
        if key in raw:
            out[key] = raw.get(key)
    return out


def attach_supporting_events(alert: Dict[str, Any], rules: Dict[str, Dict[str, Any]]) -> None:
    """Populate supporting_events with a small slice of raw logs used as evidence."""
    rid = alert.get("rule_id")
    now = _utc_now()
    try:
        if rid == "BRUTE_FORCE_001":
            rule = rules["BRUTE_FORCE_001"]
            window_start = now - timedelta(seconds=int(rule["window_seconds"]))
            q = {
                "bool": {
                    "must": [
                        {"term": {"success": False}},
                        {"term": {"user": alert.get("user")}},
                        {"term": {"source_ip": alert.get("source_ip")}},
                        {"range": {"timestamp": {"gte": window_start.isoformat()}}},
                    ]
                }
            }
            evs = query_opensearch(rule["index_pattern"], q, size=12)
            alert["supporting_events"] = [_clip_log_fields(e) for e in evs][:MAX_EVIDENCE_EVENTS]
        elif rid == "ABNORMAL_TIME_001":
            rule = rules["ABNORMAL_TIME_001"]
            ev_ts = _parse_iso(alert.get("event_timestamp"))
            if not ev_ts:
                alert["supporting_events"] = []
                return
            start = ev_ts - timedelta(minutes=10)
            end = ev_ts + timedelta(minutes=10)
            q = {
                "bool": {
                    "must": [
                        {"term": {"success": True}},
                        {"term": {"user": alert.get("user")}},
                        {"term": {"source_ip": alert.get("source_ip")}},
                        {"range": {"timestamp": {"gte": start.isoformat(), "lte": end.isoformat()}}},
                    ]
                }
            }
            evs = query_opensearch(rule["index_pattern"], q, size=8)
            alert["supporting_events"] = [_clip_log_fields(e) for e in evs][:MAX_EVIDENCE_EVENTS]
        elif rid == "DEVICE_INACTIVITY_001":
            rule = rules["DEVICE_INACTIVITY_001"]
            window_start = now - timedelta(seconds=int(rule["search_window_seconds"]))
            q = {
                "bool": {
                    "must": [
                        {"term": {"device_id": alert.get("device_id")}},
                        {"range": {"timestamp": {"gte": window_start.isoformat()}}},
                    ]
                }
            }
            evs = query_opensearch(rule["index_pattern"], q, size=8)
            alert["supporting_events"] = [_clip_log_fields(e) for e in evs][:MAX_EVIDENCE_EVENTS]
        elif rid == "CORRELATED_ATTACK_001":
            rule = rules["CORRELATED_ATTACK_001"]
            window_start = now - timedelta(seconds=int(rule["window_seconds"]))
            ip = alert.get("source_ip")
            if not ip:
                alert["supporting_events"] = []
                return
            auth_q = {
                "bool": {
                    "must": [
                        {"term": {"source_ip": ip}},
                        {"range": {"timestamp": {"gte": window_start.isoformat()}}},
                    ]
                }
            }
            net_q = {
                "bool": {
                    "must": [
                        {"term": {"source_ip": ip}},
                        {"range": {"timestamp": {"gte": window_start.isoformat()}}},
                    ]
                }
            }
            auth_evs = query_opensearch("auth-logs-*", auth_q, size=6)
            net_evs = query_opensearch("network-logs-*", net_q, size=6)
            alert["supporting_events"] = [_clip_log_fields(e) for e in auth_evs + net_evs][:MAX_EVIDENCE_EVENTS]
        elif rid == "CORRELATED_ATTACK_DEVICE_001":
            rule = rules["CORRELATED_ATTACK_DEVICE_001"]
            window_start = now - timedelta(seconds=int(rule["window_seconds"]))
            ip = alert.get("source_ip")
            if not ip:
                alert["supporting_events"] = []
                return
            auth_q = {
                "bool": {
                    "must": [
                        {"term": {"source_ip": ip}},
                        {"range": {"timestamp": {"gte": window_start.isoformat()}}},
                    ]
                }
            }
            net_q = {
                "bool": {
                    "must": [
                        {"term": {"source_ip": ip}},
                        {"range": {"timestamp": {"gte": window_start.isoformat()}}},
                    ]
                }
            }
            dev_q = {
                "bool": {
                    "must": [
                        {"terms": {"status": [str(s).lower() for s in rule.get("device_statuses", ["warning", "error", "offline"])]}},
                        {"range": {"timestamp": {"gte": window_start.isoformat()}}},
                    ]
                }
            }
            auth_evs = query_opensearch("auth-logs-*", auth_q, size=4)
            net_evs = query_opensearch("network-logs-*", net_q, size=4)
            dev_evs = query_opensearch("device-logs-*", dev_q, size=4)
            alert["supporting_events"] = [_clip_log_fields(e) for e in auth_evs + net_evs + dev_evs][
                :MAX_EVIDENCE_EVENTS
            ]
        else:
            alert["supporting_events"] = []
    except Exception as exc:
        alert["supporting_events"] = []
        alert["supporting_events_error"] = str(exc)[:500]


def attach_mitre_and_risk_fields(alert: Dict[str, Any], rules: Dict[str, Dict[str, Any]]) -> None:
    """Attach MITRE ATT&CK mapping + risk/business context from rules.json."""
    rid = str(alert.get("rule_id", ""))
    rule = rules.get(rid, {})
    mitre = rule.get("mitre_techniques") or []
    if isinstance(mitre, str):
        mitre = [mitre]
    alert["mitre_techniques"] = [str(x) for x in mitre]
    alert["mitre_primary_technique"] = alert["mitre_techniques"][0] if alert["mitre_techniques"] else None
    try:
        alert["risk_score"] = int(rule.get("risk_score", 0))
    except (TypeError, ValueError):
        alert["risk_score"] = 0
    alert["business_impact"] = str(rule.get("business_impact", ""))


def _process_and_write_alerts(
    alerts: List[Dict[str, Any]],
    rules: Dict[str, Dict[str, Any]],
    threat_intel: Dict[str, Dict[str, set]],
) -> Tuple[int, int]:
    """Persist alerts (dedupe, enrich, write). Returns (written_count, duplicates_skipped)."""
    written_count = 0
    duplicates_skipped = 0
    for alert in alerts:
        if check_duplicate_alert(alert, rules):
            duplicates_skipped += 1
            continue
        alert["alert_correlation_id"] = str(uuid.uuid4())
        attach_supporting_events(alert, rules)
        alert["detection_latency_seconds"] = max(
            0.0,
            (_utc_now() - (_parse_iso(alert.get("timestamp")) or _utc_now())).total_seconds(),
        )
        alert.update(with_lifecycle_fields(alert))
        alert.update(investigation_hints_for_alert(alert, rules))
        attach_mitre_and_risk_fields(alert, rules)
        attach_threat_intel_fields(alert, threat_intel)
        attach_explainability_fields(alert)
        enrich_alert_presentation(alert)
        if write_document("alerts", alert):
            written_count += 1
            notify_webhook(alert)
            print(f"  [ALERT] {alert['rule_id']} {alert['severity']}: {alert['reason']}")
    return written_count, duplicates_skipped


def write_cycle_metrics(
    cycle_started_at: datetime,
    interval_seconds: int,
    generated: int,
    written: int,
    duplicates_skipped: int,
    errors_count: int,
) -> None:
    health_status = "healthy"
    if errors_count > 0:
        health_status = "critical"
    elif duplicates_skipped > 0:
        health_status = "warning"
    analyst_summary = (
        f"Detector cycle: generated={generated}, written={written}, duplicates={duplicates_skipped}, errors={errors_count}."
    )
    analyst_action = (
        "Investigate detector/runtime errors immediately."
        if errors_count > 0
        else ("Review duplicate suppression volume and tune cooldowns if needed." if duplicates_skipped > 0 else "No immediate action.")
    )
    doc = {
        "timestamp": _utc_now().isoformat(),
        "cycle_started_at": cycle_started_at.isoformat(),
        "cycle_duration_ms": int((_utc_now() - cycle_started_at).total_seconds() * 1000),
        "detector_interval_seconds": interval_seconds,
        "alerts_generated_count": generated,
        "alerts_written_count": written,
        "duplicates_skipped_count": duplicates_skipped,
        "errors_count": errors_count,
        "health_status": health_status,
        "highlight_level": health_status,
        "analyst_summary": analyst_summary,
        "analyst_action": analyst_action,
    }
    write_document("detector-metrics", doc)


def run_detection_cycle(
    rules: Dict[str, Dict[str, Any]],
    interval_seconds: int,
    threat_intel: Dict[str, Dict[str, set]],
) -> None:
    cycle_started = _utc_now()
    print(f"[{cycle_started.strftime('%Y-%m-%d %H:%M:%S')}] Running detection cycle...")
    errors_count = 0

    try:
        primary: List[Dict[str, Any]] = []
        primary.extend(detect_brute_force(rules))
        primary.extend(detect_abnormal_time_access(rules))
        primary.extend(detect_device_inactivity(rules))
        primary.extend(detect_pipeline_health(rules))
        primary.extend(detect_parser_failures(rules))
        primary.extend(detect_missing_required_fields(rules))

        w1, s1 = _process_and_write_alerts(primary, rules, threat_intel)

        # Correlation reads alerts-* for BRUTE + ABNORMAL; those must be indexed first.
        correlated: List[Dict[str, Any]] = []
        correlated.extend(detect_correlated_attack(rules))
        correlated.extend(detect_correlated_attack_with_device(rules))
        w2, s2 = _process_and_write_alerts(correlated, rules, threat_intel)

        generated_count = len(primary) + len(correlated)
        written_count = w1 + w2
        duplicates_skipped = s1 + s2
    except Exception as exc:
        errors_count += 1
        print(f"  Error while generating alerts: {exc}")
        generated_count = 0
        written_count = 0
        duplicates_skipped = 0

    write_cycle_metrics(cycle_started, interval_seconds, generated_count, written_count, duplicates_skipped, errors_count)
    print(f"  Generated={generated_count} Written={written_count} Duplicates={duplicates_skipped} Errors={errors_count}")


def main() -> None:
    global OPENSEARCH_HOST, OPENSEARCH_USER, OPENSEARCH_PASS

    parser = argparse.ArgumentParser(description="Rule-based threat detector (extended)")
    parser.add_argument("--interval", type=int, default=10, help="Detection cycle interval (seconds)")
    parser.add_argument("--opensearch-host", default=OPENSEARCH_HOST, help="OpenSearch host URL")
    parser.add_argument("--opensearch-user", default=OPENSEARCH_USER, help="OpenSearch username")
    parser.add_argument("--opensearch-pass", default=OPENSEARCH_PASS, help="OpenSearch password")
    parser.add_argument("--rules-file", default=str(RULES_PATH), help="Path to rules JSON")
    args = parser.parse_args()

    OPENSEARCH_HOST = args.opensearch_host
    OPENSEARCH_USER = args.opensearch_user
    OPENSEARCH_PASS = args.opensearch_pass
    rules = load_rules(Path(args.rules_file))
    threat_intel = load_threat_intel(THREAT_INTEL_PATH)

    print("Starting threat detector (extended)")
    print(f"OpenSearch: {OPENSEARCH_HOST}")
    print(f"Detection interval: {args.interval}s")
    print(f"Rules loaded: {', '.join(sorted(rules.keys()))}")
    if THREAT_INTEL_PATH.exists():
        print(f"Threat intel: loaded from {THREAT_INTEL_PATH}")
    else:
        print("Threat intel: not configured (optional)")
    if WEBHOOK_URL:
        print("Webhook notifications: enabled")
    print("\nPress Ctrl+C to stop\n")

    try:
        while True:
            run_detection_cycle(rules, args.interval, threat_intel)
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nStopping detector...")


if __name__ == "__main__":
    main()
