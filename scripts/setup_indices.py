#!/usr/bin/env python3
"""
OpenSearch index setup script.
Creates index templates and mappings for log indices and alerts index.
"""

import urllib.request
import urllib.error
from base64 import b64encode
import json
import argparse
from datetime import datetime
from typing import Dict

OPENSEARCH_HOST = "http://localhost:9200"
OPENSEARCH_USER = None  # Set to None when security is disabled
OPENSEARCH_PASS = None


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


def create_index_template(name: str, index_pattern: str, mappings: dict):
    """Create an index template in OpenSearch."""
    url = f"{OPENSEARCH_HOST}/_index_template/{name}"
    
    template = {
        "index_patterns": [index_pattern],
        "template": {
            "mappings": mappings,
            "settings": {
                "number_of_shards": 1,
                "number_of_replicas": 0
            }
        }
    }
    
    try:
        auth = (OPENSEARCH_USER, OPENSEARCH_PASS) if OPENSEARCH_USER and OPENSEARCH_PASS else None
        result, status = make_request(url, method="PUT", data=template, auth=auth)
        if status == 200:
            print(f"✓ Created index template: {name}")
            return True
        elif status == 400:
            # Template might already exist, try to update
            try:
                result, status = make_request(url, method="POST", data=template, auth=auth)
                if status == 200:
                    print(f"✓ Updated index template: {name}")
                    return True
                else:
                    print(f"✗ Error updating template {name}: HTTP {status}")
                    return False
            except Exception as e:
                print(f"✗ Error updating template {name}: {e}")
                return False
        else:
            print(f"✗ Error creating template {name}: HTTP {status}")
            return False
    except Exception as e:
        print(f"✗ Error creating template {name}: {e}")
        return False


def get_alerts_mapping_properties() -> dict:
    """Single source of truth for alerts-* field types (aggregations need keyword, not dynamic text)."""
    return {
        "timestamp": {"type": "date"},
        "rule_id": {"type": "keyword"},
        "rule_name": {"type": "keyword"},
        "severity": {"type": "keyword"},
        "severity_band": {"type": "keyword"},
        "alert_status": {"type": "keyword"},
        "status_display": {"type": "keyword"},
        "explain_summary": {"type": "text"},
        "reason": {"type": "text"},
        "what_happened": {"type": "text"},
        "why_flagged": {"type": "text"},
        "evidence_summary": {"type": "text"},
        "next_action": {"type": "text"},
        "description": {"type": "text"},
        # Match legacy dynamic mapping: text + keyword subfield so dashboards can always
        # aggregate on entity.keyword across mixed-era indices without shard failures.
        "entity": {
            "type": "text",
            "fields": {"keyword": {"type": "keyword", "ignore_above": 256}},
        },
        "source_ip": {"type": "ip"},
        "user": {"type": "keyword"},
        "device_id": {"type": "keyword"},
        "device": {"type": "keyword"},
        "event_count": {"type": "integer"},
        "window_seconds": {"type": "integer"},
        "inactive_seconds": {"type": "float"},
        "event_timestamp": {"type": "date"},
        "last_seen": {"type": "date"},
        "status": {"type": "keyword"},
        "owner": {"type": "keyword"},
        "notes": {"type": "text"},
        "resolution_time": {"type": "date"},
        "false_positive": {"type": "boolean"},
        "acknowledged_at": {"type": "date"},
        "sla_policy_name": {"type": "keyword"},
        "sla_due_at": {"type": "date"},
        "sla_breached": {"type": "boolean"},
        "time_to_ack_seconds": {"type": "float"},
        "time_to_resolve_seconds": {"type": "float"},
        "detection_latency_seconds": {"type": "float"},
        "investigate_data_view": {"type": "keyword"},
        "investigate_dql": {"type": "text"},
        "investigate_kuery": {"type": "text"},
        "investigate_url": {"type": "text"},
        "investigate_time_from": {"type": "date"},
        "investigate_time_to": {"type": "date"},
        "investigate_steps": {"type": "text"},
        "investigation_playbook_version": {"type": "keyword"},
        "mitre_techniques": {"type": "keyword"},
        "mitre_primary_technique": {"type": "keyword"},
        "risk_score": {"type": "integer"},
        "confidence_score": {"type": "float"},
        "business_impact": {"type": "text"},
        "threat_intel_match": {"type": "boolean"},
        "threat_intel_tags": {"type": "keyword"},
        "threat_intel_source": {"type": "keyword"},
        "peak_bytes_sent": {"type": "integer"},
        "stale_streams": {"type": "keyword"},
        "alert_correlation_id": {"type": "keyword"},
        "supporting_events": {"type": "object", "enabled": True},
        "evidence": {"type": "object", "enabled": True},
        "supporting_events_error": {"type": "keyword"},
        "off_hours_window_utc": {"type": "keyword"},
    }


def create_alerts_index_template():
    """
    Apply mappings to every alerts-* index on creation.

    Without this, the first write on a new calendar day auto-creates the index with
    dynamic mappings (string fields become text), which breaks dashboard aggregations
    on severity, rule_id, entity, etc.
    """
    props = get_alerts_mapping_properties()
    create_index_template(
        "alerts-template",
        "alerts-*",
        {"properties": props},
    )


def create_alerts_index():
    """Create today's alerts index with mapping (template also covers new days)."""
    url = f"{OPENSEARCH_HOST}/alerts-{datetime.now().strftime('%Y.%m.%d')}"

    mapping = {
        "mappings": {
            "properties": get_alerts_mapping_properties(),
        },
        "settings": {
            "number_of_shards": 1,
            "number_of_replicas": 0
        }
    }
    
    try:
        auth = (OPENSEARCH_USER, OPENSEARCH_PASS) if OPENSEARCH_USER and OPENSEARCH_PASS else None
        result, status = make_request(url, method="PUT", data=mapping, auth=auth)
        if status in [200, 201]:
            print(f"✓ Created alerts index")
            return True
        elif status == 400:
            print(f"  Alerts index may already exist (this is OK)")
            return True
        else:
            print(f"✗ Error creating alerts index: HTTP {status}")
            return False
    except Exception as e:
        print(f"✗ Error creating alerts index: {e}")
        return False


def create_detector_metrics_template():
    """Create template for detector runtime metrics."""
    metrics_mapping = {
        "properties": {
            "timestamp": {"type": "date"},
            "cycle_started_at": {"type": "date"},
            "cycle_duration_ms": {"type": "integer"},
            "detector_interval_seconds": {"type": "integer"},
            "alerts_generated_count": {"type": "integer"},
            "alerts_written_count": {"type": "integer"},
            "duplicates_skipped_count": {"type": "integer"},
            "errors_count": {"type": "integer"},
            "health_status": {"type": "keyword"},
            "highlight_level": {"type": "keyword"},
            "analyst_summary": {"type": "text"},
            "analyst_action": {"type": "text"},
        }
    }
    return create_index_template("detector-metrics-template", "detector-metrics-*", metrics_mapping)


def main():
    global OPENSEARCH_HOST, OPENSEARCH_USER, OPENSEARCH_PASS
    
    parser = argparse.ArgumentParser(description="Setup OpenSearch indices and templates")
    parser.add_argument("--opensearch-host", default=OPENSEARCH_HOST, help="OpenSearch host URL")
    parser.add_argument("--opensearch-user", default=OPENSEARCH_USER, help="OpenSearch username")
    parser.add_argument("--opensearch-pass", default=OPENSEARCH_PASS, help="OpenSearch password")
    
    args = parser.parse_args()
    
    OPENSEARCH_HOST = args.opensearch_host
    OPENSEARCH_USER = args.opensearch_user
    OPENSEARCH_PASS = args.opensearch_pass
    
    print("Setting up OpenSearch indices and templates...")
    print(f"OpenSearch: {OPENSEARCH_HOST}\n")
    
    # Auth logs template
    auth_mapping = {
        "properties": {
            "timestamp": {"type": "date"},
            "event_type": {"type": "keyword"},
            "user": {"type": "keyword"},
            "username": {"type": "keyword"},
            "source_ip": {"type": "ip"},
            "device": {"type": "keyword"},
            "success": {"type": "boolean"},
            "status": {"type": "keyword"},
            "reason": {"type": "keyword"},
            "failure_reason": {"type": "keyword"},
            "session_id": {"type": "keyword"},
            "scenario_mode": {"type": "keyword"},
            "highlight_level": {"type": "keyword"},
            "analyst_summary": {"type": "text"},
            "analyst_action": {"type": "text"},
            "log_type": {"type": "keyword"}
        }
    }
    create_index_template("auth-logs-template", "auth-logs-*", auth_mapping)
    
    # Device logs template — use text + .keyword for strings that older indices may have
    # ingested as dynamic text; dashboards aggregate on *.keyword so all shards agree.
    device_mapping = {
        "properties": {
            "timestamp": {"type": "date"},
            "event_type": {"type": "keyword"},
            "device_id": {"type": "keyword"},
            "device_type": {"type": "keyword"},
            "location": {"type": "keyword"},
            "site": {
                "type": "text",
                "fields": {"keyword": {"type": "keyword", "ignore_above": 256}},
            },
            "scenario_mode": {
                "type": "text",
                "fields": {"keyword": {"type": "keyword", "ignore_above": 256}},
            },
            "status": {"type": "keyword"},
            "cpu_usage": {"type": "integer"},
            "memory_usage": {"type": "integer"},
            "network_latency_ms": {"type": "integer"},
            "disk_usage_percent": {"type": "integer"},
            "last_seen": {"type": "date"},
            "highlight_level": {"type": "keyword"},
            "analyst_summary": {"type": "text"},
            "analyst_action": {"type": "text"},
            "log_type": {"type": "keyword"}
        }
    }
    create_index_template("device-logs-template", "device-logs-*", device_mapping)
    
    # Network logs template
    network_mapping = {
        "properties": {
            "timestamp": {"type": "date"},
            "event_type": {"type": "keyword"},
            "source_ip": {"type": "ip"},
            "destination_ip": {"type": "ip"},
            "protocol": {"type": "keyword"},
            "port": {"type": "integer"},
            "service_name": {"type": "keyword"},
            "bytes_sent": {"type": "integer"},
            "bytes_received": {"type": "integer"},
            "bytes_total": {"type": "integer"},
            "connection_status": {"type": "keyword"},
            "direction": {"type": "keyword"},
            "is_external_destination": {"type": "boolean"},
            "risk_score": {"type": "integer"},
            "severity": {"type": "keyword"},
            "reason": {"type": "keyword"},
            "scenario_mode": {"type": "keyword"},
            "highlight_level": {"type": "keyword"},
            "analyst_summary": {"type": "text"},
            "analyst_action": {"type": "text"},
            "log_type": {"type": "keyword"}
        }
    }
    create_index_template("network-logs-template", "network-logs-*", network_mapping)
    
    # Alerts: template must exist before any alerts-* index is auto-created on ingest
    create_alerts_index_template()
    create_alerts_index()
    create_detector_metrics_template()
    
    print("\n✓ Setup complete!")


if __name__ == "__main__":
    main()
