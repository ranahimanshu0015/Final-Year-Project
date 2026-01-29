#!/usr/bin/env python3
"""Quick script to check if alerts exist in OpenSearch."""

import urllib.request
import json
from datetime import datetime

OPENSEARCH_HOST = "http://localhost:9200"

def check_alerts():
    """Check for alerts in OpenSearch."""
    # Check all alerts indices
    url = f"{OPENSEARCH_HOST}/alerts-*/_search"
    
    search_body = {
        "size": 10,
        "query": {"match_all": {}},
        "sort": [{"timestamp": {"order": "desc"}}]
    }
    
    try:
        req_data = json.dumps(search_body).encode('utf-8')
        request = urllib.request.Request(url, data=req_data, method="POST")
        request.add_header('Content-Type', 'application/json')
        
        with urllib.request.urlopen(request, timeout=10) as response:
            result = json.loads(response.read().decode('utf-8'))
            
            total = result.get("hits", {}).get("total", {})
            if isinstance(total, dict):
                total_count = total.get("value", 0)
            else:
                total_count = total
            
            hits = result.get("hits", {}).get("hits", [])
            
            print(f"Total alerts found: {total_count}")
            print(f"\nRecent alerts ({len(hits)} shown):\n")
            
            for hit in hits:
                source = hit.get("_source", {})
                print(f"  - {source.get('rule_name', 'Unknown')}")
                print(f"    Severity: {source.get('severity', 'Unknown')}")
                print(f"    Time: {source.get('timestamp', 'Unknown')}")
                print(f"    Reason: {source.get('reason', 'N/A')[:80]}...")
                print()
            
            if total_count == 0:
                print("⚠️  No alerts found. Possible reasons:")
                print("  1. Detector is not running")
                print("  2. No threats have been detected yet")
                print("  3. Alerts are in a different date index")
                
                # Check specific today's index
                today = datetime.now().strftime('%Y.%m.%d')
                check_url = f"{OPENSEARCH_HOST}/alerts-{today}/_count"
                try:
                    req = urllib.request.Request(check_url)
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        count_result = json.loads(resp.read().decode('utf-8'))
                        count = count_result.get("count", 0)
                        print(f"\n  Today's index (alerts-{today}): {count} alerts")
                except:
                    print(f"\n  Today's index (alerts-{today}): does not exist")
            
    except Exception as e:
        print(f"Error checking alerts: {e}")
        print("\nMake sure:")
        print("  1. OpenSearch is running (docker compose ps)")
        print("  2. Detector is running (python3 detector/detector.py)")

if __name__ == "__main__":
    check_alerts()
