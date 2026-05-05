#!/usr/bin/env python3
"""
Synthetic network event generator (optional/basic).
Generates basic network connection events.
"""

import argparse
import json
import os
import random
import time
from datetime import datetime, timezone
from pathlib import Path

# Network configuration
INTERNAL_IPS = ["10.0.1.10", "10.0.1.11", "10.0.2.20", "10.0.2.21", "10.0.3.30"]
EXTERNAL_IPS = ["203.0.113.10", "198.51.100.20", "192.0.2.50"]
PORTS = [80, 443, 22, 8080, 3306, 5432]
PROTOCOLS = ["TCP", "UDP"]


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def generate_network_event(timestamp: datetime):
    """Generate a network connection event."""
    src_ip = random.choice(INTERNAL_IPS)
    dst_ip = random.choice(INTERNAL_IPS + EXTERNAL_IPS)
    protocol = random.choice(PROTOCOLS)
    port = random.choice(PORTS)
    bytes_sent = random.randint(100, 10000)
    bytes_received = random.randint(100, 50000)
    
    return {
        "timestamp": timestamp.isoformat(),
        "event_type": "network_connection",
        "source_ip": src_ip,
        "destination_ip": dst_ip,
        "protocol": protocol,
        "port": port,
        "bytes_sent": bytes_sent,
        "bytes_received": bytes_received,
        "connection_status": random.choice(["established", "closed", "timeout"]),
        "scenario_mode": "normal",
    }


def main():
    parser = argparse.ArgumentParser(description="Generate synthetic network event logs")
    parser.add_argument("--output", default="./logs/network-logs.jsonl", help="Output file path")
    parser.add_argument(
        "--interval",
        type=float,
        default=float(os.getenv("NETWORK_EVENT_INTERVAL_SECONDS", "2.0")),
        help="Seconds between events.",
    )
    
    args = parser.parse_args()
    
    # Create output directory
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    print(f"Generating network logs to {args.output}")
    print(f"Interval: {args.interval}s")
    
    try:
        with open(output_path, "a") as f:
            while True:
                current_time = utc_now()
                event = generate_network_event(current_time)
                f.write(json.dumps(event) + "\n")
                f.flush()
                time.sleep(args.interval)
                
    except KeyboardInterrupt:
        print("\nStopping generator...")


if __name__ == "__main__":
    main()
