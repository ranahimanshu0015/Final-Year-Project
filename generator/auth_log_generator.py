#!/usr/bin/env python3
"""
Synthetic authentication log generator.
Generates normal auth events and injects threat scenarios:
- Brute-force attacks (burst of failed logins)
- Abnormal access times (logins outside business hours)
"""

import argparse
import json
import os
import random
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Normal users and IPs
USERS = ["admin", "operator1", "operator2", "engineer1", "engineer2", "viewer1", "viewer2"]
IPS = ["10.0.1.10", "10.0.1.11", "10.0.1.12", "10.0.2.20", "10.0.2.21"]
DEVICES = ["scada-01", "scada-02", "hmi-01", "hmi-02", "plc-01"]

# Threat IPs (external/unknown)
THREAT_IPS = ["192.168.100.50", "192.168.100.51", "203.0.113.10", "198.51.100.20"]

# Business hours: 08:00 - 18:00 (configurable via environment for reproducible scenarios)
BUSINESS_HOUR_START = int(os.getenv("AUTH_BUSINESS_HOUR_START", "8"))
BUSINESS_HOUR_END = int(os.getenv("AUTH_BUSINESS_HOUR_END", "18"))


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def generate_normal_auth_event(timestamp):
    """Generate a normal authentication event."""
    user = random.choice(USERS)
    ip = random.choice(IPS)
    device = random.choice(DEVICES)
    success = random.random() > 0.05  # 95% success rate
    
    return {
        "timestamp": timestamp.isoformat(),
        "event_type": "authentication",
        "user": user,
        "source_ip": ip,
        "device": device,
        "success": success,
        "failure_reason": None if success else random.choice(["invalid_password", "user_not_found", "account_locked"]),
        "session_id": f"sess-{random.randint(1000, 9999)}"
    }


def generate_brute_force_attack(timestamp, duration_seconds=60):
    """Generate a brute-force attack (burst of failed logins)."""
    events = []
    target_user = random.choice(USERS)
    attacker_ip = random.choice(THREAT_IPS)
    
    # Generate 20-30 failed attempts over the duration
    num_attempts = random.randint(20, 30)
    interval = duration_seconds / num_attempts
    
    for i in range(num_attempts):
        event_time = timestamp + timedelta(seconds=i * interval)
        events.append({
            "timestamp": event_time.isoformat(),
            "event_type": "authentication",
            "user": target_user,
            "source_ip": attacker_ip,
            "device": random.choice(DEVICES),
            "success": False,
            "failure_reason": "invalid_password",
            "session_id": f"sess-{random.randint(1000, 9999)}"
        })
    
    return events


def generate_abnormal_time_access(timestamp):
    """Generate login outside business hours."""
    hour = timestamp.hour
    if BUSINESS_HOUR_START <= hour < BUSINESS_HOUR_END:
        return None  # Normal hours
    
    user = random.choice(USERS)
    ip = random.choice(IPS + THREAT_IPS)  # Can be normal or threat IP
    
    return {
        "timestamp": timestamp.isoformat(),
        "event_type": "authentication",
        "user": user,
        "source_ip": ip,
        "device": random.choice(DEVICES),
        "success": random.random() > 0.2,  # 80% success even outside hours
        "failure_reason": None if random.random() > 0.2 else "invalid_password",
        "session_id": f"sess-{random.randint(1000, 9999)}"
    }


def main():
    parser = argparse.ArgumentParser(description="Generate synthetic authentication logs")
    parser.add_argument("--output", default="./logs/auth-logs.jsonl", help="Output file path")
    parser.add_argument("--interval", type=float, default=float(os.getenv("AUTH_INTERVAL_SECONDS", "1.0")),
                        help="Seconds between normal events")
    # Environment variables allow deterministic toggling in experiments without changing scripts:
    #   AUTH_ENABLE_BRUTE_FORCE=true / false
    #   AUTH_ENABLE_ABNORMAL_TIME=true / false
    enable_brute_force_default = os.getenv("AUTH_ENABLE_BRUTE_FORCE", "false").lower() == "true"
    enable_abnormal_time_default = os.getenv("AUTH_ENABLE_ABNORMAL_TIME", "false").lower() == "true"

    parser.add_argument(
        "--enable-brute-force",
        action="store_true",
        default=enable_brute_force_default,
        help="Enable brute-force attack injection (default from AUTH_ENABLE_BRUTE_FORCE).",
    )
    parser.add_argument(
        "--enable-abnormal-time",
        action="store_true",
        default=enable_abnormal_time_default,
        help="Enable abnormal time access injection (default from AUTH_ENABLE_ABNORMAL_TIME).",
    )
    parser.add_argument(
        "--brute-force-interval",
        type=int,
        default=int(os.getenv("AUTH_BRUTE_FORCE_INTERVAL_SECONDS", "300")),
        help="Seconds between brute-force attacks.",
    )
    parser.add_argument(
        "--abnormal-time-interval",
        type=int,
        default=int(os.getenv("AUTH_ABNORMAL_TIME_INTERVAL_SECONDS", "180")),
        help="Seconds between abnormal time events.",
    )
    
    args = parser.parse_args()
    
    # Create output directory
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    print(f"Generating auth logs to {args.output}")
    print(f"Interval: {args.interval}s")
    print(f"Brute-force injection: {args.enable_brute_force}")
    print(f"Abnormal time injection: {args.enable_abnormal_time}")
    
    last_brute_force = utc_now()
    last_abnormal_time = utc_now()
    
    try:
        with open(output_path, "a") as f:
            while True:
                current_time = utc_now()
                
                # Normal event
                event = generate_normal_auth_event(current_time)
                f.write(json.dumps(event) + "\n")
                f.flush()
                
                # Brute-force attack injection
                if args.enable_brute_force:
                    if (current_time - last_brute_force).total_seconds() >= args.brute_force_interval:
                        print(f"[THREAT] Injecting brute-force attack at {current_time.isoformat()}")
                        attack_events = generate_brute_force_attack(current_time)
                        for attack_event in attack_events:
                            f.write(json.dumps(attack_event) + "\n")
                        f.flush()
                        last_brute_force = current_time
                
                # Abnormal time access injection
                if args.enable_abnormal_time:
                    if (current_time - last_abnormal_time).total_seconds() >= args.abnormal_time_interval:
                        abnormal_event = generate_abnormal_time_access(current_time)
                        if abnormal_event:
                            print(f"[THREAT] Injecting abnormal time access at {current_time}")
                            f.write(json.dumps(abnormal_event) + "\n")
                            f.flush()
                        last_abnormal_time = current_time
                
                time.sleep(args.interval)
                
    except KeyboardInterrupt:
        print("\nStopping generator...")


if __name__ == "__main__":
    main()
