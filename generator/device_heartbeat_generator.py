#!/usr/bin/env python3
"""
Synthetic device heartbeat generator.
Generates normal device status events and injects device inactivity scenarios.
"""

import argparse
import json
import os
import random
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Device inventory
DEVICES = [
    {"id": "scada-01", "type": "scada", "location": "control-room-1"},
    {"id": "scada-02", "type": "scada", "location": "control-room-2"},
    {"id": "hmi-01", "type": "hmi", "location": "floor-1"},
    {"id": "hmi-02", "type": "hmi", "location": "floor-2"},
    {"id": "plc-01", "type": "plc", "location": "production-line-1"},
    {"id": "plc-02", "type": "plc", "location": "production-line-2"},
    {"id": "sensor-01", "type": "sensor", "location": "tank-1"},
    {"id": "sensor-02", "type": "sensor", "location": "tank-2"},
]

# Weighted + rare offline for dashboard / evaluation scenarios
STATUSES = ["online", "online", "online", "online", "online", "warning", "error", "offline"]
METRICS = {
    "cpu_usage": (10, 80),
    "memory_usage": (20, 70),
    "network_latency_ms": (1, 50),
    "disk_usage_percent": (30, 85)
}


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def generate_normal_heartbeat(timestamp: datetime, device, scenario_mode: str = "normal"):
    """Generate a normal device heartbeat event."""
    status = random.choice(STATUSES)
    site = device["location"]
    cpu_usage = random.randint(*METRICS["cpu_usage"])
    memory_usage = random.randint(*METRICS["memory_usage"])
    network_latency_ms = random.randint(*METRICS["network_latency_ms"])
    disk_usage_percent = random.randint(*METRICS["disk_usage_percent"])

    highlight_level = "high" if status in ("offline", "error") else ("medium" if status == "warning" else "info")
    analyst_summary = (
        f"Device {device['id']} at {site} is {status}; "
        f"latency={network_latency_ms}ms, cpu={cpu_usage}%."
    )
    analyst_action = (
        "Investigate device connectivity and telemetry immediately."
        if status in ("offline", "error")
        else ("Monitor device trend for degradation." if status == "warning" else "No immediate action.")
    )

    return {
        "timestamp": timestamp.isoformat(),
        "event_type": "device_heartbeat",
        "device_id": device["id"],
        "device_type": device["type"],
        "location": device["location"],
        "site": site,
        "status": status,
        "scenario_mode": scenario_mode,
        "cpu_usage": cpu_usage,
        "memory_usage": memory_usage,
        "network_latency_ms": network_latency_ms,
        "disk_usage_percent": disk_usage_percent,
        "last_seen": timestamp.isoformat(),
        "highlight_level": highlight_level,
        "analyst_summary": analyst_summary,
        "analyst_action": analyst_action,
    }


def generate_device_inactivity(timestamp, device_id, duration_seconds=300):
    """Generate device inactivity (no heartbeat for specified duration)."""
    # This is simulated by NOT generating events for this device
    # The detector will identify this as a threat
    return None  # Device simply stops sending heartbeats


def main():
    parser = argparse.ArgumentParser(description="Generate synthetic device heartbeat logs")
    parser.add_argument("--output", default="./logs/device-logs.jsonl", help="Output file path")
    parser.add_argument(
        "--interval",
        type=float,
        default=float(os.getenv("DEVICE_HEARTBEAT_INTERVAL_SECONDS", "5.0")),
        help="Seconds between heartbeat events per device.",
    )

    enable_inactivity_default = os.getenv("DEVICE_ENABLE_INACTIVITY", "false").lower() == "true"
    parser.add_argument(
        "--enable-inactivity",
        action="store_true",
        default=enable_inactivity_default,
        help="Enable device inactivity injection (default from DEVICE_ENABLE_INACTIVITY).",
    )
    parser.add_argument(
        "--inactivity-interval",
        type=int,
        default=int(os.getenv("DEVICE_INACTIVITY_INTERVAL_SECONDS", "600")),
        help="Seconds between inactivity scenarios.",
    )
    parser.add_argument(
        "--inactivity-duration",
        type=int,
        default=int(os.getenv("DEVICE_INACTIVITY_DURATION_SECONDS", "300")),
        help="Duration of inactivity in seconds.",
    )
    
    args = parser.parse_args()
    
    # Create output directory
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    print(f"Generating device logs to {args.output}")
    print(f"Interval: {args.interval}s per device")
    print(f"Inactivity injection: {args.enable_inactivity}")
    
    last_heartbeat = {device["id"]: utc_now() for device in DEVICES}
    inactive_devices = set()
    last_inactivity_injection = utc_now()
    recovery_ping = set()
    
    try:
        with open(output_path, "a") as f:
            while True:
                current_time = utc_now()
                
                # Normal heartbeats for active devices
                for device in DEVICES:
                    device_id = device["id"]
                    
                    # Skip if device is in inactive state
                    if device_id in inactive_devices:
                        # Check if inactivity period has ended
                        if (current_time - last_heartbeat[device_id]).total_seconds() >= args.inactivity_duration:
                            print(f"[RECOVERY] Device {device_id} resumed heartbeat at {current_time.isoformat()}")
                            inactive_devices.remove(device_id)
                            recovery_ping.add(device_id)
                            last_heartbeat[device_id] = current_time
                        continue
                    
                    # Generate heartbeat if interval has passed
                    if (current_time - last_heartbeat[device_id]).total_seconds() >= args.interval:
                        mode = "device_failure" if device_id in recovery_ping else "normal"
                        if device_id in recovery_ping:
                            recovery_ping.discard(device_id)
                        event = generate_normal_heartbeat(current_time, device, scenario_mode=mode)
                        f.write(json.dumps(event) + "\n")
                        f.flush()
                        last_heartbeat[device_id] = current_time
                
                # Inject device inactivity
                if args.enable_inactivity:
                    if (current_time - last_inactivity_injection).total_seconds() >= args.inactivity_interval:
                        if inactive_devices:
                            # End previous inactivity
                            inactive_devices.clear()
                        
                        # Start new inactivity for a random device
                        target_device = random.choice(DEVICES)
                        inactive_devices.add(target_device["id"])
                        print(f"[THREAT] Device {target_device['id']} stopped sending heartbeats at {current_time.isoformat()}")
                        last_inactivity_injection = current_time
                
                time.sleep(1.0)  # Check every second
                
    except KeyboardInterrupt:
        print("\nStopping generator...")


if __name__ == "__main__":
    main()
