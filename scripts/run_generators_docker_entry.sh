#!/bin/sh
# Run all generators writing to /logs (Docker named volume shared with fluent-bit).
set -e
cd /workspace
pip install --no-cache-dir -q -r generator/requirements.txt
mkdir -p /logs

python3 generator/auth_log_generator.py \
  --output /logs/auth-logs.jsonl \
  --enable-brute-force \
  --enable-abnormal-time \
  --brute-force-interval 300 \
  --abnormal-time-interval 180 \
  >>/logs/auth-generator.log 2>&1 &

python3 generator/device_heartbeat_generator.py \
  --output /logs/device-logs.jsonl \
  --enable-inactivity \
  --inactivity-interval 600 \
  --inactivity-duration 180 \
  >>/logs/device-generator.log 2>&1 &

python3 generator/network_event_generator.py \
  --output /logs/network-logs.jsonl \
  >>/logs/network-generator.log 2>&1 &

wait
