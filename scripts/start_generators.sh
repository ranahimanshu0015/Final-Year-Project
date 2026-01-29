#!/bin/bash
# Start all log generators in background

echo "Starting log generators..."

# Create logs directory if it doesn't exist
mkdir -p logs

# Start auth log generator
python3 generator/auth_log_generator.py \
    --enable-brute-force \
    --enable-abnormal-time \
    --brute-force-interval 300 \
    --abnormal-time-interval 180 \
    > logs/auth-generator.log 2>&1 &
AUTH_PID=$!
echo "Auth generator started (PID: $AUTH_PID)"

# Start device heartbeat generator
python3 generator/device_heartbeat_generator.py \
    --enable-inactivity \
    --inactivity-interval 600 \
    --inactivity-duration 300 \
    > logs/device-generator.log 2>&1 &
DEVICE_PID=$!
echo "Device generator started (PID: $DEVICE_PID)"

# Start network event generator (optional)
python3 generator/network_event_generator.py \
    > logs/network-generator.log 2>&1 &
NETWORK_PID=$!
echo "Network generator started (PID: $NETWORK_PID)"

echo ""
echo "All generators started. PIDs:"
echo "  Auth: $AUTH_PID"
echo "  Device: $DEVICE_PID"
echo "  Network: $NETWORK_PID"
echo ""
echo "To stop generators, run: kill $AUTH_PID $DEVICE_PID $NETWORK_PID"
echo "Or use: pkill -f 'generator.*.py'"
