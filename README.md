# Real-Time Threat Monitoring Dashboard for Critical Infrastructure (mini-SIEM)

A minimal viable product (MVP) for monitoring and detecting security threats in critical infrastructure using synthetic data. This system implements a rule-based detection engine with explainable alerts.

## Project Overview

This mini-SIEM system provides:
- **Synthetic log generation** for authentication, device heartbeats, and network events
- **Real-time log ingestion** using Fluent Bit
- **Centralized storage** in OpenSearch
- **Rule-based threat detection** with explainable alerts
- **Visualization** via OpenSearch Dashboards

### Detection Rules

1. **Brute-Force Attack Detection**: Detects >=10 failed login attempts from the same IP targeting the same user within 60 seconds
2. **Abnormal Access Time Detection**: Identifies successful logins outside business hours (08:00-18:00)
3. **Device Inactivity Detection**: Alerts when a device stops sending heartbeats for more than 5 minutes

## Architecture

```
┌─────────────┐     ┌──────────────┐     ┌─────────────┐     ┌──────────────┐
│  Generators │────▶│  Fluent Bit  │────▶│ OpenSearch  │◀────│  Detector    │
│  (Python)   │     │  (Ingestion) │     │  (Storage)  │     │  (Python)    │
└─────────────┘     └──────────────┘     └─────────────┘     └──────────────┘
                                                      │
                                                      ▼
                                            ┌──────────────────┐
                                            │ OpenSearch       │
                                            │ Dashboards       │
                                            │ (Visualization)  │
                                            └──────────────────┘
```

## Prerequisites

- **Docker** and **Docker Compose** installed
- **Python 3.8+** (for generators and detector)
- **4GB+ RAM** available for Docker containers
- **Ports available**: 9200 (OpenSearch), 5601 (Dashboards)

## Quick Start

### 1. Clone and Navigate

```bash
cd Final-Year-Project
```

### 2. Start Docker Services

```bash
docker compose up -d
```

Wait for services to be healthy (about 30-60 seconds). Verify with:

```bash
docker compose ps
```

All services should show "healthy" status.

### 3. Setup OpenSearch Indices

```bash
# Install Python dependencies (if not already installed)
pip3 install -r scripts/requirements.txt

# Run setup script
python3 scripts/setup_indices.py
```

Expected output:
```
Setting up OpenSearch indices and templates...
OpenSearch: http://localhost:9200

✓ Created index template: auth-logs-template
✓ Created index template: device-logs-template
✓ Created index template: network-logs-template
✓ Created alerts index

✓ Setup complete!
```

### 4. Start Log Generators

```bash
# Option 1: Use the convenience script
./scripts/start_generators.sh

# Option 2: Start manually (in separate terminals)
python3 generator/auth_log_generator.py --enable-brute-force --enable-abnormal-time &
python3 generator/device_heartbeat_generator.py --enable-inactivity &
python3 generator/network_event_generator.py &
```

The generators will create log files in `./logs/` directory:
- `auth-logs.jsonl`
- `device-logs.jsonl`
- `network-logs.jsonl`

### 5. Start Threat Detector

```bash
# Install dependencies
pip3 install -r detector/requirements.txt

# Run detector
python3 detector/detector.py
```

The detector runs continuously, checking for threats every 10 seconds by default.

### 6. Access OpenSearch Dashboards

Open your browser and navigate to:
```
http://localhost:5601
```

## Smoke Test Checklist

Follow these 5 steps to verify the system is working:

### ✅ Step 1: Verify Docker Services
```bash
docker compose ps
```
**Expected**: All 3 services (opensearch, opensearch-dashboards, fluent-bit) show "healthy"

### ✅ Step 2: Verify Log Generation
```bash
# Check if log files are being created and updated
ls -lh logs/
tail -f logs/auth-logs.jsonl
```
**Expected**: Files exist and new JSON lines are being written every few seconds

### ✅ Step 3: Verify Data in OpenSearch
```bash
# Check indices exist
curl -u admin:admin http://localhost:9200/_cat/indices?v

# Check document counts (should increase over time)
curl -u admin:admin http://localhost:9200/auth-logs-*/_count
curl -u admin:admin http://localhost:9200/device-logs-*/_count
```
**Expected**: Indices exist and document counts > 0

### ✅ Step 4: Verify Detector is Creating Alerts
```bash
# Check alerts index
curl -u admin:admin http://localhost:9200/alerts-*/_search?pretty
```
**Expected**: Alert documents appear after threat scenarios are triggered (see "Triggering Threats" below)

### ✅ Step 5: Verify Dashboards Access
Open `http://localhost:5601` in browser
**Expected**: OpenSearch Dashboards loads successfully

## Triggering Threat Scenarios

The generators include built-in threat injection mechanisms. Here's how each threat is triggered:

### Brute-Force Attack

**Automatic**: Enabled by default when using `--enable-brute-force` flag. Attacks occur every 5 minutes (300 seconds).

**Manual trigger** (for immediate testing):
1. Stop the current auth generator (Ctrl+C)
2. Restart with shorter interval:
```bash
python3 generator/auth_log_generator.py \
    --enable-brute-force \
    --brute-force-interval 60
```
This will trigger a brute-force attack every 60 seconds.

**What to expect**: Within 60 seconds of an attack, the detector should generate an alert with:
- Rule ID: `BRUTE_FORCE_001`
- Severity: `high`
- Reason: Details about failed login attempts

### Abnormal Access Time

**Automatic**: Enabled by default when using `--enable-abnormal-time` flag. Events occur every 3 minutes (180 seconds) during non-business hours.

**Manual trigger**:
1. Wait until outside business hours (before 08:00 or after 18:00), OR
2. Temporarily modify the generator to force abnormal time events

**What to expect**: Alerts with:
- Rule ID: `ABNORMAL_TIME_001`
- Severity: `medium`
- Reason: Login detected outside business hours

### Device Inactivity

**Automatic**: Enabled by default when using `--enable-inactivity` flag. Inactivity scenarios occur every 10 minutes (600 seconds).

**Manual trigger**:
1. Stop the device generator temporarily (Ctrl+C)
2. Wait 5+ minutes
3. Restart the generator

**What to expect**: Alerts with:
- Rule ID: `DEVICE_INACTIVITY_001`
- Severity: `high`
- Reason: Device has not sent heartbeat for X seconds

## Viewing Data in OpenSearch Dashboards

### Create Index Patterns

1. Go to **Management** → **Index Patterns** → **Create index pattern**
2. Create patterns for:
   - `auth-logs-*`
   - `device-logs-*`
   - `network-logs-*`
   - `alerts-*`
3. For time field, select `timestamp`

### Explore Data

1. Go to **Discover** tab
2. Select an index pattern (e.g., `auth-logs-*`)
3. View recent events and filter as needed

### View Alerts

1. Go to **Discover** tab
2. Select `alerts-*` index pattern
3. Filter by `severity` or `rule_id` to see specific threat types

### Create Visualizations (Optional)

You can create dashboards showing:
- Failed login attempts over time
- Devices by status
- Alert trends by severity
- Top source IPs

## Project Structure

```
Final-Year-Project/
├── docker-compose.yml          # Docker services configuration
├── .env                        # Environment variables
├── .gitignore                  # Git ignore rules
├── fluent-bit/
│   ├── fluent-bit.conf         # Fluent Bit main config
│   └── parsers.conf            # JSON parser config
├── generator/
│   ├── __init__.py
│   ├── auth_log_generator.py   # Authentication log generator
│   ├── device_heartbeat_generator.py  # Device heartbeat generator
│   ├── network_event_generator.py     # Network event generator
│   └── requirements.txt
├── detector/
│   ├── __init__.py
│   ├── detector.py             # Rule-based threat detector
│   └── requirements.txt
├── scripts/
│   ├── setup_indices.py        # OpenSearch index setup
│   ├── start_generators.sh     # Convenience script to start generators
│   └── requirements.txt
└── logs/                       # Generated log files (gitignored)
    ├── auth-logs.jsonl
    ├── device-logs.jsonl
    └── network-logs.jsonl
```

## Configuration

### Environment Variables (.env)

- `OPENSEARCH_HOST`: OpenSearch host (default: opensearch)
- `OPENSEARCH_PORT`: OpenSearch port (default: 9200)
- `OPENSEARCH_USER`: Username (default: admin)
- `OPENSEARCH_PASSWORD`: Password (default: admin)
- `DASHBOARDS_PORT`: Dashboards port (default: 5601)

### Detector Configuration

Edit `detector/detector.py` to modify:
- `BRUTE_FORCE_THRESHOLD`: Failed login threshold (default: 10)
- `BRUTE_FORCE_WINDOW_SECONDS`: Time window for brute-force detection (default: 60)
- `DEVICE_INACTIVITY_THRESHOLD_SECONDS`: Inactivity threshold (default: 300)
- `ABNORMAL_TIME_HOUR_START/END`: Business hours (default: 8-18)

## Stopping the System

```bash
# Stop generators (if running in foreground, use Ctrl+C)
pkill -f 'generator.*.py'

# Stop detector (if running in foreground, use Ctrl+C)
pkill -f 'detector.py'

# Stop Docker services
docker compose down

# Remove volumes (optional - deletes all data)
docker compose down -v
```

## Troubleshooting

### OpenSearch not starting
- Check Docker logs: `docker compose logs opensearch`
- Ensure sufficient memory (4GB+ recommended)
- Check if port 9200 is already in use

### Fluent Bit not ingesting logs
- Verify log files exist: `ls -lh logs/`
- Check Fluent Bit logs: `docker compose logs fluent-bit`
- Ensure log files are readable: `chmod 644 logs/*.jsonl`

### No alerts being generated
- Verify detector is running: `ps aux | grep detector.py`
- Check detector logs for errors
- Verify data exists in OpenSearch: `curl -u admin:admin http://localhost:9200/auth-logs-*/_count`
- Wait for threat scenarios to trigger (see "Triggering Threat Scenarios")

### Dashboards not accessible
- Verify service is healthy: `docker compose ps`
- Check logs: `docker compose logs opensearch-dashboards`
- Ensure port 5601 is not in use
- Wait 1-2 minutes after starting for full initialization

## Evaluation Notes

This MVP is designed for evaluation with:
- **Synthetic data only**: No real infrastructure or sensitive data
- **Deterministic threats**: Threat injection intervals are configurable for repeatable testing
- **Explainable alerts**: Each alert includes rule_id, rule_name, and detailed reason
- **Minimal dependencies**: Runs entirely locally with Docker

## License

This project is for educational purposes as part of a Final Year Project.
