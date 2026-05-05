# Real-Time Threat Monitoring Dashboard for Critical Infrastructure (mini-SIEM)

A minimal viable product (MVP) for monitoring and detecting security threats in critical infrastructure using synthetic data. This system implements a rule-based detection engine with explainable alerts.

## Project Overview

This mini-SIEM system provides:
- **Synthetic log generation** for authentication, device heartbeats, and network events
- **Real-time log ingestion** using Fluent Bit
- **Centralized storage** in OpenSearch
- **Rule-based threat detection** with explainable alerts
- **Investigation hints on alerts** (data view + DQL and Kuery strings + time window) for Discover drill-down
- **Optional executive dashboard** (management summary) seeded into OpenSearch Dashboards
- **Visualization** via OpenSearch Dashboards
- **Correlation rule** for multi-step attack chains
- **Alert lifecycle workflow** (`new/triaged/investigating/resolved/false_positive`) with **`status_display`** (e.g. New / Under review / Resolved) for dashboards
- **Detector runtime metrics** for evaluation dashboards
- **Pipeline health monitoring** for ingestion-lag detection
- **Webhook notifications** for high-priority alert handling

## Functional Requirements (Locked FR1-FR11)

The project adopts the following functional requirements as the core scope baseline.

- **FR1 — Real-time ingestion**: The system shall ingest synthetic authentication and device heartbeat logs into OpenSearch in near real time.
- **FR2 — Unified monitoring dashboard**: The system shall provide a dashboard showing authentication events, device activity, and active alerts in one interface.
- **FR3 — Brute-force detection**: The system shall detect repeated failed logins within a defined time window and generate an alert.
- **FR4 — Unusual access detection**: The system shall detect logins outside normal operating hours and generate an alert.
- **FR5 — Device outage detection**: The system shall detect when a monitored device stops sending heartbeat events for a defined period and generate an alert.
- **FR6 — Severity classification**: The system shall assign severity labels to alerts.
- **FR7 — Alert drill-down**: The system shall allow the analyst to inspect raw logs associated with a triggered alert.
- **FR8 — Time-based filtering**: The system shall allow events and alerts to be filtered by time range.
- **FR9 — Historical search**: The system shall retain and support search of historical events for audit and evaluation.
- **FR10 — Explainable alerting**: The system shall display which rule triggered an alert and why.
- **FR11 — Management overview**: The system shall provide a simplified health/status view for non-specialist stakeholders.

## Mentor checklist (A–D): what you can point to in the repo

| Area | What examiners look for | Where it lives |
|------|-------------------------|----------------|
| **A — Log generator** | JSON auth + device fields, scenario control | `generator/auth_log_generator.py` (`scenario_mode`: `normal`, `brute_force`, `off_hours_access`; fields `username`, `status`, `reason`) and `generator/device_heartbeat_generator.py` (`site`, `scenario_mode`: `normal` / `device_failure` on recovery) |
| **B — Detection logic** | Explicit, measurable thresholds | `detector/rules.json` + `detector/detector.py` |
| **C — Dashboard structure** | Purposeful panels, not random charts | Run `python3 scripts/seed_academic_dashboard.py` → **“Academic SOC (Structured)”**: default **today (UTC)** (`now/d`–`now`); overview counts (auth / device / network, failures, alerts, **offline**); auth **success vs failure over time**, top failed users, off-hours rows; device **heartbeat timeline**, status/site charts, **offline table** + **site/device table**; alerts by **severity** + rule, over-time line, evidence list; **related auth/device** saved searches; manager rollups + **pipeline health** alerts; optional **`detector-metrics-*`** panels if that data view exists |
| **D — Alert evidence** | Alert id, rule, entity, supporting logs | Each new alert includes `alert_correlation_id` and embedded `supporting_events` (sample of raw evidence rows) |

### Examiner documentation (artefacts, demos, evaluation)

| Document | Purpose |
|----------|---------|
| [docs/ARTEFACTS.md](docs/ARTEFACTS.md) | Explicit submission / viva checklist |
| [docs/DEMO_SCENARIOS.md](docs/DEMO_SCENARIOS.md) | Scenario 1–4: normal, brute-force, off-hours, device outage |
| [docs/SEVERITY_AND_LIFECYCLE.md](docs/SEVERITY_AND_LIFECYCLE.md) | Low/Medium/High band (`severity_band`) + lifecycle labels (`status_display`) |
| [docs/EVALUATION_RUBRIC.md](docs/EVALUATION_RUBRIC.md) | What to measure: correctness proxy, FP proxy, latency, usability tasks |
| [docs/RULE_DESIGN_JUSTIFICATION.md](docs/RULE_DESIGN_JUSTIFICATION.md) | Why each rule threshold/window was chosen + trade-offs and tuning notes |
| [docs/ARCHITECTURE_TRUST_BOUNDARIES.md](docs/ARCHITECTURE_TRUST_BOUNDARIES.md) | Architecture/data-flow with trust boundaries + secure setup checklist |

## Non-functional requirements (NFR)

This project is intended to meet common FYP NFR expectations. Here is how each one is satisfied in-repo.

| ID | Requirement | How it is met |
|----|----------------|---------------|
| **NFR1 — Reproducibility** | Same steps + config produce the same stack | `docker-compose.yml`, `fluent-bit/`, `detector/rules.json`, `scripts/setup_indices.py`, and **`scripts/bootstrap_stack.sh`** (one command: up + health wait + indices). Optional: copy **`.env.example`** → `.env` for documented env vars. |
| **NFR2 — Ethical safety** | No real personal/production data | **Synthetic-only** generators under `generator/`; logs are simulated. Do not point generators at real systems or paste real credentials into demos. |
| **NFR3 — Usability** | Threat picture visible quickly | OpenSearch **Dashboards** + **Academic SOC** (`scripts/seed_academic_dashboard.py`) + optional **Management Summary** (`scripts/seed_stakeholder_dashboards.py`) + **role views** (`scripts/seed_role_views.py`) + **investigation fields** on alerts for fast drill-down. |
| **NFR4 — Performance** | Alerts soon after trigger | Ingestion: Fluent Bit **flush ~5s** + generator intervals (see `docker-compose` / generators). Detection: bounded by **`detector.py --interval`** (default 10s) plus OpenSearch query time; correlated rules need evidence in indices within their **window** (`detector/rules.json`). |
| **NFR5 — Transparency** | Explainable, not black-box | Rules and thresholds live in **`detector/rules.json`**; detection code is explicit in **`detector/detector.py`**; each alert includes **`rule_id`**, **`rule_name`**, **`reason`**, and investigation hints. |

### Locked NFR baseline (NFR1-NFR5)

- **NFR1 — Reproducibility**: The system should be deployable using documented steps and reproducible configuration.
- **NFR2 — Ethical safety**: The system shall use synthetic data only, in line with the project ethical approach.
- **NFR3 — Usability**: The dashboard should allow key threat information to be understood quickly with minimal manual searching.
- **NFR4 — Performance**: Alerts should appear within an acceptable short time after the triggering events.
- **NFR5 — Transparency**: Detection logic should be visible and understandable rather than black-box.

### One-command bootstrap (reproducible)

From the project root:

```bash
./scripts/bootstrap_stack.sh
```

Then start the detector (separate terminal is fine):

```bash
python3 detector/detector.py
```

Or run everything (Compose + index setup + detector) in one command:

```bash
./scripts/run_full_system.sh
```

### Detection Rules

1. **Brute-Force Attack Detection**: `>=5` failed logins for the same **user + source_ip** within **120 seconds** (see `detector/rules.json`)
2. **Abnormal Access Time Detection**: Successful logins whose **event timestamp** falls in the **dead-night UTC band** (default **00:00–05:59**, configurable via `off_hours_*` in `detector/rules.json`)
3. **Device Inactivity Detection**: No heartbeat for longer than **120 seconds** (configurable)
4. **Correlated Attack Detection**: Raises one high-confidence alert when brute-force + abnormal-time + network burst align on same source IP
5. **Pipeline Health Degradation**: Alerts when auth/device/network streams appear stale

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

Detailed architecture + trust boundaries:
- `docs/ARCHITECTURE_TRUST_BOUNDARIES.md`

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

Or use the reproducible helper (starts Compose, waits for OpenSearch, runs `setup_indices.py`):

```bash
./scripts/bootstrap_stack.sh
```

For an all-in-one run (starts detector too in foreground), use:

```bash
./scripts/run_full_system.sh
```

Wait for services to be healthy (about 30-60 seconds). Verify with:

```bash
docker compose ps
```

All services should show "healthy" status. You should also see **`log-generators`** running: it writes JSON lines into a **named Docker volume** that **`fluent-bit`** tails. On Docker Desktop (macOS/Windows), tailing the host folder `./logs` from a container often **stalls** because the bind mount can lag behind the real file size; using an internal volume avoids that.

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

### 4. Log generators

By default, **`docker compose up -d`** already starts **`log-generators`** (see step 2). No extra step is required for logs to reach OpenSearch.

To inspect lines the shipper is reading (inside the volume):

```bash
docker compose exec log-generators tail -2 /logs/auth-logs.jsonl
```

**Optional — generators on the host** (Linux or if you accept possible lag on Docker Desktop): `./scripts/start_generators.sh` writes to `./logs/`. That path is **not** what Fluent Bit uses in the default Compose stack; use it only for local debugging.

When using host generators only, those scripts create `auth-logs.jsonl`, `device-logs.jsonl`, and `network-logs.jsonl` under `./logs/`.

### 5. Start Threat Detector

```bash
# Install dependencies
pip3 install -r detector/requirements.txt

# Run detector
python3 detector/detector.py
```

The detector loads thresholds and windows from `detector/rules.json` (config-driven rules).

The detector runs continuously, checking for threats every 10 seconds by default.

### 6. Access OpenSearch Dashboards

Open your browser and navigate to:
```
http://localhost:5601
```

### 7. (Optional) Executive dashboard + investigation-ready alerts

After index patterns exist (`alerts-*`, `device-logs-*`, etc.), seed a **Management Summary** dashboard and saved search:

```bash
python3 scripts/seed_stakeholder_dashboards.py
```

The script prints an **Open** URL for Dashboards. By default it **skips** seeding if a dashboard titled **Management Summary (Executive)** already exists (avoids duplicates). To create another copy anyway:

```bash
python3 scripts/seed_stakeholder_dashboards.py --force
```

### 8. Generate evidence pack (report/viva)

Create a timestamped evidence bundle with metrics, backtest output, and index-count snapshots:

```bash
./scripts/run_evidence_pack.sh
```

Output folder format:

```text
evidence/<UTC_TIMESTAMP>/
```

Includes:
- `summary.txt`
- `evaluation_metrics_stdout.txt`
- `evaluation_metrics.json`
- `replay_backtest_stdout.txt`
- `index_counts.json`
- `examiner_mode_report.json`
- `examiner_mode_report.md` (reproducibility, reliability, rule transparency, viva checklist)

Structured **Academic SOC** dashboard (mentor-style panel groups: Overview / Auth / Device / Alerts / Manager / health). Seeder requires data views `auth-logs-*`, `device-logs-*`, `network-logs-*`, `alerts-*`; optionally create **`detector-metrics-*`** (timestamp) for detector cycle / error-sum panels.

```bash
python3 scripts/seed_academic_dashboard.py
```

**Real Time Threat Monitoring Dashboard** (README title): same panels as Academic SOC, cloned as a live window (**last 15 minutes**, 10s refresh). Run after Academic SOC exists:

```bash
python3 scripts/seed_real_time_threat_dashboard.py
```

Rule quality dashboard (alert volume, noisy entities, risk profile):

```bash
python3 scripts/seed_rule_health_dashboard.py
```

### 8. Role-based views + lifecycle utilities (recommended)

```bash
# Seed Analyst / Manager / Auditor saved searches
python3 scripts/seed_role_views.py

# Update lifecycle state for an alert document by _id
python3 scripts/update_alert_lifecycle.py --alert-id <ALERT_ID> --status triaged --owner analyst1
python3 scripts/update_alert_lifecycle.py --alert-id <ALERT_ID> --status resolved --notes "contained" --resolution-time now
```

### 9. Evaluation + replay backtest

```bash
# Run deterministic replay scenario and verify expected rule IDs fired
python3 scripts/replay_backtest.py

# Print KPIs for report/viva (rule volumes, dedup impact, MTTR, FP proxy, detection_latency stats)
python3 scripts/evaluation_metrics_report.py
# Optional machine-readable bundle (create evaluation/ first if needed)
python3 scripts/evaluation_metrics_report.py --json-out evaluation/summary.json

# Backfill older alerts-* docs with severity_band, status_display, explain_summary, refreshed investigate_* (after upgrading detector)
python3 scripts/backfill_alert_enrichment.py --dry-run   # count only
python3 scripts/backfill_alert_enrichment.py             # apply updates

# Optional: one-shot ingestion lag check
python3 scripts/pipeline_health_check.py
```

## Smoke Test Checklist

Follow these 5 steps to verify the system is working:

### ✅ Step 1: Verify Docker Services
```bash
docker compose ps
```
**Expected**: `opensearch` and `opensearch-dashboards` show **healthy**; `fluent-bit` and `log-generators` are **Up** (Fluent Bit may not expose a Dashboards-style health label).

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

### Make the dashboard update live (see new logs as they arrive)

For the dashboard to show new logs in real time:

1. **Set the time range** (top-right): e.g. **Last 15 minutes** or **Last 1 hour** so it includes "now".
2. **Enable auto-refresh**: click the **Refresh** dropdown (next to the time range) → choose **Refresh every** → e.g. **5 seconds** or **10 seconds**. New events will appear automatically.
3. Ensure **`fluent-bit`** and **`log-generators`** are running (`docker compose ps`) so JSONL on the **ingest volume** is shipped to OpenSearch.

If no data appears, see **Troubleshooting** below.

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

## Investigation support (drill-down from alerts)

Every **new** alert document written by `detector/detector.py` includes structured fields so analysts can pivot from an alert to raw logs without guessing:

| Field | Purpose |
| --- | --- |
| `investigate_data_view` | Which Discover data view to open (e.g. `auth-logs-*`, `device-logs-*`) |
| `investigate_dql` | Paste-ready query when Discover is set to **DQL** |
| `investigate_kuery` | Paste-ready query when Discover is set to **OpenSearch Query** / **Kuery** (same intent as DQL) |
| `investigate_time_from` / `investigate_time_to` | Suggested absolute time window (ISO-8601 UTC) around the evidence |
| `investigate_steps` | Short reminder of which string to paste for which language |
| `investigation_playbook_version` | Version tag for the hint schema (`1` = current) |

### Discover query language (polish)

OpenSearch Dashboards **Discover** can use different languages in the search bar (often a drop-down next to the query input: **DQL**, **OpenSearch Query** / **Kuery**, or **Lucene**).

- If the bar says **DQL**, paste **`investigate_dql`**.
- If it says **OpenSearch Query** or **Kuery**, paste **`investigate_kuery`**.
- If you use **Lucene**, build the equivalent filters from the same fields (for example `user:"x" AND source_ip:"y" AND success:false` on `auth-logs-*`; exact field names depend on your mapping).

The management seed script (`scripts/seed_stakeholder_dashboards.py`) creates saved objects using **Kuery** internally, because the Dashboards Saved Objects API expects that shape. That does **not** change what you paste manually in Discover: use the alert field that matches **your** Discover language.

**Workflow (per alert):**

1. Open **Discover** → select the data view named in `investigate_data_view`.
2. Set the time picker using `investigate_time_from` / `investigate_time_to`, or start with **Last 1 hour** and narrow.
3. Paste **`investigate_dql`** or **`investigate_kuery`** (see table above) and run.
4. Compare rows with `rule_name`, `reason`, and `entity` on the alert document.

Rule-specific behaviour is implemented in `investigation_hints_for_alert()` in `detector/detector.py` (brute-force → auth failures for same user/IP; abnormal time → successful auth for same user/IP; device outage → heartbeats for same `device_id`).

## Management summary (executive / stakeholder view)

For a **non-analyst** view (e.g. operations manager): use the seeded **Management Summary** dashboard.

1. Complete **Quick Start** steps 1–6 (Docker up, indices set up, index patterns created).
2. Run:

   ```bash
   python3 scripts/seed_stakeholder_dashboards.py
   ```

3. Open the printed URL. The dashboard includes:
   - **Active alerts (count)** — total alerts in the selected time range
   - **High severity alerts** — filtered count
   - **Alerts by severity** — bar chart
   - **Device status mix** — bar chart from `device-logs-*`
   - **Alerts over time** — line chart
   - **Recent alerts** — saved search table including investigation columns (`investigate_dql`, `investigate_kuery`, etc.)

Set the dashboard time range to **Last 24 hours** (default on seed) or **Last 7 days** for demos. Enable **Refresh every 30s** for live updates.

The seed script is **idempotent by title**: if **Management Summary (Executive)** already exists, it prints the open link and exits unless you pass `--force`.

## Project Structure

```
Final-Year-Project/
├── docker-compose.yml          # Docker services configuration
├── .env                        # Environment variables (local; gitignored)
├── .env.example                # Documented env template for reproducibility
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
│   ├── detector.py             # Rule-based threat detector (correlation + lifecycle + notifications + health)
│   ├── rules.json              # Externalized rule thresholds/windows/cooldowns
│   └── requirements.txt
├── docs/
│   ├── ARTEFACTS.md            # Explicit submission / viva artefact checklist
│   ├── DEMO_SCENARIOS.md       # Scenario-driven demo script (normal + three attack/outage paths)
│   ├── SEVERITY_AND_LIFECYCLE.md # severity_band + status_display design
│   └── EVALUATION_RUBRIC.md    # Metrics + usability tasks for evaluation evidence
├── scripts/
│   ├── setup_indices.py        # OpenSearch index setup
│   ├── seed_stakeholder_dashboards.py  # Executive summary dashboard + saved search (Dashboards API)
│   ├── seed_academic_dashboard.py      # Structured “Academic SOC” dashboard (mentor-style layout)
│   ├── bootstrap_stack.sh      # One-command: docker up + wait + setup_indices
│   ├── run_full_system.sh      # One-command: compose + setup_indices + detector
│   ├── start_generators.sh     # Start generators on the host (./logs)
│   ├── run_generators_docker_entry.sh  # Used by log-generators service (writes to ingest volume)
│   ├── seed_role_views.py      # Analyst/Manager/Auditor saved searches
│   ├── seed_rule_health_dashboard.py # Rule quality dashboard (volume/risk/noisy entities)
│   ├── update_alert_lifecycle.py # Lifecycle state transitions
│   ├── replay_backtest.py      # Deterministic replay + pass/fail check
│   ├── evaluation_metrics_report.py # KPIs for evaluation report
│   ├── rule_health_report.py   # Per-rule precision proxy, volume, noisy entities
│   ├── backfill_alert_enrichment.py # Add presentation + drill-down fields to legacy alert docs
│   ├── pipeline_health_check.py # One-shot ingestion-lag health check
│   └── requirements.txt
└── logs/                       # Optional: host-only generator output (gitignored; not used by default Compose)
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
- `DETECTOR_WEBHOOK_URL`: Optional webhook endpoint for automated alerts (Slack/custom HTTPS)
- `DETECTOR_WEBHOOK_MIN_INTERVAL_SECONDS`: Per-entity throttle to avoid alert spam (default: 120)
- `DETECTOR_NOTIFY_MIN_SEVERITY`: Minimum severity to notify (`low|medium|high|critical`, default: `high`)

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

### Logs not updating in Dashboards (live view)
- **Time range**: In Discover, set the time picker to **Last 15 minutes** or **Last 1 hour** so it includes current time.
- **Auto-refresh**: Use the refresh dropdown and set **Refresh every 5 seconds** (or 10s) so new documents appear automatically.
- **Index patterns**: Ensure you created `auth-logs-*`, `device-logs-*`, `network-logs-*` with time field `timestamp`.
- **Restart Fluent Bit** after any config change: `docker compose restart fluent-bit`.

### Fluent Bit not ingesting logs
- Default stack: generators run in **`log-generators`** and write to a **Docker volume**; Fluent Bit does **not** read host `./logs` unless you changed Compose. Check: `docker compose ps` (both services up) and `docker compose exec log-generators wc -l /logs/auth-logs.jsonl`.
- If you only use **`./scripts/start_generators.sh`** on macOS/Windows Docker Desktop, OpenSearch may stay flat — use the Compose generators instead, or run Fluent Bit on the host (advanced).
- After truncating JSONL or changing volume wiring: `rm -f fluent-bit/state/*.db fluent-bit/state/*.db-* && docker compose restart fluent-bit`
- Check Fluent Bit logs: `docker compose logs fluent-bit`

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
- **Investigation fields**: Alerts include copy-paste Discover hints (`investigate_dql`, `investigate_kuery`, time window, steps) for traceability
- **Stakeholder dashboard**: Optional management summary via `scripts/seed_stakeholder_dashboards.py`
- **Minimal dependencies**: Runs entirely locally with Docker

## License

This project is for educational purposes as part of a Final Year Project.
