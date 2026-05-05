# Submission artefacts (explicit checklist)

Use this list so examiners and you agree on **what must exist** before scope creep. Everything here is already supported by the repo or one command away.

## Core software

| Artefact | What “done” means | Where |
|----------|-------------------|--------|
| **Source tree** | Generators, Fluent Bit config, detector, scripts | Repo root |
| **Reproducible stack** | `docker compose` + indices | `docker-compose.yml`, `scripts/bootstrap_stack.sh`, `scripts/setup_indices.py` |
| **Detection rules** | Named rules, thresholds, windows in one place | `detector/rules.json` |
| **Rule design justification** | Why thresholds/windows were chosen, with trade-offs | `docs/RULE_DESIGN_JUSTIFICATION.md` |
| **Architecture + trust boundaries** | Data flow and trust boundary explanation | `docs/ARCHITECTURE_TRUST_BOUNDARIES.md` |
| **Detection implementation** | Rule logic matches `rules.json` | `detector/detector.py` |
| **Synthetic logs** | Auth / device / network JSON lines with scenario tags | `generator/*.py` |

## Functional requirements baseline (FR1-FR11)

Use this as the locked feature boundary for report/viva traceability.

| ID | Requirement |
|----|-------------|
| **FR1** | The system shall ingest synthetic authentication and device heartbeat logs into OpenSearch in near real time. |
| **FR2** | The system shall provide a dashboard showing authentication events, device activity, and active alerts in one interface. |
| **FR3** | The system shall detect repeated failed logins within a defined time window and generate an alert. |
| **FR4** | The system shall detect logins outside normal operating hours and generate an alert. |
| **FR5** | The system shall detect when a monitored device stops sending heartbeat events for a defined period and generate an alert. |
| **FR6** | The system shall assign severity labels to alerts. |
| **FR7** | The system shall allow the analyst to inspect raw logs associated with a triggered alert. |
| **FR8** | The system shall allow events and alerts to be filtered by time range. |
| **FR9** | The system shall retain and support search of historical events for audit and evaluation. |
| **FR10** | The system shall display which rule triggered an alert and why. |
| **FR11** | The system shall provide a simplified health/status view for non-specialist stakeholders. |

## Non-functional requirements baseline (NFR1-NFR5)

| ID | Requirement |
|----|-------------|
| **NFR1** | The system should be deployable using documented steps and reproducible configuration. |
| **NFR2** | The system shall use synthetic data only, in line with the project ethical approach. |
| **NFR3** | The dashboard should allow key threat information to be understood quickly with minimal manual searching. |
| **NFR4** | Alerts should appear within an acceptable short time after the triggering events. |
| **NFR5** | Detection logic should be visible and understandable rather than black-box. |

## Operations & dashboards

| Artefact | What “done” means | Command / location |
|----------|-------------------|---------------------|
| **Ingestion** | Logs reach OpenSearch | Fluent Bit → indices `auth-logs-*`, `device-logs-*`, `network-logs-*` |
| **Data views** | Dashboards index patterns exist (titles match seeders) | OpenSearch Dashboards UI |
| **Academic SOC dashboard** | Structured mentor-style layout | `python3 scripts/seed_academic_dashboard.py` (see README) |
| **Optional executive view** | Management summary | `python3 scripts/seed_stakeholder_dashboards.py` |

## Explainability & workflow

| Artefact | What “done” means | Where |
|----------|-------------------|--------|
| **Alert evidence** | Correlation id + embedded supporting rows | Alert fields `alert_correlation_id`, `supporting_events` |
| **Drill-down hints** | Data view + Kuery/DQL + time window + steps | `investigate_*` fields on alerts (`detector/detector.py`) |
| **Severity & lifecycle model** | Three-band severity + human-readable status | `docs/SEVERITY_AND_LIFECYCLE.md`; fields `severity_band`, `status_display` on alerts |
| **Lifecycle updates** | Analyst can move alerts through workflow | `scripts/update_alert_lifecycle.py` |

## Evaluation evidence (viva / report)

| Artefact | What “done” means | Command / doc |
|----------|-------------------|----------------|
| **Quantitative metrics** | Counts, FP proxy, MTTR-style resolution delay, latency stats | `python3 scripts/evaluation_metrics_report.py` |
| **Deterministic backtest** | Injected events → expected `rule_id`s | `python3 scripts/replay_backtest.py` (stack + detector running) |
| **Examiner-mode report** | Reproducibility checks, rule transparency snapshot, reliability + professionalism status, viva scenario checklist | `python3 scripts/examiner_mode_report.py --json-out evidence/examiner_mode_report.json --md-out evidence/examiner_mode_report.md` |
| **Usability / task evidence** | Short checklist of dashboard tasks + your notes | `docs/EVALUATION_RUBRIC.md` |
| **Scenario narrative** | How you demo normal vs attack vs outage | `docs/DEMO_SCENARIOS.md` |

## Legacy alert documents (optional)

If alerts were indexed **before** `severity_band`, `status_display`, `explain_summary`, and the expanded `investigate_steps` existed, **new** detector runs only fix **new** writes. To patch **existing** rows in `alerts-*`:

```bash
python3 scripts/backfill_alert_enrichment.py --dry-run
python3 scripts/backfill_alert_enrichment.py
```

## Suggested “minimum demo bundle”

1. Stack up + indices (`./scripts/bootstrap_stack.sh` or equivalent).
2. Generators + detector running; wait for alerts.
3. Open **Academic SOC (Structured)**; default time **today (UTC)**.
4. Run `evaluation_metrics_report.py`; capture stdout (and optional `--json-out` if you use it).
5. Run `replay_backtest.py` once; capture output.
6. Fill one page of notes using `EVALUATION_RUBRIC.md` after performing the listed tasks.

If an item is out of scope for your institution, strike it in your report and say what you substituted—**do not** hide missing pieces.
