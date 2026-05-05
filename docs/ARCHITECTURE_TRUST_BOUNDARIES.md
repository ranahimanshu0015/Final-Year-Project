# Architecture & Data Flow (Trust Boundaries)

This document describes data flow and trust boundaries for the local mini-SIEM stack.

## High-level flow

```text
[Boundary A: Host / Developer Machine]
  Python generators (host mode, optional)      Detector (host process)
                |                                       |
                | writes JSONL (optional)              | reads/writes via HTTP
                v                                       v
--------------------------------------------------------------- 
[Boundary B: Docker Network / Containers]
  log-generators ---> /logs volume ---> fluent-bit ---> OpenSearch ---> Dashboards UI
                                         (ingest)         (storage)      (read-only UI)
```

## Components and trust assumptions

- **Generators (`generator/*.py`)**
  - Synthetic log producers only (no production sources).
  - Trusted as local test data sources.
- **Fluent Bit (`fluent-bit/`)**
  - Ingestion/forwarding agent.
  - Trusted to parse and forward, not as source-of-truth.
- **OpenSearch (`opensearch`)**
  - Primary storage/query engine for logs and alerts.
  - Critical trust point: alert evidence and evaluation metrics rely on this data.
- **Detector (`detector/detector.py`)**
  - Rule engine reads from OpenSearch and writes alert documents.
  - Trust anchored on explicit rules in `detector/rules.json`.
- **Dashboards (`opensearch-dashboards`)**
  - Visualization and investigation surface.
  - Should not be treated as enforcement point; only observability layer.

## Trust boundaries

### Boundary A: Host <-> Docker

- Crossing points:
  - HTTP to `localhost:9200` / `localhost:5601`
  - Optional bind-mounted project files into containers
- Risks:
  - Host-level scripts can alter stack state.
  - Local credentials in `.env` could leak if committed.
- Controls:
  - `.env` is gitignored.
  - Use `.env.example` placeholders only in repo.
  - Prefer Docker named volume path for ingestion logs (`siem-ingest-logs`).

### Boundary B: Ingestion <-> Storage

- Crossing points:
  - Fluent Bit writes to OpenSearch indices (`auth-logs-*`, `device-logs-*`, `network-logs-*`).
- Risks:
  - Parser mismatch or stalled tailing causes visibility gaps.
- Controls:
  - Pipeline health rule `PIPELINE_HEALTH_001` detects stale ingestion.
  - Fluent Bit state DB persists offsets and supports recovery.

### Boundary C: Detection <-> Storage

- Crossing points:
  - Detector search/write API calls to OpenSearch (`alerts-*`, `detector-metrics-*`).
- Risks:
  - Duplicate alerts during retries/restarts.
  - Temporary failures when OpenSearch restarts.
- Controls:
  - Duplicate suppression via cooldown/entity checks.
  - Retry/backoff in detector HTTP requests.
  - Container restart policies (`unless-stopped`) for core services.

## Secure setup checklist (local academic context)

1. Copy env template: `cp .env.example .env`
2. Replace `OPENSEARCH_PASSWORD` with a local non-default value if enabling security.
3. Keep `.env` local only (never commit credentials).
4. Run with `./scripts/run_full_system.sh` or `./scripts/bootstrap_stack.sh`.
5. Verify health with:
   - `docker compose ps`
   - `python3 scripts/pipeline_health_check.py`

## Scope note

This project is an educational local stack. For production hardening, add TLS, authentication, role-based access control, secret managers, and network segmentation policies.
