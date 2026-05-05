# Examiner Mode Report

- Generated at: `2026-05-05T14:24:04.729354+00:00`
- OpenSearch: `http://localhost:9200`

## 1) Reproducibility & Repeatability
- Status: **PASS**
- Required files present: `6/6`
- Missing: none

## 2) Rule Design Transparency
- Total rules: `8`
- `ABNORMAL_TIME_001` | severity=`medium` risk=`6` window=`900` cooldown=`900`
- `BRUTE_FORCE_001` | severity=`high` risk=`9` window=`120` cooldown=`300`
- `CORRELATED_ATTACK_001` | severity=`critical` risk=`10` window=`600` cooldown=`600`
- `CORRELATED_ATTACK_DEVICE_001` | severity=`critical` risk=`10` window=`600` cooldown=`600`
- `DEVICE_INACTIVITY_001` | severity=`high` risk=`8` window=`None` cooldown=`900`
- `MISSING_REQUIRED_FIELDS_001` | severity=`medium` risk=`6` window=`900` cooldown=`600`
- `PARSER_FAILURE_001` | severity=`medium` risk=`6` window=`900` cooldown=`600`
- `PIPELINE_HEALTH_001` | severity=`medium` risk=`5` window=`None` cooldown=`600`

## 3) Error Handling & Reliability
- Detector cycles observed: `1506`
- Alerts generated: `61198`
- Alerts written: `246`
- Duplicates prevented: `60949`
- Duplicate prevention ratio: `0.996`
- Detector errors: `0`

## 4) Security / Engineering Professionalism
- Status: **WARN**
- `env_example_present`: `True`
- `no_plaintext_password_in_env_example`: `False`
- `docker_uses_named_services`: `True`
- `rules_json_present`: `True`

## 5) Viva-Ready Scenario Checklist
- **Normal baseline traffic** -> Low alert volume, stable ingestion, no critical spikes
- **Brute-force attempts** -> BRUTE_FORCE_001 alert with clear reason and entity
- **Off-hours successful login** -> ABNORMAL_TIME_001 alert with explainable timing context
- **Device heartbeat outage** -> DEVICE_INACTIVITY_001 alert with inactive_seconds evidence
- **Correlated multi-step attack** -> CORRELATED_ATTACK_001/DEVICE_001 critical signal appears
