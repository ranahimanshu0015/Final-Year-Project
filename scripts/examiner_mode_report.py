#!/usr/bin/env python3
"""
Generate examiner-facing evidence add-ons for higher-mark criteria:
- Reproducibility and repeatability checks
- Rule design transparency snapshot
- Reliability/error-handling summary
- Config hygiene / professionalism checks
- Viva-ready scenario checklist

Outputs:
- Markdown report
- JSON report
"""

from __future__ import annotations

import argparse
import json
import os
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple


def os_search(host: str, index: str, body: Dict[str, Any]) -> Dict[str, Any]:
    url = f"{host.rstrip('/')}/{index}/_search"
    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), method="POST")
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def check_reproducibility(root: Path) -> Dict[str, Any]:
    required_paths = [
        "docker-compose.yml",
        ".env.example",
        "scripts/bootstrap_stack.sh",
        "scripts/setup_indices.py",
        "scripts/run_evidence_pack.sh",
        "detector/rules.json",
    ]
    missing = [p for p in required_paths if not (root / p).exists()]
    return {
        "required_paths": required_paths,
        "missing_paths": missing,
        "status": "pass" if not missing else "fail",
    }


def load_rule_design(root: Path) -> Dict[str, Any]:
    rules_doc = json.loads((root / "detector/rules.json").read_text(encoding="utf-8"))
    rules = rules_doc.get("rules", {})
    summary: List[Dict[str, Any]] = []
    for rid, cfg in sorted(rules.items()):
        summary.append(
            {
                "rule_id": rid,
                "name": cfg.get("name"),
                "severity": cfg.get("severity"),
                "risk_score": cfg.get("risk_score"),
                "window_seconds": cfg.get("window_seconds"),
                "failure_threshold": cfg.get("failure_threshold"),
                "inactivity_threshold_seconds": cfg.get("inactivity_threshold_seconds"),
                "cooldown_seconds": cfg.get("cooldown_seconds"),
                "entity_fields": cfg.get("entity_fields", []),
            }
        )
    return {"rule_count": len(summary), "rules": summary}


def reliability_snapshot(host: str) -> Dict[str, Any]:
    data = os_search(
        host,
        "detector-metrics-*",
        {
            "size": 10000,
            "_source": [
                "duplicates_skipped_count",
                "alerts_written_count",
                "errors_count",
                "alerts_generated_count",
            ],
            "query": {"match_all": {}},
        },
    )
    rows = [h.get("_source", {}) for h in data.get("hits", {}).get("hits", [])]
    duplicates = sum(int(r.get("duplicates_skipped_count", 0)) for r in rows)
    written = sum(int(r.get("alerts_written_count", 0)) for r in rows)
    generated = sum(int(r.get("alerts_generated_count", 0)) for r in rows)
    errors = sum(int(r.get("errors_count", 0)) for r in rows)
    dedup_ratio = (duplicates / (duplicates + written)) if (duplicates + written) else 0.0
    return {
        "cycles": len(rows),
        "alerts_generated_sum": generated,
        "alerts_written_sum": written,
        "duplicates_skipped_sum": duplicates,
        "errors_sum": errors,
        "dedup_prevention_ratio": dedup_ratio,
    }


def professionalism_checks(root: Path) -> Dict[str, Any]:
    env_example = (root / ".env.example").read_text(encoding="utf-8") if (root / ".env.example").exists() else ""
    docker_compose = (root / "docker-compose.yml").read_text(encoding="utf-8") if (root / "docker-compose.yml").exists() else ""
    checks = {
        "env_example_present": (root / ".env.example").exists(),
        "no_plaintext_password_in_env_example": "password=" not in env_example.lower(),
        "docker_uses_named_services": "opensearch" in docker_compose and "fluent-bit" in docker_compose,
        "rules_json_present": (root / "detector/rules.json").exists(),
    }
    status = "pass" if all(checks.values()) else "warn"
    return {"checks": checks, "status": status}


def viva_checklist() -> List[Dict[str, str]]:
    return [
        {
            "scenario": "Normal baseline traffic",
            "expected_result": "Low alert volume, stable ingestion, no critical spikes",
        },
        {
            "scenario": "Brute-force attempts",
            "expected_result": "BRUTE_FORCE_001 alert with clear reason and entity",
        },
        {
            "scenario": "Off-hours successful login",
            "expected_result": "ABNORMAL_TIME_001 alert with explainable timing context",
        },
        {
            "scenario": "Device heartbeat outage",
            "expected_result": "DEVICE_INACTIVITY_001 alert with inactive_seconds evidence",
        },
        {
            "scenario": "Correlated multi-step attack",
            "expected_result": "CORRELATED_ATTACK_001/DEVICE_001 critical signal appears",
        },
    ]


def render_markdown(report: Dict[str, Any]) -> str:
    repro = report["reproducibility"]
    reliability = report["reliability"]
    prof = report["professionalism"]
    lines: List[str] = []
    lines.append("# Examiner Mode Report")
    lines.append("")
    lines.append(f"- Generated at: `{report['generated_at']}`")
    lines.append(f"- OpenSearch: `{report['opensearch']}`")
    lines.append("")
    lines.append("## 1) Reproducibility & Repeatability")
    lines.append(f"- Status: **{repro['status'].upper()}**")
    lines.append(f"- Required files present: `{len(repro['required_paths']) - len(repro['missing_paths'])}/{len(repro['required_paths'])}`")
    if repro["missing_paths"]:
        lines.append("- Missing:")
        for p in repro["missing_paths"]:
            lines.append(f"  - `{p}`")
    else:
        lines.append("- Missing: none")
    lines.append("")
    lines.append("## 2) Rule Design Transparency")
    lines.append(f"- Total rules: `{report['rule_design']['rule_count']}`")
    for row in report["rule_design"]["rules"]:
        lines.append(
            f"- `{row['rule_id']}` | severity=`{row['severity']}` risk=`{row['risk_score']}` "
            f"window=`{row['window_seconds']}` cooldown=`{row['cooldown_seconds']}`"
        )
    lines.append("")
    lines.append("## 3) Error Handling & Reliability")
    lines.append(f"- Detector cycles observed: `{reliability['cycles']}`")
    lines.append(f"- Alerts generated: `{reliability['alerts_generated_sum']}`")
    lines.append(f"- Alerts written: `{reliability['alerts_written_sum']}`")
    lines.append(f"- Duplicates prevented: `{reliability['duplicates_skipped_sum']}`")
    lines.append(f"- Duplicate prevention ratio: `{reliability['dedup_prevention_ratio']:.3f}`")
    lines.append(f"- Detector errors: `{reliability['errors_sum']}`")
    lines.append("")
    lines.append("## 4) Security / Engineering Professionalism")
    lines.append(f"- Status: **{prof['status'].upper()}**")
    for key, value in prof["checks"].items():
        lines.append(f"- `{key}`: `{value}`")
    lines.append("")
    lines.append("## 5) Viva-Ready Scenario Checklist")
    for item in report["viva_checklist"]:
        lines.append(f"- **{item['scenario']}** -> {item['expected_result']}")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate examiner-mode evidence report")
    parser.add_argument("--opensearch", default=os.getenv("OPENSEARCH_HOST", "http://localhost:9200"))
    parser.add_argument("--json-out", required=True, help="Path to write JSON report")
    parser.add_argument("--md-out", required=True, help="Path to write Markdown report")
    args = parser.parse_args()

    root = Path(__file__).resolve().parent.parent
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "opensearch": args.opensearch,
        "reproducibility": check_reproducibility(root),
        "rule_design": load_rule_design(root),
        "reliability": reliability_snapshot(args.opensearch),
        "professionalism": professionalism_checks(root),
        "viva_checklist": viva_checklist(),
    }

    json_path = Path(args.json_out)
    md_path = Path(args.md_out)
    json_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")

    print(f"Wrote JSON: {json_path}")
    print(f"Wrote Markdown: {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
