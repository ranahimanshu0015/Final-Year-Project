#!/usr/bin/env python3
"""
Backfill older alert documents with fields added after initial indexing:
  severity_band, status_display, explain_summary, refreshed investigate_* hints.

New alerts already get these from detector.py; this script fixes historical rows
so Discover and the Academic SOC alert table show the same shape.

Usage:
  python3 scripts/backfill_alert_enrichment.py
  python3 scripts/backfill_alert_enrichment.py --dry-run
  python3 scripts/backfill_alert_enrichment.py --opensearch http://127.0.0.1:9200
"""

from __future__ import annotations

import argparse
import base64
import importlib.util
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_ROOT = Path(__file__).resolve().parent.parent
_SPEC = importlib.util.spec_from_file_location("detector_mod", _ROOT / "detector" / "detector.py")
_det = importlib.util.module_from_spec(_SPEC)
assert _SPEC.loader is not None
_SPEC.loader.exec_module(_det)

_PATCH_KEYS = (
    "severity_band",
    "status_display",
    "explain_summary",
    "investigate_data_view",
    "investigate_dql",
    "investigate_kuery",
    "investigate_url",
    "investigate_time_from",
    "investigate_time_to",
    "investigate_steps",
    "investigation_playbook_version",
)


def _request(
    url: str,
    method: str = "GET",
    data: Optional[Dict[str, Any]] = None,
    auth: Optional[Tuple[str, str]] = None,
    timeout: int = 120,
) -> Tuple[Any, int]:
    body = json.dumps(data).encode("utf-8") if data is not None else None
    req = urllib.request.Request(url, data=body, method=method)
    req.add_header("Content-Type", "application/json")
    if auth:
        token = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode("ascii")
        req.add_header("Authorization", f"Basic {token}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return (json.loads(raw) if raw else {}), resp.status
    except urllib.error.HTTPError as e:
        err = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {e.code} for {url}: {err}") from e
    except OSError as e:
        raise RuntimeError(f"Network error for {url}: {e}") from e


def _build_patch(alert: Dict[str, Any], rules: Dict[str, Any]) -> Dict[str, Any]:
    doc = dict(alert)
    _det.with_lifecycle_fields(doc)
    doc.update(_det.investigation_hints_for_alert(doc, rules))
    _det.enrich_alert_presentation(doc)
    return {k: doc[k] for k in _PATCH_KEYS if k in doc}


def main() -> int:
    parser = argparse.ArgumentParser(description="Backfill alert presentation + investigation hints")
    parser.add_argument(
        "--opensearch",
        default=os.getenv("OPENSEARCH_HOST", "http://localhost:9200"),
        help="OpenSearch base URL",
    )
    parser.add_argument(
        "--rules",
        type=Path,
        default=_ROOT / "detector" / "rules.json",
        help="Path to rules.json (same format as detector)",
    )
    parser.add_argument("--batch-size", type=int, default=250, help="Scroll page size")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Count matching documents only; do not write updates",
    )
    parser.add_argument(
        "--user",
        default=os.getenv("OPENSEARCH_USER") or os.getenv("DETECTOR_OPENSEARCH_USER"),
        help="Basic auth user (optional)",
    )
    parser.add_argument(
        "--password",
        default=os.getenv("OPENSEARCH_PASSWORD") or os.getenv("DETECTOR_OPENSEARCH_PASS"),
        help="Basic auth password (optional)",
    )
    args = parser.parse_args()
    base = args.opensearch.rstrip("/")
    auth = (args.user, args.password) if args.user and args.password else None

    rules_payload = json.loads(args.rules.read_text(encoding="utf-8"))
    rules = rules_payload["rules"]
    if not isinstance(rules, dict):
        print("Invalid rules file: missing rules object", file=sys.stderr)
        return 1

    missing_query = {
        "bool": {
            "should": [
                {"bool": {"must_not": {"exists": {"field": "severity_band"}}}},
                {"bool": {"must_not": {"exists": {"field": "explain_summary"}}}},
            ],
            "minimum_should_match": 1,
        }
    }

    if args.dry_run:
        cnt_body = {"query": missing_query}
        try:
            payload, status = _request(f"{base}/alerts-*/_count", method="POST", data=cnt_body, auth=auth)
        except OSError as exc:
            print(f"Cannot reach OpenSearch at {base}: {exc}", file=sys.stderr)
            return 1
        if status != 200:
            print(f"Count failed: {status} {payload}", file=sys.stderr)
            return 1
        total = payload.get("count", 0)
        print(f"Dry run: {total} alert documents missing severity_band and/or explain_summary.")
        return 0

    first_url = f"{base}/alerts-*/_search?scroll=5m"
    first_body = {
        "size": args.batch_size,
        "query": missing_query,
        "_source": True,
        "sort": ["_doc"],
    }
    payload, status = _request(first_url, method="POST", data=first_body, auth=auth)
    if status != 200:
        print(f"Search failed: {status}", file=sys.stderr)
        return 1

    scroll_id = payload.get("_scroll_id")
    hits: List[Dict[str, Any]] = payload.get("hits", {}).get("hits", [])
    updated = 0
    errors = 0

    def process_batch(batch: List[Dict[str, Any]]) -> None:
        nonlocal updated, errors
        for hit in batch:
            idx = hit["_index"]
            doc_id = hit["_id"]
            src = hit.get("_source") or {}
            try:
                patch = _build_patch(src, rules)
                up_url = f"{base}/{idx}/_update/{doc_id}"
                _request(up_url, method="POST", data={"doc": patch}, auth=auth, timeout=60)
                updated += 1
            except Exception as exc:
                errors += 1
                print(f"  skip {doc_id}: {exc}", file=sys.stderr)

    while hits:
        process_batch(hits)
        if updated and updated % 500 == 0:
            print(f"  … updated {updated}")
        if not scroll_id:
            break
        scroll_body = {"scroll": "5m", "scroll_id": scroll_id}
        payload, status = _request(f"{base}/_search/scroll", method="POST", data=scroll_body, auth=auth)
        if status != 200:
            print(f"Scroll failed: {status}", file=sys.stderr)
            break
        scroll_id = payload.get("_scroll_id")
        hits = payload.get("hits", {}).get("hits", [])

    if scroll_id:
        try:
            _request(f"{base}/_search/scroll", method="DELETE", data={"scroll_id": [scroll_id]}, auth=auth)
        except Exception:
            pass

    print(f"Done. Updated={updated} errors={errors}")
    print("Re-run your curl or refresh Discover; newest documents should include the patched fields.")
    return 0 if errors == 0 else 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        raise SystemExit(130)
