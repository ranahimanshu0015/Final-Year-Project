#!/usr/bin/env python3
"""
Rebuild alerts-* indices whose `entity` field is mapped only as `keyword` so they match the
alerts-template multifield (text + entity.keyword). Without this, dashboards that aggregate
on `entity.keyword` miss documents on those shards.

Requires alerts-template from scripts/setup_indices.py (entity as text + fields.keyword).

Safe for local/demo stacks; rewrites indices in place via temporary alerts-* names.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple


def _req(url: str, method: str = "GET", data: Any = None, timeout: int = 300) -> Tuple[Any, int]:
    body = json.dumps(data).encode("utf-8") if data is not None else None
    req = urllib.request.Request(url, data=body, method=method, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode()
            return (json.loads(raw) if raw else {}), resp.status
    except urllib.error.HTTPError as e:
        err = e.read().decode()
        try:
            return json.loads(err), e.code
        except json.JSONDecodeError:
            return None, e.code


def _entity_mapping(props: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    ent = props.get("entity")
    return ent if isinstance(ent, dict) else None


def _needs_rebuild(ent: Dict[str, Any]) -> bool:
    """True if entity is plain keyword (no text multifield)."""
    if ent.get("type") != "keyword":
        return False
    return True


def list_alerts_indices(host: str) -> List[str]:
    url = f"{host.rstrip('/')}/_cat/indices/alerts-*?h=index&format=json"
    body, code = _req(url)
    if code != 200 or not isinstance(body, list):
        return []
    return sorted(x["index"] for x in body if x.get("index", "").startswith("alerts-"))


def index_needs_work(host: str, index: str) -> bool:
    url = f"{host.rstrip('/')}/{index}/_mapping"
    body, code = _req(url)
    if code != 200 or not body:
        return False
    for _idx, blob in body.items():
        props = blob.get("mappings", {}).get("properties") or {}
        ent = _entity_mapping(props)
        if ent and _needs_rebuild(ent):
            return True
    return False


def reindex(host: str, source: str, dest: str) -> None:
    url = f"{host.rstrip('/')}/_reindex?wait_for_completion=true"
    payload = {"source": {"index": source}, "dest": {"index": dest}}
    body, code = _req(url, method="POST", data=payload, timeout=600)
    if code not in (200, 201):
        raise RuntimeError(f"Reindex {source} -> {dest}: HTTP {code} {body}")
    if body and body.get("failures"):
        raise RuntimeError(f"Reindex failures: {body['failures']}")


def repair_one(host: str, index: str, dry_run: bool) -> None:
    if not index_needs_work(host, index):
        return
    suffix = index[len("alerts-") :]
    tmp = f"alerts-migr-entity-{suffix}"
    print(f"  Rebuild {index} (entity is keyword-only) -> temp {tmp}")
    if dry_run:
        return
    reindex(host, index, tmp)
    _req(f"{host.rstrip('/')}/{index}", method="DELETE")
    reindex(host, tmp, index)
    _req(f"{host.rstrip('/')}/{tmp}", method="DELETE")
    print(f"    Done {index}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Reindex alerts-* indices with keyword-only entity field")
    parser.add_argument("--opensearch-host", default="http://localhost:9200")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    host = args.opensearch_host.rstrip("/")

    indices = list_alerts_indices(host)
    todo = [i for i in indices if index_needs_work(host, i)]
    if not todo:
        print("No alerts-* indices need entity multifield rebuild.")
        return 0
    print(f"Will rebuild {len(todo)} index(es): {', '.join(todo)}")
    if args.dry_run:
        print("Dry run only.")
        return 0
    for i in todo:
        try:
            repair_one(host, i, dry_run=False)
        except Exception as exc:
            print(f"Error on {i}: {exc}", file=sys.stderr)
            return 1
    print("Rebuild finished. Run: python3 scripts/sync_opensearch_dashboards_fieldmaps.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
