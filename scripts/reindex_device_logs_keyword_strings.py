#!/usr/bin/env python3
"""
Rebuild device-* indices where `site` or `scenario_mode` is mapped only as `keyword`.
Those shards cannot satisfy aggregations on `site.keyword` / `scenario_mode.keyword`
alongside older indices where OpenSearch used dynamic text + .keyword.

After scripts/setup_indices.py (device template uses text + fields.keyword for site/scenario_mode),
reindex affected indices so every shard shares the same mapping.

Does not modify Dashboards objects (run scripts/sync_opensearch_dashboards_fieldmaps.py after).
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple


def _req(url: str, method: str = "GET", data: Any = None, timeout: int = 600) -> Tuple[Any, int]:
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


def _plain_keyword(prop: Optional[Dict[str, Any]]) -> bool:
    if not prop or not isinstance(prop, dict):
        return False
    return prop.get("type") == "keyword"


def list_device_indices(host: str) -> List[str]:
    url = f"{host.rstrip('/')}/_cat/indices/device-logs-*?h=index&format=json"
    body, code = _req(url)
    if code != 200 or not isinstance(body, list):
        return []
    return sorted(x["index"] for x in body if x.get("index", "").startswith("device-logs-"))


def index_needs_work(host: str, index: str) -> bool:
    url = f"{host.rstrip('/')}/{index}/_mapping"
    body, code = _req(url)
    if code != 200 or not body:
        return False
    for _idx, blob in body.items():
        props = blob.get("mappings", {}).get("properties") or {}
        site = props.get("site")
        scen = props.get("scenario_mode")
        if _plain_keyword(site) or _plain_keyword(scen):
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
    suffix = index[len("device-logs-") :]
    tmp = f"device-logs-migr-str-{suffix}"
    print(f"  Rebuild {index} (site/scenario_mode keyword-only) -> {tmp}")
    if dry_run:
        return
    reindex(host, index, tmp)
    _req(f"{host.rstrip('/')}/{index}", method="DELETE")
    reindex(host, tmp, index)
    _req(f"{host.rstrip('/')}/{tmp}", method="DELETE")
    print(f"    Done {index}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Reindex device-logs-* with plain keyword site/scenario_mode")
    parser.add_argument("--opensearch-host", default="http://localhost:9200")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    host = args.opensearch_host.rstrip("/")

    all_idx = list_device_indices(host)
    todo = [i for i in all_idx if index_needs_work(host, i)]
    if not todo:
        print("No device-logs-* indices need site/scenario_mode multifield rebuild.")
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
    print("Done. Then: python3 scripts/setup_indices.py && python3 scripts/sync_opensearch_dashboards_fieldmaps.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
