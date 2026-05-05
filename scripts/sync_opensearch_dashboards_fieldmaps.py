#!/usr/bin/env python3
"""
Sync OpenSearch Dashboards when alert indices use keyword fields (e.g. `severity`) at top level
instead of `text` + `severity.keyword`, and when log index patterns are missing new fields
(e.g. `site` on device-logs) because the data view was never refreshed.

This script is read-only to OpenSearch data indices; it only updates Dashboards **saved objects**
(index-pattern + visualization + saved searches) via the local Dashboards API.

Saved searches bound to **device-logs-*** use **site.keyword** / **scenario_mode.keyword** in table
columns so Discover doc-value fetch does not hit **text** mappings (which produce shard failures).

Usage:
  python3 scripts/sync_opensearch_dashboards_fieldmaps.py
  python3 scripts/sync_opensearch_dashboards_fieldmaps.py --dashboards-url http://127.0.0.1:5601 --dry-run
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Tuple


def _request(
    url: str,
    method: str = "GET",
    data: Any = None,
    headers: Dict[str, str] | None = None,
) -> Tuple[Any, int]:
    h = {
        "osd-xsrf": "true",
        "Content-Type": "application/json",
    }
    if headers:
        h.update(headers)
    body = json.dumps(data).encode("utf-8") if data is not None else None
    req = urllib.request.Request(url, data=body, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            raw = resp.read().decode("utf-8")
            return (json.loads(raw) if raw else {}), resp.status
    except urllib.error.HTTPError as e:
        err = e.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(err) if err else None
        except json.JSONDecodeError:
            parsed = err
        raise RuntimeError(f"HTTP {e.code} for {url}: {parsed}") from e


def _api_fields_for_pattern(base: str, pattern: str) -> List[Dict[str, Any]]:
    url = f"{base}/api/index_patterns/_fields_for_wildcard?pattern={urllib.parse.quote(pattern, safe='')}"
    payload, status = _request(url)
    if status != 200:
        raise RuntimeError(f"fields_for_wildcard failed for {pattern}: HTTP {status}")
    return list(payload.get("fields") or [])


def _field_to_stored(f: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "count": 0,
        "name": f["name"],
        "type": f["type"],
        "esTypes": f.get("esTypes") or [],
        "scripted": False,
        "searchable": f.get("searchable", True),
        "aggregatable": f.get("aggregatable", True),
        "readFromDocValues": f.get("readFromDocValues", True),
    }
    for k in ("subType", "conflictDescriptions"):
        if k in f:
            out[k] = f[k]
    return out


def _merge_index_pattern_fields(
    old_fields_json: str, api_fields: List[Dict[str, Any]]
) -> str:
    old_list: List[Dict[str, Any]] = []
    try:
        old_list = json.loads(old_fields_json) if old_fields_json else []
    except json.JSONDecodeError:
        old_list = []

    fresh = [_field_to_stored(f) for f in api_fields]
    fresh_names = {x["name"] for x in fresh}
    meta_keep = [x for x in old_list if x.get("name", "").startswith("_") and x["name"] not in fresh_names]
    merged = meta_keep + fresh
    merged.sort(key=lambda x: x.get("name") or "")
    return json.dumps(merged)


def _patch_visualization_attrs(attributes: Dict[str, Any]) -> bool:
    """
    - severity.keyword -> severity (plain keyword mapping on alerts).
    - visState only: terms aggregations must use entity.keyword so mixed text/keyword
      entity mappings across alerts-* do not cause shard failures.
    """
    changed = False
    keyword_fixes = (
        ("severity.keyword", "severity"),
        ("rule_id.keyword", "rule_id"),
        ("rule_name.keyword", "rule_name"),
    )
    raw = attributes.get("visState")
    if isinstance(raw, str) and raw:
        new_raw = raw
        for a, b in keyword_fixes:
            if a in new_raw:
                new_raw = new_raw.replace(a, b)
        # Terms on raw `entity` fail on text-mapped shards; use entity.keyword (visState JSON styles).
        for old, new in (
            ('"field":"entity"', '"field":"entity.keyword"'),
            ('"field": "entity"', '"field": "entity.keyword"'),
        ):
            new_raw = new_raw.replace(old, new)
        new_raw = new_raw.replace("entity.keyword.keyword", "entity.keyword")
        # device-logs-*: legacy shards may map site / scenario_mode as text; terms must use .keyword
        for old, new in (
            ('"field":"site"', '"field":"site.keyword"'),
            ('"field": "site"', '"field": "site.keyword"'),
            ('"field":"scenario_mode"', '"field":"scenario_mode.keyword"'),
            ('"field": "scenario_mode"', '"field": "scenario_mode.keyword"'),
        ):
            new_raw = new_raw.replace(old, new)
        new_raw = new_raw.replace("site.keyword.keyword", "site.keyword").replace(
            "scenario_mode.keyword.keyword", "scenario_mode.keyword"
        )
        if new_raw != raw:
            attributes["visState"] = new_raw
            changed = True

    nested = attributes.get("kibanaSavedObjectMeta") or {}
    ss = nested.get("searchSourceJSON")
    if isinstance(ss, str) and ss:
        new_ss = ss
        for a, b in keyword_fixes:
            if a in new_ss:
                new_ss = new_ss.replace(a, b)
        if new_ss != ss:
            nested["searchSourceJSON"] = new_ss
            attributes["kibanaSavedObjectMeta"] = nested
            changed = True

    return changed


def _references_index_pattern(refs: List[Dict[str, Any]], pattern_id: str) -> bool:
    return any(
        r.get("type") == "index-pattern" and r.get("id") == pattern_id for r in (refs or [])
    )


def _patch_saved_search_device_logs_columns(attributes: Dict[str, Any]) -> bool:
    """
    Discover / embedded saved searches fetch doc values using column names. For device-logs-*,
    `site` and `scenario_mode` are mapped as text + .keyword on many shards; requesting the
    bare field hits text and fails with illegal_argument_exception (shard failures).
    """
    cols = attributes.get("columns")
    if not isinstance(cols, list):
        return False
    swap = {"site": "site.keyword", "scenario_mode": "scenario_mode.keyword"}
    new_cols = [swap.get(c, c) for c in cols]
    if new_cols == cols:
        return False
    attributes["columns"] = new_cols
    return True


def patch_saved_searches_device_logs(base: str, dry_run: bool) -> int:
    """Patch saved searches bound to data view `device-logs-*` column lists."""
    import urllib.parse as urlparse

    dev_id, _ = _find_index_pattern(base, "device-logs-*")
    if not dev_id:
        print("  [skip] No index-pattern `device-logs-*`; saved-search column patch skipped.")
        return 0

    page = 1
    per_page = 100
    changed = 0
    while True:
        q = urlparse.urlencode({"type": "search", "page": str(page), "per_page": str(per_page)})
        url = f"{base}/api/saved_objects/_find?{q}"
        payload, status = _request(url)
        if status != 200:
            break
        batch = payload.get("saved_objects") or []
        if not batch:
            break
        for so in batch:
            if not _references_index_pattern(so.get("references") or [], dev_id):
                continue
            attrs = dict(so.get("attributes") or {})
            if not _patch_saved_search_device_logs_columns(attrs):
                continue
            title = attrs.get("title", so.get("id"))
            print(f"  [upd] Saved search `{title}` (device-logs columns)")
            changed += 1
            if dry_run:
                continue
            body = {
                "attributes": attrs,
                "references": so.get("references") or [],
                "migrationVersion": so.get("migrationVersion") or {},
            }
            qu = urlparse.urlencode({"overwrite": "true"})
            u = f"{base}/api/saved_objects/search/{so['id']}?{qu}"
            _, st = _request(u, method="POST", data=body)
            if st not in (200, 201):
                print(f"  [err] POST search {so.get('id')} -> {st}", file=sys.stderr)
        if len(batch) < per_page:
            break
        page += 1
    return changed


def _find_index_pattern(base: str, title: str) -> Tuple[str | None, Dict[str, Any] | None]:
    url = f"{base}/api/saved_objects/_find?type=index-pattern&search_fields=title&search={urllib.parse.quote(title)}&per_page=100"
    payload, status = _request(url)
    if status != 200:
        return None, None
    for obj in payload.get("saved_objects") or []:
        if (obj.get("attributes") or {}).get("title") == title:
            return obj.get("id"), obj
    return None, None


def refresh_index_patterns(base: str, titles: List[str], dry_run: bool) -> int:
    import urllib.parse as urlparse

    updated = 0
    for title in titles:
        ip_id, obj = _find_index_pattern(base, title)
        if not ip_id or not obj:
            print(f"  [skip] No saved index-pattern titled `{title}`")
            continue
        try:
            api_fields = _api_fields_for_pattern(base, title)
        except Exception as exc:
            print(f"  [warn] Could not fetch fields for `{title}`: {exc}")
            continue
        attrs = dict(obj.get("attributes") or {})
        old_fields = attrs.get("fields") or "[]"
        new_fields = _merge_index_pattern_fields(old_fields, api_fields)
        if new_fields == old_fields:
            print(f"  [ok] Index pattern `{title}` fields already up to date.")
            continue
        print(f"  [upd] Index pattern `{title}` ({len(json.loads(new_fields))} fields)")
        updated += 1
        if dry_run:
            continue
        body = {
            "attributes": {
                **attrs,
                "fields": new_fields,
            },
            "references": obj.get("references") or [],
            "migrationVersion": obj.get("migrationVersion") or {},
        }
        q = urlparse.urlencode({"overwrite": "true"})
        url = f"{base}/api/saved_objects/index-pattern/{ip_id}?{q}"
        _, st = _request(url, method="POST", data=body)
        if st not in (200, 201):
            print(f"  [err] POST index-pattern returned {st}", file=sys.stderr)
    return updated


def patch_all_visualizations(base: str, dry_run: bool) -> int:
    import urllib.parse as urlparse

    page = 1
    per_page = 100
    changed = 0
    while True:
        q = urlparse.urlencode(
            {
                "type": "visualization",
                "page": str(page),
                "per_page": str(per_page),
            }
        )
        url = f"{base}/api/saved_objects/_find?{q}"
        payload, status = _request(url)
        if status != 200:
            break
        batch = payload.get("saved_objects") or []
        if not batch:
            break
        for so in batch:
            oid = so.get("id")
            attrs = dict(so.get("attributes") or {})
            if not _patch_visualization_attrs(attrs):
                continue
            title = attrs.get("title", oid)
            print(f"  [upd] Visualization `{title}`")
            changed += 1
            if dry_run:
                continue
            body = {
                "attributes": attrs,
                "references": so.get("references") or [],
                "migrationVersion": so.get("migrationVersion") or {},
            }
            qu = urlparse.urlencode({"overwrite": "true"})
            u2 = f"{base}/api/saved_objects/visualization/{oid}?{qu}"
            _, st = _request(u2, method="POST", data=body)
            if st not in (200, 201):
                print(f"  [err] POST visualization {oid} -> {st}", file=sys.stderr)
        if len(batch) < per_page:
            break
        page += 1
    return changed


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Refresh Dashboards index pattern fields and fix .keyword visualizations"
    )
    parser.add_argument("--dashboards-url", default="http://localhost:5601")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print actions only; do not POST updates",
    )
    args = parser.parse_args()
    base = args.dashboards_url.rstrip("/")

    patterns = [
        "alerts-*",
        "auth-logs-*",
        "device-logs-*",
        "network-logs-*",
        "detector-metrics-*",
    ]

    print("==> Refreshing index pattern field lists (from OpenSearch mappings)")
    try:
        refresh_index_patterns(base, patterns, args.dry_run)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print("==> Patching visualizations (severity.keyword -> severity, etc.)")
    try:
        n = patch_all_visualizations(base, args.dry_run)
        if n == 0 and not args.dry_run:
            print("  (no visualizations needed string updates)")
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print("==> Patching saved searches (device-logs: site / scenario_mode columns -> *.keyword)")
    try:
        ns = patch_saved_searches_device_logs(base, args.dry_run)
        if ns == 0 and not args.dry_run:
            print("  (no device-logs saved searches needed column updates)")
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print("Done. Hard-refresh open dashboard tabs in the browser.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except RuntimeError as e:
        print(f"Error: {e}", file=sys.stderr)
        raise SystemExit(2)
