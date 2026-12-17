"""Exposure change tracking: compare two scans of the same target over time."""

from __future__ import annotations

import time
from typing import Any

from .scoring import enrich_result, validation_info
from .utils import canonicalize_url


def _key(row: dict[str, Any]) -> str:
    return str(row.get("canonical_url") or canonicalize_url(str(row.get("url") or "")) or row.get("url") or "")


def _verification(row: dict[str, Any]) -> dict[str, Any]:
    meta = row.get("metadata") or {}
    verification = meta.get("verification") if isinstance(meta, dict) else None
    return verification if isinstance(verification, dict) else {}


def _verdict(row: dict[str, Any]) -> str:
    validation = validation_info(row)
    if validation.get("verdict"):
        return str(validation.get("verdict"))
    return "unverified" if not row.get("verified_at") else "unknown"


def _brief(row: dict[str, Any]) -> dict[str, Any]:
    enriched = enrich_result(row)
    validation = validation_info(enriched)
    return {
        "url": enriched.get("url") or "",
        "title": enriched.get("title") or enriched.get("page_title") or "",
        "severity": enriched.get("severity") or "low",
        "priority_score": enriched.get("priority_score", 0),
        "priority_label": enriched.get("priority_label") or "low",
        "verdict": _verdict(enriched),
        "validation_kind": validation.get("kind") or "",
        "confidence": validation.get("confidence"),
        "status_code": enriched.get("status_code"),
        "source_kind": enriched.get("source_kind") or "",
    }


def diff_scans(store, old_scan_id: int, new_scan_id: int) -> dict[str, Any]:
    """Computes added, removed and changed findings between two stored scans."""
    old_scan = store.get_scan(old_scan_id)
    new_scan = store.get_scan(new_scan_id)
    old_rows = {_key(row): row for row in store.get_results(old_scan_id)}
    new_rows = {_key(row): row for row in store.get_results(new_scan_id)}

    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    unchanged = 0

    for key, row in new_rows.items():
        if key not in old_rows:
            added.append(_brief(row))
            continue
        old = old_rows[key]
        new_enriched = enrich_result(row)
        old_enriched = enrich_result(old)
        old_v = _verification(old)
        new_v = _verification(row)
        changes: list[dict[str, Any]] = []
        if old.get("status_code") != row.get("status_code"):
            changes.append({"field": "status_code", "from": old.get("status_code"), "to": row.get("status_code")})
        old_verdict, new_verdict = _verdict(old), _verdict(row)
        if old_verdict != new_verdict:
            changes.append({"field": "verdict", "from": old_verdict, "to": new_verdict})
        old_kind = str(validation_info(old).get("kind") or "")
        new_kind = str(validation_info(row).get("kind") or "")
        if old_kind != new_kind:
            changes.append({"field": "validation_kind", "from": old_kind, "to": new_kind})
        old_hash = str(old_v.get("content_sha256") or "")
        new_hash = str(new_v.get("content_sha256") or "")
        if old_hash and new_hash and old_hash != new_hash:
            changes.append({"field": "content_sha256", "from": old_hash[:16], "to": new_hash[:16]})
        old_sev = str(old_enriched.get("severity") or "low")
        new_sev = str(new_enriched.get("severity") or "low")
        if old_sev != new_sev:
            changes.append({"field": "severity", "from": old_sev, "to": new_sev})
        old_conf = validation_info(old).get("confidence")
        new_conf = validation_info(row).get("confidence")
        if old_conf is not None and new_conf is not None and old_conf != new_conf:
            changes.append({"field": "confidence", "from": old_conf, "to": new_conf})
        if changes:
            entry = _brief(new_enriched)
            entry["previous"] = {
                "severity": old_sev,
                "priority_score": old_enriched.get("priority_score", 0),
                "priority_label": old_enriched.get("priority_label") or "low",
                "verdict": old_verdict,
                "status_code": old.get("status_code"),
            }
            entry["changes"] = changes
            changed.append(entry)
        else:
            unchanged += 1

    for key, row in old_rows.items():
        if key not in new_rows:
            removed.append(_brief(row))

    def _sort_key(entry: dict[str, Any]) -> tuple[int, str]:
        return (-int(entry.get("priority_score") or 0), str(entry.get("url") or ""))

    added.sort(key=_sort_key)
    changed.sort(key=_sort_key)
    removed.sort(key=_sort_key)
    important_added = [
        entry for entry in added
        if entry.get("severity") in ("high", "critical")
        or entry.get("priority_label") in ("high", "critical")
        or entry.get("verdict") == "confirmed"
    ]
    important_changed = [
        entry for entry in changed
        if entry.get("severity") in ("high", "critical")
        and (
            any(change.get("field") == "verdict" and change.get("to") in ("confirmed", "probable") for change in entry.get("changes", []))
            or any(change.get("field") == "severity" for change in entry.get("changes", []))
        )
    ]
    return {
        "old_scan_id": old_scan_id,
        "new_scan_id": new_scan_id,
        "old_created_at": old_scan.get("created_at") if old_scan else None,
        "new_created_at": new_scan.get("created_at") if new_scan else None,
        "target": (new_scan or {}).get("target") or (old_scan or {}).get("target") or "",
        "generated_at": time.time(),
        "summary": {
            "added": len(added),
            "removed": len(removed),
            "changed": len(changed),
            "unchanged": unchanged,
            "old_total": len(old_rows),
            "new_total": len(new_rows),
            "important_added": len(important_added),
            "important_changed": len(important_changed),
        },
        "added": added,
        "removed": removed,
        "changed": changed,
    }


def has_important_changes(diff: dict[str, Any] | None) -> bool:
    if not diff:
        return False
    summary = diff.get("summary") or {}
    return bool(summary.get("important_added") or summary.get("important_changed"))


__all__ = ["diff_scans", "has_important_changes"]
