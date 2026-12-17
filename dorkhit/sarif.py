"""SARIF 2.1.0 export for integrating DorkHit findings with security tooling."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import __developer_handle__, __version__
from .scoring import enrich_result, validation_info

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
PROJECT_URL = "https://github.com/KadirKayacan/DorkHit"


def _clean_text(value: Any, limit: int = 400) -> str:
    text = " ".join(str(value or "").split())
    if len(text) <= limit:
        return text
    return text[: max(0, limit - 1)].rstrip() + "…"


def _fingerprint(url: str) -> str:
    return hashlib.sha256(str(url or "").encode("utf-8", "ignore")).hexdigest()


def _level_and_kind(verdict: str, severity: str) -> tuple[str, str]:
    if verdict in ("not_confirmed", "error"):
        return "none", "informational"
    if verdict == "confirmed":
        return ("error" if severity in ("critical", "high") else "warning"), "fail"
    if verdict == "probable":
        return ("error" if severity == "critical" else "warning"), "review"
    return "note", "review"


def build_sarif(data: dict[str, Any]) -> dict[str, Any]:
    """Builds a SARIF 2.1.0 document from a report data dictionary."""
    scan = data.get("scan") or {}
    stats = data.get("stats") or {}
    raw_results = data.get("results") or []
    rules: dict[str, dict[str, Any]] = {}
    rule_indices: dict[str, int] = {}
    sarif_results: list[dict[str, Any]] = []

    for item in raw_results:
        row = enrich_result(item)
        validation = validation_info(row)
        verdict = str(validation.get("verdict") or ("unverified" if not row.get("verified_at") else "unknown"))
        kind = str(validation.get("kind") or "unverified")
        severity = str(row.get("severity") or "low")
        level, sarif_kind = _level_and_kind(verdict, severity)
        rule_id = f"dorkhit/{kind}"
        if rule_id not in rules:
            rule_indices[rule_id] = len(rules)
            rules[rule_id] = {
                "id": rule_id,
                "name": kind.replace("_", " ").title(),
                "shortDescription": {"text": f"DorkHit {kind.replace('_', ' ')} exposure check"},
                "fullDescription": {
                    "text": (
                        "DorkHit matched a public URL using target-scoped dorking and verified the "
                        "response content. A verdict is evidence-based: confirmed/probable findings "
                        "should be reviewed before remediation. Secret values are never included."
                    )
                },
                "defaultConfiguration": {"level": level if level != "none" else "note"},
                "help": {"text": "Validate the location manually and remove public exposure or rotate exposed secrets."},
                "properties": {"tags": ["security", "osint", kind], "precision": "evidence-based"},
            }
        url = str(row.get("url") or "")
        try:
            parsed = urlsplit(url)
            uri = parsed.geturl() if parsed.scheme in ("http", "https") else url
        except ValueError:
            uri = url
        title = row.get("title") or row.get("page_title") or uri
        confidence = validation.get("confidence")
        message_parts = [f"{title}: {verdict.upper()} ({kind})"]
        if confidence is not None:
            message_parts.append(f"confidence {confidence}%")
        message_parts.append(f"risk {row.get('risk_level', severity)}")
        message_parts.append(f"priority {row.get('priority_score', 0)}/100")
        evidence = validation.get("evidence") or []
        if evidence:
            message_parts.append("evidence: " + "; ".join(str(e) for e in evidence[:4]))
        query_text = ""
        meta = row.get("metadata") if isinstance(row.get("metadata"), dict) else {}
        if meta.get("query"):
            query_text = str(meta.get("query"))
        seen = meta.get("seen_in") or ([row.get("engine")] if row.get("engine") else [])
        properties: dict[str, Any] = {
            "url": url,
            "severity": severity,
            "riskLevel": row.get("risk_level", severity),
            "priorityScore": row.get("priority_score", 0),
            "priorityLabel": row.get("priority_label", "low"),
            "remediation": row.get("remediation", ""),
            "verdict": verdict,
            "validationKind": kind,
            "confidence": confidence,
            "httpStatus": row.get("status_code"),
            "contentType": row.get("content_type") or "",
            "sources": list(seen),
            "query": query_text,
            "evidence": [str(e) for e in evidence[:6]],
            "developer": __developer_handle__,
        }
        result_obj: dict[str, Any] = {
            "ruleId": rule_id,
            "ruleIndex": rule_indices[rule_id],
            "level": level,
            "kind": sarif_kind,
            "message": {"text": _clean_text(" · ".join(message_parts), 800)},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri, "description": {"text": "Matched public URL"}},
                }
            }],
            "partialFingerprints": {
                "dorkhitUrlHash": _fingerprint(row.get("canonical_url") or url),
            },
            "properties": properties,
        }
        sarif_results.append(result_obj)

    driver = {
        "name": "DorkHit",
        "version": __version__,
        "semanticVersion": __version__,
        "informationUri": PROJECT_URL,
        "organization": __developer_handle__,
        "rules": list(rules.values()),
    }
    run: dict[str, Any] = {
        "tool": {"driver": driver},
        "automationDetails": {"id": f"dorkhit/scan/{scan.get('id', 'unknown')}"},
        "results": sarif_results,
        "properties": {
            "scanId": scan.get("id"),
            "target": scan.get("target") or "",
            "profile": scan.get("profile") or "",
            "generatedBy": f"DorkHit {__version__} ({__developer_handle__})",
            "stats": {
                "uniqueResults": stats.get("unique_results", len(sarif_results)),
                "validation": stats.get("validation") or {},
                "severity": stats.get("severity") or {},
            },
        },
    }
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [run],
    }


def render_sarif(data: dict[str, Any]) -> str:
    return json.dumps(build_sarif(data), ensure_ascii=False, indent=2, default=str) + "\n"


def export_sarif(data: dict[str, Any], path: Path) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_sarif(data), encoding="utf-8")
    return str(path)


__all__ = ["SARIF_SCHEMA", "SARIF_VERSION", "build_sarif", "render_sarif", "export_sarif"]
