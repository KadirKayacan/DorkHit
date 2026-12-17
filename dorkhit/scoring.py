"""Finding severity and priority scoring.

Combines the originating dork severity, verification verdict/confidence and the
type of exposure into a deterministic severity level and 0-100 priority score.
"""

from __future__ import annotations

from typing import Any

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
_SEVERITY_BY_RANK = {1: "low", 2: "medium", 3: "high", 4: "critical"}

CRITICAL_KINDS = {
    "private_key", "cloud_credentials", "service_account_key", "env_file",
    "database_dump", "database_file", "sensitive_config", "htpasswd",
    "git_exposure", "cloud_bucket",
}
HIGH_KINDS = {
    "directory_listing", "phpinfo", "actuator", "server_status", "camera",
    "source_map", "auth_config", "backup_file", "log_file", "config_file",
    "data_export",
}

_VERDICT_BONUS = {
    "confirmed": 30,
    "probable": 20,
    "informational": 5,
    "unverified": 3,
    "not_confirmed": 0,
    "error": 0,
}


def normalize_severity(value: Any, default: str = "medium") -> str:
    text = str(value or "").strip().lower()
    return text if text in SEVERITY_RANK else default


def severity_rank(value: Any) -> int:
    return SEVERITY_RANK.get(normalize_severity(value), 2)


def max_severity(*values: Any) -> str:
    best = "low"
    best_rank = 1
    for value in values:
        rank = severity_rank(value) if value else 0
        if rank > best_rank:
            best_rank = rank
            best = normalize_severity(value)
    return best


def _verification(row: dict[str, Any]) -> dict[str, Any]:
    meta = row.get("metadata") or {}
    verification = meta.get("verification") if isinstance(meta, dict) else None
    return verification if isinstance(verification, dict) else {}


def validation_info(row: dict[str, Any]) -> dict[str, Any]:
    verification = _verification(row)
    validation = verification.get("validation")
    return validation if isinstance(validation, dict) else {}


def base_severity(row: dict[str, Any], query_severity: str | None = None) -> str:
    meta = row.get("metadata") or {}
    meta_sev = meta.get("severity") or meta.get("query_severity") if isinstance(meta, dict) else None
    return max_severity(query_severity, meta_sev, "medium")


def effective_severity(row: dict[str, Any], query_severity: str | None = None) -> str:
    """Severity after validation: confirmed exposures can escalate, non-findings downgrade."""
    base = base_severity(row, query_severity)
    validation = validation_info(row)
    verdict = str(validation.get("verdict") or ("unverified" if not row.get("verified_at") else "unknown"))
    kind = str(validation.get("kind") or "")
    if verdict in ("not_confirmed", "error"):
        return "low"
    if verdict == "confirmed":
        if kind in CRITICAL_KINDS or base == "critical":
            return "critical"
        if kind in HIGH_KINDS or base in ("high", "medium"):
            return "high"
        return base
    if verdict == "probable":
        if kind in CRITICAL_KINDS and severity_rank(base) >= 3:
            return "high"
        if kind in HIGH_KINDS and severity_rank(base) >= 2:
            return "high" if base == "medium" else base
    return base


def priority_score(row: dict[str, Any], query_severity: str | None = None) -> int:
    severity = effective_severity(row, query_severity)
    validation = validation_info(row)
    verdict = str(validation.get("verdict") or ("unverified" if not row.get("verified_at") else "unknown"))
    kind = str(validation.get("kind") or "")
    score = {1: 5, 2: 20, 3: 35, 4: 50}[severity_rank(severity)]
    score += _VERDICT_BONUS.get(verdict, 0)
    try:
        confidence = float(validation.get("confidence") or 0)
    except (TypeError, ValueError):
        confidence = 0.0
    score += int(round(max(0.0, min(100.0, confidence)) * 0.15))
    if kind in CRITICAL_KINDS and verdict in ("confirmed", "probable"):
        score += 8
    elif kind in HIGH_KINDS and verdict in ("confirmed", "probable"):
        score += 4
    if row.get("verified_at") and row.get("status_code") and 200 <= int(row["status_code"]) < 400:
        score += 5
    return max(0, min(100, int(score)))


def priority_label(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 35:
        return "medium"
    return "low"


def enrich_result(row: dict[str, Any], query_severity: str | None = None) -> dict[str, Any]:
    """Returns a shallow copy with severity/priority fields added."""
    data = dict(row)
    severity = effective_severity(data, query_severity)
    score = priority_score(data, query_severity)
    data["severity"] = severity
    data["query_severity"] = max_severity(query_severity, (data.get("metadata") or {}).get("severity") if isinstance(data.get("metadata"), dict) else None, "medium")
    data["priority_score"] = score
    data["priority_label"] = priority_label(score)
    try:
        from .remediation import remediation_for
        data["risk_level"] = severity
        data["remediation"] = remediation_for(data)
    except Exception:
        data.setdefault("risk_level", severity)
        data.setdefault("remediation", "")
    return data


__all__ = [
    "SEVERITY_RANK", "normalize_severity", "severity_rank", "max_severity",
    "base_severity", "effective_severity", "priority_score", "priority_label",
    "enrich_result", "validation_info", "CRITICAL_KINDS", "HIGH_KINDS",
]
