"""CVE extraction and verification against authoritative sources.

A CVE ID appearing in a search result does NOT prove that a target is vulnerable.
This module helps users separate facts from noise:

  * NVD API 2.0      -> does the CVE record exist? CVSS score/severity, description
  * CISA KEV catalog -> is it known to be exploited in the wild?
  * FIRST EPSS API   -> exploitation probability score/percentile
  * Context check    -> is the result an advisory/database page ("reference") or a
                        page on another site that merely mentions the CVE ("mention")?

All lookups are cached under <workspace>/cache/cve_cache.json (7 days).
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import urlsplit

import requests

CVE_RE = re.compile(r"\bCVE-(\d{4})-(\d{4,7})\b", re.I)
USER_AGENT = "DorkHit/1.3 (+https://github.com/kadirkayacan)"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
CACHE_TTL = 7 * 24 * 3600
KEV_TTL = 24 * 3600

# Sites whose primary purpose is publishing CVE/advisory data. A hit here is a
# reference document, not evidence that the scanned target is vulnerable.
REFERENCE_DOMAINS = {
    "nvd.nist.gov", "nvd.mitre.org", "cve.org", "cve.mitre.org", "cveawg.mitre.org",
    "exploit-db.com", "github.com", "githubusercontent.com", "gitlab.com",
    "security.snyk.io", "snyk.io", "vulners.com", "cvedetails.com", "first.org",
    "cisa.gov", "packetstormsecurity.com", "vuldb.com", "rapid7.com", "tenable.com",
    "wiz.io", "opencve.io", "securityvulnerability.io", "cvefeed.io", "vulmon.com",
    "cxsecurity.com", "0day.today", "exploit-db.com", "advisories.gitlab.com",
    "ubuntu.com", "debian.org", "redhat.com", "oracle.com", "microsoft.com",
    "chromereleases.googleblog.com", "seclists.org", "openwall.com", "huntr.com",
    "hackerone.com", "bugcrowd.com", "cert.org", "kb.cert.org", "us-cert.cisa.gov",
}

_lock = threading.Lock()
_nvd_last_call = 0.0
_kev_memory: dict[str, tuple[float, dict[str, dict[str, Any]]]] = {}
_cache_memory: dict[str, dict[str, Any]] = {}


def _cfg_get(config: Any, path: str, default: Any = None) -> Any:
    if config is None:
        return default
    try:
        if hasattr(config, "get"):
            value = config.get(path, default)
            return default if value is None else value
    except Exception:
        pass
    if isinstance(config, dict):
        node: Any = config
        for part in path.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node
    return default


def _cfg_secret(config: Any, key: str) -> str:
    try:
        if config is not None and hasattr(config, "secret"):
            value = str(config.secret(f"keys.{key}") or "").strip()
            if value:
                return value
    except Exception:
        pass
    value = _cfg_get(config, f"keys.{key}", "")
    return str(value or "").strip()


def _cache_path(config: Any) -> Path:
    if config is not None and hasattr(config, "cache_dir"):
        return Path(config.cache_dir) / "cve_cache.json"
    env = os.environ.get("DORKHIT_HOME")
    base = Path(env).expanduser() if env else Path.home() / ".dorkhit"
    return base / "cache" / "cve_cache.json"


def normalize_cve(value: str) -> str:
    match = CVE_RE.search(str(value or ""))
    if not match:
        return ""
    return f"CVE-{match.group(1)}-{match.group(2)}".upper()


def extract_cves(text: str) -> list[str]:
    """Returns unique, upper-cased CVE IDs in first-seen order."""
    if not text:
        return []
    seen: set[str] = set()
    ordered: list[str] = []
    for match in CVE_RE.finditer(str(text)):
        cve = f"CVE-{match.group(1)}-{match.group(2)}".upper()
        if cve not in seen:
            seen.add(cve)
            ordered.append(cve)
            if len(ordered) >= 50:
                break
    return ordered


def is_reference_result(domain: str, url: str = "") -> bool:
    host = (domain or urlsplit(url or "").hostname or "").lower().strip(".")
    if not host and url:
        try:
            host = (urlsplit(url).hostname or "").lower()
        except ValueError:
            host = ""
    for ref in REFERENCE_DOMAINS:
        if host == ref or host.endswith("." + ref):
            return True
    return False


def classify_context(domain: str, url: str = "") -> str:
    return "reference" if is_reference_result(domain, url) else "mention"


def _http_json(url: str, *, params: dict[str, str] | None = None, headers: dict[str, str] | None = None,
               timeout: float = 15.0) -> tuple[Any, str]:
    request_headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        request_headers.update(headers)
    try:
        response = requests.get(url, params=params, headers=request_headers, timeout=timeout)
    except requests.RequestException as exc:
        return None, f"{type(exc).__name__}: {exc}"[:160]
    if response.status_code == 404:
        return None, "not_found"
    if response.status_code == 403:
        return None, "forbidden"
    if response.status_code == 429:
        return None, "rate_limited"
    if response.status_code >= 400:
        return None, f"HTTP {response.status_code}"
    try:
        return response.json(), ""
    except ValueError:
        return None, "invalid JSON"


def _load_cache(config: Any) -> dict[str, Any]:
    path = str(_cache_path(config))
    with _lock:
        if path in _cache_memory:
            return _cache_memory[path]
    data: dict[str, Any] = {}
    try:
        file_path = Path(path)
        if file_path.exists():
            raw = json.loads(file_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                data = raw
    except (OSError, ValueError):
        data = {}
    with _lock:
        _cache_memory[path] = data
    return data


def _save_cache(config: Any) -> None:
    path = Path(_cache_path(config))
    with _lock:
        payload = json.dumps(_cache_memory.get(str(path), {}), ensure_ascii=False, indent=1, sort_keys=True)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(payload, encoding="utf-8")
        tmp.replace(path)
    except OSError:
        pass


def clear_cache(config: Any = None) -> None:
    path_str = str(_cache_path(config))
    with _lock:
        _cache_memory.pop(path_str, None)
    try:
        file_path = Path(path_str)
        if file_path.exists():
            file_path.unlink()
    except OSError:
        pass


def _kev_lookup(cve_id: str, config: Any) -> tuple[bool | None, dict[str, Any]]:
    """Returns (kev_flag, entry). kev_flag is None when the KEV feed is unavailable."""
    path = _cache_path(config).parent / "cisa_kev.json"
    key = str(path)
    now = time.time()
    feed: dict[str, dict[str, Any]] | None = None
    with _lock:
        cached = _kev_memory.get(key)
    if cached and now - cached[0] < KEV_TTL:
        feed = cached[1]
    if feed is None:
        try:
            if path.exists():
                raw = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(raw, dict) and now - float(raw.get("ts", 0)) < KEV_TTL and isinstance(raw.get("data"), dict):
                    feed = raw["data"]
        except (OSError, ValueError):
            feed = None
    if feed is None:
        payload, error = _http_json(KEV_URL, timeout=20.0)
        if isinstance(payload, dict) and isinstance(payload.get("vulnerabilities"), list):
            feed = {}
            for item in payload["vulnerabilities"]:
                if not isinstance(item, dict) or not item.get("cveID"):
                    continue
                feed[str(item["cveID"]).upper()] = {
                    "vendor": item.get("vendorProject", ""),
                    "product": item.get("product", ""),
                    "name": item.get("vulnerabilityName", ""),
                    "date_added": item.get("dateAdded", ""),
                    "ransomware": item.get("knownRansomwareCampaignUse", ""),
                    "required_action": item.get("requiredAction", ""),
                }
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                tmp = path.with_suffix(".tmp")
                tmp.write_text(json.dumps({"ts": now, "data": feed}, ensure_ascii=False), encoding="utf-8")
                tmp.replace(path)
            except OSError:
                pass
        elif path.exists():
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(raw.get("data"), dict):
                    feed = raw["data"]
            except (OSError, ValueError):
                feed = None
    if feed is None:
        return None, {}
    with _lock:
        _kev_memory[key] = (now, feed)
    entry = feed.get(cve_id)
    return (entry is not None), (entry or {})


def _epss_lookup(cve_id: str, timeout: float = 12.0) -> tuple[float | None, float | None, str]:
    payload, error = _http_json(EPSS_URL, params={"cve": cve_id}, timeout=timeout)
    if isinstance(payload, dict) and isinstance(payload.get("data"), list) and payload["data"]:
        row = payload["data"][0]
        try:
            return float(row.get("epss")), float(row.get("percentile")), ""
        except (TypeError, ValueError):
            return None, None, "invalid EPSS data"
    return None, None, error


def _nvd_lookup(cve_id: str, config: Any, *, polite: bool = True, timeout: float = 15.0) -> tuple[dict[str, Any] | None, str]:
    global _nvd_last_call
    api_key = _cfg_secret(config, "nvd_api_key")
    if polite:
        interval = 1.1 if api_key else 6.2
        with _lock:
            wait = interval - (time.time() - _nvd_last_call)
        if wait > 0:
            time.sleep(min(wait, 8.0))
    headers = {"apiKey": api_key} if api_key else None
    if polite:
        with _lock:
            _nvd_last_call = time.time()
    payload, error = _http_json(NVD_URL, params={"cveId": cve_id}, headers=headers, timeout=timeout)
    if payload is None:
        return None, error
    vulns = payload.get("vulnerabilities") if isinstance(payload, dict) else None
    if not vulns:
        return {"exists": False}, ""
    try:
        cve = vulns[0].get("cve") or {}
    except (AttributeError, IndexError):
        return {"exists": False}, ""
    descriptions = cve.get("descriptions") or []
    description = ""
    for desc in descriptions:
        if isinstance(desc, dict) and desc.get("lang") == "en":
            description = str(desc.get("value") or "")
            break
    if not description and descriptions and isinstance(descriptions[0], dict):
        description = str(descriptions[0].get("value") or "")
    metrics = cve.get("metrics") or {}
    score: float | None = None
    severity: str | None = None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if entries and isinstance(entries[0], dict):
            data = (entries[0].get("cvssData") or {})
            try:
                score = float(data.get("baseScore")) if data.get("baseScore") is not None else None
            except (TypeError, ValueError):
                score = None
            severity = str(entries[0].get("baseSeverity") or data.get("baseSeverity") or "") or None
            if score is not None:
                break
    if score is not None and not severity:
        severity = "critical" if score >= 9.0 else "high" if score >= 7.0 else "medium" if score >= 4.0 else "low"
    return {
        "exists": True,
        "description": description[:600],
        "cvss_score": score,
        "severity": (severity or "").lower() or None,
        "published": str(cve.get("published") or ""),
        "nvd_status": str(cve.get("vulnStatus") or ""),
    }, ""


def verify_cve(cve_id: str, config: Any = None, *, refresh: bool = False, polite: bool = True,
               timeout: float = 15.0) -> dict[str, Any]:
    """Looks up one CVE ID and returns a structured, cached verification result."""
    normalized = normalize_cve(cve_id)
    if not normalized:
        return {
            "id": str(cve_id), "valid_format": False, "exists": None, "nvd_status": "invalid",
            "verification": "invalid", "error": "Not a valid CVE identifier (expected CVE-YYYY-NNNN)",
            "kev": None, "epss": None, "epss_percentile": None, "cvss_score": None, "severity": None,
            "description": "", "published": "", "kev_vendor": "", "kev_product": "", "kev_name": "",
            "kev_ransomware": "", "nvd_url": "", "fetched_at": "",
        }
    now = time.time()
    cache = _load_cache(config)
    if not refresh and isinstance(cache.get(normalized), dict):
        cached = cache[normalized]
        if now - float(cached.get("ts", 0)) < CACHE_TTL and isinstance(cached.get("data"), dict):
            data = dict(cached["data"])
            data["cached"] = True
            return data

    nvd, nvd_error = _nvd_lookup(normalized, config, polite=polite, timeout=timeout)
    exists: bool | None = None
    nvd_status = "error"
    description = ""
    score: float | None = None
    severity: str | None = None
    published = ""
    if nvd is not None:
        exists = bool(nvd.get("exists"))
        nvd_status = "found" if exists else "not_found"
        description = str(nvd.get("description") or "")
        score = nvd.get("cvss_score")
        severity = nvd.get("severity")
        published = str(nvd.get("published") or "")
    kev_flag, kev_entry = _kev_lookup(normalized, config)
    epss, percentile, _epss_error = _epss_lookup(normalized, timeout=min(timeout, 10.0))

    if nvd_status == "found":
        verification = "verified" if not kev_flag else "verified_known_exploited"
    elif nvd_status == "not_found":
        verification = "not_found"
    else:
        verification = "unverified"
    data: dict[str, Any] = {
        "id": normalized,
        "valid_format": True,
        "exists": exists,
        "nvd_status": nvd_status,
        "verification": verification,
        "description": description,
        "cvss_score": score,
        "severity": severity,
        "published": published,
        "kev": kev_flag,
        "kev_vendor": kev_entry.get("vendor", "") if kev_entry else "",
        "kev_product": kev_entry.get("product", "") if kev_entry else "",
        "kev_name": kev_entry.get("name", "") if kev_entry else "",
        "kev_ransomware": kev_entry.get("ransomware", "") if kev_entry else "",
        "kev_date_added": kev_entry.get("date_added", "") if kev_entry else "",
        "epss": round(epss, 5) if epss is not None else None,
        "epss_percentile": round(percentile, 5) if percentile is not None else None,
        "nvd_url": f"https://nvd.nist.gov/vuln/detail/{normalized}",
        "fetched_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "error": nvd_error if nvd is None else "",
        "cached": False,
    }
    cache[normalized] = {"ts": now, "data": {k: v for k, v in data.items() if k != "cached"}}
    _save_cache(config)
    return data


def verify_cves(cve_ids: Iterable[str], config: Any = None, *, refresh: bool = False,
                progress: Callable[[str, dict[str, Any]], None] | None = None, polite: bool = True) -> list[dict[str, Any]]:
    """Verifies a list of CVE IDs (deduplicated, order preserved)."""
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for raw in cve_ids:
        normalized = normalize_cve(raw)
        key = normalized or str(raw).upper()
        if key in seen:
            continue
        seen.add(key)
        result = verify_cve(raw, config, refresh=refresh, polite=polite)
        out.append(result)
        if progress:
            try:
                progress(result.get("id", key), result)
            except Exception:
                pass
    return out


def build_cve_report(results: Iterable[dict[str, Any]], config: Any = None, *, refresh: bool = False,
                     max_cves: int = 20, polite: bool = True) -> dict[str, Any]:
    """Extracts CVEs from stored result rows, verifies them and classifies context."""
    mentions: dict[str, list[dict[str, Any]]] = {}
    for row in results:
        meta = row.get("metadata") or {}
        verification = meta.get("verification") if isinstance(meta, dict) else {}
        pieces = [row.get("url") or "", row.get("title") or "", row.get("snippet") or "", row.get("page_title") or ""]
        if isinstance(verification, dict):
            pieces.extend(str(x) for x in (verification.get("cves") or []))
            validation = verification.get("validation")
            if isinstance(validation, dict):
                pieces.extend(str(x) for x in (validation.get("evidence") or []))
        cves = extract_cves(" ".join(pieces))
        for cve in cves:
            mentions.setdefault(cve, []).append({
                "result_id": row.get("id"),
                "url": row.get("url") or "",
                "domain": row.get("domain") or "",
                "context": classify_context(str(row.get("domain") or ""), str(row.get("url") or "")),
            })
    ordered = sorted(mentions, key=lambda c: (-len(mentions[c]), c))[:max(0, max_cves)]
    entries: list[dict[str, Any]] = []
    for cve in ordered:
        verified = verify_cve(cve, config, refresh=refresh, polite=polite)
        contexts = sorted({m["context"] for m in mentions[cve]})
        entries.append({
            "id": cve,
            "verification": verified,
            "mention_count": len(mentions[cve]),
            "contexts": contexts,
            "mentions": mentions[cve][:10],
        })
    summary = {
        "unique_cves": len(entries),
        "verified_in_nvd": sum(1 for e in entries if e["verification"].get("exists") is True),
        "not_found_in_nvd": sum(1 for e in entries if e["verification"].get("exists") is False),
        "unverified": sum(1 for e in entries if e["verification"].get("exists") is None),
        "known_exploited": sum(1 for e in entries if e["verification"].get("kev") is True),
        "reference_only": sum(1 for e in entries if e["contexts"] == ["reference"]),
        "mentioned_on_other_pages": sum(1 for e in entries if "mention" in e["contexts"]),
        "note": "A CVE mention in a search result is not proof that the referenced site is vulnerable.",
    }
    return {"summary": summary, "cves": entries}


def enrich_scan_cves(store: Any, scan_id: int, config: Any = None, *, refresh: bool = False,
                     polite: bool = True) -> dict[str, Any]:
    """Computes CVE verification for a stored scan and returns summary + entries."""
    rows = store.get_results(scan_id)
    report = build_cve_report(rows, config, refresh=refresh, max_cves=20, polite=polite)
    return report
