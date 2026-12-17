"""Finding validation: turns a raw search hit into an evidence-based assessment.

This is a read-only, conservative classifier. It never prints secret values; it only
reports which kinds of indicators were observed. Results are labelled with one of
five verdicts so users can separate proof from noise:

  confirmed      Strong content signature matches the expected exposure type
  probable       Behaviour/type matches, but content-level proof is limited
  informational  Page is accessible but is not itself a vulnerability (e.g. login form)
  not_confirmed  Soft-404, block page, or response does not match the expected type
  error          Request failed; no claim is made either way
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from .false_positive import is_placeholder_value
from .fileanalysis import analyse_file_content, finding_labels

VERDICTS = ("confirmed", "probable", "informational", "not_confirmed", "error")

_SECRET_PATTERNS = [
    ("private_key", "Private key block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    ("aws_access_key", "AWS access key pattern", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("aws_secret", "AWS secret assignment", re.compile(r"aws_secret_access_key\s*[=:]\s*['\"]?[A-Za-z0-9/+=]{20,}", re.I)),
    ("jwt", "JWT-shaped token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}")),
    ("slack_token", "Slack token pattern", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("github_token", "GitHub token pattern", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}")),
    ("stripe_key", "Stripe live key pattern", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{12,}")),
    ("google_api_key", "Google API key pattern", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("sendgrid_key", "SendGrid key pattern", re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}")),
    ("openai_key", "OpenAI-style key pattern", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}")),
]

_ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]{2,}\s*=\s*[^\s#]{1,}", re.M)
_SQL_RE = re.compile(r"\b(?:CREATE TABLE|INSERT INTO|DROP TABLE)\b", re.I)
_LOG_LINE_RE = re.compile(r"^\s*\[?\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}", re.M)

_BLOCK_MARKERS = (
    "just a moment...", "attention required! | cloudflare", "checking your browser",
    "access denied", "request blocked", "ddos-guard", "enable javascript and cookies to continue",
)


def detect_kind(url: str) -> str:
    """Classify a URL into an expected exposure kind (used as a validation hint)."""
    try:
        parts = urlsplit(url or "")
    except ValueError:
        return "generic"
    host = (parts.hostname or "").lower()
    path = (parts.path or "").lower()
    full = (host + path + "?" + (parts.query or "")).lower()
    name = path.rsplit("/", 1)[-1]

    if name.startswith(".env") or "/.env" in path:
        return "env_file"
    if "/.git/config" in path or path.endswith("/.git/head") or "/.git/" in path:
        return "git_exposure"
    if name.endswith((".sql", ".sql.gz", ".sql.zip", ".dump", ".dmp")) or "backup.sql" in full:
        return "database_dump"
    if name.endswith((".pem", ".key", ".p12", ".pfx", ".jks")) or "id_rsa" in name or "authorized_keys" in name:
        return "private_key"
    if name.endswith(".map"):
        return "source_map"
    if "phpinfo" in full:
        return "phpinfo"
    if name in (".htpasswd", "htpasswd") or ".htpasswd" in path:
        return "htpasswd"
    if any(h in host for h in ("s3.amazonaws.com", "storage.googleapis.com", "blob.core.windows.net", "digitaloceanspaces.com")):
        return "cloud_bucket"
    if any(x in full for x in ("swagger", "openapi", "/api-docs", "/v2/api-docs", "/v3/api-docs")):
        return "api_docs"
    if "graphql" in path or "graphiql" in path:
        return "graphql"
    if any(x in full for x in ("actuator/env", "actuator/heapdump", "actuator/mappings")):
        return "actuator"
    if any(x in full for x in (".well-known/openid-configuration", "jwks.json")):
        return "auth_config"
    if any(x in full for x in ("/server-status", "nginx_status")):
        return "server_status"
    if any(x in full for x in ("mjpg", "mjpeg", "axis-cgi", "video.cgi", "videostream", "snapshot.jpg",
                                "/view/view.shtml", "/view/index.shtml", "webcam", "/camera", "/cam/",
                                "rpc2_login", "doc/page/login.asp", "dvr", "nvr")):
        return "camera"
    if name.endswith((".bak", ".old", ".orig", ".backup", ".bkf", ".bkp", ".swp", ".tmp")) or name.endswith("~"):
        return "backup_file"
    if name.endswith((".log", ".log.1", ".log.old")):
        return "log_file"
    if name.endswith((".ini", ".cfg", ".conf", ".cnf", ".yml", ".yaml", ".toml", ".properties")) or "wp-config" in name:
        return "config_file"
    if name.endswith((".json", ".xml")) and any(x in path for x in ("config", "credential", "secret", "settings", "firebase", "service-account")):
        return "config_file"
    if name.endswith((".sqlite", ".sqlite3", ".db", ".mdb", ".dbf", ".accdb")):
        return "database_file"
    if name.endswith((".zip", ".rar", ".7z", ".tar", ".tar.gz", ".tgz", ".gz", ".bz2", ".xz")):
        return "archive_file"
    if name.endswith((".csv", ".tsv")) and any(x in name for x in ("user", "pass", "mail", "member", "customer", "employee", "export", "backup", "data")):
        return "data_export"
    if name.endswith((".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt", ".rtf")):
        return "document"
    if any(x in full for x in ("wp-admin", "wp-login", "adminlogin", "admin/login", "/login", "/signin", "cpanel", "webmail", "phpmyadmin", "adminer")):
        return "login_page"
    if name.endswith((".php", ".asp", ".aspx", ".jsp", ".do", ".action")):
        return "web_script"
    return "generic"


def _page_looks_blocked(title: str, body: str, content_type: str) -> str:
    low_title = (title or "").strip().lower()
    low_body = (body or "")[:6000].lower()
    if low_title in ("404 not found", "404", "page not found", "error 404", "not found", "403 forbidden", "access denied"):
        return f"soft-404 / error page title ({low_title})"
    if "text/html" in (content_type or "").lower() or "<html" in low_body[:500]:
        for marker in _BLOCK_MARKERS:
            if marker in low_body:
                return "block/challenge page detected"
        if ("page not found" in low_body or "the requested url was not found" in low_body
                or "404 not found" in low_body) and len(low_body) < 3000:
            return "soft-404 page body detected"
    return ""


def expected_query_terms(query: str) -> list[str]:
    """Extracts content-checkable terms (excluding site/domain operators) from a dork query."""
    if not query:
        return []
    try:
        from .query import extract_query_info
        info = extract_query_info(query)
    except Exception:
        return []
    terms: list[str] = []
    raw_terms = list(info.phrases) + list(info.intext_terms) + list(info.intitle_terms) + list(info.keywords)
    skip = set(info.sites) | set(info.excluded_sites)
    for raw in raw_terms:
        term = str(raw or "").strip().strip('"').lower()
        if len(term) < 3 or term in ("or", "and"):
            continue
        if any(site and (term == site or site in term) for site in skip):
            continue
        if term in info.filetypes:
            continue
        if term not in terms:
            terms.append(term)
    return terms[:8]


def _query_relevance(query: str, body_low: str, title_low: str, url_low: str) -> dict[str, Any]:
    terms = expected_query_terms(query)
    haystack = " ".join((body_low, title_low, url_low))
    matched = [term for term in terms if term in haystack]
    return {
        "expected_terms": terms,
        "matched_terms": matched,
        "matched": len(matched),
        "total": len(terms),
        "ratio": round(len(matched) / len(terms), 2) if terms else 0.0,
    }


def assess_exposure(url: str, headers: dict[str, str] | None, body: str, content_type: str = "",
                    title: str = "", status_code: int | None = 200,
                    expected_query: str = "", raw_bytes: bytes | None = None) -> dict[str, Any]:
    """Assess how strongly an HTTP response proves the expected kind of exposure."""
    kind = detect_kind(url)
    headers_low = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    ctype = (content_type or headers_low.get("content-type", "") or "").lower()
    text_body = body or ""
    low = text_body[:60000].lower()
    title_low = (title or "").lower()
    evidence: list[str] = []

    relevance = _query_relevance(expected_query, low, title_low, (url or "").lower()) if expected_query else {
        "expected_terms": [], "matched_terms": [], "matched": 0, "total": 0, "ratio": 0.0,
    }
    file_analysis = analyse_file_content(
        url, raw_bytes=raw_bytes, body_text=text_body, content_type=ctype,
    )

    def result(verdict: str, confidence: int, detected_kind: str | None = None, notes: str = "") -> dict[str, Any]:
        return {
            "verdict": verdict,
            "kind": detected_kind or kind,
            "confidence": int(confidence),
            "evidence": evidence[:10],
            "notes": notes,
            "query_relevance": relevance,
            "file_analysis": file_analysis,
        }

    if status_code is None:
        evidence.append("Request failed; no response to validate")
        return result("error", 0, notes="Could not fetch the URL for validation.")
    if status_code in (401, 407, 451):
        evidence.append(f"HTTP {status_code}: authentication or legal restriction")
        return result("not_confirmed", 15)

    # --- strong content signatures (checked before soft-404 heuristics) ---
    if _SECRET_PATTERNS[0][2].search(text_body) or _SECRET_PATTERNS[1][2].search(text_body) or _SECRET_PATTERNS[2][2].search(text_body):
        for _, label, pattern in _SECRET_PATTERNS:
            if pattern.search(text_body):
                evidence.append(f"{label} detected (value hidden)")
        return result("confirmed", 95, "private_key" if _SECRET_PATTERNS[0][2].search(text_body) else "cloud_credentials",
                      "Remove the exposed material immediately; treat any keys as compromised.")

    auth_config = kind == "auth_config" and ("issuer" in low or "jwks_uri" in low or '"keys"' in low)
    if auth_config:
        evidence.append("OpenID/OAuth metadata or JWKS document served")
        return result("confirmed", 85, "auth_config", "Public by design in many setups; check whether extra endpoints/keys are exposed.")

    if kind == "git_exposure":
        if re.search(r"\[core\]", text_body) and ("repositoryformatversion" in low or "filemode" in low or "bare =" in low):
            evidence.append("Git config signature ([core], repositoryformatversion) detected")
            return result("confirmed", 95, "git_exposure", "Source repository may be downloadable; check /.git/HEAD and objects.")
        if re.search(r"^ref:\s+refs/heads/", text_body, re.M) or re.match(r"^[0-9a-f]{40}\s*$", text_body.strip()):
            evidence.append("Git HEAD ref/hash detected")
            return result("confirmed", 90, "git_exposure")

    if ("index of" in title_low or "index of" in low[:3000]) and ("parent directory" in low or "directory listing for" in low):
        evidence.append("Directory listing signature (Index of / Parent Directory) detected")
        return result("confirmed", 88, "directory_listing", "Directory contents are publicly listed.")

    if kind == "phpinfo" and ("phpinfo()" in low or ("php version" in low and "php license" in low)):
        evidence.append("phpinfo() output signature detected")
        return result("confirmed", 90, "phpinfo", "Exposed phpinfo leaks paths, modules and environment details.")

    if kind == "env_file":
        env_lines = _ENV_LINE_RE.findall(text_body)
        if len(env_lines) >= 2 and "<html" not in low[:800]:
            env_values = []
            for match in re.finditer(r"(?m)^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]{2,}\s*=\s*([^\s#]+)", text_body):
                env_values.append(match.group(1).strip().strip("'\""))
            if env_values and all(is_placeholder_value(v) for v in env_values):
                evidence.append(
                    f"{len(env_lines)} environment variable assignments detected but values are placeholder-like (values hidden)"
                )
                return result("not_confirmed", 35, "env_file",
                              "Placeholder/example values do not prove a real exposure.")
            evidence.append(f"{len(env_lines)} environment variable assignments detected (values hidden)")
            return result("confirmed", 92, "env_file", "Environment file is publicly readable; rotate exposed credentials.")
    if ("DB_NAME" in text_body and "DB_PASSWORD" in text_body) or ("table_prefix" in text_body and "DB_HOST" in text_body):
        evidence.append("WordPress database configuration constants detected")
        return result("confirmed", 92, "config_file", "Database credentials look exposed; rotate them.")
    if kind in ("database_dump", "database_file"):
        if _SQL_RE.search(text_body):
            evidence.append("SQL dump statements detected (CREATE TABLE/INSERT INTO)")
            return result("confirmed", 90, "database_dump", "Database contents may be downloadable.")
        if text_body.startswith("SQLite format 3") or "sqlite format 3" in low[:32]:
            evidence.append("SQLite database file signature detected")
            return result("confirmed", 90, "database_file")
    if '"type"' in low and '"service_account"' in low and '"private_key"' in low:
        evidence.append("Google service-account JSON structure detected (key hidden)")
        return result("confirmed", 94, "service_account_key", "Service account key is exposed; revoke and rotate it.")
    if kind == "source_map" and '"mappings"' in low and '"sources"' in low:
        evidence.append("JavaScript source map structure detected")
        return result("confirmed", 85, "source_map", "Source map exposes original source code; review for secrets and endpoints.")
    if "bud1" == text_body[:4].lower() and kind not in ("document",):
        evidence.append(".DS_Store magic (Bud1) detected")
        return result("confirmed", 85, "metadata_file")
    fa_type = str(file_analysis.get("file_type") or "")
    if file_analysis.get("analyzed") and file_analysis.get("findings"):
        labels = finding_labels(file_analysis, limit=5)
        label_text = "; ".join(labels) if labels else "sensitive data"
        strong_file = int(file_analysis.get("strong_count") or 0) > 0
        is_document = fa_type in ("pdf", "docx", "xlsx")
        detected_kind = "sensitive_document" if is_document else "sensitive_config"
        if strong_file:
            evidence.append(
                f"{fa_type.upper()} content analysis: {label_text} detected (values hidden)"
            )
            return result(
                "confirmed", max(88, int(file_analysis.get("confidence") or 0)), detected_kind,
                "Sensitive data found inside file content; remove public access and rotate exposed secrets.",
            )
        if int(file_analysis.get("medium_count") or 0) > 0:
            evidence.append(
                f"{fa_type.upper()} content analysis: {label_text} detected (values hidden)"
            )
            return result(
                "probable", max(70, int(file_analysis.get("confidence") or 0)), detected_kind,
                "Potential sensitive or personal data found inside file content; review manually.",
            )
    if file_analysis.get("placeholder_only") and (kind in ("config_file", "env_file", "generic", "web_script") or fa_type in ("json", "xml", "config")):
        evidence.append(
            f"{fa_type.upper()} content contains only placeholder-like sensitive values (values hidden)"
        )
        return result("not_confirmed", 35, kind,
                      "Placeholder/example values do not prove a real exposure.")
    if kind in ("archive_file", "backup_file", "document", "data_export"):
        if ctype.startswith(("application/zip", "application/x-rar", "application/x-7z", "application/gzip", "application/pdf",
                             "application/msword", "application/vnd.", "application/octet-stream", "text/csv")) or text_body[:2] == "PK" or text_body[:4] == "%PDF":
            evidence.append(f"File content served (content-type: {ctype or 'unknown'})")
            return result("probable", 65, kind, "File is accessible; sensitivity depends on its contents (deep analysis applied where supported).")
    if kind in ("config_file", "web_script", "generic") or not kind:
        secret_hits = []
        for _, label, pattern in _SECRET_PATTERNS[3:]:
            if pattern.search(text_body):
                secret_hits.append(label)
        if secret_hits:
            evidence.append("; ".join(secret_hits) + " detected (values hidden)")
            return result("probable", 72, "sensitive_config", "Token-like values found; confirm whether they are live credentials.")
    if kind == "log_file":
        log_lines = _LOG_LINE_RE.findall(text_body)
        if len(log_lines) >= 2 and "<html" not in low[:500]:
            evidence.append(f"{len(log_lines)} timestamped log lines detected")
            return result("probable", 70, "log_file", "Log file is readable; review for tokens, paths and personal data.")
    if kind == "server_status" and ("apache server status" in low or "server version" in low or "total accesses" in low):
        evidence.append("Server status page signature detected")
        return result("confirmed", 85, "server_status")
    if kind == "actuator":
        if any(x in low for x in ('"activeprofiles"', '"propertySources"', '"heapdump"', '"mappings"')):
            evidence.append("Spring Boot Actuator JSON structure detected")
            return result("confirmed", 88, "actuator", "Actuator endpoints can leak configuration and secrets.")
    if kind == "api_docs":
        if "swagger-ui" in low or '"openapi"' in low or '"swagger"' in low or "redoc" in low:
            evidence.append("API documentation UI/schema detected")
            return result("confirmed", 75, "api_docs", "Public API docs; check for unauthenticated endpoints and keys.")
    if kind == "graphql":
        if "graphiql" in low or "graphql playground" in low or "graphql" in title_low:
            evidence.append("GraphQL UI/endpoint page detected")
            return result("probable", 65, "graphql", "Check whether introspection and mutations are exposed without auth.")
    if kind == "cloud_bucket":
        if "<listbucketresult" in low or "<enumerationresults" in low or '"kind": "storage#objects"' in low or '"kind":"storage#objects"' in low:
            evidence.append("Cloud storage bucket listing XML/JSON detected")
            return result("confirmed", 88, "cloud_bucket",
                          "Publicly listable bucket; review object names for sensitive data and restrict access.")
        if status_code == 403 or "accessdenied" in low or "access denied" in low:
            evidence.append("Bucket denies anonymous listing")
            return result("not_confirmed", 20, "cloud_bucket")
    if kind == "htpasswd":
        if re.search(r"^[^\s:]{1,64}:\$(?:apr1|2[aby]|1|5|6)\$", text_body, re.M) or re.search(r"^[^\s:]{1,64}:\{SHA\}", text_body, re.M):
            evidence.append("htpasswd hash entries detected (values hidden)")
            return result("confirmed", 88, "htpasswd",
                          "Exposed htpasswd hashes can be cracked offline; remove the file from public access.")
    if kind in ("config_file", "backup_file", "web_script", "generic"):
        assignments = _ENV_LINE_RE.findall(text_body)
        sensitive_names = re.findall(r"(?im)^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*(?:PASS|SECRET|TOKEN|KEY|CREDENTIAL)[A-Za-z0-9_]*)\s*=", text_body)
        if len(assignments) >= 2 and sensitive_names and "<html" not in low[:800]:
            evidence.append(f"{len(assignments)} configuration assignments with sensitive key names detected (values hidden)")
            return result("confirmed", 84, "sensitive_config",
                          "Configuration values with credential-like names are exposed; rotate them.")
        json_secret_keys = re.findall(
            r'"[A-Za-z0-9_-]*(?:password|passwd|secret|api[_-]?key|access[_-]?token|private[_-]?key|client[_-]?secret)[A-Za-z0-9_-]*"\s*:',
            low,
        )
        if len(json_secret_keys) >= 2:
            evidence.append(f"{len(json_secret_keys)} sensitive JSON keys detected (values hidden)")
            return result("probable", 74, "sensitive_config",
                          "JSON contains credential-like keys; confirm whether values are live.")
    if kind == "camera" or any(x in title_low for x in ("network camera", "live view", "ip camera", "webcam", "hikvision", "dahua", "dvr", "nvr", "axis")):
        if ctype.startswith(("image/jpeg", "image/png", "multipart/x-mixed-replace", "video/")) or any(
                x in low for x in ("mjpg", "multipart/x-mixed-replace", "video.cgi", "axis-cgi/mjpg", "videostream.cgi", ".mjpg")):
            evidence.append("Camera stream/image response detected")
            return result("confirmed", 80, "camera", "Publicly reachable camera feed; check ownership and access controls.")
        if any(x in low for x in ("live view", "network camera", "hikvision", "dahua", "ip camera", "webcam", "dvr", "nvr", "axis")):
            evidence.append("Camera interface markers detected in page")
            return result("probable", 68, "camera", "Camera web interface found; default credentials/exposure require manual verification.")
    if kind == "login_page" and re.search(r"<input[^>]+type=[\"']?password", low):
        evidence.append("Password form detected")
        return result("informational", 55, "login_page", "This is a login page, not a vulnerability by itself.")

    # --- negative signals (soft-404, WAF, block pages) ---
    blocked = _page_looks_blocked(title, text_body, ctype)
    if blocked:
        evidence.append(blocked)
        return result("not_confirmed", 10, notes="Response looks like an error or block page, not the expected exposure.")
    if status_code >= 400:
        evidence.append(f"HTTP {status_code} response")
        return result("not_confirmed", 15, notes="Non-success status; content was not validated as an exposure.")

    # --- content-based verification against the matched dork terms ---
    if relevance["total"] and relevance["matched"]:
        evidence.append(
            f"Matched {relevance['matched']}/{relevance['total']} expected query term(s) in page content"
        )
        if kind in ("generic", "web_script"):
            return result("probable", 66, kind,
                          "Page content matches the dork's expected terms; review manually for sensitive exposure.")

    if kind == "camera":
        evidence.append("Camera-related URL pattern matched")
        return result("probable", 55, "camera", "URL matches camera patterns; content markers were not conclusive.")
    if kind in ("env_file", "git_exposure", "database_dump", "database_file", "private_key", "phpinfo",
                "backup_file", "source_map", "service_account_key"):
        evidence.append("Expected file type returned HTTP 200 without matching content signature")
        return result("not_confirmed", 30, notes="A page was returned, but the expected signature was missing (may be a custom 404).")
    evidence.append(f"HTTP {status_code} accessible; no specific exposure signature matched")
    return result("informational", 35, notes="Reachable page; review manually for sensitive content.")
