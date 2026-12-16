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


def assess_exposure(url: str, headers: dict[str, str] | None, body: str, content_type: str = "",
                    title: str = "", status_code: int | None = 200) -> dict[str, Any]:
    """Assess how strongly an HTTP response proves the expected kind of exposure."""
    kind = detect_kind(url)
    headers_low = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    ctype = (content_type or headers_low.get("content-type", "") or "").lower()
    text_body = body or ""
    low = text_body[:60000].lower()
    title_low = (title or "").lower()
    evidence: list[str] = []

    def result(verdict: str, confidence: int, detected_kind: str | None = None, notes: str = "") -> dict[str, Any]:
        return {
            "verdict": verdict,
            "kind": detected_kind or kind,
            "confidence": int(confidence),
            "evidence": evidence[:8],
            "notes": notes,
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
    if kind in ("archive_file", "backup_file", "document", "data_export"):
        if ctype.startswith(("application/zip", "application/x-rar", "application/x-7z", "application/gzip", "application/pdf",
                             "application/msword", "application/vnd.", "application/octet-stream", "text/csv")) or text_body[:2] == "PK" or text_body[:4] == "%PDF":
            evidence.append(f"File content served (content-type: {ctype or 'unknown'})")
            return result("probable", 65, kind, "File is accessible; sensitivity depends on its contents (not inspected).")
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

    if kind == "camera":
        evidence.append("Camera-related URL pattern matched")
        return result("probable", 55, "camera", "URL matches camera patterns; content markers were not conclusive.")
    if kind in ("env_file", "git_exposure", "database_dump", "database_file", "private_key", "phpinfo",
                "backup_file", "source_map", "service_account_key"):
        evidence.append("Expected file type returned HTTP 200 without matching content signature")
        return result("not_confirmed", 30, notes="A page was returned, but the expected signature was missing (may be a custom 404).")
    evidence.append(f"HTTP {status_code} accessible; no specific exposure signature matched")
    return result("informational", 35, notes="Reachable page; review manually for sensitive content.")
