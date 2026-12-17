"""Risk-level and remediation guidance for DorkHit findings."""

from __future__ import annotations

from typing import Any

_REMEDIATION: dict[str, str] = {
    "env_file": "Remove the exposed environment file from public access, rotate every credential it contains, and add deny rules at the web server/WAF.",
    "cloud_credentials": "Revoke and rotate the exposed cloud keys immediately, audit CloudTrail/access logs for abuse, and remove the file or secret from the public endpoint.",
    "private_key": "Revoke and rotate the exposed private key/certificate now, remove the file from public access, and inspect systems that trusted it.",
    "service_account_key": "Delete/revoke the exposed service-account key, rotate credentials, restrict IAM permissions and remove the public file.",
    "git_exposure": "Block /.git/* at the web server, remove repository metadata from the web root, and rotate any secrets present in Git history.",
    "database_dump": "Remove the database dump from public access immediately, rotate database credentials, and check logs for unauthorized downloads.",
    "database_file": "Remove the exposed database file from public access, rotate database credentials and review access logs for data exfiltration.",
    "sensitive_config": "Remove the exposed configuration/structured file from public access, rotate credentials/API keys, and restrict files to authenticated access.",
    "sensitive_document": "Remove confidential documents/upload directories from public access, restrict directory listings, and notify data owners if personal data is exposed.",
    "cloud_bucket": "Disable public bucket listing/objects, review ACL/bucket policies and audit whether sensitive objects were downloaded.",
    "htpasswd": "Remove the .htpasswd file from public access, rotate the user passwords, and block dotfiles at the web server.",
    "directory_listing": "Disable directory indexing (e.g. Options -Indexes / autoindex off) and remove sensitive files from publicly served directories.",
    "phpinfo": "Remove or restrict phpinfo pages, disable display_errors in production and review exposed environment/path details.",
    "source_map": "Remove .map files from production or restrict access, and review original source for secrets and internal endpoints.",
    "actuator": "Restrict Spring Boot Actuator endpoints to authenticated internal access and rotate any exposed configuration/secrets.",
    "api_docs": "Review whether API documentation should be public, add authentication to sensitive endpoints/non-public APIs and check for exposed keys.",
    "server_status": "Restrict server-status/statistics pages to localhost/administrators and review them for internal hostnames/IPs.",
    "camera": "Restrict camera/NVR interfaces to trusted networks, change default credentials and require authentication.",
    "auth_config": "Confirm whether public OIDC/JWKS metadata is intended; avoid exposing extra configuration or keys publicly.",
    "backup_file": "Remove backup files from the web root, block backup extensions and review content for credentials or customer data.",
    "log_file": "Remove log files from public access, rotate any tokens/credentials found in logs and restrict log directories.",
    "config_file": "Remove or restrict the public configuration file, rotate any credentials it contains and audit for sensitive settings.",
    "data_export": "Remove the exported data file from public access, assess whether personal data was exposed and follow breach-notification policy if required.",
    "graphql": "Disable introspection/playground in production when not needed, enforce authentication/authorization and add query-complexity limits.",
    "login_page": "Reachable login/admin page; harden with MFA, rate limiting, strong password policy and default-credential review.",
    "metadata_file": "Remove metadata files (e.g. .DS_Store) from public web roots and block dotfiles.",
    "document": "Reachability alone is not a vulnerability; confirm the document is intended to be public and remove or redirect it to the login wall if not.",
    "archive_file": "Reachability alone is not a vulnerability; confirm the archive is intended to be public and review its contents before publishing.",
    "generic": "Reachable page; verify whether it should be public and remove any unnecessary exposed information.",
}

_DEFAULT_REMEDIATION = "Review the finding manually, remove the resource from public access if not intended, and rotate any exposed credentials."


def remediation_for(row: dict[str, Any]) -> str:
    """Returns concrete remediation guidance for an enriched/raw result row."""
    meta = row.get("metadata") or {}
    verification = meta.get("verification") if isinstance(meta, dict) else None
    validation = verification.get("validation") if isinstance(verification, dict) else None
    validation = validation if isinstance(validation, dict) else {}
    verdict = str(validation.get("verdict") or ("unverified" if not row.get("verified_at") else "unknown"))
    kind = str(validation.get("kind") or "")
    if verdict == "not_confirmed":
        return "Not confirmed as an exposure; re-test after changes or review manually if the URL should not be reachable."
    if verdict == "error":
        return "Verification failed; fetch the URL manually or adjust timeout/proxy settings and re-run verification."
    advice = _REMEDIATION.get(kind)
    if not advice:
        # Map common validation kind families.
        if "config" in kind:
            advice = _REMEDIATION["config_file"]
        elif "document" in kind or "file" in kind:
            advice = _REMEDIATION["document"]
        else:
            advice = _DEFAULT_REMEDIATION
    if verdict == "probable":
        return "Review manually — " + advice[0].lower() + advice[1:]
    if verdict in ("informational", "unverified", "unknown"):
        if kind in ("login_page", "generic", "document", "archive_file", "config_file", "graphql", "api_docs", "auth_config"):
            return advice
        return "No confirmed exposure yet; " + advice[0].lower() + advice[1:]
    return advice


def risk_level_for(row: dict[str, Any]) -> str:
    return str(row.get("severity") or "low")


__all__ = ["remediation_for", "risk_level_for"]
