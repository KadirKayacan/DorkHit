"""False-positive reduction helpers: placeholder detection and wildcard/soft-404 control probes."""

from __future__ import annotations

import difflib
import hashlib
import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import requests

from .utils import random_ua

_PLACEHOLDER_LITERALS = {
    "changeme", "change_me", "change-me", "replace_me", "replaceme", "your_api_key",
    "your-api-key", "your_password", "your-password", "your_secret", "your-secret",
    "example", "example_value", "examplevalue", "placeholder", "dummy", "sample",
    "todo", "fixme", "none", "null", "nil", "undefined", "true", "false", "yes", "no",
    "test", "testing", "secret", "password", "apikey", "api_key", "token", "xxxx",
    "xxxxxxxx", "********", "<redacted>", "redacted", "notset", "not_set",
}
_PLACEHOLDER_HINTS = (
    "changeme", "change_me", "change-me", "replace", "placeholder", "example", "dummy",
    "sample", "your_", "your-", "insert_", "enter_", "todo", "fixme", "redacted",
)
_SENSITIVE_STRONG_CATEGORIES = {"private_key", "aws_access_key", "aws_secret", "jwt", "slack_token",
                                "github_token", "stripe_key", "google_api_key", "sendgrid_key",
                                "openai_key", "connection_string"}


def is_placeholder_value(value: Any) -> bool:
    """True for obvious example/placeholder secret values that should not confirm a leak."""
    text = str(value or "").strip().strip("'\"")
    if not text:
        return True
    low = text.lower()
    if low in _PLACEHOLDER_LITERALS:
        return True
    if any(hint in low for hint in _PLACEHOLDER_HINTS):
        return True
    if re.fullmatch(r"(?:x+|\*+|-+|\.+|_+)", low):
        return True
    if low.startswith(("<", "${", "{{", "[", "%(")) and low.endswith((">", "}", "}}", "]", ")")):
        return True
    if re.fullmatch(r"(.)\1{5,}", text):
        return True
    if len(text) < 3:
        return True
    return False


def _normalize_text(text: str) -> str:
    low = (text or "").lower()
    low = re.sub(r"\s+", " ", low)
    return low.strip()[:16000]


def text_similarity(left: str, right: str) -> float:
    a = _normalize_text(left)
    b = _normalize_text(right)
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    if a == b:
        return 1.0
    # Fast length-ratio guard before SequenceMatcher.
    ratio = min(len(a), len(b)) / max(len(a), len(b))
    if ratio < 0.25:
        return round(0.2 * ratio, 4)
    return round(difflib.SequenceMatcher(None, a[:10000], b[:10000]).ratio(), 4)


def control_url_for(url: str) -> str:
    """Builds a deterministic nonexistent control URL in the same path/extension."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    path = parts.path or "/"
    directory, _, name = path.rpartition("/")
    directory = directory or ""
    suffix = ""
    base_name = name
    if "." in name:
        candidate = "." + name.rsplit(".", 1)[-1].lower()
        if 1 < len(candidate) <= 9 and re.fullmatch(r"\.[a-z0-9]+", candidate):
            suffix = candidate
            base_name = name[: -(len(candidate))]
    digest = hashlib.sha1((parts.netloc + parts.path).encode("utf-8", "ignore")).hexdigest()[:8]
    control_name = f".dorkhit-control-{digest}{suffix}"
    control_path = f"{directory}/{control_name}" if directory else f"/{control_name}"
    return urlunsplit((parts.scheme or "https", parts.netloc, control_path, "", ""))


def fetch_control(url: str, timeout: float = 10.0, insecure: bool = False,
                  max_bytes: int = 65536) -> dict[str, Any]:
    """Read-only GET of the control URL; never raises."""
    control_url = control_url_for(url)
    info: dict[str, Any] = {
        "control_url": control_url,
        "status_code": None,
        "final_url": "",
        "text": "",
        "content_type": "",
        "headers": {},
        "error": "",
    }
    if not control_url:
        info["error"] = "no control URL"
        return info
    try:
        response = requests.get(
            control_url, timeout=(5, timeout), allow_redirects=True, stream=True,
            headers={
                "User-Agent": random_ua(),
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.7",
                "Accept-Language": "en-US,en;q=0.9",
            },
            verify=not insecure,
        )
        info["status_code"] = int(response.status_code)
        info["final_url"] = getattr(response, "url", control_url)
        info["content_type"] = (response.headers.get("Content-Type") or "").split(";")[0].strip()
        chunks: list[bytes] = []
        total = 0
        for chunk in response.iter_content(chunk_size=8192):
            if not chunk:
                continue
            chunks.append(chunk)
            total += len(chunk)
            if total >= max_bytes:
                break
        text = b"".join(chunks).decode(getattr(response, "encoding", None) or "utf-8", "ignore")
        info["text"] = text
        info["headers"] = {str(k).lower(): str(v) for k, v in response.headers.items()}
        try:
            response.close()
        except Exception:
            pass
    except Exception as exc:
        info["error"] = f"{type(exc).__name__}: {exc}"[:180]
    return info


def _template_similarity(candidate_url: str, candidate_body: str, control_url: str, control_body: str) -> tuple[float, bool]:
    """Compares bodies after replacing each URL path with a placeholder (reflected soft-404 detection)."""
    try:
        c_path = urlsplit(candidate_url).path or ""
        k_path = urlsplit(control_url).path or ""
    except ValueError:
        return 0.0, False
    c_low = (candidate_body or "").lower()
    k_low = (control_body or "").lower()
    reflected_c = bool(c_path and len(c_path) > 2 and (c_path.lower() in c_low or c_path.lower().lstrip("/") in c_low))
    reflected_k = bool(k_path and len(k_path) > 2 and (k_path.lower() in k_low or k_path.lower().lstrip("/") in k_low))
    if not (reflected_c and reflected_k):
        return 0.0, False
    left = re.sub(re.escape(c_path), "__CONTROL_PATH__", candidate_body or "", flags=re.I)
    right = re.sub(re.escape(k_path), "__CONTROL_PATH__", control_body or "", flags=re.I)
    return text_similarity(left, right), True


def evaluate_control(candidate_url: str, candidate_body: str, candidate_validation: dict[str, Any],
                     control: dict[str, Any], control_validation: dict[str, Any] | None = None) -> dict[str, Any]:
    """Decides whether a candidate finding is a wildcard/soft-404 false positive."""
    status = control.get("status_code") if isinstance(control, dict) else None
    details: dict[str, Any] = {
        "checked": bool(control) and not control.get("error") and status is not None,
        "suppressed": False,
        "reason": "",
        "control_url": control.get("control_url", "") if isinstance(control, dict) else "",
        "control_status": status,
        "similarity": 0.0,
        "template_similarity": 0.0,
        "reflected_soft_404": False,
        "control_verdict": "",
        "control_kind": "",
        "error": control.get("error", "") if isinstance(control, dict) else "no control response",
    }
    if not details["checked"]:
        return details
    control_validation = control_validation or {}
    candidate_verdict = str(candidate_validation.get("verdict") or "")
    control_verdict = str(control_validation.get("verdict") or "")
    candidate_kind = str(candidate_validation.get("kind") or "")
    control_kind = str(control_validation.get("kind") or "")
    control_body = str(control.get("text") or "")
    similarity = text_similarity(candidate_body, control_body)
    template_similarity, reflected = _template_similarity(
        candidate_url, candidate_body, str(control.get("control_url") or control.get("final_url") or ""), control_body,
    )
    details.update({
        "similarity": similarity,
        "template_similarity": template_similarity,
        "reflected_soft_404": reflected,
        "control_verdict": control_verdict,
        "control_kind": control_kind,
    })
    strong_candidate = candidate_verdict == "confirmed" and candidate_kind in _SENSITIVE_STRONG_CATEGORIES
    strong_control = control_verdict == "confirmed" and control_kind in _SENSITIVE_STRONG_CATEGORIES
    if strong_candidate and not strong_control:
        details["reason"] = "strong signature only on candidate"
        return details
    suppressed = False
    reason = ""
    if reflected and template_similarity >= 0.92:
        suppressed = True
        reason = "reflected soft-404 template"
    elif similarity >= 0.90 and (candidate_verdict != "confirmed" or control_verdict == "confirmed"):
        suppressed = True
        reason = f"control page nearly identical to candidate ({similarity:.0%})"
    elif control_verdict in ("confirmed", "probable") and control_kind == candidate_kind and similarity >= 0.70:
        suppressed = True
        reason = f"wildcard response: control matched same validation ({control_verdict}/{control_kind}, {similarity:.0%})"
    elif control_verdict in ("confirmed", "probable") and similarity >= 0.80:
        suppressed = True
        reason = f"wildcard response: control also validated as {control_verdict}/{control_kind}"
    if suppressed:
        details["suppressed"] = True
        details["reason"] = reason
    else:
        details["reason"] = reason or "control did not match candidate"
    return details


__all__ = [
    "is_placeholder_value", "text_similarity", "control_url_for", "fetch_control",
    "evaluate_control",
]
