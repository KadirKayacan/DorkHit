"""Content analysis helpers for files and structured data.

Extracts text from PDF, DOCX and XLSX (stdlib only), inspects JSON, XML and
config files for sensitive keys/values, and reports *categories* of findings.
Actual secret values are never included in findings or evidence.
"""

from __future__ import annotations

import io
import json
import re
import zipfile
import zlib
from typing import Any
from urllib.parse import urlsplit

from .false_positive import is_placeholder_value

# Known secret/token patterns (labels only; matched values are never returned).
_SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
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
    ("connection_string", "Database connection string with credentials", re.compile(r"\b(?:mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis|amqp)://[^\s/@:]+:[^\s/@]+@", re.I)),
]

_PII_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("email", "E-mail address", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("phone", "Phone number", re.compile(r"(?<!\w)(?:\+?\d[\d .().-]{7,}\d)(?!\w)")),
    ("iban", "IBAN", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")),
    ("credit_card", "Payment card number", re.compile(r"\b(?:\d[ -]*?){13,19}\b")),
]

_SENSITIVE_KEY_TOKENS = (
    "password", "passwd", "passphrase", "secret", "token", "apikey", "api_key",
    "accesskey", "access_key", "privatekey", "private_key", "clientsecret",
    "client_secret", "credential", "authorization", "auth", "cookie", "session",
    "dbpass", "db_pass", "dbpassword", "db_password",
)
_PII_KEY_TOKENS = (
    "email", "mail", "phone", "mobile", "telefon", "gsm", "iban", "creditcard",
    "credit_card", "cardnumber", "card_number", "cvv", "cvc", "ssn", "tckn",
    "nationalid", "national_id", "passport", "taxid", "tax_id", "address",
)
_ALL_KEY_TOKENS = _SENSITIVE_KEY_TOKENS + _PII_KEY_TOKENS

_MAX_ZIP_ENTRY_BYTES = 2 * 1024 * 1024
_MAX_ZIP_TOTAL_BYTES = 8 * 1024 * 1024
_MAX_FINDINGS = 40
_MAX_ELEMENTS = 5000


def _norm_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", str(key or "").lower())


def is_sensitive_key(key: str) -> tuple[str, bool] | None:
    """Returns (category, is_pii) when a key name looks sensitive."""
    norm = _norm_key(key)
    if not norm:
        return None
    for token in _SENSITIVE_KEY_TOKENS:
        if _norm_key(token) in norm:
            return "credentials", False
    for token in _PII_KEY_TOKENS:
        if _norm_key(token) in norm:
            return "personal_data", True
    return None


def _is_placeholder_key(key: str) -> bool:
    norm = _norm_key(key)
    return norm in ("authtype", "authtoken", "passwordtype", "tokentype", "secretname", "api_key_env", "keyname", "identifier")


def luhn_valid(number: str) -> bool:
    digits = [int(ch) for ch in re.sub(r"\D", "", number or "")]
    if len(digits) < 13 or len(digits) > 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def _add_finding(findings: list[dict[str, Any]], category: str, label: str, strength: str,
                 source: str, location: str = "", detail: str = "") -> None:
    if len(findings) >= _MAX_FINDINGS:
        return
    key = (category, label, location)
    if any((f.get("category"), f.get("label"), f.get("location")) == key for f in findings):
        return
    findings.append({
        "category": category,
        "label": label,
        "strength": strength,  # strong | medium | weak
        "source": source,
        "location": location[:160],
        "detail": detail[:200],
    })


def _scan_text(text: str, source: str, findings: list[dict[str, Any]], placeholders: list[str] | None = None) -> int:
    """Scans free text for secret/PII patterns. Returns number of matches."""
    if not text:
        return 0
    matches = 0
    for category, label, pattern in _SECRET_PATTERNS:
        found = pattern.search(text)
        if found:
            matches += 1
            _add_finding(findings, category, f"{label} in {source}", "strong", source)
    for category, label, pattern in _PII_PATTERNS:
        found = pattern.search(text)
        if not found:
            continue
        if category == "credit_card":
            card = found.group(0)
            if not luhn_valid(card):
                continue
        elif category == "phone":
            digits = re.sub(r"\D", "", found.group(0))
            if len(digits) < 8:
                continue
        elif category == "email":
            addr = found.group(0).lower()
            if any(ph in addr for ph in ("example.com", "example.org", "test@", "noreply@", "no-reply@")):
                continue
        matches += 1
        _add_finding(findings, "personal_data", f"{label} in {source}", "medium", source, label)
    # Placeholder assignments (weak evidence, helps avoid false positives).
    for match in re.finditer(r"(?im)^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.-]*\s*[=:]\s*['\"]?([^\s'\",#]{1,120})", text):
        value = match.group(1)
        if is_placeholder_value(value):
            if placeholders is not None and value not in placeholders:
                placeholders.append(value)
        elif re.search(r"(?i)(pass|secret|token|key)", match.group(0).split("=", 1)[0].split(":", 1)[0]):
            matches += 1
            _add_finding(findings, "credentials", f"Credential assignment in {source}", "strong", source)
            break
    return matches


# ---------------------------------------------------------------------------
# PDF
# ---------------------------------------------------------------------------
def _unescape_pdf_string(raw: str) -> str:
    def repl(match: re.Match[str]) -> str:
        seq = match.group(1)
        mapping = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "(": "(", ")": ")", "\\": "\\"}
        if seq.startswith(("n", "r", "t", "b", "f", "(", ")", "\\")):
            return mapping.get(seq[0], seq[0])
        if re.fullmatch(r"[0-7]{1,3}", seq):
            try:
                return chr(int(seq, 8))
            except ValueError:
                return ""
        return seq
    return re.sub(r"\\([nrtbf()\\]|[0-7]{1,3})", repl, raw)


def _extract_pdf_text(raw: bytes) -> str:
    if not raw:
        return ""
    parts: list[str] = []
    data = raw
    # Decompress FlateDecode streams (common in real PDFs).
    for match in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.S):
        chunk = match.group(1)
        for candidate in (chunk,):
            try:
                parts.append(zlib.decompress(candidate).decode("latin-1", "ignore"))
            except Exception:
                try:
                    parts.append(zlib.decompress(candidate, -zlib.MAX_WBITS).decode("latin-1", "ignore"))
                except Exception:
                    pass
    text = "\n".join([data.decode("latin-1", "ignore")] + parts)
    out: list[str] = []
    # PDF literal strings: (text) Tj / [(text) -12 (more)] TJ and metadata /Title (...)
    for match in re.finditer(r"\(((?:\\.|[^\\()])*)\)\s*(?:Tj|TJ|'|\")", text, re.S):
        out.append(_unescape_pdf_string(match.group(1)))
    for match in re.finditer(r"\[((?:[^\]\\]|\\.)*)\]\s*TJ", text, re.S):
        strings = re.findall(r"\(((?:\\.|[^\\()])*)\)", match.group(1), re.S)
        if strings:
            out.append("".join(_unescape_pdf_string(s) for s in strings))
    for match in re.finditer(r"/(?:Title|Author|Subject|Keywords|Creator)\s*\(((?:\\.|[^\\()])*)\)", text, re.S):
        out.append(_unescape_pdf_string(match.group(1)))
    # Hex strings in text blocks (<...> Tj).
    for match in re.finditer(r"<([0-9A-Fa-f\s]{8,})>\s*Tj", text):
        hex_value = re.sub(r"\s+", "", match.group(1))
        try:
            out.append(bytes.fromhex(hex_value).decode("utf-16-be" if len(hex_value) % 4 == 0 else "latin-1", "ignore"))
        except Exception:
            pass
    return "\n".join(p for p in out if p.strip())[:400000]


# ---------------------------------------------------------------------------
# DOCX / XLSX
# ---------------------------------------------------------------------------
def _safe_zip_entries(raw: bytes, wanted) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw))
    except Exception:
        return out
    total = 0
    with zf:
        names = zf.namelist()
        for name in names:
            if not wanted(name):
                continue
            try:
                info = zf.getinfo(name)
                if info.file_size > _MAX_ZIP_ENTRY_BYTES:
                    continue
                data = zf.read(name)
            except Exception:
                continue
            total += len(data)
            if total > _MAX_ZIP_TOTAL_BYTES:
                break
            out[name] = data
    return out


def _xml_text_nodes(data: bytes) -> str:
    try:
        text = data.decode("utf-8", "ignore")
    except Exception:
        return ""
    # Fast tolerant extraction of XML text nodes (works for DOCX/XLSX XML too).
    text = re.sub(r"<w:tab[^>]*/>", "\t", text)
    text = re.sub(r"<w:br[^>]*/>|</w:p>", "\n", text)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"[ \t]+", " ", text).strip()


def _extract_docx_text(raw: bytes) -> tuple[str, dict[str, str]]:
    wanted = lambda n: n in ("word/document.xml", "word/comments.xml", "docProps/core.xml", "docProps/app.xml") or n.startswith(("word/header", "word/footer"))
    entries = _safe_zip_entries(raw, wanted)
    parts: list[str] = []
    meta: dict[str, str] = {}
    for name, data in entries.items():
        if name in ("word/document.xml", "word/comments.xml") or name.startswith(("word/header", "word/footer")):
            parts.append(_xml_text_nodes(data))
        elif name == "docProps/core.xml":
            text = data.decode("utf-8", "ignore")
            for tag in ("dc:creator", "cp:lastModifiedBy", "dc:title", "dc:subject", "cp:keywords"):
                match = re.search(rf"<{re.escape(tag)}[^>]*>(.*?)</{re.escape(tag)}>", text, re.S)
                if match:
                    value = re.sub(r"<[^>]+>", "", match.group(1)).strip()
                    if value and value.lower() not in ("microsoft office user", "admin", "user", "author"):
                        meta[tag.split(":")[-1]] = value
                        parts.append(value)
        elif name == "docProps/app.xml":
            text = data.decode("utf-8", "ignore")
            match = re.search(r"<Company[^>]*>(.*?)</Company>", text, re.S)
            if match and match.group(1).strip() and match.group(1).strip().lower() not in ("microsoft", "unknown"):
                meta["company"] = match.group(1).strip()
                parts.append(match.group(1).strip())
    return "\n".join(p for p in parts if p)[:400000], meta


def _extract_xlsx_text(raw: bytes) -> tuple[str, list[str]]:
    wanted = lambda n: n in ("xl/sharedStrings.xml", "xl/workbook.xml") or (n.startswith("xl/worksheets/sheet") and n.endswith(".xml"))
    entries = _safe_zip_entries(raw, wanted)
    parts: list[str] = []
    sheets: list[str] = []
    for name, data in entries.items():
        text = _xml_text_nodes(data)
        parts.append(text)
        if name == "xl/workbook.xml":
            sheets = re.findall(r'<sheet[^>]+name="([^"]+)"', data.decode("utf-8", "ignore"))
    return "\n".join(parts)[:400000], sheets


# ---------------------------------------------------------------------------
# JSON / XML / Config
# ---------------------------------------------------------------------------
def _walk_json(node: Any, path: str, findings: list[dict[str, Any]], state: dict[str, Any], depth: int = 0) -> None:
    if depth > 20 or len(findings) >= _MAX_FINDINGS:
        return
    if isinstance(node, dict):
        for key, value in list(node.items())[:1000]:
            key_str = str(key)
            key_path = f"{path}.{key_str}" if path else key_str
            sensitive = is_sensitive_key(key_str)
            if sensitive and not _is_placeholder_key(key_str):
                category, is_pii = sensitive
                if isinstance(value, (str, int, float)):
                    text = str(value).strip()
                    if text and text.lower() not in ("null", "none", "false", "true", "0", "undefined", "n/a"):
                        if is_placeholder_value(text):
                            state["placeholder_count"] += 1
                        else:
                            state["sensitive_count"] += 1
                            strong = any(p.search(text) for _, _, p in _SECRET_PATTERNS)
                            strength = "strong" if strong else "medium"
                            _add_finding(findings, category, f"Sensitive JSON key '{key_str}'", strength,
                                         "json", location=key_path)
            if isinstance(value, (dict, list)):
                _walk_json(value, key_path, findings, state, depth + 1)
            elif isinstance(value, str) and len(value) <= 20000:
                strong = None
                for _, label, pattern in _SECRET_PATTERNS:
                    if pattern.search(value):
                        strong = label
                        break
                if strong:
                    state["sensitive_count"] += 1
                    _add_finding(findings, "secret_pattern", f"{strong} in JSON value", "strong", "json",
                                 location=key_path)
    elif isinstance(node, list):
        for idx, value in enumerate(node[:500]):
            _walk_json(value, f"{path}[{idx}]", findings, state, depth + 1)


def _analyze_json(text: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    state = {"sensitive_count": 0, "placeholder_count": 0}
    data: Any = None
    valid = True
    try:
        data = json.loads(text)
    except Exception:
        valid = False
    if valid:
        _walk_json(data, "", findings, state)
    else:
        _scan_text(text, "json_text", findings)
    placeholder_only = bool(state["placeholder_count"] and not findings)
    return {
        "findings": findings,
        "valid_structure": valid,
        "placeholder_only": placeholder_only and not findings,
        "text_chars": len(text),
    }


def _analyze_xml(text: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    state = {"sensitive_count": 0, "placeholder_count": 0}
    valid = True
    elements = 0
    try:
        import xml.etree.ElementTree as ET
        root = ET.fromstring(text)
    except Exception:
        valid = False
        root = None
    if root is not None:
        def local(tag: str) -> str:
            return tag.rsplit("}", 1)[-1] if "}" in tag else tag

        def walk(elem: Any, path: str, depth: int = 0) -> None:
            nonlocal elements
            if depth > 30 or elements >= _MAX_ELEMENTS or len(findings) >= _MAX_FINDINGS:
                return
            elements += 1
            tag = local(str(elem.tag or ""))
            current_path = f"{path}/{tag}" if path else tag
            sensitive = is_sensitive_key(tag)
            attrs = list((elem.attrib or {}).items())
            for attr_key, attr_value in attrs[:50]:
                attr_sensitive = is_sensitive_key(str(attr_key))
                if attr_sensitive and str(attr_value).strip():
                    category, _ = attr_sensitive
                    val = str(attr_value).strip()
                    if is_placeholder_value(val):
                        state["placeholder_count"] += 1
                    else:
                        state["sensitive_count"] += 1
                        _add_finding(findings, category, f"Sensitive XML attribute '{attr_key}'", "strong" if category == "credentials" else "medium",
                                     "xml", location=f"{current_path}@{attr_key}")
            has_children = len(list(elem)) > 0
            node_text = " ".join("".join(elem.itertext()).split()) if not has_children else ""
            if sensitive and node_text:
                category, _ = sensitive
                if is_placeholder_value(node_text):
                    state["placeholder_count"] += 1
                else:
                    state["sensitive_count"] += 1
                    _add_finding(findings, category, f"Sensitive XML element '{tag}'",
                                 "strong" if category == "credentials" else "medium", "xml", location=current_path)
            if node_text:
                for _, label, pattern in _SECRET_PATTERNS:
                    if pattern.search(node_text):
                        state["sensitive_count"] += 1
                        _add_finding(findings, "secret_pattern", f"{label} in XML value", "strong", "xml",
                                     location=current_path)
                        break
                for category, label, pattern in _PII_PATTERNS:
                    match = pattern.search(node_text)
                    if match:
                        if category == "credit_card" and not luhn_valid(match.group(0)):
                            continue
                        state["sensitive_count"] += 1
                        _add_finding(findings, "personal_data", f"{label} in XML value", "medium", "xml",
                                     location=current_path)
                        break
            for child in list(elem)[:500]:
                walk(child, current_path, depth + 1)

        walk(root, "")
    if not findings:
        _scan_text(text, "xml_text", findings)
    return {
        "findings": findings,
        "valid_structure": valid,
        "placeholder_only": bool(state["placeholder_count"] and not findings),
        "text_chars": len(text),
    }


def _analyze_config(text: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    placeholders: list[str] = []
    sensitive_count = 0
    placeholder_count = 0
    line_no = 0
    for raw_line in text.splitlines():
        line_no += 1
        line = raw_line.strip()
        if not line or line.startswith(("#", ";", "//", "<!--")):
            continue
        # Strip inline comments for simple syntaxes (avoid URLs //).
        clean = line
        if not clean.startswith(("http://", "https://")):
            clean = re.split(r"\s+#|\s+;", clean, maxsplit=1)[0].strip()
        match = re.match(r"^\s*(?:export\s+)?['\"]?([A-Za-z_][A-Za-z0-9_.-]*)['\"]?\s*[=:]\s*(.*)$", clean)
        if not match:
            continue
        key, value = match.group(1), match.group(2).strip().strip("'\"").strip()
        sensitive = is_sensitive_key(key)
        if not sensitive or not value or _is_placeholder_key(key):
            continue
        category, _ = sensitive
        if value in ("|", ">", "|-", ">-", "[]", "{}"):
            continue
        if is_placeholder_value(value):
            placeholder_count += 1
            if value not in placeholders:
                placeholders.append(value)
            continue
        sensitive_count += 1
        strong = any(p.search(value) for _, _, p in _SECRET_PATTERNS)
        if category == "credentials":
            strength = "strong" if strong or re.search(r"(?i)(pass|secret|token|key|credential)", key) else "medium"
        else:
            strength = "medium"
        _add_finding(findings, category, f"Sensitive config key '{key}'", strength, "config",
                     location=f"line {line_no}")
    _scan_text(text, "config", findings, placeholders)
    return {
        "findings": findings,
        "valid_structure": True,
        "placeholder_only": bool(placeholder_count and not findings),
        "placeholder_count": placeholder_count,
        "sensitive_count": sensitive_count,
        "text_chars": len(text),
    }


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------
def detect_file_type(url: str = "", content_type: str = "", raw_bytes: bytes | None = None, body_text: str = "") -> str:
    ctype = (content_type or "").lower()
    try:
        name = urlsplit(url or "").path.rsplit("/", 1)[-1].lower()
    except Exception:
        name = ""
    head = (raw_bytes or body_text.encode("utf-8", "ignore") if body_text else b"")[:16]
    if name.endswith(".pdf") or "application/pdf" in ctype or head.startswith(b"%PDF"):
        return "pdf"
    if name.endswith(".docx") or "wordprocessingml.document" in ctype:
        return "docx"
    if name.endswith(".xlsx") or "spreadsheetml.sheet" in ctype:
        return "xlsx"
    if raw_bytes and raw_bytes[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
                names = set(zf.namelist())
            if "word/document.xml" in names:
                return "docx"
            if "xl/workbook.xml" in names or "xl/sharedStrings.xml" in names:
                return "xlsx"
        except Exception:
            pass
    if name.endswith(".json") or "json" in ctype:
        return "json"
    if name.endswith((".xml", ".xsl", ".xslt", ".svg")) or "xml" in ctype:
        return "xml"
    if name.endswith((".env", ".ini", ".cfg", ".conf", ".cnf", ".properties", ".yaml", ".yml", ".toml", ".config")) \
            or name.startswith(".env") or any(k in ctype for k in ("yaml", "toml", "x-ini", "config")):
        return "config"
    return ""


def analyse_file_content(url: str = "", raw_bytes: bytes | None = None, body_text: str = "",
                        content_type: str = "", filename: str = "") -> dict[str, Any]:
    """Analyzes file/structured content and returns redacted sensitive-data findings."""
    effective_url = url or filename or ""
    ftype = detect_file_type(effective_url, content_type, raw_bytes, body_text)
    raw = raw_bytes if raw_bytes is not None else body_text.encode("utf-8", "ignore")
    result: dict[str, Any] = {
        "file_type": ftype or "unknown",
        "analyzed": False,
        "text_chars": 0,
        "findings": [],
        "finding_count": 0,
        "strong_count": 0,
        "medium_count": 0,
        "placeholder_only": False,
        "verdict_hint": None,
        "confidence": 0,
        "notes": "",
    }
    if not ftype:
        # Generic text scan only for obvious text payloads with secret patterns.
        text = body_text or raw.decode("utf-8", "ignore")
        findings: list[dict[str, Any]] = []
        _scan_text(text[:400000], "text", findings)
        if findings:
            result.update({
                "file_type": "text", "analyzed": True, "text_chars": len(text),
                "findings": findings, "finding_count": len(findings),
                "strong_count": sum(1 for f in findings if f["strength"] == "strong"),
                "medium_count": sum(1 for f in findings if f["strength"] == "medium"),
            })
            _finish_verdict(result)
        return result

    if ftype == "pdf":
        text = _extract_pdf_text(raw)
        findings = []
        _scan_text(text, "pdf_text", findings)
        result.update({"analyzed": True, "text_chars": len(text), "findings": findings})
        if not text:
            result["notes"] = "No text could be extracted from PDF (scanned/encrypted or compressed stream)"
    elif ftype == "docx":
        text, meta = _extract_docx_text(raw)
        findings = []
        placeholders: list[str] = []
        _scan_text(text, "docx_text", findings, placeholders)
        if meta:
            _add_finding(findings, "metadata", "Document author/company metadata present (value hidden)", "weak",
                         "docx_metadata", location=", ".join(sorted(meta.keys())))
        result.update({
            "analyzed": bool(text or meta), "text_chars": len(text), "findings": findings,
            "metadata_keys": sorted(meta.keys()),
            "placeholder_only": bool(placeholders and not findings),
        })
    elif ftype == "xlsx":
        text, sheets = _extract_xlsx_text(raw)
        findings = []
        _scan_text(text, "xlsx_cells", findings)
        result.update({
            "analyzed": bool(text or sheets), "text_chars": len(text), "findings": findings,
            "sheets": sheets[:50],
        })
    elif ftype == "json":
        text = body_text or raw.decode("utf-8", "ignore")
        analysis = _analyze_json(text[:1000000])
        result.update(analysis)
        result["analyzed"] = True
    elif ftype == "xml":
        text = body_text or raw.decode("utf-8", "ignore")
        analysis = _analyze_xml(text[:1000000])
        result.update(analysis)
        result["analyzed"] = True
    elif ftype == "config":
        text = body_text or raw.decode("utf-8", "ignore")
        analysis = _analyze_config(text[:1000000])
        result.update(analysis)
        result["analyzed"] = True

    findings = list(result.get("findings") or [])
    # Deduplicate and trim.
    deduped: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for finding in findings:
        key = (str(finding.get("category")), str(finding.get("label")), str(finding.get("location")))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(finding)
        if len(deduped) >= _MAX_FINDINGS:
            break
    result["findings"] = deduped
    result["finding_count"] = len(deduped)
    result["strong_count"] = sum(1 for f in deduped if f.get("strength") == "strong")
    result["medium_count"] = sum(1 for f in deduped if f.get("strength") == "medium")
    _finish_verdict(result)
    return result


def _finish_verdict(result: dict[str, Any]) -> None:
    if result.get("strong_count", 0) > 0:
        result["verdict_hint"] = "confirmed"
        result["confidence"] = 90 if result.get("file_type") in ("pdf", "docx", "xlsx", "json", "xml", "config") else 88
    elif result.get("medium_count", 0) > 0:
        result["verdict_hint"] = "probable"
        result["confidence"] = 72
    elif result.get("placeholder_only"):
        result["verdict_hint"] = "informational"
        result["confidence"] = 30
    else:
        result["verdict_hint"] = None
        result["confidence"] = 0


def finding_labels(analysis: dict[str, Any], limit: int = 5) -> list[str]:
    labels: list[str] = []
    for finding in analysis.get("findings") or []:
        label = str(finding.get("label") or finding.get("category") or "")
        if label and label not in labels:
            labels.append(label)
        if len(labels) >= limit:
            break
    return labels


__all__ = [
    "analyse_file_content", "detect_file_type", "finding_labels", "is_sensitive_key",
    "is_placeholder_value", "luhn_valid",
]
