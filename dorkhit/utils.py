"""Shared helpers: URL normalization, domain extraction, sessions and rate limiting."""

from __future__ import annotations

import base64
import binascii
import html
import random
import re
import threading
import time
from dataclasses import dataclass
from urllib.parse import parse_qs, unquote, urlencode, urlsplit, urlunsplit

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
]

TRACKING_PARAMS = {
    "gclid", "fbclid", "msclkid", "dclid", "igshid", "mc_cid", "mc_eid",
    "yclid", "_openstat", "twclid", "srsltid", "vero_id",
}
TRACKING_PREFIXES = ("utm_",)

SEARCH_ENGINE_HOSTS = {
    "google.com", "www.google.com", "google.com.tr", "www.google.com.tr",
    "bing.com", "www.bing.com", "duckduckgo.com", "html.duckduckgo.com",
    "lite.duckduckgo.com", "search.brave.com", "search.yahoo.com",
    "r.search.yahoo.com", "www.mojeek.com", "www.startpage.com",
    "www.ecosia.org", "yandex.com", "yandex.ru", "www.googleusercontent.com",
}

_MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
    "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr", "bel.tr",
    "com.br", "com.au", "net.au", "org.au", "co.jp", "ne.jp", "or.jp",
    "co.in", "net.in", "org.in", "com.cn", "net.cn", "org.cn", "gov.cn",
    "com.mx", "com.ar", "com.sg", "com.hk", "com.tw", "com.my", "com.ph",
    "com.vn", "co.th", "com.pk", "com.ua", "com.ru", "co.il", "com.co",
    "com.pe", "com.ec", "com.uy", "com.ve", "com.ng", "co.ke", "com.eg",
    "com.sa", "com.ae", "co.za", "co.kr", "co.id", "co.nz", "co.ma",
    "com.bd", "com.np", "co.lk", "com.pl", "com.es", "com.fr", "com.de",
    "com.it", "com.pt", "com.gr", "com.ro", "com.kz", "com.by", "com.ge",
}


def random_ua() -> str:
    return random.choice(USER_AGENTS)


def beautiful_host(url: str) -> str:
    try:
        host = urlsplit(url).hostname or ""
        return host.lower().strip(".")
    except ValueError:
        return ""


def root_domain(host_or_url: str) -> str:
    """Returns the approximate registrable domain (no tldextract dependency)."""
    host = beautiful_host(host_or_url) if "://" in host_or_url else host_or_url.strip().lower().strip(".")
    if not host:
        return ""
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        return host
    host = host.lstrip("*.")
    labels = host.split(".")
    if len(labels) <= 2:
        return ".".join(labels)
    last_two = ".".join(labels[-2:])
    if last_two in _MULTI_PART_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def url_extension(url: str) -> str:
    try:
        path = urlsplit(url).path.lower()
    except ValueError:
        return ""
    name = path.rsplit("/", 1)[-1]
    if "." not in name:
        return ""
    return name.rsplit(".", 1)[-1][:12]


def _b64decode_maybe(value: str) -> str:
    value = value.strip()
    if not value:
        return ""
    if not re.fullmatch(r"[A-Za-z0-9_\-+/=]+", value):
        return ""
    padded = value + "=" * (-len(value) % 4)
    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            raw = decoder(padded.encode("ascii", "ignore"))
            decoded = raw.decode("utf-8", "ignore")
            if decoded.startswith(("http://", "https://")):
                return decoded
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
    return ""


def is_search_engine_url(url: str) -> bool:
    host = beautiful_host(url)
    if not host:
        return True
    if host in SEARCH_ENGINE_HOSTS:
        return True
    if host.startswith("www.google.") or host.startswith("google."):
        return True
    if host.endswith(".google.com"):
        return True
    return False


def canonicalize_url(url: str) -> str:
    """Normalizes tracking parameters and variants of the same URL."""
    raw = (url or "").strip()
    if not raw:
        return ""
    try:
        parts = urlsplit(raw)
    except ValueError:
        return ""
    scheme = (parts.scheme or "http").lower()
    host = (parts.hostname or "").lower()
    if not host:
        return ""
    port = parts.port
    netloc = host
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{host}:{port}"
    path = re.sub(r"/{2,}", "/", parts.path or "/")
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    query_pairs = parse_qs(parts.query, keep_blank_values=True)
    kept: list[tuple[str, str]] = []
    for key in sorted(query_pairs):
        low = key.lower()
        if low in TRACKING_PARAMS or any(low.startswith(p) for p in TRACKING_PREFIXES):
            continue
        for value in sorted(query_pairs[key]):
            kept.append((key, value))
    query = urlencode(kept, doseq=True)
    return urlunsplit((scheme, netloc, path or "/", query, ""))


def clean_url(url: str) -> str:
    """Trims whitespace from a URL for display."""
    return (url or "").strip()


def normalize_domain(value: str) -> str:
    """Reduces user input like 'https://Example.com/path' to a domain."""
    value = (value or "").strip()
    if not value:
        return ""
    if "://" not in value:
        candidate = "http://" + value
    else:
        candidate = value
    host = beautiful_host(candidate)
    host = host.strip(".")
    if host.startswith("www."):
        host = host[4:]
    return host


def truncate(text: str, length: int) -> str:
    text = (text or "").strip()
    if len(text) <= length:
        return text
    return text[: max(0, length - 1)].rstrip() + "…"


def sleep_jitter(base: float, factor: float = 0.6) -> None:
    if base <= 0:
        return
    time.sleep(base + random.uniform(0, max(0.0, base * factor)))


def dedupe_preserve(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def safe_filename(value: str, max_len: int = 80) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value or "scan").strip("._-")
    return (cleaned or "scan")[:max_len]


def human_duration(seconds: float) -> str:
    seconds = max(0.0, float(seconds))
    if seconds < 1:
        return f"{int(seconds * 1000)} ms"
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, sec = divmod(int(seconds), 60)
    if minutes < 60:
        return f"{minutes}m {sec}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes}m"
