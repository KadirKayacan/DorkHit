"""Genel yardimcilar: URL normalizasyonu, domain cozumleme, oturumlar, hiz siniri."""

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
ADSBOT_UA = "AdsBot-Google (+http://www.google.com/adsbot.html)"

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
    """Kabaca registrable domain dondurur (tldextract gerektirmez)."""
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


def unwrap_url(url: str) -> str:
    """Google/Bing/DuckDuckGo/Yahoo yonlendirme baglantilarini gercek URL'ye cevirir."""
    if not url:
        return ""
    url = html.unescape(url.strip().strip('"').strip("'"))
    if url.startswith("//"):
        url = "https:" + url

    # Google'in goreli yonlendirmeleri: /url?q=... veya /goto?url=...
    if url.startswith(("/url?", "/goto?")):
        try:
            params = parse_qs(urlsplit(url).query)
        except ValueError:
            return ""
        for key in ("q", "url"):
            if params.get(key):
                candidate = unquote(params[key][0])
                if candidate.startswith(("http://", "https://")):
                    return candidate
        return ""

    if not url.startswith(("http://", "https://")):
        return ""
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    host = (parts.hostname or "").lower()
    path = parts.path or ""
    params = parse_qs(parts.query)

    # Google: /url?q=... , /goto?url=... , www.google.*/url?...
    if ("google." in host) and (path.startswith("/url") or path.startswith("/goto")):
        for key in ("q", "url", "imgrefurl"):
            if params.get(key):
                candidate = unquote(params[key][0])
                if candidate.startswith(("http://", "https://")):
                    return candidate
        return ""

    # Bing: https://www.bing.com/ck/a?...&u=a1aHR0cHM6...
    if host.endswith("bing.com") and path.startswith("/ck/"):
        raw_u = (params.get("u") or [""])[0]
        if raw_u.startswith("a1"):
            decoded = _b64decode_maybe(raw_u[2:])
            if decoded:
                return decoded
        if params.get("url"):
            return unquote(params["url"][0])

    # DuckDuckGo: //duckduckgo.com/l/?uddg=...
    if "duckduckgo.com" in host and path.startswith("/l/"):
        if params.get("uddg"):
            return unquote(params["uddg"][0])

    # Yahoo: https://r.search.yahoo.com/.../RU=<encoded>/RK=...
    if "yahoo.com" in host:
        m = re.search(r"/RU=([^/]+)/", path)
        if m:
            candidate = unquote(m.group(1))
            if candidate.startswith(("http://", "https://")):
                return candidate
        for key in ("url", "u", "target"):
            if params.get(key):
                candidate = unquote(params[key][0])
                if candidate.startswith(("http://", "https://")):
                    return candidate
        return ""

    # Startpage / Ecosia / Yandex bazi yonlendirmeleri
    if host.endswith(("startpage.com", "ecosia.org", "yandex.com", "yandex.ru")):
        for key in ("url", "u", "target", "redir"):
            if params.get(key):
                candidate = unquote(params[key][0])
                if candidate.startswith(("http://", "https://")):
                    return candidate
        return ""

    return url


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
    """Ayni sayfanin farkli izleme parametrelerini tek URL'de birlestirir."""
    raw = unwrap_url(url)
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
    """Gosterim icin yonlendirmeyi cozup gereksiz bosluklari temizler."""
    resolved = unwrap_url(url)
    return resolved or url.strip()


def normalize_domain(value: str) -> str:
    """Kullanicidan gelen 'https://Example.com/path' girdisini domain'e indirger."""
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


class RateLimiter:
    """Anahtar basina (ornegin motor adi) minimum bekleme suresi uygular."""

    def __init__(self, default_interval: float = 1.5) -> None:
        self.default_interval = default_interval
        self._last: dict[str, float] = {}
        self._locks: dict[str, threading.Lock] = {}
        self._guard = threading.Lock()

    def _lock_for(self, key: str) -> threading.Lock:
        with self._guard:
            lock = self._locks.get(key)
            if lock is None:
                lock = threading.Lock()
                self._locks[key] = lock
            return lock

    def wait(self, key: str, interval: float | None = None, jitter: float = 0.4) -> None:
        gap = self.default_interval if interval is None else interval
        if gap <= 0:
            return
        lock = self._lock_for(key)
        with lock:
            now = time.monotonic()
            last = self._last.get(key, 0.0)
            target = gap + random.uniform(0, max(0.0, gap * jitter))
            remaining = (last + target) - now
            if remaining > 0:
                time.sleep(remaining)
            self._last[key] = time.monotonic()


@dataclass
class ProxyPool:
    """Round-robin proxy havuzu. Bos liste = dogrudan baglanti."""

    proxies: list[str]

    def __post_init__(self) -> None:
        self._index = 0
        self._lock = threading.Lock()

    @classmethod
    def from_value(cls, value: str | None) -> "ProxyPool":
        if not value:
            return cls([])
        items = [p.strip() for p in re.split(r"[,\n]", value) if p.strip()]
        return cls(items)

    def next(self) -> dict[str, str] | None:
        if not self.proxies:
            return None
        with self._lock:
            proxy = self.proxies[self._index % len(self.proxies)]
            self._index += 1
        return {"http": proxy, "https": proxy}

    def all_proxies(self) -> list[dict[str, str] | None]:
        if not self.proxies:
            return [None]
        return [{"http": p, "https": p} for p in self.proxies]


def safe_filename(value: str, max_len: int = 80) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", value or "scan").strip("._-")
    return (cleaned or "scan")[:max_len]


def human_duration(seconds: float) -> str:
    seconds = max(0.0, float(seconds))
    if seconds < 1:
        return f"{int(seconds * 1000)} ms"
    if seconds < 60:
        return f"{seconds:.1f} sn"
    minutes, sec = divmod(int(seconds), 60)
    if minutes < 60:
        return f"{minutes} dk {sec} sn"
    hours, minutes = divmod(minutes, 60)
    return f"{hours} sa {minutes} dk"
