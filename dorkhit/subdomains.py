"""Alt alan adi kesfi: coklu pasif kaynak, DoH ile DNS cozumleme, brute-force ve takeover ipuclari.

Pasif kaynaklar (paralel):
  * certspotter  - Certificate Transparency (JSON API)
  * crtsh        - Certificate Transparency (JSON, yedek)
  * hackertarget - Host search API (host,ip)
  * rapiddns     - HTML tablo (host, ip, kayit turu, tarih)
  * urlscan      - URLScan.io tarama sonuclari (page.domain / task.domain)
  * wayback      - Wayback CDX (arsivlenmis hostlar)

Aktif katman:
  * DNS-over-HTTPS (Google + Cloudflare yedekli) ile A/AAAA/CNAME/MX/NS/TXT
  * Istege bagli kelime listesi brute-force (wildcard tespiti ile)
  * CNAME hedeflerine gore takeover adayi ipuclari
"""

from __future__ import annotations

import ipaddress
import json
import random
import re
import string
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import requests

from .htmlutil import parse_html
from .utils import beautiful_host, normalize_domain

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
DEFAULT_SOURCES = [
    "certspotter", "crtsh", "hackertarget", "rapiddns", "urlscan", "wayback",
    "subdomaincenter", "commoncrawl",
]
KEYED_SOURCES = ["virustotal", "otx", "shodan"]
ALL_SOURCES = DEFAULT_SOURCES + KEYED_SOURCES
PASSIVE_SOURCES = list(DEFAULT_SOURCES)
SOURCE_ALIASES = {
    "crt.sh": "crtsh", "crtsh": "crtsh",
    "subdomain.center": "subdomaincenter", "subdomain-center": "subdomaincenter",
    "subdomaincenter": "subdomaincenter",
    "commoncrawl": "commoncrawl", "common-crawl": "commoncrawl", "cc": "commoncrawl",
    "vt": "virustotal", "virustotal": "virustotal",
    "alienvault": "otx", "otx": "otx",
    "shodan": "shodan",
}
DOH_ENDPOINTS = ["https://dns.google/resolve", "https://cloudflare-dns.com/dns-query"]
DNS_TYPE_CODES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28}
DNS_CODE_TYPES = {v: k for k, v in DNS_TYPE_CODES.items()}

# CNAME hedefi bu servislerden birine bakiyorsa alt alan adi ele gecirme (takeover)
# adayi olabilir. Bu yalnizca bir IPUCUDUR; manuel dogrulama gerekir.
TAKEOVER_FINGERPRINTS: dict[str, str] = {
    "github.io": "GitHub Pages",
    "githubusercontent.com": "GitHub Pages",
    "herokuapp.com": "Heroku",
    "herokudns.com": "Heroku",
    "s3.amazonaws.com": "AWS S3",
    "s3-website": "AWS S3 Website",
    "cloudfront.net": "AWS CloudFront",
    "elasticbeanstalk.com": "AWS Elastic Beanstalk",
    "azurewebsites.net": "Azure App Service",
    "cloudapp.azure.com": "Azure VM",
    "cloudapp.net": "Azure Cloud Service",
    "trafficmanager.net": "Azure Traffic Manager",
    "blob.core.windows.net": "Azure Blob Storage",
    "azureedge.net": "Azure CDN",
    "netlify.app": "Netlify",
    "netlify.com": "Netlify",
    "vercel.app": "Vercel",
    "now.sh": "Vercel",
    "surge.sh": "Surge",
    "bitbucket.io": "Bitbucket",
    "readthedocs.io": "Read the Docs",
    "readthedocs.org": "Read the Docs",
    "wordpress.com": "WordPress.com",
    "fly.dev": "Fly.io",
    "onrender.com": "Render",
    "render.com": "Render",
    "fastly.net": "Fastly",
    "fastlylb.net": "Fastly",
    "zendesk.com": "Zendesk",
    "freshdesk.com": "Freshdesk",
    "statuspage.io": "Statuspage",
    "unbounce.com": "Unbounce",
    "unbouncepages.com": "Unbounce",
    "tumblr.com": "Tumblr",
    "shopify.com": "Shopify",
    "myshopify.com": "Shopify",
    "ghost.io": "Ghost",
    "pantheonsite.io": "Pantheon",
    "helpscout.net": "Help Scout",
    "cargocollective.com": "Cargo",
    "feedpress.me": "FeedPress",
    "instapage.com": "Instapage",
    "kinsta.cloud": "Kinsta",
    "smugmug.com": "SmugMug",
    "teamwork.com": "Teamwork",
    "uservoice.com": "UserVoice",
    "aftership.com": "AfterShip",
    "aha.io": "Aha!",
    "campaignmonitor.com": "Campaign Monitor",
    "createsend.com": "Campaign Monitor",
    "desk.com": "Desk",
    "expireddomains": "Expired Domain",
    "gitbook.io": "GitBook",
    "helpshift.com": "Helpshift",
    "intercom.help": "Intercom",
    "landingi.com": "Landingi",
    "launchrock.com": "LaunchRock",
    "mystrikingly.com": "Strikingly",
    "pagefair.com": "PageFair",
    "pingdom.com": "Pingdom",
    "proposify.com": "Proposify",
    "simplebooklet.com": "SimpleBooklet",
    "smartling.com": "Smartling",
    "split.io": "Split",
    "strikingly.com": "Strikingly",
    "tave.com": "Tave",
    "thoughtworks.com": "ThoughtWorks",
    "tictail.com": "Tictail",
    "uberflip.com": "Uberflip",
    "updown.io": "Updown",
    "vend.com": "Vend",
    "wishpond.com": "Wishpond",
    "wordpress.org": "WordPress",
    "worksites.net": "Worksites",
    "wpengine.com": "WP Engine",
    "zoho.com": "Zoho",
}

_IP_RE = re.compile(r"^[0-9a-fA-F:.]+$")


def _headers(extra: dict[str, str] | None = None) -> dict[str, str]:
    base = {"User-Agent": UA, "Accept": "*/*", "Accept-Language": "en-US,en;q=0.9"}
    if extra:
        base.update(extra)
    return base


def _get(url: str, *, params: Any = None, headers: dict[str, str] | None = None, timeout: float = 10.0):
    try:
        return requests.get(url, params=params, headers=_headers(headers), timeout=timeout)
    except requests.RequestException:
        return None


def _valid_ip(value: str) -> bool:
    value = (value or "").strip()
    if not value or not _IP_RE.match(value):
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _clean_host(value: str) -> str:
    host = (value or "").strip().lower().rstrip(".")
    if host.startswith("*."):
        host = host[2:]
    if host.startswith("www.") and host.count(".") > 2:
        pass  # www'yu koru; ayri bir host olarak degerli olabilir
    if not host or len(host) > 253 or " " in host or "@" in host or "/" in host:
        return ""
    return host


def _in_scope(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


# ---------------------------------------------------------------------------
# Pasif kaynaklar -> (hits, note); hit = (host, ips, cnames)
# ---------------------------------------------------------------------------
def _hits_from_names(names: list[str], domain: str) -> list[tuple[str, list[str], list[str]]]:
    hits: list[tuple[str, list[str], list[str]]] = []
    seen: set[str] = set()
    for raw in names:
        host = _clean_host(str(raw))
        if host and _in_scope(host, domain) and host not in seen:
            seen.add(host)
            hits.append((host, [], []))
    return hits


def src_certspotter(domain: str, timeout: float) -> tuple[list[tuple[str, list[str], list[str]]], str]:
    response = _get(
        "https://api.certspotter.com/v1/issuances",
        params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"},
        timeout=timeout,
    )
    if response is None:
        return [], "ag hatasi"
    if response.status_code != 200:
        return [], f"HTTP {response.status_code}"
    names: list[str] = []
    try:
        for entry in response.json():
            names.extend(entry.get("dns_names") or [])
    except ValueError:
        return [], "JSON cozulemedi"
    hits = _hits_from_names(names, domain)
    return hits, "" if hits else "sonuc yok"


def src_crtsh(domain: str, timeout: float) -> tuple[list[tuple[str, list[str], list[str]]], str]:
    response = _get(
        "https://crt.sh/",
        params={"q": f"%.{domain}", "output": "json", "exclude": "expired"},
        timeout=max(timeout, 10.0),
    )
    if response is None:
        return [], "ag hatasi"
    if response.status_code != 200:
        return [], f"HTTP {response.status_code}"
    names: list[str] = []
    try:
        for entry in response.json():
            for key in ("name_value", "common_name"):
                names.extend(str(entry.get(key) or "").splitlines())
    except ValueError:
        return [], "JSON cozulemedi"
    hits = _hits_from_names(names, domain)
    return hits, "" if hits else "sonuc yok"


def src_hackertarget(domain: str, timeout: float) -> tuple[list[tuple[str, list[str], list[str]]], str]:
    response = _get("https://api.hackertarget.com/hostsearch/", params={"q": domain}, timeout=timeout)
    if response is None:
        return [], "ag hatasi"
    if response.status_code != 200:
        return [], f"HTTP {response.status_code}"
    text = (response.text or "").strip()
    low = text.lower()
    if not text:
        return [], "sonuc yok"
    if "error" in low[:80] or "api count exceeded" in low or "no results" in low:
        return [], text[:120]
    hits: list[tuple[str, list[str], list[str]]] = []
    seen: set[str] = set()
    for line in text.splitlines():
        parts = [p.strip() for p in line.split(",")]
        if not parts:
            continue
        host = _clean_host(parts[0])
        if not host or host in seen or not _in_scope(host, domain):
            continue
        seen.add(host)
        ips = [parts[1]] if len(parts) > 1 and _valid_ip(parts[1]) else []
        hits.append((host, ips, []))
    return hits, "" if hits else "sonuc yok"


def src_rapiddns(domain: str, timeout: float) -> tuple[list[tuple[str, list[str], list[str]]], str]:
    response = _get(f"https://rapiddns.io/subdomain/{domain}", params={"full": "1"}, timeout=timeout)
    if response is None:
        return [], "ag hatasi"
    if response.status_code != 200:
        return [], f"HTTP {response.status_code}"
    root = parse_html(response.text or "")
    records: dict[str, dict[str, set[str]]] = {}
    for tr in root.find_all("tr"):
        tds = tr.find_all("td")
        if len(tds) < 3:
            continue
        host = _clean_host(tds[0].get_text())
        if not host or not _in_scope(host, domain):
            continue
        value = tds[1].get_text().strip()
        rtype = tds[2].get_text().strip().upper()
        bucket = records.setdefault(host, {"ips": set(), "cnames": set()})
        if rtype in ("A", "AAAA") and _valid_ip(value):
            bucket["ips"].add(value)
        elif rtype == "CNAME" and value:
            bucket["cnames"].add(value.lower().rstrip("."))
    hits = [(host, sorted(v["ips"]), sorted(v["cnames"])) for host, v in records.items()]
    return hits, "" if hits else "sonuc yok"


def src_urlscan(domain: str, timeout: float) -> tuple[list[tuple[str, list[str], list[str]]], str]:
    response = _get(
        "https://urlscan.io/api/v1/search/",
        params={"q": f"page.domain:{domain} OR domain:{domain}", "size": "100"},
        timeout=timeout, headers={"Accept": "application/json"},
    )
    if response is None:
        return [], "ag hatasi"
    if response.status_code == 429:
        return [], "HTTP 429 (hiz siniri)"
    if response.status_code != 200:
        return [], f"HTTP {response.status_code}"
    try:
        data = response.json()
    except ValueError:
        return [], "JSON cozulemedi"
    records: dict[str, dict[str, set[str]]] = {}
    for item in data.get("results") or []:
        if not isinstance(item, dict):
            continue
        page = item.get("page") or {}
        task = item.get("task") or {}
        candidates = [page.get("domain"), task.get("domain")]
        for url_key in ("url",):
            for source_obj in (page, task):
                url = source_obj.get(url_key) or ""
                if url:
                    host = beautiful_host(url if "://" in url else "http://" + url)
                    if host:
                        candidates.append(host)
        ip = str(page.get("ip") or "")
        for cand in candidates:
            host = _clean_host(str(cand or ""))
            if not host or not _in_scope(host, domain):
                continue
            bucket = records.setdefault(host, {"ips": set(), "cnames": set()})
            if _valid_ip(ip):
                bucket["ips"].add(ip)
    hits = [(host, sorted(v["ips"]), []) for host, v in records.items()]
    return hits, "" if hits else "sonuc yok"


def src_wayback(domain: str, timeout: float) -> tuple[list[tuple[str, list[str], list[str]]], str]:
    response = _get(
        "https://web.archive.org/cdx/search/cdx",
        params={
            "url": f"*.{domain}", "output": "json", "fl": "original",
            "collapse": "urlkey", "limit": "2500", "filter": "statuscode:200",
        },
        timeout=timeout,
    )
    if response is None:
        return [], "ag hatasi"
    if response.status_code in (503, 504):
        return [], f"HTTP {response.status_code} (gecici)"
    if response.status_code != 200:
        return [], f"HTTP {response.status_code}"
    try:
        rows = response.json()
    except ValueError:
        return [], "JSON cozulemedi"
    hosts: set[str] = set()
    for row in rows[1:] if rows and isinstance(rows[0], list) and rows[0] and "original" in str(rows[0][0]).lower() else rows:
        raw = row[0] if isinstance(row, list) and row else (row if isinstance(row, str) else "")
        if not raw:
            continue
        host = _clean_host(beautiful_host(str(raw)))
        if host and _in_scope(host, domain):
            hosts.add(host)
    hits = [(host, [], []) for host in sorted(hosts)]
    return hits, "" if hits else "sonuc yok"


def src_subdomain_center(domain: str, timeout: float) -> tuple[list[tuple[str, list[str], list[str]]], str]:
    """subdomain.center API'si (JSON dizi). Yogunlukta 503 donebilir; kisa bir tekrar denenir."""
    import time as _time

    response = None
    for attempt in range(2):
        response = _get("https://api.subdomain.center/", params={"domain": domain}, timeout=timeout,
                        headers={"Accept": "application/json"})
        if response is not None and response.status_code == 200:
            break
        if response is not None and response.status_code in (429, 503) and attempt == 0:
            _time.sleep(1.2)
            continue
        break
    if response is None:
        return [], "ag hatasi"
    if response.status_code == 503:
        return [], "HTTP 503 (sunucu yogun)"
    if response.status_code != 200:
        return [], f"HTTP {response.status_code}"
    try:
        data = response.json()
    except ValueError:
        return [], "JSON cozulemedi"
    names = [str(x) for x in data] if isinstance(data, list) else []
    hits = _hits_from_names(names, domain)
    return hits, "" if hits else "sonuc yok"


_CC_CACHE: dict[str, Any] = {"ts": 0.0, "collections": []}
_CC_LOCK = threading.Lock()


def _cc_collections(timeout: float) -> list[dict[str, str]]:
    now = time.time()
    with _CC_LOCK:
        if _CC_CACHE["collections"] and now - float(_CC_CACHE["ts"]) < 12 * 3600:
            return list(_CC_CACHE["collections"])
    response = _get("https://index.commoncrawl.org/collinfo.json", timeout=timeout, headers={"Accept": "application/json"})
    if response is None or response.status_code != 200:
        return list(_CC_CACHE["collections"])
    try:
        data = response.json()
    except ValueError:
        return list(_CC_CACHE["collections"])
    collections = [{"id": str(item.get("id")), "api": str(item.get("cdx-api"))} for item in data
                   if isinstance(item, dict) and item.get("cdx-api")]
    with _CC_LOCK:
        _CC_CACHE["ts"] = now
        _CC_CACHE["collections"] = collections
    return collections


def src_commoncrawl(domain: str, timeout: float) -> tuple[list[tuple[str, list[str], list[str]]], str]:
    """Common Crawl CDX indeksinde `*.domain` sorgusu ile arsivlenmis hostlari bulur."""
    collections = _cc_collections(min(timeout, 10.0))
    if not collections:
        return [], "koleksiyon listesi alinamadi"
    seen: set[str] = set()
    errors: list[str] = []
    for collection in collections[:3]:
        response = _get(
            collection["api"],
            params={"url": f"*.{domain}", "output": "json", "fl": "url", "limit": "500"},
            timeout=timeout, headers={"Accept": "application/json"},
        )
        if response is None:
            errors.append(f"{collection['id']}: ag hatasi")
            continue
        if response.status_code != 200:
            errors.append(f"{collection['id']}: HTTP {response.status_code}")
            continue
        for line in (response.text or "").splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            host = _clean_host(beautiful_host(str(row.get("url") or "")))
            if host and _in_scope(host, domain):
                seen.add(host)
        if seen:
            break
    if seen:
        return [(h, [], []) for h in sorted(seen)], ""
    return [], "; ".join(errors[:2]) or "sonuc yok"


def _keyed_names(data: Any, keys: tuple[str, ...], domain: str) -> list[tuple[str, list[str], list[str]]]:
    names: list[str] = []
    if isinstance(data, dict):
        for key in keys:
            value = data.get(key)
            if isinstance(value, list):
                names.extend(str(v) for v in value)
    return _hits_from_names(names, domain)


def src_virustotal(domain: str, timeout: float, api_key: str = "") -> tuple[list[tuple[str, list[str], list[str]]], str]:
    if not api_key:
        return [], "API anahtari yok"
    response = _get(f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains",
                    params={"limit": "40"}, timeout=timeout, headers={"x-apikey": api_key, "Accept": "application/json"})
    if response is None:
        return [], "ag hatasi"
    if response.status_code in (401, 403):
        return [], f"HTTP {response.status_code} (anahtar/limit)"
    if response.status_code == 429:
        return [], "HTTP 429 (hiz siniri)"
    if response.status_code != 200:
        return [], f"HTTP {response.status_code}"
    try:
        payload = response.json()
    except ValueError:
        return [], "JSON cozulemedi"
    names = [str((item.get("id") or "")) for item in (payload.get("data") or []) if isinstance(item, dict)]
    hits = _hits_from_names(names, domain)
    return hits, "" if hits else "sonuc yok"


def src_otx(domain: str, timeout: float, api_key: str = "") -> tuple[list[tuple[str, list[str], list[str]]], str]:
    if not api_key:
        return [], "API anahtari yok"
    response = _get(
        f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
        timeout=timeout, headers={"X-OTX-API-KEY": api_key, "Accept": "application/json"},
    )
    if response is None:
        return [], "ag hatasi"
    if response.status_code in (401, 403):
        return [], f"HTTP {response.status_code} (anahtar)"
    if response.status_code != 200:
        return [], f"HTTP {response.status_code}"
    try:
        payload = response.json()
    except ValueError:
        return [], "JSON cozulemedi"
    records: dict[str, dict[str, set[str]]] = {}
    for item in payload.get("passive_dns") or []:
        if not isinstance(item, dict):
            continue
        host = _clean_host(str(item.get("hostname") or ""))
        if not host or not _in_scope(host, domain):
            continue
        bucket = records.setdefault(host, {"ips": set(), "cnames": set()})
        address = str(item.get("address") or "")
        record_type = str(item.get("record_type") or "").upper()
        if record_type == "A" and _valid_ip(address):
            bucket["ips"].add(address)
        elif record_type in ("CNAME", "AAAA") and address:
            if record_type == "CNAME":
                bucket["cnames"].add(address.lower().rstrip("."))
            elif _valid_ip(address):
                bucket["ips"].add(address)
    hits = [(h, sorted(v["ips"]), sorted(v["cnames"])) for h, v in records.items()]
    return hits, "" if hits else "sonuc yok"


def src_shodan(domain: str, timeout: float, api_key: str = "") -> tuple[list[tuple[str, list[str], list[str]]], str]:
    if not api_key:
        return [], "API anahtari yok"
    response = _get(f"https://api.shodan.io/dns/domain/{domain}", params={"key": api_key}, timeout=timeout,
                    headers={"Accept": "application/json"})
    if response is None:
        return [], "ag hatasi"
    if response.status_code in (401, 403):
        return [], f"HTTP {response.status_code} (anahtar)"
    if response.status_code == 429:
        return [], "HTTP 429 (hiz siniri)"
    if response.status_code != 200:
        return [], f"HTTP {response.status_code}"
    try:
        payload = response.json()
    except ValueError:
        return [], "JSON cozulemedi"
    records: dict[str, dict[str, set[str]]] = {}
    for sub in payload.get("subdomains") or []:
        raw = str(sub)
        host = _clean_host(raw if "." in raw else f"{raw}.{domain}")
        if host and _in_scope(host, domain):
            records.setdefault(host, {"ips": set(), "cnames": set()})
    for row in payload.get("data") or []:
        if not isinstance(row, dict):
            continue
        sub = str(row.get("subdomain") or "")
        host = _clean_host(sub if "." in sub else (f"{sub}.{domain}" if sub else ""))
        if not host or not _in_scope(host, domain):
            continue
        bucket = records.setdefault(host, {"ips": set(), "cnames": set()})
        value = str(row.get("value") or "")
        rtype = str(row.get("type") or "").upper()
        if rtype == "A" and _valid_ip(value):
            bucket["ips"].add(value)
        elif rtype == "CNAME" and value:
            bucket["cnames"].add(value.lower().rstrip("."))
    hits = [(h, sorted(v["ips"]), sorted(v["cnames"])) for h, v in records.items()]
    return hits, "" if hits else "sonuc yok"


_SOURCE_FUNCS = {
    "certspotter": src_certspotter,
    "crtsh": src_crtsh,
    "crt.sh": src_crtsh,
    "hackertarget": src_hackertarget,
    "rapiddns": src_rapiddns,
    "urlscan": src_urlscan,
    "wayback": src_wayback,
    "subdomaincenter": src_subdomain_center,
    "commoncrawl": src_commoncrawl,
}
_KEYED_FUNCS = {
    "virustotal": src_virustotal,
    "otx": src_otx,
    "shodan": src_shodan,
}
SOURCE_NAMES = sorted(set(DEFAULT_SOURCES) | set(KEYED_SOURCES))


# ---------------------------------------------------------------------------
# DNS-over-HTTPS cozumleyici
# ---------------------------------------------------------------------------
class DohResolver:
    """Google ve Cloudflare DoH uclari uzerinden thread-safe, onbellekli DNS cozumleyici."""

    def __init__(self, timeout: float = 6.0, endpoints: list[str] | None = None):
        self.timeout = timeout
        self.endpoints = endpoints or list(DOH_ENDPOINTS)
        self._cache: dict[tuple[str, str], list[dict[str, Any]]] = {}
        self._lock = threading.Lock()

    def query_raw(self, name: str, rtype: str = "A") -> list[dict[str, Any]]:
        key = ((name or "").lower().rstrip("."), rtype.upper())
        if not key[0]:
            return []
        with self._lock:
            if key in self._cache:
                return self._cache[key]
        answers: list[dict[str, Any]] = []
        for endpoint in self.endpoints:
            response = _get(
                endpoint, params={"name": key[0], "type": key[1]},
                headers={"Accept": "application/dns-json"}, timeout=self.timeout,
            )
            if response is None or response.status_code != 200:
                continue
            try:
                payload = response.json()
            except ValueError:
                continue
            answers = [a for a in (payload.get("Answer") or []) if isinstance(a, dict)]
            break
        with self._lock:
            self._cache[key] = answers
        return answers

    def values(self, name: str, rtype: str) -> list[str]:
        want = DNS_TYPE_CODES.get(rtype.upper())
        out: list[str] = []
        for answer in self.query_raw(name, rtype):
            if want is not None and answer.get("type") != want:
                continue
            data = answer.get("data")
            if data is None:
                continue
            text = str(data).strip()
            if text and text not in out:
                out.append(text)
        return out

    def resolve_host(self, host: str) -> dict[str, list[str]]:
        """Bir host icin A/AAAA adreslerini ve CNAME zincirini dondurur."""
        ips: list[str] = []
        cnames: list[str] = []
        for rtype in ("A", "AAAA"):
            for answer in self.query_raw(host, rtype):
                data = str(answer.get("data") or "").strip()
                atype = answer.get("type")
                if atype in (1, 28) and _valid_ip(data) and data not in ips:
                    ips.append(data)
                elif atype == 5 and data:
                    cname = data.lower().rstrip(".")
                    if cname not in cnames:
                        cnames.append(cname)
        if not cnames:
            for answer in self.query_raw(host, "CNAME"):
                if answer.get("type") == 5 and answer.get("data"):
                    cname = str(answer["data"]).lower().rstrip(".")
                    if cname not in cnames:
                        cnames.append(cname)
        return {"ips": ips, "cnames": cnames}

    def records(self, domain: str) -> dict[str, list[str]]:
        """Apex alan adi icin temel DNS kayitlari."""
        out: dict[str, list[str]] = {}
        for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT"):
            vals = self.values(domain, rtype)
            cleaned: list[str] = []
            for value in vals:
                if rtype in ("CNAME", "NS"):
                    value = value.lower().rstrip(".")
                elif rtype == "MX":
                    value = value.strip()
                if value and value not in cleaned:
                    cleaned.append(value)
            if cleaned:
                out[rtype] = cleaned
        return out


# ---------------------------------------------------------------------------
# Brute-force ve takeover
# ---------------------------------------------------------------------------
def load_wordlist(path: str | Path | None = None) -> list[str]:
    """Kelime listesini okur; yol verilmezse paket icindeki yerlesik listeyi kullanir."""
    if path:
        file_path = Path(path).expanduser()
    else:
        file_path = Path(__file__).with_name("data") / "subdomains.txt"
    if not file_path.exists():
        raise FileNotFoundError(f"Kelime listesi bulunamadi: {file_path}")
    words: list[str] = []
    seen: set[str] = set()
    for line in file_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip().lower()
        if not line or line.startswith("#"):
            continue
        word = line.split()[0].strip(".")
        if word and word not in seen:
            seen.add(word)
            words.append(word)
    return words


def _random_label(length: int = 12) -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "dorkhit-" + "".join(random.choice(alphabet) for _ in range(length))


def detect_wildcard(domain: str, resolver: DohResolver) -> dict[str, list[str]]:
    label = _random_label()
    probe = f"{label}.{domain}"
    info = resolver.resolve_host(probe)
    return {"ips": sorted(set(info.get("ips") or [])), "cnames": sorted(set(info.get("cnames") or []))}


def brute_force_subdomains(domain: str, words: list[str], resolver: DohResolver, *, workers: int = 16,
                           wildcard: dict[str, list[str]] | None = None) -> tuple[list[tuple[str, list[str], list[str]]], int]:
    """Kelime listesindeki adlari DoH ile cozer; wildcard kaynakli sahte sonuclari eler."""
    wildcard = wildcard or {"ips": [], "cnames": []}
    wild_ips = set(wildcard.get("ips") or [])
    wild_cnames = set(wildcard.get("cnames") or [])
    found: list[tuple[str, list[str], list[str]]] = []
    checked = 0

    def check(word: str):
        host = f"{word}.{domain}"
        info = resolver.resolve_host(host)
        ips = [ip for ip in (info.get("ips") or []) if ip not in wild_ips]
        cnames = list(info.get("cnames") or [])
        real_cnames = [c for c in cnames if c not in wild_cnames]
        if not ips and not real_cnames:
            return None
        return host, ips, real_cnames

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = {pool.submit(check, word): word for word in words}
        for future in as_completed(futures):
            checked += 1
            try:
                result = future.result()
            except Exception:
                result = None
            if result:
                found.append(result)
    found.sort(key=lambda item: item[0])
    return found, checked


def takeover_hint(cnames: list[str]) -> tuple[bool, str]:
    """CNAME hedeflerine gore olasi alt alan adi ele gecirme hizmetini dondurur."""
    for cname in cnames or []:
        low = (cname or "").lower().rstrip(".")
        for suffix, service in TAKEOVER_FINGERPRINTS.items():
            if low == suffix or low.endswith("." + suffix) or suffix in low and "." in suffix and low.endswith(suffix):
                return True, service
    return False, ""


def dns_bruteforce_available() -> bool:  # pragma: no cover - basit yardimci
    return bool(_get("https://dns.google/resolve", params={"name": "example.com", "type": "A"}, timeout=4))


# ---------------------------------------------------------------------------
# Orkestrasyon
# ---------------------------------------------------------------------------
def _extract_dns_hosts(dns_info: dict[str, list[str]], domain: str) -> list[str]:
    """NS/MX/CNAME/TXT (SPF include, a, mx, redirect) kayitlarindan domain'e ait hostlari cikarir."""
    found: set[str] = set()
    for rtype in ("NS", "MX", "CNAME", "TXT"):
        for value in dns_info.get(rtype) or []:
            text = str(value)
            for match in re.finditer(r"(?:include:|a:|mx:|exists:|redirect=)([A-Za-z0-9_.-]+)", text, re.I):
                found.add(match.group(1))
            for match in re.finditer(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]*\.)+" + re.escape(domain), text, re.I):
                found.add(match.group(0))
    out: list[str] = []
    for raw in found:
        host = _clean_host(raw)
        if host and host != domain and _in_scope(host, domain) and host not in out:
            out.append(host)
    return sorted(out)


def enumerate_subdomains(
    domain: str,
    *,
    sources: list[str] | None = None,
    timeout: float = 8.0,
    brute: bool = False,
    wordlist: str | Path | None = None,
    resolver: DohResolver | None = None,
    resolve_dns: bool = True,
    brute_workers: int = 16,
    passive_workers: int = 8,
    resolve_workers: int = 12,
    max_dns_hosts: int = 250,
    api_keys: dict[str, str] | None = None,
    extra_hosts: list[str] | None = None,
) -> dict[str, Any]:
    """Pasif kaynaklar + DoH + istege bagli brute-force ile alt alan adlarini toplar.

    Donen sozluk `recon.run_recon` tarafindan dogrudan kullanilir:
      subdomains, subdomain_count, subdomain_details, dns, wildcard, bruteforce, sources...
    `api_keys`: virustotal/otx/shodan gibi anahtarli kaynaklar icin {"virustotal": "...", ...}.
    `extra_hosts`: disaridan (ornek: arama motoru sonuclarindan) eklenen hostlar -> "search" kaynagi.
    """
    started = time.monotonic()
    domain = normalize_domain(domain)
    if not domain:
        return {
            "domain": "", "subdomains": [], "subdomain_count": 0, "subdomain_details": [],
            "subdomain_source": "", "subdomain_notes": "Gecersiz alan adi", "sources": {},
            "dns": {}, "wildcard": {"detected": False, "ips": [], "cnames": []},
            "bruteforce": {"enabled": False, "wordlist_size": 0, "checked": 0, "found": 0},
            "elapsed": 0.0,
        }

    api_keys = {k: str(v).strip() for k, v in (api_keys or {}).items() if v}
    explicit_sources = bool(sources)
    requested: list[str] = []
    raw_list = [str(s).strip().lower() for s in (sources or []) if str(s).strip()]

    def add_source(key: str) -> None:
        canonical = SOURCE_ALIASES.get(key, key)
        if canonical in _SOURCE_FUNCS or canonical in _KEYED_FUNCS:
            if canonical not in requested:
                requested.append(canonical)

    if "all" in raw_list or "hepsi" in raw_list:
        for name in DEFAULT_SOURCES + KEYED_SOURCES:
            add_source(name)
    elif raw_list:
        for key in raw_list:
            add_source(key)
        if not requested:
            for name in DEFAULT_SOURCES:
                add_source(name)
    else:
        for name in DEFAULT_SOURCES:
            add_source(name)
        # Anahtari tanimli olan anahtarli kaynaklar otomatik devreye girer.
        for name in KEYED_SOURCES:
            if api_keys.get(name):
                add_source(name)

    records: dict[str, dict[str, set[str]]] = {}
    source_status: dict[str, dict[str, Any]] = {}
    lock = threading.Lock()

    def merge(hits: list[tuple[str, list[str], list[str]]], source: str) -> None:
        for host, ips, cnames in hits:
            host = _clean_host(host)
            if not host or not _in_scope(host, domain):
                continue
            with lock:
                bucket = records.setdefault(host, {"sources": set(), "ips": set(), "cnames": set()})
                bucket["sources"].add(source)
                for ip in ips or []:
                    if _valid_ip(ip):
                        bucket["ips"].add(ip)
                for cname in cnames or []:
                    cleaned = (cname or "").lower().rstrip(".")
                    if cleaned:
                        bucket["cnames"].add(cleaned)

    # 1) Pasif kaynaklar paralel (toplam gecikmeyi sinirli tut)
    passive_timeout = min(max(timeout, 6.0), 12.0)
    runnable: list[str] = []
    for source in requested:
        if source in _KEYED_FUNCS:
            if not api_keys.get(source):
                source_status[source] = {"count": 0, "status": "skipped", "note": "API anahtari ayarli degil"}
                continue
            runnable.append(source)
        elif source in _SOURCE_FUNCS:
            runnable.append(source)

    with ThreadPoolExecutor(max_workers=max(1, min(passive_workers, len(runnable) or 1))) as pool:
        futures = {}
        for source in runnable:
            if source in _KEYED_FUNCS:
                func = _KEYED_FUNCS[source]
                futures[pool.submit(func, domain, passive_timeout, api_keys.get(source, ""))] = source
            else:
                func = _SOURCE_FUNCS[source]
                futures[pool.submit(func, domain, passive_timeout)] = source
        for future in as_completed(futures):
            source = futures[future]
            try:
                hits, note = future.result()
            except Exception as exc:
                hits, note = [], f"{type(exc).__name__}: {exc}"[:120]
            merge(hits, source)
            with lock:
                source_status[source] = {
                    "count": len(hits),
                    "status": "ok" if hits else ("error" if note and note not in ("sonuc yok",) else "empty"),
                    "note": note,
                }

    # 1b) Disaridan gelen ek hostlar (ornek: arama motoru sonuclari)
    if extra_hosts:
        extra_hits = []
        for raw in extra_hosts:
            host = _clean_host(str(raw))
            if host and _in_scope(host, domain):
                extra_hits.append((host, [], []))
        if extra_hits:
            merge(extra_hits, "search")
        source_status["search"] = {"count": len(extra_hits), "status": "ok" if extra_hits else "empty",
                                   "note": "" if extra_hits else "arama sonuclarinda yeni host yok"}

    # 2) DoH cozumleyici + apex kayitlari
    active_resolver = resolver or DohResolver(timeout=min(max(timeout, 3.0), 8.0))
    dns_info: dict[str, list[str]] = {}
    wildcard = {"detected": False, "ips": [], "cnames": []}
    if resolve_dns:
        try:
            dns_info = active_resolver.records(domain)
        except Exception:
            dns_info = {}
        if dns_info.get("A") or dns_info.get("AAAA") or dns_info.get("CNAME"):
            apex = records.setdefault(domain, {"sources": set(), "ips": set(), "cnames": set()})
            apex["sources"].add("apex-dns")
            for ip in dns_info.get("A", []) + dns_info.get("AAAA", []):
                if _valid_ip(ip):
                    apex["ips"].add(ip)
            for cname in dns_info.get("CNAME", []):
                apex["cnames"].add(cname)
        dns_hosts = _extract_dns_hosts(dns_info, domain)
        if dns_hosts:
            merge([(h, [], []) for h in dns_hosts], "dns-records")
        source_status["dns-records"] = {"count": len(dns_hosts),
                                        "status": "ok" if dns_hosts else "empty",
                                        "note": "" if dns_hosts else "DNS kayitlarinda ek host yok"}

    # 3) Brute-force (istege bagli)
    brute_info = {"enabled": bool(brute), "wordlist_size": 0, "checked": 0, "found": 0}
    if brute:
        try:
            words = load_wordlist(wordlist)
            brute_info["wordlist_size"] = len(words)
            if resolve_dns:
                wildcard = detect_wildcard(domain, active_resolver)
                wildcard["detected"] = bool(wildcard.get("ips") or wildcard.get("cnames"))
            brute_hits, checked = brute_force_subdomains(
                domain, words, active_resolver, workers=brute_workers,
                wildcard=wildcard if wildcard.get("detected") else None,
            )
            brute_info["checked"] = checked
            brute_info["found"] = len(brute_hits)
            merge(brute_hits, "bruteforce")
            source_status["bruteforce"] = {"count": len(brute_hits), "status": "ok" if brute_hits else "empty", "note": f"{checked} aday denendi"}
        except Exception as exc:
            source_status["bruteforce"] = {"count": 0, "status": "error", "note": f"{type(exc).__name__}: {exc}"[:120]}

    # 4) Bulunan hostlar icin guncel DNS cozumlemesi (A/AAAA/CNAME)
    hostnames = [h for h in sorted(records) if h != domain]
    if resolve_dns and hostnames:
        targets = hostnames[:max_dns_hosts] if max_dns_hosts and max_dns_hosts > 0 else hostnames

        def resolve_one(host: str):
            try:
                return host, active_resolver.resolve_host(host)
            except Exception:
                return host, {"ips": [], "cnames": []}

        with ThreadPoolExecutor(max_workers=max(1, min(resolve_workers, len(targets)))) as pool:
            futures = [pool.submit(resolve_one, host) for host in targets]
            for future in as_completed(futures):
                try:
                    host, info = future.result()
                except Exception:
                    continue
                if info.get("ips") or info.get("cnames"):
                    with lock:
                        bucket = records.setdefault(host, {"sources": set(), "ips": set(), "cnames": set()})
                        for ip in info.get("ips") or []:
                            bucket["ips"].add(ip)
                        for cname in info.get("cnames") or []:
                            bucket["cnames"].add(cname)

    # 5) Detay listesi + takeover ipuclari
    details: list[dict[str, Any]] = []
    for host in hostnames:
        bucket = records[host]
        cnames = sorted(bucket["cnames"])
        is_candidate, service = takeover_hint(cnames)
        details.append({
            "host": host,
            "sources": sorted(bucket["sources"]),
            "ips": sorted(bucket["ips"]),
            "cnames": cnames,
            "takeover_candidate": is_candidate,
            "takeover_service": service,
        })
    sources_used = sorted({s for d in details for s in d["sources"]})
    notes = []
    for source, status in sorted(source_status.items()):
        if status.get("status") == "error" and status.get("note"):
            notes.append(f"{source}: {status['note']}")
    if wildcard.get("detected"):
        notes.append(f"wildcard DNS tespit edildi ({', '.join(wildcard.get('ips') or wildcard.get('cnames') or [])})")

    return {
        "domain": domain,
        "subdomains": hostnames,
        "subdomain_count": len(hostnames),
        "subdomain_details": details,
        "subdomain_source": ",".join(sources_used),
        "subdomain_notes": "; ".join(notes),
        "sources": source_status,
        "dns": dns_info,
        "wildcard": wildcard,
        "bruteforce": brute_info,
        "elapsed": round(time.monotonic() - started, 2),
    }


__all__ = [
    "DohResolver", "DEFAULT_SOURCES", "PASSIVE_SOURCES", "SOURCE_NAMES", "ALL_SOURCES", "KEYED_SOURCES",
    "TAKEOVER_FINGERPRINTS", "enumerate_subdomains", "detect_wildcard", "brute_force_subdomains",
    "load_wordlist", "takeover_hint", "get_subdomains", "src_certspotter", "src_crtsh", "src_hackertarget",
    "src_rapiddns", "src_urlscan", "src_wayback", "src_subdomain_center", "src_commoncrawl",
    "src_virustotal", "src_otx", "src_shodan",
]


def get_subdomains(domain: str, timeout: float = 15.0) -> tuple[list[str], str, str]:
    """Geriye uyumlu sarmalayici: pasif kaynaklardan (host, kaynak, not) dondurur."""
    result = enumerate_subdomains(domain, timeout=timeout, resolve_dns=False)
    hosts = list(result["subdomains"])
    if result["dns"].get("A") or result["dns"].get("AAAA"):
        hosts.append(result["domain"])
    return hosts, result["subdomain_source"], result["subdomain_notes"]
