"""Keyless target discovery: build a URL inventory from URLScan, Wayback and live sources.

Search engines aggressively block automated queries from data-center and shared IPs.
DorkHit therefore researches a target directly: it collects publicly indexed URLs
from URLScan and the Wayback Machine, plus the target's robots.txt, sitemaps and
homepage links, then evaluates dork expressions locally against that inventory.
"""

from __future__ import annotations

import gzip
import html
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urldefrag, urljoin, urlsplit

import requests

from .config import Config
from .htmlutil import parse_html
from .models import SearchResult
from .plugins import PluginManager, call_plugin_source, load_plugins
from .query import extract_query_info
from .utils import beautiful_host, canonicalize_url, normalize_domain, root_domain

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
_LOC_RE = re.compile(r"<loc>\s*(.*?)\s*</loc>", re.I | re.S)
_SITEMAP_RE = re.compile(r"^\s*sitemap\s*:\s*(\S+)", re.I | re.M)
_ROBOTS_ENTRY_RE = re.compile(r"<loc>", re.I)
MAX_WAYBACK_URLS = 2000
MAX_LIVE_URLS = 1500
MAX_HOMEPAGE_LINKS = 500
MAX_SITEMAPS = 5
URLSCAN_TERM_BATCH = 5


@dataclass
class DiscoveryResult:
    target: str
    entries: list[SearchResult] = field(default_factory=list)
    sources: dict[str, dict[str, Any]] = field(default_factory=dict)
    elapsed: float = 0.0

    @property
    def inventory_size(self) -> int:
        return len(self.entries)


def _headers(extra: dict[str, str] | None = None) -> dict[str, str]:
    base = {"User-Agent": UA, "Accept-Language": "en-US,en;q=0.9"}
    if extra:
        base.update(extra)
    return base


def _in_scope(host: str, target: str) -> bool:
    host = (host or "").lower().strip(".")
    target = (target or "").lower().strip(".")
    if not host or not target:
        return False
    return host == target or host.endswith("." + target)


def _valid_url(url: str, target: str) -> bool:
    if not url or not url.startswith(("http://", "https://")):
        return False
    if any(ch.isspace() for ch in url) or "](" in url:
        return False
    host = beautiful_host(url)
    return _in_scope(host, target)


def _scope_hosts(domain: str) -> list[str]:
    hosts = [domain]
    root = root_domain(domain)
    if domain == root and not domain.startswith("www."):
        hosts.append("www." + domain)
    return hosts


# ---------------------------------------------------------------------------
# URLScan.io index
# ---------------------------------------------------------------------------
def _parse_urlscan_items(data: dict[str, Any], domain: str) -> list[SearchResult]:
    entries: list[SearchResult] = []
    seen: set[str] = set()
    for item in data.get("results") or []:
        if not isinstance(item, dict):
            continue
        page = item.get("page") or {}
        task = item.get("task") or {}
        url = str(page.get("url") or task.get("url") or "").strip()
        if not _valid_url(url, domain):
            continue
        canonical = canonicalize_url(url) or url
        if canonical in seen:
            continue
        seen.add(canonical)
        scan_id = str(item.get("_id") or "")
        when = str(task.get("time") or "")
        mime = str(page.get("mimeType") or page.get("mime_type") or "")
        server = str(page.get("server") or "")
        parts = ["URLScan index", server, mime, when[:10]]
        snippet = " · ".join(p for p in parts if p)
        entries.append(SearchResult(
            url=url,
            title=str(page.get("title") or ""),
            snippet=snippet,
            engine="urlscan",
            archive_url=f"https://urlscan.io/result/{scan_id}/" if scan_id else "",
            metadata={
                "source_kind": "index",
                "discovery": "urlscan",
                "scan_id": scan_id,
                "server": server,
                "mime": mime,
                "status": page.get("status"),
                "ip": page.get("ip") or "",
                "timestamp": when,
            },
        ))
    return entries


def _urlscan_base_query(domain: str) -> str:
    terms = " OR ".join(f"page.domain:{host}" for host in _scope_hosts(domain))
    return f"({terms})" if len(_scope_hosts(domain)) > 1 else terms


def _urlscan_request(query: str, timeout: float) -> list[SearchResult]:
    response = requests.get(
        "https://urlscan.io/api/v1/search/",
        params={"q": query, "size": 100},
        headers=_headers({"Accept": "application/json"}),
        timeout=min(max(timeout, 5.0), 12.0),
    )
    if response.status_code == 429:
        raise RuntimeError("rate limited (HTTP 429)")
    if response.status_code != 200:
        raise RuntimeError(f"HTTP {response.status_code}")
    try:
        return _parse_urlscan_items(response.json(), _query_domain_from_urlscan(query))
    except ValueError as exc:
        raise RuntimeError("invalid JSON response") from exc


def _query_domain_from_urlscan(query: str) -> str:
    match = re.search(r"page\.domain:([A-Za-z0-9._-]+)", query)
    return normalize_domain(match.group(1)) if match else ""


def extract_urlscan_terms(queries: list[str] | None, target: str = "") -> list[str]:
    """Turns dork operators (inurl/ext) into URLScan filename filters."""
    terms: list[str] = []
    domain = normalize_domain(target) if target else ""
    skip = {domain, "www." + domain if domain and not domain.startswith("www.") else domain,
            root_domain(domain) if domain else ""}
    skip.discard("")
    for query in queries or []:
        try:
            info = extract_query_info(query)
        except Exception:
            continue
        raw_terms = list(info.inurl_terms) + [f".{ext}" for ext in info.filetypes]
        for raw in raw_terms:
            term = str(raw or "").strip().strip('"').strip("'")
            term = re.sub(r"[^A-Za-z0-9._/-]+", "", term).strip("/").rstrip(".")
            if len(term) < 2 or len(term) > 48:
                continue
            if term.lower() in skip:
                continue
            if term not in terms:
                terms.append(term)
    return terms


def _targeted_urlscan(target: str, queries: list[str] | None, timeout: float) -> list[SearchResult]:
    terms = extract_urlscan_terms(queries, target)
    if not terms:
        return []
    domain = normalize_domain(target)
    if not domain:
        return []
    base = _urlscan_base_query(domain)
    batches = [terms[i:i + URLSCAN_TERM_BATCH] for i in range(0, len(terms), URLSCAN_TERM_BATCH)]
    entries: list[SearchResult] = []

    def run_batch(batch: list[str]) -> list[SearchResult]:
        group = " OR ".join(f'filename:"{term}"' for term in batch)
        try:
            return _urlscan_request(f"{base} AND ({group})", timeout)
        except Exception:
            return []

    with ThreadPoolExecutor(max_workers=min(4, len(batches))) as pool:
        for batch_entries in pool.map(run_batch, batches):
            entries.extend(batch_entries)
    return entries


def discover_urlscan(target: str, timeout: float = 12.0, queries: list[str] | None = None) -> list[SearchResult]:
    domain = normalize_domain(target)
    if not domain:
        return []
    base = _urlscan_base_query(domain)
    response = requests.get(
        "https://urlscan.io/api/v1/search/",
        params={"q": base, "size": 100},
        headers=_headers({"Accept": "application/json"}),
        timeout=min(max(timeout, 6.0), 15.0),
    )
    if response.status_code == 429:
        raise RuntimeError("rate limited (HTTP 429)")
    if response.status_code != 200:
        raise RuntimeError(f"HTTP {response.status_code}")
    try:
        data = response.json()
    except ValueError as exc:
        raise RuntimeError("invalid JSON response") from exc

    entries = _parse_urlscan_items(data, domain)
    extra = _targeted_urlscan(domain, queries, timeout)
    merged: dict[str, SearchResult] = {}
    for entry in entries + extra:
        key = canonicalize_url(entry.url) or entry.url
        existing = merged.get(key)
        if existing is None:
            merged[key] = entry
        else:
            existing.merge_from(entry)
    return list(merged.values())


# ---------------------------------------------------------------------------
# Wayback Machine CDX
# ---------------------------------------------------------------------------
def parse_wayback_cdx(text: str) -> list[dict[str, str]]:
    """Converts CDX JSON (or line-based output) into a list of dictionaries."""
    text = (text or "").strip()
    if not text:
        return []
    out: list[dict[str, str]] = []
    try:
        data = json.loads(text)
        if isinstance(data, list) and data:
            header = [str(h).lower() for h in data[0]]
            for row in data[1:]:
                if isinstance(row, list):
                    out.append({header[i]: str(row[i]) for i in range(min(len(header), len(row)))})
            if out or len(data) <= 1:
                return out
    except ValueError:
        pass
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                out.append(json.loads(line))
                continue
            except ValueError:
                continue
        cols = re.split(r"\s+", line)
        if len(cols) >= 2:
            out.append({"original": cols[0], "timestamp": cols[1]})
    return out


def discover_wayback(target: str, timeout: float = 15.0) -> list[SearchResult]:
    domain = normalize_domain(target)
    if not domain:
        return []
    params: list[tuple[str, str]] = [
        ("url", f"{domain}/*"),
        ("output", "json"),
        ("fl", "original,timestamp,mimetype,statuscode"),
        ("collapse", "urlkey"),
        ("filter", "statuscode:200"),
        ("limit", str(MAX_WAYBACK_URLS)),
    ]
    response = requests.get(
        "https://web.archive.org/cdx/search/cdx",
        params=params,
        headers=_headers({"Accept": "application/json"}),
        timeout=min(max(timeout, 6.0), 8.0),
    )
    if response.status_code in (429, 503, 504):
        raise RuntimeError(f"temporarily unavailable (HTTP {response.status_code})")
    if response.status_code != 200:
        raise RuntimeError(f"HTTP {response.status_code}")

    entries: list[SearchResult] = []
    seen: set[str] = set()
    for row in parse_wayback_cdx(response.text):
        original = str(row.get("original") or row.get("url") or "").strip()
        if not _valid_url(original, domain):
            continue
        canonical = canonicalize_url(original) or original
        if canonical in seen:
            continue
        seen.add(canonical)
        ts = str(row.get("timestamp") or "")
        mime = str(row.get("mimetype") or "")
        date_text = f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}" if len(ts) >= 8 else ts
        snippet = " · ".join(p for p in ("Wayback archive", date_text, mime) if p)
        entries.append(SearchResult(
            url=original,
            title="",
            snippet=snippet,
            engine="wayback",
            archive_url=f"https://web.archive.org/web/{ts}/{original}" if ts else "",
            is_archive=True,
            metadata={
                "source_kind": "archive",
                "discovery": "wayback",
                "timestamp": ts,
                "mime": mime,
                "statuscode": str(row.get("statuscode") or "200"),
            },
        ))
        if len(entries) >= MAX_WAYBACK_URLS:
            break
    return entries


# ---------------------------------------------------------------------------
# Live target discovery: robots.txt, sitemaps, homepage links
# ---------------------------------------------------------------------------
def _fetch(url: str, timeout: float) -> requests.Response | None:
    for candidate in (url, url.replace("https://", "http://", 1)) if url.startswith("https://") else (url,):
        try:
            return requests.get(
                candidate,
                headers=_headers({"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}),
                timeout=timeout,
                allow_redirects=True,
            )
        except requests.RequestException:
            continue
    return None


def _decode_sitemap(response: requests.Response) -> str:
    content = response.content or b""
    if content[:2] == b"\x1f\x8b":
        try:
            content = gzip.decompress(content)
        except OSError:
            pass
    elif str(response.url).lower().endswith(".gz"):
        try:
            content = gzip.decompress(content)
        except OSError:
            pass
    return content.decode("utf-8", "ignore")


def _parse_sitemap(text: str) -> tuple[list[str], list[str]]:
    """Returns (page_urls, child_sitemaps)."""
    text = (text or "").lstrip("\ufeff ")
    is_index = "<sitemapindex" in text[:2000].lower()
    locs = [html.unescape(m.group(1).strip()) for m in _LOC_RE.finditer(text)]
    if not locs and not is_index:
        locs = [line.strip() for line in text.splitlines() if line.strip().startswith(("http://", "https://"))]
    if is_index:
        return [], [loc for loc in locs if loc.startswith(("http://", "https://"))]
    return [loc for loc in locs if loc.startswith(("http://", "https://"))], []


def _add_entry(entries: list[SearchResult], seen: set[str], entry: SearchResult, target: str) -> bool:
    if not _valid_url(entry.url, target):
        return False
    canonical = canonicalize_url(entry.url) or entry.url
    if canonical in seen:
        return False
    seen.add(canonical)
    entries.append(entry)
    return True


def discover_live(target: str, timeout: float = 12.0) -> list[SearchResult]:
    domain = normalize_domain(target)
    if not domain:
        return []
    started = time.monotonic()
    deadline = started + min(max(timeout, 6.0), 16.0)
    entries: list[SearchResult] = []
    seen: set[str] = set()
    sitemap_queue: list[str] = []
    sitemap_seen: set[str] = set()

    def remaining() -> float:
        return max(1.0, min(6.0, deadline - time.monotonic()))

    for host in _scope_hosts(domain):
        # robots.txt
        robots_url = f"https://{host}/robots.txt"
        response = _fetch(robots_url, remaining())
        if response is not None and response.status_code == 200:
            body = (response.text or "")[:20000]
            if "user-agent" in body.lower() or "sitemap" in body.lower():
                final_url = str(response.url or robots_url)
                _add_entry(entries, seen, SearchResult(
                    url=final_url,
                    title="robots.txt",
                    snippet="Live robots.txt",
                    engine="robots",
                    metadata={"source_kind": "live", "discovery": "robots"},
                ), domain)
                for match in _SITEMAP_RE.finditer(body):
                    loc = match.group(1).strip().rstrip(".,;")
                    if loc.startswith(("http://", "https://")) and loc not in sitemap_seen:
                        if _in_scope(beautiful_host(loc), domain):
                            sitemap_queue.append(loc)
                            sitemap_seen.add(loc)
        # Fallback sitemap probes when robots.txt does not advertise one.
        if not sitemap_queue:
            for candidate in (f"https://{host}/sitemap.xml", f"https://{host}/sitemap_index.xml"):
                if candidate not in sitemap_seen:
                    sitemap_queue.append(candidate)
                    sitemap_seen.add(candidate)

    # Sitemaps (iterative, where a sitemap index may point to child sitemaps)
    fetched_sitemaps = 0
    while sitemap_queue and fetched_sitemaps < MAX_SITEMAPS and time.monotonic() < deadline and len(entries) < MAX_LIVE_URLS:
        sitemap_url = sitemap_queue.pop(0)
        fetched_sitemaps += 1
        response = _fetch(sitemap_url, remaining())
        if response is None or response.status_code != 200:
            continue
        content_type = (response.headers.get("Content-Type") or "").lower()
        text = _decode_sitemap(response)
        if "html" in content_type and "<loc>" not in text[:2000].lower():
            continue
        page_urls, children = _parse_sitemap(text)
        for child in children:
            if child not in sitemap_seen and _in_scope(beautiful_host(child), domain):
                sitemap_queue.append(child)
                sitemap_seen.add(child)
        for url in page_urls:
            if len(entries) >= MAX_LIVE_URLS:
                break
            url = urldefrag(url)[0]
            _add_entry(entries, seen, SearchResult(
                url=url,
                title="",
                snippet=f"Sitemap · {beautiful_host(sitemap_url) or domain}",
                engine="sitemap",
                metadata={"source_kind": "live", "discovery": "sitemap", "sitemap": sitemap_url},
            ), domain)

    # Homepage and one level of internal links
    link_count = 0
    for host in _scope_hosts(domain):
        if time.monotonic() >= deadline:
            break
        homepage = f"https://{host}/"
        response = _fetch(homepage, remaining())
        if response is None or response.status_code >= 400:
            continue
        final_url = str(response.url or homepage)
        root = parse_html(response.text or "")
        title_node = root.find("title")
        page_title = title_node.get_text() if title_node is not None else ""
        _add_entry(entries, seen, SearchResult(
            url=final_url,
            title=page_title,
            snippet="Live homepage",
            engine="live",
            metadata={"source_kind": "live", "discovery": "homepage"},
        ), domain)
        for anchor in root.find_all("a"):
            if link_count >= MAX_HOMEPAGE_LINKS or time.monotonic() >= deadline:
                break
            href = (anchor.get("href") or "").strip()
            if not href or href.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
                continue
            absolute = urldefrag(urljoin(final_url, href))[0]
            if not _valid_url(absolute, domain):
                continue
            if _add_entry(entries, seen, SearchResult(
                url=absolute,
                title=(anchor.get_text() or "")[:160],
                snippet="Link found on homepage",
                engine="live",
                metadata={"source_kind": "live", "discovery": "homepage_link", "page": final_url},
            ), domain):
                link_count += 1
    return entries


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------
def _merge_entries(entries_groups: list[tuple[str, list[SearchResult]]]) -> list[SearchResult]:
    merged: dict[str, SearchResult] = {}
    for _name, entries in entries_groups:
        for entry in entries:
            key = canonicalize_url(entry.url) or entry.url
            existing = merged.get(key)
            if existing is None:
                merged[key] = entry
                continue
            existing.merge_from(entry)
            for meta_key, meta_value in (entry.metadata or {}).items():
                if meta_value not in (None, "", [], {}):
                    existing.metadata.setdefault(meta_key, meta_value)
            if not existing.archive_url and entry.archive_url:
                existing.archive_url = entry.archive_url
    return list(merged.values())


def discover_inventory(target: str, config: Config | None = None, *, timeout: float | None = None,
                       queries: list[str] | None = None,
                       plugin_manager: PluginManager | None = None) -> DiscoveryResult:
    """Collects target URLs from URLScan, Wayback, live sources and plugins in parallel."""
    started = time.monotonic()
    domain = normalize_domain(target)
    result = DiscoveryResult(target=domain)
    if not domain:
        return result
    if timeout is None:
        timeout = float((config.get("general.timeout", 15) if config else 15) or 15)
    timeout = max(4.0, float(timeout))
    if plugin_manager is None:
        plugin_manager = load_plugins(config) if config is not None else PluginManager()

    sources: dict[str, Callable[[], list[SearchResult]]] = {
        "urlscan": lambda: discover_urlscan(domain, timeout=min(timeout, 12.0), queries=queries),
        "wayback": lambda: discover_wayback(domain, timeout=timeout),
        "live": lambda: discover_live(domain, timeout=min(timeout, 12.0)),
    }
    plugin_names: list[str] = []
    for source_name, source_fn in plugin_manager.sources.items():
        if source_name in sources:
            continue
        plugin_names.append(source_name)
        sources[source_name] = (
            lambda fn=source_fn: call_plugin_source(fn, domain, config, timeout, queries)
        )

    def run(name: str, fn: Callable[[], list[SearchResult]]) -> tuple[str, list[SearchResult], dict[str, Any]]:
        source_started = time.monotonic()
        try:
            entries = fn()
            return name, entries, {"ok": True, "count": len(entries), "error": "",
                                   "elapsed": round(time.monotonic() - source_started, 2)}
        except Exception as exc:
            message = str(exc) or type(exc).__name__
            return name, [], {"ok": False, "count": 0, "error": message[:200],
                              "elapsed": round(time.monotonic() - source_started, 2)}

    outcomes: dict[str, tuple[list[SearchResult], dict[str, Any]]] = {}
    with ThreadPoolExecutor(max_workers=max(1, len(sources))) as pool:
        futures = [pool.submit(run, name, fn) for name, fn in sources.items()]
        for future in futures:
            name, entries, status = future.result()
            outcomes[name] = (entries, status)

    ordered_groups: list[tuple[str, list[SearchResult]]] = []
    for name in ("live", "urlscan", "wayback") + tuple(plugin_names):
        entries, status = outcomes.get(name, ([], {"ok": False, "count": 0, "error": "no result", "elapsed": 0.0}))
        result.sources[name] = status
        ordered_groups.append((name, entries))
    result.entries = _merge_entries(ordered_groups)
    result.elapsed = round(time.monotonic() - started, 2)
    return result


__all__ = [
    "DiscoveryResult",
    "discover_inventory",
    "discover_urlscan",
    "discover_wayback",
    "discover_live",
    "parse_wayback_cdx",
    "extract_urlscan_terms",
]
