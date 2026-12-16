"""Non-search deep sources: archives, scan indexes and code search.

These sources go beyond what Google shows:
  * Wayback Machine CDX  -> removed/changed older URLs and snapshots
  * Common Crawl Index   -> devasa bagimsiz web arsivi
  * URLScan.io           -> real browser scans (filtered by filename/extension)
  * grep.app / GitHub    -> code and configuration leaks
  * certspotter / crt.sh -> alt alan adi kesfi (recon)
  * Shodan InternetDB    -> IP zenginlestirme (ucretsiz, anahtarsiz)
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

import requests

from ..config import Config
from ..htmlutil import strip_tags
from ..models import SearchResult
from ..query import QueryInfo, extract_query_info
from ..utils import beautiful_host, normalize_domain, random_ua, root_domain

UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"


@dataclass
class SourceResponse:
    results: list[SearchResult] = field(default_factory=list)
    source: str = ""
    error: str = ""
    note: str = ""
    blocked: bool = False
    elapsed: float = 0.0
    raw_count: int = 0
    route: str = ""


def _headers(extra: dict[str, str] | None = None) -> dict[str, str]:
    base = {"User-Agent": UA, "Accept": "*/*", "Accept-Language": "en-US,en;q=0.9"}
    if extra:
        base.update(extra)
    return base


def _get(url: str, *, params: dict[str, Any] | None = None, headers: dict[str, str] | None = None,
         timeout: float = 20.0, retries: int = 1, stream: bool = False) -> requests.Response:
    last_exc: Exception | None = None
    for attempt in range(retries + 1):
        try:
            response = requests.get(url, params=params, headers=_headers(headers), timeout=timeout, stream=stream)
            if response.status_code in (429, 500, 502, 503, 504) and attempt < retries:
                time.sleep(1.5 * (attempt + 1))
                continue
            return response
        except requests.RequestException as exc:
            last_exc = exc
            if attempt < retries:
                time.sleep(1.5 * (attempt + 1))
                continue
            raise
    raise last_exc or requests.RequestException("istek basarisiz")


# ---------------------------------------------------------------------------
# Filtre yardimcilari
# ---------------------------------------------------------------------------
def _domain_from_query(info: QueryInfo, target: str | None = None) -> str:
    if target:
        return normalize_domain(target)
    if info.sites:
        return info.sites[0].lstrip("*.")
    return ""


def _url_regex(info: QueryInfo, max_keywords: int = 4) -> str:
    """Builds a URL regex from file extensions and path keywords for CDX/Common Crawl filters."""
    parts: list[str] = []
    if info.filetypes:
        exts = "|".join(re.escape(ext) for ext in info.filetypes[:12])
        parts.append(rf"\.({exts})([^a-z0-9]|$)")
    keywords: list[str] = []
    for term in list(info.inurl_terms) + list(info.phrases) + list(info.keywords):
        for token in re.split(r"[^A-Za-z0-9_.-]+", term or ""):
            token = token.strip("._-").lower()
            if len(token) >= 3 and token not in ("http", "https", "www", "com", "net", "org", "the", "and", "for"):
                if token not in keywords:
                    keywords.append(token)
    if keywords:
        kw = "|".join(re.escape(k) for k in keywords[:max_keywords])
        parts.append(rf"({kw})")
    return "|".join(parts)


def _snippet(parts: list[str]) -> str:
    return " • ".join(p for p in parts if p)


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


def wayback_search(query: str, target: str | None = None, limit: int = 100, timeout: float = 18.0,
                   config: Config | None = None) -> SourceResponse:
    started = time.monotonic()
    info = extract_query_info(query)
    domain = _domain_from_query(info, target)
    if not domain:
        return SourceResponse(source="wayback", note="no target domain", elapsed=time.monotonic() - started)
    local_regex = _url_regex(info)
    local_pattern = re.compile(local_regex, re.I) if local_regex else None
    # Remote CDX regex filters are unreliable (400/504); fetch broadly and filter locally.
    fetch_limit = int(limit) if local_pattern is None else min(500, max(int(limit) * 4, 100))
    params: list[tuple[str, str]] = [
        ("url", domain),
        ("matchType", "domain"),
        ("output", "json"),
        ("fl", "original,timestamp,mimetype,statuscode"),
        ("collapse", "urlkey"),
        ("filter", "statuscode:200"),
        ("limit", str(max(1, fetch_limit))),
    ]
    try:
        response = _get("https://web.archive.org/cdx/search/cdx", params=params, timeout=timeout, retries=0)
    except requests.RequestException as exc:
        return SourceResponse(source="wayback", error=f"Wayback network error: {exc}", elapsed=time.monotonic() - started)
    if response.status_code in (503, 504, 429):
        return SourceResponse(source="wayback", blocked=True, error=f"Wayback temporarily unavailable (HTTP {response.status_code})",
                              elapsed=time.monotonic() - started)
    if response.status_code != 200:
        return SourceResponse(source="wayback", error=f"Wayback HTTP {response.status_code}", elapsed=time.monotonic() - started)
    rows = parse_wayback_cdx(response.text)
    results: list[SearchResult] = []
    for row in rows:
        original = row.get("original") or row.get("url") or ""
        if not original.startswith(("http://", "https://")):
            continue
        if local_pattern is not None and not local_pattern.search(original):
            continue
        ts = row.get("timestamp", "")
        mime = row.get("mimetype", "")
        date_text = f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}" if len(ts) >= 8 else ts
        results.append(SearchResult(
            url=original,
            title="",
            snippet=_snippet(["Wayback arsivi", date_text, mime]),
            engine="wayback",
            query=query,
            archive_url=f"https://web.archive.org/web/{ts}/{original}" if ts else "",
            is_archive=True,
            metadata={
                "source_kind": "archive", "timestamp": ts, "mimetype": mime,
                "statuscode": row.get("statuscode", "200"), "archive": "wayback",
            },
        ))
        if len(results) >= limit:
            break
    note = "" if results else ("no archived URL matched the filter" if local_pattern is not None else "no archived URLs found")
    return SourceResponse(results=results, source="wayback", note=note, elapsed=time.monotonic() - started,
                          raw_count=len(rows), route="cdx")


# ---------------------------------------------------------------------------
# Common Crawl Index
# ---------------------------------------------------------------------------
def load_cc_collections(config: Config, refresh: bool = False, timeout: float = 20.0) -> list[dict[str, str]]:
    cache_file = Path(config.cache_dir) / "commoncrawl_collections.json"
    now = time.time()
    if not refresh and cache_file.exists():
        try:
            cached = json.loads(cache_file.read_text(encoding="utf-8"))
            if now - float(cached.get("ts", 0)) < 24 * 3600 and cached.get("collections"):
                return cached["collections"]
        except (OSError, ValueError):
            pass
    try:
        response = _get("https://index.commoncrawl.org/collinfo.json", timeout=timeout, retries=1)
        response.raise_for_status()
        data = response.json()
        collections = [{"id": str(item.get("id")), "api": str(item.get("cdx-api"))} for item in data
                       if isinstance(item, dict) and item.get("cdx-api")]
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        cache_file.write_text(json.dumps({"ts": now, "collections": collections}), encoding="utf-8")
        return collections
    except Exception:
        if cache_file.exists():
            try:
                return list(json.loads(cache_file.read_text(encoding="utf-8")).get("collections") or [])
            except (OSError, ValueError):
                pass
        return []


def commoncrawl_search(query: str, target: str | None = None, limit: int = 100, timeout: float = 35.0,
                       config: Config | None = None, max_collections: int = 3) -> SourceResponse:
    started = time.monotonic()
    info = extract_query_info(query)
    domain = _domain_from_query(info, target)
    if not domain:
        return SourceResponse(source="commoncrawl", note="no target domain", elapsed=time.monotonic() - started)
    if config is None:
        return SourceResponse(source="commoncrawl", error="yapilandirma gerekli", elapsed=time.monotonic() - started)
    collections = load_cc_collections(config)
    if not collections:
        return SourceResponse(source="commoncrawl", error="Common Crawl koleksiyon listesi alinamadi",
                              elapsed=time.monotonic() - started)
    local_regex = _url_regex(info)
    local_pattern = re.compile(local_regex, re.I) if local_regex else None
    # CC indeksinde uzak regex filtresi wildcard sorgularinda 504'e yol aciyor;
    # fetch a broader page and filter locally.
    fetch_limit = min(400, max(int(limit) * 3, 30)) if local_pattern is not None else int(limit)
    all_results: list[SearchResult] = []
    seen: set[str] = set()
    errors: list[str] = []
    used_collection = ""
    for collection in collections[:max(1, max_collections)]:
        if time.monotonic() - started > max(timeout, 10.0) + 10.0:
            errors.append("time budget exceeded")
            break
        api = collection["api"]
        params: list[tuple[str, str]] = [
            ("url", f"{domain}/*"),
            ("output", "json"),
            ("fl", "url,status,mime,timestamp"),
            ("filter", "status:200"),
            ("limit", str(max(1, fetch_limit))),
        ]
        try:
            response = _get(api, params=params, timeout=min(timeout, 20.0), retries=0)
        except requests.RequestException as exc:
            errors.append(f"{collection['id']}: {exc}")
            continue
        if response.status_code != 200:
            errors.append(f"{collection['id']}: HTTP {response.status_code}")
            continue
        used_collection = collection["id"]
        for line in (response.text or "").splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            url = row.get("url") or ""
            if not url.startswith(("http://", "https://")) or url in seen:
                continue
            if local_pattern is not None and not local_pattern.search(url):
                continue
            host = beautiful_host(url)
            root = domain.lstrip("*.").lower()
            if not (host == root or host.endswith("." + root)):
                continue
            ts = row.get("timestamp", "")
            seen.add(url)
            date_text = f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}" if len(ts) >= 8 else ts
            all_results.append(SearchResult(
                url=url,
                title="",
                snippet=_snippet(["Common Crawl", used_collection, date_text, row.get("mime", "")]),
                engine="commoncrawl",
                query=query,
                archive_url=f"https://web.archive.org/web/*/{url}",
                is_archive=True,
                metadata={
                    "source_kind": "archive", "collection": used_collection, "timestamp": ts,
                    "mime": row.get("mime", ""), "status": row.get("status", ""), "archive": "commoncrawl",
                },
            ))
            if len(all_results) >= limit:
                break
        if all_results:
            break
    if all_results:
        return SourceResponse(results=all_results, source="commoncrawl", elapsed=time.monotonic() - started,
                              raw_count=len(all_results), route=used_collection)
    # Return the first meaningful error
    error = "; ".join(errors[:2])
    if not error and local_pattern is not None:
        return SourceResponse(source="commoncrawl", note="no Common Crawl URL matched the filter",
                              elapsed=time.monotonic() - started)
    return SourceResponse(source="commoncrawl", error=error or "no results in the Common Crawl index",
                          elapsed=time.monotonic() - started)


# ---------------------------------------------------------------------------
# URLScan.io
# ---------------------------------------------------------------------------
def build_urlscan_query(query: str, target: str | None = None) -> tuple[str, str]:
    info = extract_query_info(query)
    domain = _domain_from_query(info, target)
    if not domain:
        return "", ""
    # page.domain: returns only scans whose main page is the target domain;
    # 'domain:' alt kaynaklari da eslestirip alakasiz sonuclar uretebiliyor.
    clauses = [f"page.domain:{domain}"]
    if info.filetypes:
        exts = " OR ".join(f"filename:.{re.escape(ext)}" for ext in info.filetypes[:10])
        clauses.append(f"({exts})")
    # URL'de gecmesi muhtemel yol anahtar kelimeleri (inurl terimleri)
    url_terms: list[str] = []
    for term in info.inurl_terms:
        cleaned = re.sub(r"[^A-Za-z0-9_./-]+", "", term or "").strip("/")
        if len(cleaned) >= 3:
            url_terms.append(cleaned)
    if url_terms:
        parts = " OR ".join(f'filename:"{t}"' for t in url_terms[:4])
        clauses.append(f"({parts})")
    return " AND ".join(clauses), domain


def parse_urlscan(data: dict[str, Any], query: str = "") -> list[SearchResult]:
    out: list[SearchResult] = []
    for item in data.get("results") or []:
        if not isinstance(item, dict):
            continue
        page = item.get("page") or {}
        task = item.get("task") or {}
        url = page.get("url") or task.get("url") or ""
        if not url:
            continue
        if not url.startswith(("http://", "https://")):
            url = "http://" + url
        scan_id = item.get("_id") or ""
        server = page.get("server") or ""
        mime = page.get("mime_type") or ""
        time_text = (task.get("time") or "")[:10]
        filename = page.get("filename") or ""
        snippet = _snippet(["URLScan", server, mime, time_text])
        out.append(SearchResult(
            url=url,
            title=page.get("title") or "",
            snippet=snippet,
            engine="urlscan",
            query=query,
            archive_url=f"https://urlscan.io/result/{scan_id}/" if scan_id else "",
            is_archive=True,
            metadata={
                "source_kind": "index", "scan_id": scan_id, "server": server, "mime_type": mime,
                "filename": filename, "domain": page.get("domain") or task.get("domain") or "",
                "ip": page.get("ip") or "", "time": task.get("time") or "",
            },
        ))
    return out


def urlscan_search(query: str, target: str | None = None, limit: int = 100, timeout: float = 25.0) -> SourceResponse:
    started = time.monotonic()
    q, domain = build_urlscan_query(query, target)
    if not q:
        return SourceResponse(source="urlscan", note="no target domain", elapsed=time.monotonic() - started)
    try:
        response = _get("https://urlscan.io/api/v1/search/", params={"q": q, "size": max(1, min(limit, 100))},
                        timeout=timeout, retries=1)
    except requests.RequestException as exc:
        return SourceResponse(source="urlscan", error=f"URLScan network error: {exc}", elapsed=time.monotonic() - started)
    if response.status_code == 429:
        return SourceResponse(source="urlscan", blocked=True, error="URLScan hiz siniri (HTTP 429)", elapsed=time.monotonic() - started)
    if response.status_code != 200:
        return SourceResponse(source="urlscan", error=f"URLScan HTTP {response.status_code}", elapsed=time.monotonic() - started)
    try:
        data = response.json()
    except ValueError:
        return SourceResponse(source="urlscan", error="URLScan returned invalid JSON", elapsed=time.monotonic() - started)
    results = parse_urlscan(data, query=query)
    root = domain.lstrip("*.").lower()
    filtered = [r for r in results if (r.domain or "").lower() == root or (r.domain or "").lower().endswith("." + root)]
    note = "" if filtered else "no matching URLScan scans"
    return SourceResponse(results=filtered[:limit], source="urlscan", note=note,
                          elapsed=time.monotonic() - started, raw_count=len(results), route=q)


# ---------------------------------------------------------------------------
# Code search: grep.app and GitHub
# ---------------------------------------------------------------------------
def _field(value: Any, key: str = "raw") -> str:
    if isinstance(value, dict):
        return str(value.get(key) or value.get("text") or "")
    return str(value or "")


def grep_app_search(term: str, limit: int = 30, timeout: float = 20.0) -> SourceResponse:
    started = time.monotonic()
    if not term.strip():
        return SourceResponse(source="grep.app", note="no code search term", elapsed=time.monotonic() - started)
    try:
        response = _get("https://grep.app/api/search", params={"q": term}, timeout=timeout, retries=1)
    except requests.RequestException as exc:
        return SourceResponse(source="grep.app", error=f"grep.app network error: {exc}", elapsed=time.monotonic() - started)
    if response.status_code in (403, 429):
        return SourceResponse(source="grep.app", blocked=True, error=f"grep.app blocked the request (HTTP {response.status_code})",
                              elapsed=time.monotonic() - started)
    if response.status_code != 200:
        return SourceResponse(source="grep.app", error=f"grep.app HTTP {response.status_code}", elapsed=time.monotonic() - started)
    try:
        data = response.json()
    except ValueError:
        return SourceResponse(source="grep.app", error="grep.app returned invalid JSON (possibly a bot wall)", elapsed=time.monotonic() - started)
    hits = ((data.get("hits") or {}).get("hits")) or []
    results: list[SearchResult] = []
    for hit in hits:
        if not isinstance(hit, dict):
            continue
        repo = _field(hit.get("repo"))
        path = _field(hit.get("path"))
        branch = _field(hit.get("branch")) or "HEAD"
        snippet = strip_tags(_field(hit.get("content"), "snippet"))
        if repo and path:
            url = f"https://github.com/{repo}/blob/{branch}/{path.lstrip('/')}"
        else:
            url = f"https://grep.app/search?q={quote(term)}"
        results.append(SearchResult(
            url=url, title=f"{repo}: {path}" if repo else "grep.app result", snippet=snippet[:400],
            engine="grep.app", query=term, metadata={"source_kind": "code", "repo": repo, "path": path},
        ))
        if len(results) >= limit:
            break
    return SourceResponse(results=results, source="grep.app", elapsed=time.monotonic() - started,
                          note="" if results else "grep.app found no results", raw_count=len(hits))


def github_code_search(term: str, token: str, limit: int = 30, timeout: float = 25.0) -> SourceResponse:
    started = time.monotonic()
    if not token:
        return SourceResponse(source="github", note="GITHUB_TOKEN is not configured", elapsed=time.monotonic() - started)
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github.text-match+json",
               "X-GitHub-Api-Version": "2022-11-28"}
    try:
        response = _get("https://api.github.com/search/code", params={"q": term, "per_page": max(1, min(limit, 100))},
                        headers=headers, timeout=timeout, retries=1)
    except requests.RequestException as exc:
        return SourceResponse(source="github", error=f"GitHub network error: {exc}", elapsed=time.monotonic() - started)
    if response.status_code in (401, 403, 429):
        return SourceResponse(source="github", blocked=True, error=f"GitHub API blocked the request (HTTP {response.status_code})",
                              elapsed=time.monotonic() - started)
    if response.status_code != 200:
        return SourceResponse(source="github", error=f"GitHub HTTP {response.status_code}", elapsed=time.monotonic() - started)
    try:
        data = response.json()
    except ValueError:
        return SourceResponse(source="github", error="GitHub returned invalid JSON", elapsed=time.monotonic() - started)
    results: list[SearchResult] = []
    for item in data.get("items") or []:
        html_url = item.get("html_url") or ""
        if not html_url:
            continue
        fragments: list[str] = []
        for match in item.get("text_matches") or []:
            frag = str(match.get("fragment") or "").strip()
            if frag:
                fragments.append(frag)
        repo = (item.get("repository") or {}).get("full_name") or ""
        results.append(SearchResult(
            url=html_url, title=f"{repo}: {item.get('path', '')}", snippet=" … ".join(fragments)[:400],
            engine="github", query=term, metadata={"source_kind": "code", "repo": repo, "path": item.get("path", "")},
        ))
        if len(results) >= limit:
            break
    return SourceResponse(results=results, source="github", elapsed=time.monotonic() - started,
                          note="" if results else "GitHub code search found no results", raw_count=len(results))


# ---------------------------------------------------------------------------
# Alt alan adi kesfi (recon)
# ---------------------------------------------------------------------------
def get_subdomains(domain: str, timeout: float = 15.0) -> tuple[list[str], str, str]:
    """Collects subdomains via certspotter (primary) and crt.sh (fallback)."""
    domain = normalize_domain(domain)
    if not domain:
        return [], "", "invalid domain"
    notes: list[str] = []
    names: set[str] = set()
    source = ""

    try:
        response = _get(
            "https://api.certspotter.com/v1/issuances",
            params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"},
            timeout=timeout, retries=1,
        )
        if response.status_code == 200:
            for entry in response.json():
                for name in entry.get("dns_names") or []:
                    cleaned = str(name).lower().strip().lstrip("*.").strip(".")
                    if cleaned == domain or cleaned.endswith("." + domain):
                        names.add(cleaned)
            if names:
                source = "certspotter"
        else:
            notes.append(f"certspotter HTTP {response.status_code}")
    except Exception as exc:
        notes.append(f"certspotter: {exc}")

    if not names:
        try:
            response = _get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json", "exclude": "expired"},
                            timeout=max(timeout, 25.0), retries=0)
            if response.status_code == 200:
                for entry in response.json():
                    for key in ("name_value", "common_name"):
                        for line in str(entry.get(key) or "").splitlines():
                            cleaned = line.lower().strip().lstrip("*.").strip(".")
                            if cleaned == domain or cleaned.endswith("." + domain):
                                names.add(cleaned)
                if names:
                    source = "crt.sh"
            else:
                notes.append(f"crt.sh HTTP {response.status_code}")
        except Exception as exc:
            notes.append(f"crt.sh: {exc}")

    return sorted(names), source, "; ".join(notes)


def shodan_internetdb(ip: str, timeout: float = 10.0) -> dict[str, Any] | None:
    try:
        response = _get(f"https://internetdb.shodan.io/{ip}", timeout=timeout, retries=0)
        if response.status_code == 200:
            return response.json()
    except Exception:
        return None
    return None
