"""SearXNG engine: configured hosts plus instances discovered via searx.space.

The JSON API is disabled on many instances, so JSON is tried first and HTML results
sayfasi ayristirilir. Erisilemeyen/429 veren ornekler oturum boyunca
are penalised and moved to the end for later queries.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

from ..htmlutil import parse_html
from ..models import EngineResponse, SearchResult
from ..utils import is_search_engine_url
from .base import BaseEngine
from .http import NetworkError, detect_block_reason

INSTANCES_URL = "https://searx.space/data/instances.json"
_CACHE_TTL = 12 * 3600
_discover_lock = threading.Lock()


def _cache_file(config) -> Path:
    return config.cache_dir / "searx_instances.json"


def discover_instances(config, refresh: bool = False, timeout: float = 15.0) -> list[str]:
    """Returns healthy, normal-network instances from searx.space (12h cache)."""
    cache_file = _cache_file(config)
    now = time.time()
    with _discover_lock:
        if not refresh and cache_file.exists():
            try:
                cached = json.loads(cache_file.read_text(encoding="utf-8"))
                if now - float(cached.get("ts", 0)) < _CACHE_TTL and isinstance(cached.get("instances"), list):
                    return cached["instances"]
            except (OSError, ValueError):
                pass
    try:
        import requests
        response = requests.get(
            INSTANCES_URL, timeout=timeout,
            headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131 Safari/537.36",
                     "Accept": "application/json"},
        )
        response.raise_for_status()
        payload = response.json()
    except Exception:
        # If the network is unavailable, use the old cache
        if cache_file.exists():
            try:
                cached = json.loads(cache_file.read_text(encoding="utf-8"))
                return list(cached.get("instances") or [])
            except (OSError, ValueError):
                pass
        return []

    instances = payload.get("instances") or {}
    ranked: list[tuple[float, str]] = []
    for url, info in instances.items():
        if not isinstance(url, str) or not url.startswith("https://"):
            continue
        if not isinstance(info, dict) or info.get("network_type") != "normal":
            continue
        http_info = info.get("http") or {}
        if not isinstance(http_info, dict) or http_info.get("status_code") != 200:
            continue
        timing = ((info.get("timing") or {}).get("search") or {}).get("all") or {}
        median = timing.get("median") if isinstance(timing, dict) else None
        try:
            score = float(median) if median is not None else 99.0
        except (TypeError, ValueError):
            score = 99.0
        ranked.append((score, url.rstrip("/")))
    ranked.sort(key=lambda item: (item[0], item[1]))
    urls = [u for _, u in ranked]
    try:
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        cache_file.write_text(json.dumps({"ts": now, "instances": urls}), encoding="utf-8")
    except OSError:
        pass
    return urls


def parse_searx_json(data: dict[str, Any]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for item in data.get("results") or []:
        if not isinstance(item, dict):
            continue
        url = item.get("url") or ""
        if not url:
            continue
        engines = item.get("engines") or ([item.get("engine")] if item.get("engine") else [])
        if isinstance(engines, str):
            engines = [engines]
        out.append({
            "url": url,
            "title": item.get("title") or "",
            "snippet": item.get("content") or item.get("publishedDate") or "",
            "upstream": ",".join(str(e) for e in engines if e),
            "score": str(item.get("score") or ""),
        })
    return out


def parse_searx_html(html_text: str) -> list[dict[str, str]]:
    if not html_text:
        return []
    root = parse_html(html_text)
    out: list[dict[str, str]] = []
    for article in root.find_all("article", class_="result"):
        anchor = article.find("a", class_="url_wrapper")
        h3 = article.find("h3")
        if anchor is None and h3 is not None:
            anchor = h3.find("a")
        if anchor is None:
            anchor = article.find("a")
        if anchor is None:
            continue
        href = anchor.get("href") or ""
        if not href.startswith(("http://", "https://")):
            continue
        title = h3.get_text() if h3 is not None else anchor.get_text()
        content_node = article.find("p", class_="content") or article.find("p")
        snippet = content_node.get_text() if content_node is not None else ""
        out.append({"url": href, "title": title or anchor.get_text(), "snippet": snippet, "upstream": "", "score": ""})
    return out


class SearXNGEngine(BaseEngine):
    name = "searx"
    display_name = "SearXNG"

    def __init__(self, config, http=None, rate_limiter=None, hosts: list[str] | None = None):
        super().__init__(config, http=http, rate_limiter=rate_limiter)
        self.configured_hosts = [h.rstrip("/") for h in (hosts if hosts is not None else (config.get("searx.hosts") or [])) if h]
        self.auto_discover = bool(config.get("general.searx_auto_discover", True))
        self.max_instances = max(1, int(config.get("general.searx_max_instances", 8) or 8))
        self.timeout = min(float(config.get("general.timeout", 15) or 15), 10.0)
        self._scores: dict[str, int] = {}
        self._lock = threading.Lock()
        self._discovered: list[str] | None = None

    def _candidates(self) -> list[str]:
        items: list[str] = []
        seen: set[str] = set()

        def add(host: str) -> None:
            if host and host not in seen:
                seen.add(host)
                items.append(host)

        for host in self.configured_hosts:
            add(host)
        if self.auto_discover and not self.configured_hosts:
            if self._discovered is None:
                self._discovered = discover_instances(self.config)
            for host in self._discovered[: self.max_instances * 2]:
                add(host)
        with self._lock:
            scores = dict(self._scores)
        # Higher-scored (working this session) instances first
        return sorted(items, key=lambda h: -scores.get(h, 0))

    def _adjust_score(self, host: str, delta: int) -> None:
        with self._lock:
            self._scores[host] = self._scores.get(host, 0) + delta

    def search(self, query: str, page: int = 0, limit: int = 10, **kwargs: Any) -> EngineResponse:
        started = time.monotonic()
        candidates = self._candidates()
        if not candidates:
            return self.make_response(query, page, blocked=True, block_reason="no_instance",
                                      error="No SearXNG instance available (searx.space unreachable)", started=started)
        params_json = {
            "q": query, "format": "json", "pageno": page + 1, "language": "en",
            "safesearch": "0", "categories": "general",
        }
        params_html = {"q": query, "pageno": page + 1, "language": "en", "safesearch": "0"}
        last_reason = "no_instance_available"
        empty: tuple[str, list[SearchResult]] | None = None
        max_attempts = max(self.max_instances, 1) + len(self.configured_hosts)
        attempts = 0

        for host in candidates:
            if attempts >= max_attempts:
                break
            attempts += 1
            try:
                response = self.http.get(
                    f"{host}/search", params=params_json,
                    headers={"Accept": "application/json,text/html;q=0.9,*/*;q=0.8"},
                    timeout=self.timeout, retries=0, min_interval=0.4, rate_key="searx",
                )
            except NetworkError:
                last_reason = "network"
                self._adjust_score(host, -1)
                continue

            status = response.status_code
            text = response.text or ""
            content_type = (response.headers.get("Content-Type") or "").lower()
            if status == 200 and (text.lstrip().startswith("{") or "json" in content_type):
                try:
                    data = json.loads(text)
                except ValueError:
                    data = None
                if isinstance(data, dict):
                    parsed = parse_searx_json(data)
                    results = self._to_results(parsed, query, page, limit, "json")
                    if results:
                        self._adjust_score(host, 2)
                        for result in results:
                            result.metadata["searx_host"] = host
                        return self.make_response(query, page, results=results, started=started, route=f"json:{host}")
                    # JSON worked but returned no results: another instance may differ, try a few
                    self._adjust_score(host, 1)
                    if empty is None:
                        empty = (host, [])
                    continue
                last_reason = "bad_json"
                self._adjust_score(host, -1)
                continue

            if status == 200 and "<html" in text[:2000].lower():
                reason = detect_block_reason(text, str(response.url), status)
                parsed = parse_searx_html(text)
                results = self._to_results(parsed, query, page, limit, "html")
                if results:
                    self._adjust_score(host, 1)
                    for result in results:
                        result.metadata["searx_host"] = host
                    return self.make_response(query, page, results=results, started=started, route=f"html:{host}")
                if reason:
                    last_reason = reason
                    self._adjust_score(host, -2)
                    continue
                if empty is None and ("<article" in text or "result" in text):
                    empty = (host, [])
                self._adjust_score(host, -1)
                continue

            reason = detect_block_reason(text, str(response.url), status) or f"http_{status}"
            last_reason = reason
            self._adjust_score(host, -2)

        if empty is not None:
            host = empty[0]
            return self.make_response(query, page, results=[], started=started, route=f"empty:{host}")
        return self.make_response(query, page, blocked=True, block_reason=last_reason, started=started)

    def _to_results(self, parsed: list[dict[str, str]], query: str, page: int, limit: int, kind: str) -> list[SearchResult]:
        results: list[SearchResult] = []
        seen: set[str] = set()
        for item in parsed:
            url = item["url"]
            if not url.startswith(("http://", "https://")) or is_search_engine_url(url) or url in seen:
                continue
            seen.add(url)
            results.append(self.make_result(
                url, item.get("title", ""), item.get("snippet", ""), query=query, page=page,
                metadata={"route": kind, "upstream": item.get("upstream", ""), "searx_score": item.get("score", "")},
            ))
            if len(results) >= max(1, int(limit or 10)):
                break
        return results

    def health(self) -> Any:
        # First-query discovery may take a while; still perform a basic health check.
        return super().health()
