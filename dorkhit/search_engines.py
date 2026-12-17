"""Optional search-engine API clients (Google CSE, Bing, Brave, SearXNG).

DorkHit works without keys through URL/archive discovery. When one or more search
APIs are configured, their results are merged into every scan query to broaden
coverage and enable global (non site:) dork queries.
"""

from __future__ import annotations

from typing import Any

import requests

from .config import Config
from .google_cse import GoogleCSEClient
from .models import SearchResult

BING_URL = "https://api.bing.microsoft.com/v7.0/search"
BRAVE_URL = "https://api.search.brave.com/res/v1/web/search"


class SearchEngineError(RuntimeError):
    """Raised when an optional search API request fails."""


def _error_reason(response: Any, engine: str) -> str:
    status = int(getattr(response, "status_code", 0) or 0)
    message = ""
    try:
        payload = response.json()
        if isinstance(payload, dict):
            err = payload.get("error")
            if isinstance(err, dict):
                message = str(err.get("message") or err.get("code") or "")
            elif isinstance(err, str):
                message = err
            message = message or str(payload.get("message") or payload.get("detail") or "")
    except Exception:
        message = ""
    low = message.lower()
    if status in (401, 403):
        if any(tok in low for tok in ("quota", "limit", "exceeded", "insufficient")):
            return f"quota exceeded (HTTP {status})"
        return f"forbidden (HTTP {status})"
    if status == 429:
        return "rate limited (HTTP 429)"
    if message:
        return f"HTTP {status}: {message[:120]}"
    return f"HTTP {status}"


class BingSearchClient:
    """Microsoft Bing Web Search API v7 (optional: keys.bing_api_key)."""

    name = "bing"

    def __init__(self, config: Config):
        self.config = config
        self.api_key = str(config.secret("keys.bing_api_key") or "").strip()
        self.market = str(config.get("search.bing_market", "en-US") or "en-US")
        self.timeout = min(max(float(config.get("general.timeout", 15) or 15), 5.0), 30.0)

    @property
    def enabled(self) -> bool:
        return bool(self.api_key)

    def search(self, query: str, *, limit: int = 10) -> list[SearchResult]:
        if not self.enabled:
            raise SearchEngineError("Bing API key is not configured")
        params = {
            "q": query,
            "count": max(1, min(int(limit or 10), 50)),
            "mkt": self.market,
            "responseFilter": "Webpages",
            "textDecorations": "false",
            "textFormat": "Raw",
        }
        try:
            response = requests.get(
                BING_URL,
                params=params,
                headers={
                    "Ocp-Apim-Subscription-Key": self.api_key,
                    "Accept": "application/json",
                    "User-Agent": "DorkHit search-client",
                },
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            raise SearchEngineError(f"network error: {type(exc).__name__}") from exc
        if response.status_code != 200:
            raise SearchEngineError(_error_reason(response, self.name))
        try:
            data: dict[str, Any] = response.json()
        except ValueError as exc:
            raise SearchEngineError("invalid JSON response") from exc
        out: list[SearchResult] = []
        for item in ((data.get("webPages") or {}).get("value") or []):
            if not isinstance(item, dict):
                continue
            url = str(item.get("url") or "").strip()
            if not url.startswith(("http://", "https://")):
                continue
            out.append(SearchResult(
                url=url,
                title=str(item.get("name") or ""),
                snippet=str(item.get("snippet") or ""),
                engine="bing",
                query=query,
                metadata={
                    "source_kind": "search",
                    "discovery": "bing_api",
                    "display_link": item.get("displayUrl") or "",
                    "date_last_crawled": item.get("dateLastCrawled") or "",
                },
            ))
        return out


class BraveSearchClient:
    """Brave Search API (optional: keys.brave_api_key)."""

    name = "brave"

    def __init__(self, config: Config):
        self.config = config
        self.api_key = str(config.secret("keys.brave_api_key") or "").strip()
        self.country = str(config.get("search.brave_country", "us") or "us")
        self.timeout = min(max(float(config.get("general.timeout", 15) or 15), 5.0), 30.0)

    @property
    def enabled(self) -> bool:
        return bool(self.api_key)

    def search(self, query: str, *, limit: int = 10) -> list[SearchResult]:
        if not self.enabled:
            raise SearchEngineError("Brave Search API key is not configured")
        params = {
            "q": query,
            "count": max(1, min(int(limit or 10), 20)),
            "country": self.country,
            "safesearch": "off",
        }
        try:
            response = requests.get(
                BRAVE_URL,
                params=params,
                headers={
                    "X-Subscription-Token": self.api_key,
                    "Accept": "application/json",
                    "User-Agent": "DorkHit search-client",
                },
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            raise SearchEngineError(f"network error: {type(exc).__name__}") from exc
        if response.status_code != 200:
            raise SearchEngineError(_error_reason(response, self.name))
        try:
            data: dict[str, Any] = response.json()
        except ValueError as exc:
            raise SearchEngineError("invalid JSON response") from exc
        out: list[SearchResult] = []
        for item in ((data.get("web") or {}).get("results") or []):
            if not isinstance(item, dict):
                continue
            url = str(item.get("url") or "").strip()
            if not url.startswith(("http://", "https://")):
                continue
            out.append(SearchResult(
                url=url,
                title=str(item.get("title") or ""),
                snippet=str(item.get("description") or ""),
                engine="brave",
                query=query,
                metadata={
                    "source_kind": "search",
                    "discovery": "brave_api",
                    "age": item.get("age") or "",
                    "language": item.get("language") or "",
                },
            ))
        return out


class SearxNGClient:
    """Self-hosted SearXNG JSON endpoint (optional: search.searx_url)."""

    name = "searxng"

    def __init__(self, config: Config):
        self.config = config
        self.base_url = str(config.get("search.searx_url", "") or "").strip().rstrip("/")
        self.api_key = str(config.secret("search.searx_api_key") or "").strip()
        self.timeout = min(max(float(config.get("general.timeout", 15) or 15), 5.0), 30.0)

    @property
    def enabled(self) -> bool:
        return bool(self.base_url)

    def search(self, query: str, *, limit: int = 10) -> list[SearchResult]:
        if not self.enabled:
            raise SearchEngineError("SearXNG URL is not configured")
        headers = {"Accept": "application/json", "User-Agent": "DorkHit search-client"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        params = {"q": query, "format": "json", "categories": "general", "pageno": 1}
        try:
            response = requests.get(f"{self.base_url}/search", params=params, headers=headers, timeout=self.timeout)
        except requests.RequestException as exc:
            raise SearchEngineError(f"network error: {type(exc).__name__}") from exc
        if response.status_code != 200:
            raise SearchEngineError(_error_reason(response, self.name))
        try:
            data: dict[str, Any] = response.json()
        except ValueError as exc:
            raise SearchEngineError("invalid JSON response") from exc
        out: list[SearchResult] = []
        for item in (data.get("results") or []):
            if not isinstance(item, dict):
                continue
            url = str(item.get("url") or "").strip()
            if not url.startswith(("http://", "https://")):
                continue
            out.append(SearchResult(
                url=url,
                title=str(item.get("title") or ""),
                snippet=str(item.get("content") or ""),
                engine="searxng",
                query=query,
                metadata={
                    "source_kind": "search",
                    "discovery": "searxng",
                    "upstream_engine": item.get("engine") or "",
                    "score": item.get("score"),
                },
            ))
            if limit and len(out) >= int(limit):
                break
        return out


def build_search_clients(config: Config) -> list[Any]:
    """Returns enabled search clients in deterministic order.

    Direct Google (google_web) is enabled by default and needs no API key.
    Google CSE is used as well when GOOGLE_API_KEY + GOOGLE_CX are configured.
    """
    from .google_web import GoogleWebClient

    clients: list[Any] = [
        GoogleCSEClient(config),
        GoogleWebClient(config),
        BingSearchClient(config),
        BraveSearchClient(config),
        SearxNGClient(config),
    ]
    return [client for client in clients if getattr(client, "enabled", False)]


def search_engines_available(config: Config) -> bool:
    """True when at least one search client (direct Google or an API) is enabled."""
    return bool(build_search_clients(config))


def describe_search_clients(config: Config) -> dict[str, dict[str, Any]]:
    """Status map for doctor output."""
    from .google_web import GoogleWebClient, find_browser_executable

    web = GoogleWebClient(config)
    clients = [
        ("google", GoogleCSEClient(config), "GOOGLE_API_KEY + GOOGLE_CX"),
        ("google_web", web, "enabled by default (search.google_web=true)"),
        ("bing", BingSearchClient(config), "keys.bing_api_key"),
        ("brave", BraveSearchClient(config), "keys.brave_api_key"),
        ("searxng", SearxNGClient(config), "search.searx_url"),
    ]
    result = {name: {"enabled": bool(getattr(client, "enabled", False)), "configure": hint}
              for name, client, hint in clients}
    result["google_web"]["browser_executable"] = find_browser_executable(config)
    return result


__all__ = [
    "SearchEngineError", "BingSearchClient", "BraveSearchClient", "SearxNGClient",
    "build_search_clients", "search_engines_available", "describe_search_clients",
]
