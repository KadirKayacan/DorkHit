"""Qwant API motoru (v3/search/web JSON).

Some IPs receive 403 / error_code=50 (anti-bot); the engine is then treated as
blocked and the chain moves on to the next engine.
"""

from __future__ import annotations

import time
from typing import Any

from ..models import EngineResponse, SearchResult
from ..utils import is_search_engine_url
from .base import BaseEngine
from .http import NetworkError, detect_block_reason


def parse_qwant_json(data: Any) -> list[dict[str, str]]:
    if not isinstance(data, dict):
        return []
    if str(data.get("status", "")).lower() == "error":
        return []
    payload = data.get("data") or {}
    if not isinstance(payload, dict):
        return []
    result = payload.get("result") or {}
    items = result.get("items") if isinstance(result, dict) else None
    if not isinstance(items, list):
        items = payload.get("items") if isinstance(payload.get("items"), list) else []
    out: list[dict[str, str]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        url = item.get("url") or item.get("link") or ""
        if not isinstance(url, str) or not url.startswith(("http://", "https://")):
            continue
        out.append({
            "url": url,
            "title": str(item.get("title") or ""),
            "snippet": str(item.get("desc") or item.get("description") or item.get("snippet") or ""),
            "source": str(item.get("source") or item.get("domain") or ""),
        })
    return out


class QwantEngine(BaseEngine):
    name = "qwant"
    display_name = "Qwant"

    def search(self, query: str, page: int = 0, limit: int = 10, **kwargs: Any) -> EngineResponse:
        started = time.monotonic()
        params = {
            "q": query,
            "count": max(10, min(int(limit or 10), 10)),
            "locale": "en_US",
            "offset": page * 10,
            "device": "desktop",
            "safesearch": "0",
        }
        headers = {
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "en-US,en;q=0.9",
            "Referer": "https://www.qwant.com/",
            "Origin": "https://www.qwant.com",
        }
        try:
            response = self.http.get(
                "https://api.qwant.com/v3/search/web", params=params, headers=headers,
                timeout=self.http.timeout, retries=1, min_interval=max(1.5, self.http.delay), rate_key="qwant",
            )
        except NetworkError as exc:
            return self.make_response(query, page, error=f"Qwant network error: {exc}", started=started, route="api")
        if response.status_code in (403, 429):
            error_code = ""
            try:
                error_code = str(((response.json() or {}).get("data") or {}).get("error_code") or "")
            except Exception:
                pass
            reason = "rate_limited" if response.status_code == 429 or error_code == "50" else "forbidden"
            return self.make_response(query, page, blocked=True, block_reason=reason, started=started, route="api")
        if response.status_code != 200:
            return self.make_response(query, page, error=f"Qwant HTTP {response.status_code}", started=started, route="api")
        try:
            data = response.json()
        except ValueError:
            return self.make_response(query, page, error="Qwant returned invalid JSON", started=started, route="api")
        if isinstance(data, dict) and str(data.get("status", "")).lower() == "error":
            return self.make_response(query, page, blocked=True, block_reason="anti_bot", started=started, route="api")
        parsed = parse_qwant_json(data)
        results: list[SearchResult] = []
        seen: set[str] = set()
        for item in parsed:
            url = item["url"]
            if is_search_engine_url(url) or url in seen:
                continue
            seen.add(url)
            results.append(self.make_result(
                url, item["title"], item["snippet"], query=query, page=page,
                metadata={"route": "api", "source": item.get("source", "")},
            ))
            if len(results) >= max(1, int(limit or 10)):
                break
        return self.make_response(query, page, results=results, started=started, route="api")
