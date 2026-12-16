"""Yahoo Search (Bing-powered) HTML engine."""

from __future__ import annotations

import time
from typing import Any

from ..htmlutil import parse_html
from ..models import EngineResponse
from ..utils import is_search_engine_url, unwrap_url
from .base import BaseEngine
from .http import NetworkError, detect_block_reason


def parse_yahoo_html(html_text: str) -> list[dict[str, str]]:
    if not html_text:
        return []
    root = parse_html(html_text)
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    blocks = root.find_all("div", class_="algo") + root.find_all("li", class_="first") + root.find_all("div", class_="dd")
    for block in blocks:
        h3 = block.find("h3")
        anchor = h3.find("a") if h3 is not None else block.find("a")
        if anchor is None:
            continue
        href = unwrap_url(anchor.get("href") or "")
        if not href.startswith("http") or is_search_engine_url(href) or href in seen:
            continue
        title = anchor.get_text()
        if not title:
            continue
        snippet = ""
        for cls in ("compText", "fc-falcon"):
            node = block.find(class_=cls)
            if node is not None:
                snippet = node.get_text()
                break
        if not snippet:
            p = block.find("p")
            if p is not None:
                snippet = p.get_text()
        seen.add(href)
        out.append({"url": href, "title": title, "snippet": snippet[:340]})
    return out


class YahooEngine(BaseEngine):
    name = "yahoo"
    display_name = "Yahoo"

    def search(self, query: str, page: int = 0, limit: int = 10, **kwargs: Any) -> EngineResponse:
        started = time.monotonic()
        params = {"p": query, "b": page * 10 + 1, "pz": max(10, min(int(limit or 10), 20))}
        try:
            response = self.http.get(
                "https://search.yahoo.com/search", params=params,
                headers={"Accept-Language": "en-US,en;q=0.9"},
                timeout=self.http.timeout, retries=1, min_interval=max(1.5, self.http.delay), rate_key="yahoo",
            )
        except NetworkError as exc:
            return self.make_response(query, page, error=f"Yahoo network error: {exc}", started=started, route="html")
        text = response.text or ""
        if response.status_code >= 400 and not text:
            return self.make_response(query, page, blocked=True, block_reason="http_error", started=started, route="html")
        reason = detect_block_reason(text, str(response.url), response.status_code)
        if reason:
            return self.make_response(query, page, blocked=True, block_reason=reason, started=started, route="html")
        parsed = parse_yahoo_html(text)
        results = []
        seen: set[str] = set()
        for item in parsed:
            if item["url"] in seen:
                continue
            seen.add(item["url"])
            results.append(self.make_result(item["url"], item["title"], item.get("snippet", ""),
                                            query=query, page=page, metadata={"route": "html"}))
            if len(results) >= max(1, int(limit or 10)):
                break
        return self.make_response(query, page, results=results, started=started, route="html")
