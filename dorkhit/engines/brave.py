"""Brave Search (HTML) engine - effective on residential IPs / low volume."""

from __future__ import annotations

import time
from typing import Any

from ..htmlutil import parse_html
from ..models import EngineResponse
from ..utils import is_search_engine_url
from .base import BaseEngine
from .http import NetworkError, detect_block_reason


def parse_brave_html(html_text: str) -> list[dict[str, str]]:
    if not html_text:
        return []
    root = parse_html(html_text)
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    blocks = root.find_all("div", attrs={"data-type": "web"})
    if not blocks:
        blocks = root.find_all("div", class_="snippet")
    for block in blocks:
        anchor = None
        for a in block.find_all("a"):
            href = a.get("href") or ""
            if href.startswith("http") and not is_search_engine_url(href):
                anchor = a
                break
        if anchor is None:
            continue
        href = anchor.get("href")
        if href in seen:
            continue
        title_node = block.find(class_="title") or block.find("h3")
        snippet_node = None
        for cls in ("snippet-description", "snippet-content", "description"):
            snippet_node = block.find(class_=cls)
            if snippet_node is not None:
                break
        title = title_node.get_text() if title_node is not None else anchor.get_text()
        snippet = snippet_node.get_text() if snippet_node is not None else ""
        if not title:
            continue
        seen.add(href)
        out.append({"url": href, "title": title, "snippet": snippet[:340]})
    return out


class BraveEngine(BaseEngine):
    name = "brave"
    display_name = "Brave"

    def search(self, query: str, page: int = 0, limit: int = 10, **kwargs: Any) -> EngineResponse:
        started = time.monotonic()
        params = {"q": query, "source": "web", "offset": page, "spellcheck": "0"}
        try:
            response = self.http.get(
                "https://search.brave.com/search", params=params,
                headers={"Accept-Language": "en-US,en;q=0.9", "Referer": "https://search.brave.com/"},
                timeout=self.http.timeout, retries=1, min_interval=max(2.0, self.http.delay), rate_key="brave",
            )
        except NetworkError as exc:
            return self.make_response(query, page, error=f"Brave network error: {exc}", started=started, route="html")
        text = response.text or ""
        reason = detect_block_reason(text, str(response.url), response.status_code)
        if reason:
            return self.make_response(query, page, blocked=True, block_reason=reason, started=started, route="html")
        parsed = parse_brave_html(text)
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
