"""Mojeek (independent index) HTML engine."""

from __future__ import annotations

import time
from typing import Any

from ..htmlutil import parse_html
from ..models import EngineResponse
from ..utils import is_search_engine_url
from .base import BaseEngine
from .http import NetworkError, detect_block_reason


def parse_mojeek_html(html_text: str) -> list[dict[str, str]]:
    if not html_text:
        return []
    root = parse_html(html_text)
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    anchors = []
    for cls in ("title", "ob"):
        anchors.extend(root.find_all("a", class_=cls))
    # In some versions result links are <h2><a href=...>
    for h2 in root.find_all("h2"):
        a = h2.find("a")
        if a is not None:
            anchors.append(a)
    for anchor in anchors:
        href = anchor.get("href") or ""
        if not href.startswith("http") or is_search_engine_url(href) or href in seen:
            continue
        title = anchor.get_text()
        if not title:
            continue
        seen.add(href)
        snippet = ""
        li = anchor.closest(tag="li")
        if li is not None:
            p = li.find("p", class_="s") or li.find("p")
            if p is not None:
                snippet = p.get_text()
        out.append({"url": href, "title": title, "snippet": snippet[:340]})
    return out


class MojeekEngine(BaseEngine):
    name = "mojeek"
    display_name = "Mojeek"

    def search(self, query: str, page: int = 0, limit: int = 10, **kwargs: Any) -> EngineResponse:
        started = time.monotonic()
        params = {"q": query, "s": page * 10}
        try:
            response = self.http.get(
                "https://www.mojeek.com/search", params=params,
                headers={"Accept-Language": "en-US,en;q=0.9"},
                timeout=self.http.timeout, retries=1, min_interval=max(1.5, self.http.delay), rate_key="mojeek",
            )
        except NetworkError as exc:
            return self.make_response(query, page, error=f"Mojeek network error: {exc}", started=started, route="html")
        text = response.text or ""
        reason = detect_block_reason(text, str(response.url), response.status_code)
        if reason:
            return self.make_response(query, page, blocked=True, block_reason=reason, started=started, route="html")
        parsed = parse_mojeek_html(text)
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
