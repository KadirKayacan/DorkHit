"""Wiby motoru: kisisel/kucuk web sitelerine odakli bagimsiz bir dizin.

Google tarzi gelismis operatorleri desteklemez; anahtar kelime sorgularinda
Google'in derinlerine gomdugu bagimsiz siteleri bulmak icin ek cesitlilik saglar.
"""

from __future__ import annotations

import time
from typing import Any

from ..htmlutil import parse_html
from ..models import EngineResponse
from ..utils import is_search_engine_url
from .base import BaseEngine
from .http import NetworkError, detect_block_reason


def parse_wiby_html(html_text: str) -> list[dict[str, str]]:
    if not html_text:
        return []
    root = parse_html(html_text)
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for block in root.find_all("blockquote"):
        anchor = block.find("a", class_="tlink")
        if anchor is None:
            continue
        href = anchor.get("href") or ""
        if not href.startswith("http") or is_search_engine_url(href) or href in seen:
            continue
        title = anchor.get_text()
        if not title:
            continue
        snippet = ""
        for p in block.find_all("p"):
            if "url" in p.classes():
                continue
            text = p.get_text()
            if text:
                snippet = text
                break
        seen.add(href)
        out.append({"url": href, "title": title, "snippet": snippet[:340]})
    return out


class WibyEngine(BaseEngine):
    name = "wiby"
    display_name = "Wiby"

    def search(self, query: str, page: int = 0, limit: int = 10, **kwargs: Any) -> EngineResponse:
        started = time.monotonic()
        try:
            response = self.http.get(
                "https://wiby.me/", params={"q": query},
                headers={"Accept-Language": "en-US,en;q=0.9"},
                timeout=self.http.timeout, retries=1, min_interval=max(2.0, self.http.delay), rate_key="wiby",
            )
        except NetworkError as exc:
            return self.make_response(query, page, error=f"Wiby ag hatasi: {exc}", started=started, route="html")
        text = response.text or ""
        reason = detect_block_reason(text, str(response.url), response.status_code)
        if reason:
            return self.make_response(query, page, blocked=True, block_reason=reason, started=started, route="html")
        parsed = parse_wiby_html(text)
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
