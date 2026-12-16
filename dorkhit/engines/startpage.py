"""Startpage HTML motoru.

On some IPs Startpage serves an Anubis proof-of-work wall; this is detected as
`challenge` and the engine is treated as blocked.
"""

from __future__ import annotations

import time
from typing import Any

from ..htmlutil import parse_html
from ..models import EngineResponse
from ..utils import is_search_engine_url
from .base import BaseEngine
from .http import NetworkError, detect_block_reason


def parse_startpage_html(html_text: str) -> list[dict[str, str]]:
    if not html_text:
        return []
    root = parse_html(html_text)
    blocks = root.find_all("div", class_="w-gl__result") + root.find_all("div", class_="result")
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for block in blocks:
        anchor = None
        for cls in ("w-gl__result-title", "result-title", "result-link", "w-gl__result__title"):
            anchor = block.find("a", class_=cls)
            if anchor is not None:
                break
        if anchor is None:
            for cand in block.find_all("a"):
                href = cand.get("href") or ""
                if href.startswith("http") and not is_search_engine_url(href):
                    anchor = cand
                    break
        if anchor is None:
            continue
        href = anchor.get("href") or ""
        if not href.startswith("http") or is_search_engine_url(href) or href in seen:
            continue
        title = anchor.get_text()
        if not title:
            h3 = block.find("h3") or block.find("h2")
            title = h3.get_text() if h3 is not None else ""
        if not title:
            continue
        snippet = ""
        for cls in ("w-gl__description", "w-gl__result__description", "result-description", "description"):
            node = block.find(class_=cls)
            if node is not None:
                snippet = node.get_text()
                if snippet:
                    break
        if not snippet:
            p = block.find("p")
            snippet = p.get_text() if p is not None else ""
        seen.add(href)
        out.append({"url": href, "title": title, "snippet": snippet[:340]})
    if not out:
        for cls in ("w-gl__result-title", "result-title", "result-link"):
            for anchor in root.find_all("a", class_=cls):
                href = anchor.get("href") or ""
                if not href.startswith("http") or href in seen or is_search_engine_url(href):
                    continue
                title = anchor.get_text()
                if not title:
                    continue
                seen.add(href)
                out.append({"url": href, "title": title, "snippet": ""})
    return out


class StartpageEngine(BaseEngine):
    name = "startpage"
    display_name = "Startpage"

    def search(self, query: str, page: int = 0, limit: int = 10, **kwargs: Any) -> EngineResponse:
        started = time.monotonic()
        params = {"query": query, "cat": "web"}
        if page:
            params["page"] = page + 1
        try:
            response = self.http.get(
                "https://www.startpage.com/sp/search", params=params,
                headers={"Accept-Language": "en-US,en;q=0.9", "Referer": "https://www.startpage.com/"},
                timeout=self.http.timeout, retries=1, min_interval=max(2.0, self.http.delay), rate_key="startpage",
            )
        except NetworkError as exc:
            return self.make_response(query, page, error=f"Startpage network error: {exc}", started=started, route="html")
        text = response.text or ""
        reason = detect_block_reason(text, str(response.url), response.status_code)
        if reason:
            return self.make_response(query, page, blocked=True, block_reason=reason, started=started, route="html")
        parsed = parse_startpage_html(text)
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
