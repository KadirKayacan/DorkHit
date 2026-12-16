"""Bing engine: RSS first (least bot-defended surface) with an HTML fallback."""

from __future__ import annotations

import time
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import parse_qs, urlsplit

from ..htmlutil import parse_html, strip_tags
from ..models import EngineResponse, SearchResult
from ..utils import is_search_engine_url, unwrap_url
from .base import BaseEngine
from .http import NetworkError, detect_block_reason


def parse_bing_rss(xml_text: str) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return out
    for item in root.iter("item"):
        title = (item.findtext("title") or "").strip()
        link = (item.findtext("link") or "").strip()
        desc = strip_tags(item.findtext("description") or "")
        if not link:
            continue
        out.append({"url": link, "title": title, "snippet": desc, "published": (item.findtext("pubDate") or "").strip()})
    return out


def _bing_unwrap(url: str) -> str:
    resolved = unwrap_url(url)
    if resolved and "bing.com/ck/a" in resolved:
        # Drop the raw link if unwrap_url could not resolve it
        return ""
    return resolved


def parse_bing_html(html_text: str) -> list[dict[str, str]]:
    if not html_text:
        return []
    root = parse_html(html_text)
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    blocks = root.find_all("li", class_="b_algo") + root.find_all("div", class_="b_algo")
    for block in blocks:
        h2 = block.find("h2")
        anchor = h2.find("a") if h2 is not None else None
        if anchor is None:
            anchor = block.find("a")
        if anchor is None:
            continue
        href = _bing_unwrap(anchor.get("href") or "")
        if not href or not href.startswith("http") or is_search_engine_url(href) or href in seen:
            continue
        seen.add(href)
        title = h2.get_text() if h2 is not None else anchor.get_text()
        snippet = ""
        p = block.find("p")
        if p is not None:
            snippet = p.get_text()
        if not snippet:
            cap = block.find(class_="b_caption")
            if cap is not None:
                snippet = cap.get_text()
        if snippet and title and snippet.startswith(title):
            snippet = snippet[len(title):].strip(" -–—|")
        cite = block.find("cite")
        out.append({
            "url": href, "title": title, "snippet": snippet[:340],
            "display_link": cite.get_text() if cite is not None else "",
        })
    return out


class BingEngine(BaseEngine):
    name = "bing"
    display_name = "Bing"

    def __init__(self, config, http=None, rate_limiter=None):
        super().__init__(config, http=http, rate_limiter=rate_limiter)
        self.min_interval = max(1.2, float(config.get("general.delay", 1.5) or 1.0))

    def search(self, query: str, page: int = 0, limit: int = 10, **kwargs: Any) -> EngineResponse:
        started = time.monotonic()
        headers = {"Accept-Language": "en-US,en;q=0.9"}
        base_params = {
            "q": query, "setlang": "en-us", "cc": "US", "mkt": "en-US",
            "count": max(10, min(int(limit or 10), 20)), "first": page * 10 + 1,
        }
        # 1) RSS
        try:
            rss = self.http.get(
                "https://www.bing.com/search", params={**base_params, "format": "rss"},
                headers=headers, timeout=self.http.timeout, retries=1,
                min_interval=self.min_interval, rate_key="bing",
            )
            if rss.status_code == 200 and "<rss" in (rss.text or "")[:500]:
                items = parse_bing_rss(rss.text)
                if items:
                    results = [
                        self.make_result(it["url"], it["title"], it["snippet"], query=query, page=page,
                                         metadata={"route": "rss", "published": it.get("published", "")})
                        for it in items if not is_search_engine_url(it["url"])
                    ]
                    if results:
                        return self.make_response(query, page, results=results, started=started, route="rss")
        except NetworkError:
            pass

        # 2) HTML
        try:
            response = self.http.get(
                "https://www.bing.com/search", params=base_params, headers=headers,
                timeout=self.http.timeout, retries=1, min_interval=self.min_interval, rate_key="bing",
            )
        except NetworkError as exc:
            return self.make_response(query, page, error=f"Bing network error: {exc}", started=started, route="html")
        text = response.text or ""
        reason = detect_block_reason(text, str(response.url), response.status_code)
        if reason:
            return self.make_response(query, page, blocked=True, block_reason=reason, started=started, route="html")
        parsed = parse_bing_html(text)
        results: list[SearchResult] = []
        seen: set[str] = set()
        for item in parsed:
            if item["url"] in seen:
                continue
            seen.add(item["url"])
            results.append(self.make_result(
                item["url"], item.get("title", ""), item.get("snippet", ""), query=query, page=page,
                metadata={"route": "html", "display_link": item.get("display_link", "")},
            ))
            if len(results) >= max(1, int(limit or 10)):
                break
        route = "html" if results else "empty"
        return self.make_response(query, page, results=results, started=started, route=route)
