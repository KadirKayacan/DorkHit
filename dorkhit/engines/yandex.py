"""Yandex HTML engine with captcha/JS wall detection."""

from __future__ import annotations

import time
from typing import Any

from ..htmlutil import parse_html
from ..models import EngineResponse
from ..utils import is_search_engine_url, unwrap_url
from .base import BaseEngine
from .http import NetworkError, detect_block_reason


def parse_yandex_html(html_text: str) -> list[dict[str, str]]:
    if not html_text:
        return []
    root = parse_html(html_text)
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for li in root.find_all("li"):
        classes = li.classes()
        if not any(c == "serp-item" or c.startswith("serp-item") for c in classes):
            continue
        anchor = li.find("a", class_="OrganicTitle-Link")
        if anchor is None:
            anchor = li.find("a", class_="Link_theme_normal")
        if anchor is None:
            for cand in li.find_all("a"):
                href = cand.get("href") or ""
                if href.startswith("http") and "yandex." not in href:
                    anchor = cand
                    break
        if anchor is None:
            continue
        href = unwrap_url(anchor.get("href") or "")
        if not href.startswith(("http://", "https://")) or is_search_engine_url(href) or href in seen:
            continue
        title = anchor.get_text()
        if not title:
            title_node = li.find(class_="OrganicTitle-LinkText")
            title = title_node.get_text() if title_node is not None else ""
        snippet = ""
        for cls in ("OrganicTextContentSpan", "OrganicTextContent", "OrganicText", "TextContainer"):
            node = li.find(class_=cls)
            if node is not None:
                snippet = node.get_text()
                if snippet:
                    break
        if not snippet:
            p = li.find("p")
            if p is not None:
                snippet = p.get_text()
        if not title:
            continue
        seen.add(href)
        out.append({"url": href, "title": title, "snippet": snippet[:360]})
    return out


class YandexEngine(BaseEngine):
    name = "yandex"
    display_name = "Yandex"

    def search(self, query: str, page: int = 0, limit: int = 10, **kwargs: Any) -> EngineResponse:
        started = time.monotonic()
        params = {"text": query, "lr": "84"}
        if page:
            params["p"] = page
        try:
            response = self.http.get(
                "https://yandex.com/search/", params=params,
                headers={"Accept-Language": "en-US,en;q=0.9", "Referer": "https://yandex.com/"},
                timeout=self.http.timeout, retries=1, allow_redirects=True,
                min_interval=max(2.0, self.http.delay), rate_key="yandex",
            )
        except NetworkError as exc:
            return self.make_response(query, page, error=f"Yandex network error: {exc}", started=started, route="html")
        text = response.text or ""
        final_url = str(response.url)
        low_url = final_url.lower()
        if "captcha" in low_url or "showcaptcha" in low_url:
            return self.make_response(query, page, blocked=True, block_reason="captcha", started=started, route="html")
        reason = detect_block_reason(text, final_url, response.status_code)
        if reason:
            return self.make_response(query, page, blocked=True, block_reason=reason, started=started, route="html")
        parsed = parse_yandex_html(text)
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
