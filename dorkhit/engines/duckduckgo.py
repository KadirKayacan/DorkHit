"""DuckDuckGo motoru: vqd + lite POST akisi (202 anomaly duvarini asar).

Akis:
  1) https://duckduckgo.com/?q=<sorgu>&ia=web  -> cerez + vqd token
  2) https://lite.duckduckgo.com/lite/ POST {q, vqd, kl} -> temiz HTML sonuclar
  3) Sonraki sayfalar HTML'deki 'next page' formunun gizli alanlariyla POST edilir.
"""

from __future__ import annotations

import random
import re
import threading
import time
from typing import Any

from ..htmlutil import parse_html
from ..models import EngineResponse, SearchResult
from ..utils import is_search_engine_url, unwrap_url
from .base import BaseEngine
from .http import NetworkError, detect_block_reason

VQD_RE = re.compile(r"vqd=[\"']?([\d\-A-Za-z]+)")
TITLE_RE = re.compile(r"(?is)<title[^>]*>(.*?)</title>")


def _ddg_block_reason(text: str, status: int, url: str = "") -> str:
    if status == 202:
        return "anomaly_wall"
    reason = detect_block_reason(text, url, status)
    if reason:
        return reason
    low = (text or "").lower()
    if "anomaly-modal" in low or "unfortunately, bots use duckduckgo too" in low or "anomaly" in low and "challenge" in low:
        return "anomaly_wall"
    return ""


def parse_ddg_lite(html_text: str) -> list[dict[str, str]]:
    """DDG lite HTML'inden sonuclari cikarir."""
    if not html_text:
        return []
    root = parse_html(html_text)
    out: list[dict[str, str]] = []
    for row in root.find_all("tr"):
        anchor = row.find("a", class_="result-link")
        if anchor is not None:
            href = unwrap_url(anchor.get("href") or "")
            if not href.startswith(("http://", "https://")):
                continue
            title = anchor.get_text()
            if not title:
                continue
            out.append({"url": href, "title": title, "snippet": "", "display_link": ""})
            continue
        if not out:
            continue
        if not out[-1]["snippet"]:
            snippet_node = row.find(class_="result-snippet")
            if snippet_node is not None:
                out[-1]["snippet"] = snippet_node.get_text()
                continue
        if not out[-1]["display_link"]:
            link_node = row.find(class_="link-text")
            if link_node is not None:
                out[-1]["display_link"] = link_node.get_text()
    return out


def parse_ddg_next_form(html_text: str) -> dict[str, str]:
    """Sonraki sayfa formunun gizli alanlarini dondurur; yoksa bos sozluk."""
    if not html_text:
        return {}
    root = parse_html(html_text)
    for form in root.find_all("form"):
        action = (form.get("action") or "").lower()
        if "lite" not in action and action not in ("", "/lite/"):
            continue
        fields: dict[str, str] = {}
        for inp in form.find_all("input"):
            name = inp.get("name")
            if not name:
                continue
            itype = (inp.get("type") or "text").lower()
            if itype in ("submit", "button", "image"):
                continue
            value = inp.get("value") or ""
            if name not in fields:
                fields[name] = value
        # Pagination formu mutlaka 's' (offset) alani tasir.
        if fields.get("s") and fields.get("s") != "0":
            return fields
    return {}


class DuckDuckGoEngine(BaseEngine):
    name = "duckduckgo"
    display_name = "DuckDuckGo"

    def __init__(self, config, http=None, rate_limiter=None):
        super().__init__(config, http=http, rate_limiter=rate_limiter)
        self._next_forms: dict[str, dict[str, str]] = {}
        self._vqd: dict[str, str] = {}
        self._lock = threading.Lock()
        # DDG anomali duvarina karsi daha temkinli bekleme
        self.min_interval = max(2.0, float(config.get("general.delay", 1.5) or 1.0))

    # -- akis ------------------------------------------------------------
    def _get_vqd(self, query: str) -> str:
        try:
            response = self.http.get(
                "https://duckduckgo.com/",
                params={"q": query, "ia": "web"},
                headers={"Referer": "https://duckduckgo.com/"},
                timeout=self.http.timeout, retries=1, min_interval=self.min_interval, rate_key="duckduckgo",
            )
        except NetworkError:
            return ""
        m = VQD_RE.search(response.text or "")
        return m.group(1) if m else ""

    def _post_lite(self, data: dict[str, str]):
        return self.http.post(
            "https://lite.duckduckgo.com/lite/",
            data=data,
            headers={
                "Referer": "https://duckduckgo.com/",
                "Origin": "https://lite.duckduckgo.com",
                "Content-Type": "application/x-www-form-urlencoded",
            },
            timeout=self.http.timeout, retries=0, min_interval=self.min_interval, rate_key="duckduckgo",
        )

    def _fresh_flow(self, query: str) -> tuple[str, str, Any]:
        """Homepage -> vqd -> lite POST. (text, vqd, response) dondurur."""
        vqd = self._get_vqd(query)
        time.sleep(1.0 + random.uniform(0, 1.0))
        data = {"q": query, "kl": "us-en"}
        if vqd:
            data["vqd"] = vqd
        response = self._post_lite(data)
        return response.text or "", vqd, response

    def search(self, query: str, page: int = 0, limit: int = 10, **kwargs: Any) -> EngineResponse:
        started = time.monotonic()
        text = ""
        status = 0
        final_url = "https://lite.duckduckgo.com/lite/"
        vqd = ""
        parsed: list[dict[str, str]] = []

        try:
            if page > 0:
                with self._lock:
                    form = dict(self._next_forms.get(query) or {})
                    cached_vqd = self._vqd.get(query, "")
                if not form:
                    # Onceki sayfa yok / son sayfa: bos sonuc doner, zincir gereksiz yere zorlanmaz.
                    return self.make_response(query, page, results=[], started=started, route="lite")
                if cached_vqd and "vqd" not in form:
                    form["vqd"] = cached_vqd
                response = self._post_lite(form)
                status = response.status_code
                text = response.text or ""
                final_url = str(response.url)
                vqd = form.get("vqd", "")
            else:
                status = 0
                for attempt in range(2):
                    text, vqd, response = self._fresh_flow(query)
                    status = response.status_code if response is not None else 0
                    final_url = str(response.url) if response is not None else final_url
                    reason = _ddg_block_reason(text, status, final_url)
                    if not reason:
                        break
                    if attempt == 0:
                        self.http.clear_cookies()
                        time.sleep(2.5 + random.uniform(0, 1.5))
                        continue
                    return self.make_response(query, page, blocked=True, block_reason=reason, started=started, route="lite")

            reason = _ddg_block_reason(text, status, final_url)
            if reason:
                # Bir kez daha taze akis denemesi (sayfa > 0 icin)
                if page > 0:
                    with self._lock:
                        self._next_forms.pop(query, None)
                    return self.make_response(query, page, blocked=True, block_reason=reason, started=started, route="lite")
                return self.make_response(query, page, blocked=True, block_reason=reason, started=started, route="lite")

            parsed = parse_ddg_lite(text)
            next_form = parse_ddg_next_form(text)
            with self._lock:
                if next_form:
                    self._next_forms[query] = next_form
                else:
                    self._next_forms.pop(query, None)
                if vqd:
                    self._vqd[query] = vqd
        except NetworkError as exc:
            return self.make_response(query, page, error=f"DuckDuckGo ag hatasi: {exc}", started=started, route="lite")

        results: list[SearchResult] = []
        seen: set[str] = set()
        for item in parsed:
            url = item["url"]
            if is_search_engine_url(url) or "duckduckgo.com/y.js" in url:
                continue
            if url in seen:
                continue
            seen.add(url)
            results.append(self.make_result(
                url, item.get("title", ""), item.get("snippet", ""),
                query=query, page=page,
                metadata={"route": "lite", "display_link": item.get("display_link", "")},
            ))
            if len(results) >= max(1, int(limit or 10)):
                break
        return self.make_response(query, page, results=results, started=started, route="lite")
