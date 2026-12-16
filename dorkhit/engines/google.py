"""Google motoru: resmi CSE API + HTTP (gbv=1 / goto baglantilari) + Playwright koprusu.

In 2026 Google requires JS on an interstitial page and uses /goto redirects, so direct
HTML kazimayi zorlastirdi. DorkHit uc katman dener:
  1. Programmable Search JSON API (GOOGLE_API_KEY + GOOGLE_CX)  -> most reliable
  2. Playwright (real browser, persistent profile, optional captcha bridge)
  3. Direct HTTP (gbv=1, AdsBot UA, curl_cffi TLS impersonation options)
If all fail, EngineManager automatically falls back to other engines and archive
kaynaklarina duser.
"""

from __future__ import annotations

import html
import re
import time
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from ..htmlutil import parse_html
from ..models import EngineResponse, SearchResult
from ..utils import ADSBOT_UA, is_search_engine_url, unwrap_url
from .base import BaseEngine
from .http import NetworkError, detect_block_reason, manual_captcha_bridge, search_url_for

VQD_RE = re.compile(r"vqd=[\"']?([\d\-A-Za-z]+)")


def _nearest_result_container(h3) -> Any:
    """Walks up from an h3 tag to find the result container."""
    node = h3.parent
    best = h3.parent
    depth = 0
    while node is not None and depth < 6:
        classes = node.classes() if not node.is_text else set()
        if classes & {"g", "MjjYud", "kvH3mc", "Gx5Zad", "tF2Cxc", "b_algo"}:
            return node
        if classes & {"v7W49e", "Gx5Zad fP1Qef xpd EtOod pkphOe"}:
            best = node
        node = node.parent
        depth += 1
    return best


def parse_google_html(html_text: str, *, query: str = "", page: int = 0) -> list[dict[str, str]]:
    """Extracts results from Google HTML (gbv=1, modern markup and /goto redirects)."""
    if not html_text:
        return []
    root = parse_html(html_text)
    results: list[dict[str, str]] = []
    seen: set[str] = set()

    def add(url: str, title: str, snippet: str = "") -> None:
        resolved = unwrap_url(url)
        if not resolved or not resolved.startswith(("http://", "https://")):
            return
        if is_search_engine_url(resolved):
            return
        if resolved in seen:
            return
        seen.add(resolved)
        results.append({"url": resolved, "title": (title or "").strip(), "snippet": (snippet or "").strip()})

    # 1) Classic and modern markup: <a ...><h3>Title</h3></a>
    for h3 in root.find_all("h3"):
        anchor = None
        node = h3.parent
        hops = 0
        while node is not None and hops < 4:
            if not node.is_text and node.tag == "a" and node.get("href"):
                anchor = node
                break
            if not node.is_text:
                inner_a = node.find("a")
                if inner_a is not None and inner_a.get("href"):
                    anchor = inner_a
                    break
            node = node.parent
            hops += 1
        if anchor is None:
            continue
        href = anchor.get("href")
        title = h3.get_text()
        container = _nearest_result_container(h3)
        snippet = ""
        if container is not None:
            for cls in ("VwiC3b", "IsZvec", "lEBKkf", "yXK7lf", "MUxGbd"):
                sn = container.find(class_=cls)
                if sn is not None:
                    snippet = sn.get_text()
                    if snippet:
                        break
            if not snippet:
                text = container.get_text()
                if title and text.startswith(title):
                    text = text[len(title):].strip(" -–—|")
                if len(text) > 10:
                    snippet = text[:320]
        add(href, title, snippet)

    if results:
        return results

    # 2) Structures without h3: /url?q=, /goto?url= or external links with data-ved
    for anchor in root.find_all("a"):
        href = anchor.get("href") or ""
        if not href:
            continue
        looks_redirect = href.startswith("/url?") or href.startswith("/goto?") or "google.com/url?" in href
        external = href.startswith("http") and not is_search_engine_url(href)
        if not (looks_redirect or external):
            continue
        resolved = unwrap_url(href)
        if not resolved or is_search_engine_url(resolved) or not resolved.startswith("http"):
            continue
        title = anchor.get_text()
        if len(title) < 2:
            continue
        snippet = ""
        parent = anchor.parent
        if parent is not None:
            text = parent.get_text()
            if title and text.startswith(title):
                text = text[len(title):].strip(" -–—|")
            snippet = text[:320] if len(text) > 10 else ""
        add(href, title, snippet)
    return results


def parse_google_cse(data: dict[str, Any], *, query: str = "", page: int = 0) -> list[SearchResult]:
    items = data.get("items") or []
    out: list[SearchResult] = []
    for item in items:
        link = item.get("link") or ""
        if not link:
            continue
        snippet = item.get("snippet") or ""
        meta = {
            "source_kind": "search",
            "route": "cse",
            "display_link": item.get("displayLink", ""),
            "mime": item.get("mime", ""),
            "file_format": item.get("fileFormat", ""),
            "cse_title": item.get("title", ""),
        }
        out.append(SearchResult(
            url=link,
            title=item.get("title") or "",
            snippet=snippet,
            engine="google",
            query=query,
            page=page,
            metadata=meta,
        ))
    return out


class GoogleEngine(BaseEngine):
    name = "google"
    display_name = "Google"

    def __init__(self, config, http=None, rate_limiter=None):
        super().__init__(config, http=http, rate_limiter=rate_limiter)
        self.api_key = config.secret("keys.google_api_key")
        self.cx = config.secret("keys.google_cx")
        self.tld = str(config.get("general.google_tld", "com") or "com").strip(".")
        self.use_cse = bool(config.get("general.google_use_cse", True))
        self.use_playwright = bool(config.get("general.google_playwright", False))
        self.headless = bool(config.get("general.google_headless", True))
        self.use_adsbot = bool(config.get("general.google_adsbot", False))
        self.use_cffi = bool(config.get("general.google_curl_cffi", False))
        self.captcha_bridge = bool(config.get("general.captcha_bridge", False))
        self._cffi_session = None

    # -- yetenekler ------------------------------------------------------
    @property
    def has_cse(self) -> bool:
        return bool(self.use_cse and self.api_key and self.cx)

    def _playwright_available(self) -> bool:
        if not self.use_playwright:
            return False
        try:
            import playwright.sync_api  # noqa: F401
            return True
        except Exception:
            return False

    # -- ana giris -------------------------------------------------------
    def search(self, query: str, page: int = 0, limit: int = 10, **kwargs: Any) -> EngineResponse:
        started = time.monotonic()
        limit = max(1, min(int(limit or 10), 20))
        last_blocked: EngineResponse | None = None
        last_error = ""

        # 1) Resmi CSE API
        if self.has_cse:
            resp = self._search_cse(query, page, limit, started)
            if resp.ok and resp.results:
                return resp
            if resp.ok and not resp.results:
                # CSE worked but returned no results; other routes may catch index differences.
                last_blocked = None
                last_error = ""
                only_empty = resp
            else:
                only_empty = None
                last_blocked = resp if resp.blocked else None
                last_error = resp.error or last_error
            # CSE failed or was empty -> try the next layers
            if resp.ok and not resp.results and not (self._playwright_available()):
                # Also try HTTP; if blocked, return the empty CSE response.
                http_resp = self._search_http(query, page, limit, started)
                if http_resp.ok and http_resp.results:
                    return http_resp
                return only_empty
        else:
            only_empty = None

        # 2) Playwright
        if self._playwright_available():
            resp = self._search_playwright(query, page, limit, started)
            if resp.ok and resp.results:
                return resp
            if resp.blocked:
                last_blocked = resp
            elif resp.error:
                last_error = resp.error
            if resp.ok and not resp.results and only_empty is not None:
                return only_empty

        # 3) Dogrudan HTTP
        resp = self._search_http(query, page, limit, started)
        if resp.ok and resp.results:
            return resp
        if resp.ok and not resp.results:
            if only_empty is not None:
                return only_empty
            # HTTP worked but returned no results (not blocked)
            if not resp.blocked and not resp.error:
                return resp

        if resp.blocked:
            last_blocked = resp
            if self.captcha_bridge and resp.block_reason in ("captcha", "consent_wall"):
                if manual_captcha_bridge(search_url_for("google", query), "Google"):
                    retry = self._search_http(query, page, limit, time.monotonic())
                    if retry.ok and retry.results:
                        return retry
                    if retry.blocked:
                        last_blocked = retry
        if resp.error:
            last_error = resp.error

        if only_empty is not None:
            return only_empty
        if last_blocked is not None:
            return last_blocked
        return self.make_response(query, page, error=last_error or "Google returned no results", started=started)

    # -- CSE -------------------------------------------------------------
    def _search_cse(self, query: str, page: int, limit: int, started: float) -> EngineResponse:
        params = {
            "key": self.api_key,
            "cx": self.cx,
            "q": query,
            "start": page * 10 + 1,
            "num": min(10, limit),
            "safe": "off",
            "hl": "en",
        }
        try:
            response = self.http.get(
                "https://www.googleapis.com/customsearch/v1",
                params=params, timeout=self.http.timeout, retries=1, min_interval=0.4,
            )
        except NetworkError as exc:
            return self.make_response(query, page, error=f"CSE network error: {exc}", started=started, route="cse")
        if response.status_code != 200:
            reason = ""
            message = (response.text or "")[:120]
            if response.status_code in (403, 429):
                try:
                    err = response.json().get("error", {})
                    message = err.get("message", "") or message
                    errors = err.get("errors") or [{}]
                    reason = errors[0].get("reason", "")
                except Exception:
                    pass
                if "quota" in (reason + message).lower() or "limit" in message.lower():
                    return self.make_response(query, page, blocked=True, block_reason="cse_quota",
                                              error=message[:120], started=started, route="cse")
                return self.make_response(query, page, blocked=True, block_reason="cse_forbidden",
                                          error=message[:120], started=started, route="cse")
            return self.make_response(query, page, error=f"CSE HTTP {response.status_code}", started=started, route="cse")
        try:
            data = response.json()
        except ValueError:
            return self.make_response(query, page, error="CSE returned invalid JSON", started=started, route="cse")
        results = parse_google_cse(data, query=query, page=page)
        return self.make_response(query, page, results=results, started=started, route="cse")

    # -- HTTP ------------------------------------------------------------
    def _cffi_get(self, url: str, params: dict[str, Any], timeout: float):
        """curl_cffi varsa Chrome TLS parmak iziyle istek atar."""
        try:
            from curl_cffi import requests as cffi_requests  # type: ignore
        except Exception:
            return None
        if self._cffi_session is None:
            self._cffi_session = cffi_requests.Session(impersonate="chrome")
        try:
            return self._cffi_session.get(url, params=params, timeout=timeout, allow_redirects=True)
        except Exception:
            return None

    def _search_http(self, query: str, page: int, limit: int, started: float) -> EngineResponse:
        url = f"https://www.google.{self.tld}/search"
        params = {
            "q": query,
            "num": max(10, min(limit, 20)),
            "start": page * 10,
            "hl": "en",
            "gl": "us",
            "filter": "0",
            "gbv": "1",
            "pws": "0",
            "nfpr": "1",
        }
        headers = {
            "Accept-Language": "en-US,en;q=0.9",
            "Referer": "https://www.google.com/",
        }
        if self.use_adsbot:
            headers["User-Agent"] = ADSBOT_UA
        self.http.set_cookie("CONSENT", "YES+cb.20240101-00-p0.en+FX+410", ".google.com")
        response = None
        try:
            if self.use_cffi:
                cffi_resp = self._cffi_get(url, params, self.http.timeout)
                if cffi_resp is not None:
                    status = int(getattr(cffi_resp, "status_code", 200))
                    text = getattr(cffi_resp, "text", "") or ""
                    final_url = str(getattr(cffi_resp, "url", url))
                    reason = detect_block_reason(text, final_url, status)
                    if not reason:
                        parsed = parse_google_html(text, query=query, page=page)
                        results = [self.make_result(d["url"], d["title"], d["snippet"], query=query, page=page,
                                                    metadata={"route": "http-cffi"}) for d in parsed]
                        return self.make_response(query, page, results=results, started=started, route="http-cffi")
            response = self.http.get(
                url, params=params, headers=headers, timeout=self.http.timeout,
                retries=2, min_interval=2.0 if page == 0 else 1.0, rate_key="google",
            )
        except NetworkError as exc:
            return self.make_response(query, page, error=f"Google network error: {exc}", started=started, route="http")
        text = response.text or ""
        final_url = str(response.url)
        reason = detect_block_reason(text, final_url, response.status_code)
        if reason:
            # Consent walls can sometimes be passed with cookies; retry once.
            if reason == "consent_wall":
                self.http.set_cookie("SOCS", "CAISHAgBEhJnd3NfMjAyNDAxMDEtMF9SQzIaAmVuIAEaBgiA_LyaBg", ".google.com")
                try:
                    response = self.http.get(url, params=params, headers=headers, timeout=self.http.timeout,
                                             retries=0, rate_key="google", min_interval=1.5)
                    text = response.text or ""
                    reason = detect_block_reason(text, str(response.url), response.status_code)
                except NetworkError as exc:
                    return self.make_response(query, page, error=f"Google network error: {exc}", started=started, route="http")
            if reason:
                return self.make_response(query, page, blocked=True, block_reason=reason, started=started,
                                          raw_count=0, route="http")
        parsed = parse_google_html(text, query=query, page=page)
        results = [self.make_result(d["url"], d["title"], d["snippet"], query=query, page=page,
                                    metadata={"route": "http"}) for d in parsed]
        return self.make_response(query, page, results=results, started=started, route="http")

    # -- Playwright ------------------------------------------------------
    def _search_playwright(self, query: str, page: int, limit: int, started: float) -> EngineResponse:
        try:
            from playwright.sync_api import sync_playwright  # type: ignore
        except Exception as exc:
            return self.make_response(query, page, error=f"Playwright not available: {exc}", started=started, route="playwright")

        url = search_url_for("google", query) + f"&hl=en&gl=us&num={max(10, min(limit, 20))}&start={page * 10}"
        profile_dir = str(self.config.cache_dir / "browser-profile")
        try:
            with sync_playwright() as pw:
                context = pw.chromium.launch_persistent_context(
                    profile_dir,
                    headless=self.headless,
                    locale="en-US",
                    viewport={"width": 1366, "height": 900},
                    args=["--disable-blink-features=AutomationControlled"],
                )
                try:
                    browser_page = context.pages[0] if context.pages else context.new_page()
                    browser_page.goto(url, wait_until="domcontentloaded", timeout=int(self.http.timeout * 1000))
                    try:
                        browser_page.wait_for_selector("h3", timeout=6000)
                    except Exception:
                        pass
                    content = browser_page.content()
                    final_url = browser_page.url
                    reason = detect_block_reason(content, final_url, 200)
                    if reason:
                        if self.captcha_bridge:
                            manual_captcha_bridge(final_url, "Google (Playwright)")
                            browser_page.wait_for_timeout(1500)
                            try:
                                browser_page.wait_for_selector("h3", timeout=8000)
                            except Exception:
                                pass
                            content = browser_page.content()
                            reason = detect_block_reason(content, browser_page.url, 200)
                        if reason:
                            return self.make_response(query, page, blocked=True, block_reason=reason,
                                                      started=started, route="playwright")
                    items = browser_page.evaluate(
                        """() => Array.from(document.querySelectorAll('a h3')).map(h3 => {
                            const a = h3.closest('a');
                            const container = h3.closest('div.g, div.MjjYud, div[data-hveid]') || (a ? a.parentElement : null);
                            return {
                                url: a ? a.href : '',
                                title: (h3.innerText || '').trim(),
                                text: container ? (container.innerText || '').slice(0, 600) : ''
                            };
                        }).filter(x => x.url)"""
                    )
                finally:
                    context.close()
        except Exception as exc:
            return self.make_response(query, page, error=f"Playwright error: {type(exc).__name__}: {exc}"[:180],
                                      started=started, route="playwright")

        results: list[SearchResult] = []
        seen: set[str] = set()
        for item in items or []:
            resolved = unwrap_url(str(item.get("url") or ""))
            if not resolved or not resolved.startswith("http") or is_search_engine_url(resolved):
                continue
            if resolved in seen:
                continue
            seen.add(resolved)
            title = str(item.get("title") or "").strip()
            snippet = str(item.get("text") or "").strip()
            if title and snippet.startswith(title):
                snippet = snippet[len(title):].strip(" -–—|\n")
            snippet = re.sub(r"\s+", " ", snippet)[:320]
            results.append(self.make_result(resolved, title, snippet, query=query, page=page,
                                            metadata={"route": "playwright"}))
            if len(results) >= limit:
                break
        return self.make_response(query, page, results=results, started=started, route="playwright")
