"""Direct Google web search client (no API key required).

Google often serves a JavaScript/captcha interstitial to scripted HTTP clients.
This client therefore uses a layered approach:

1. Direct HTTP with browser-like headers/consent cookies (optional curl_cffi TLS
   impersonation when installed).
2. Optional Playwright browser automation (headless by default, or visible with
   ``search.google_headless=false`` so a human can solve a captcha), using a
   persistent profile in the DorkHit workspace.
3. Google Programmable Search (CSE) remains available as an API-based option via
   ``keys.google_api_key`` + ``keys.google_cx``.

Blocked responses (JS wall, captcha, consent, rate limit) raise
``GoogleWebError`` instead of being reported as "no results".
"""

from __future__ import annotations

import os
import shutil
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import requests

from .htmlutil import parse_html
from .models import SearchResult
from .search_engines import SearchEngineError
from .utils import is_search_engine_url

COOKIE_CONSENT_VALUES = {
    "CONSENT": "YES+cb.20210328-17-p0.en+FX+123",
    "SOCS": "CAESHAgBEhJnd3NfMjAyMzA4MTAtMF9SQzIaAmVuIAEaBgiA_LyaBg",
}

_DEFAULT_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

_BLOCK_MARKERS = (
    "unusual traffic",
    "our systems have detected",
    "not a robot",
    "recaptcha",
    "g-recaptcha",
    "hcaptcha",
    "before you continue",
    "consent.google",
    "enablejs",
    "javascript is disabled",
    "turn on javascript",
    "sg_rel",
    "your browser isn't supported",
    "browser is not supported",
)

_EMPTY_MARKERS = (
    "did not match any documents",
    "your search - ",
    "no results found for",
    "did not match any results",
)


class GoogleWebError(SearchEngineError):
    """Raised when Google blocks or cannot serve a page (never treated as empty)."""

    def __init__(self, message: str, *, reason: str = "blocked"):
        super().__init__(message)
        self.reason = reason


def _unwrap_google_url(href: str) -> str:
    raw = (href or "").strip()
    if not raw:
        return ""
    if raw.startswith("//"):
        raw = "https:" + raw
    if raw.startswith(("/url?", "/goto?")) or "google.com/url?" in raw or "/url?sa=" in raw:
        try:
            query = urlsplit(raw).query
            params = parse_qs(query)
            for key in ("q", "url", "imgrefurl", "u"):
                values = params.get(key)
                if values:
                    candidate = values[0]
                    if candidate.startswith("/url?"):
                        return _unwrap_google_url(candidate)
                    if candidate.startswith(("http://", "https://")):
                        return candidate
        except Exception:
            return ""
        return ""
    if raw.startswith(("/search", "/preferences", "/setprefs", "#", "javascript:", "mailto:")):
        return ""
    if raw.startswith(("http://", "https://")):
        return raw
    return ""


def _nearest_result_container(node: Any) -> Any:
    current = node.parent
    best = node.parent
    depth = 0
    while current is not None and depth < 7:
        classes = current.classes() if not getattr(current, "is_text", False) else set()
        if classes & {"g", "MjjYud", "kvH3mc", "Gx5Zad", "tF2Cxc", "b_algo"}:
            return current
        if classes & {"v7W49e", "Gx5Zad fP1Qef xpd EtOod pkphOe"}:
            best = current
        current = current.parent
        depth += 1
    return best


def detect_google_block(html_text: str, url: str = "", status_code: int = 200) -> tuple[str, str]:
    """Returns (reason, human message) if the page is a block/JS/consent wall."""
    low = (html_text or "").lower()
    url_low = (url or "").lower()
    if status_code == 429:
        return "rate_limited", "Google rate limited the request (HTTP 429)"
    if "/sorry/" in url_low or "google.com/sorry" in url_low:
        return "captcha", "Google redirected to the /sorry/ captcha page"
    if status_code in (401, 403):
        return "forbidden", f"Google rejected the request (HTTP {status_code})"
    if 500 <= status_code <= 599:
        return "server_error", f"Google server error (HTTP {status_code})"
    if "enablejs" in low or "javascript is disabled" in low or "turn on javascript" in low or "sg_rel" in low:
        return "js_required", "Google requires JavaScript (JS wall)"
    if ("before you continue" in low and "consent" in low) or "consent.google" in url_low:
        return "consent_wall", "Google consent wall blocked the request"
    if any(marker in low for marker in ("unusual traffic", "our systems have detected", "not a robot",
                                        "recaptcha", "g-recaptcha", "hcaptcha")):
        return "captcha", "Google automated-traffic/captcha block"
    if "your browser isn't supported" in low or "browser is not supported" in low:
        return "browser_unsupported", "Google refused the browser user agent"
    return "", ""


def _looks_empty_results(html_text: str) -> bool:
    low = (html_text or "").lower()
    if not low:
        return False
    return any(marker in low for marker in (
        "did not match any documents", "did not match any results", "no results found for",
    ))


def parse_google_html(html_text: str, *, query: str = "", page: int = 0,
                      engine: str = "google_web", route: str = "http") -> list[SearchResult]:
    """Parses organic Google result links from classic or modern HTML markup."""
    if not html_text:
        return []
    root = parse_html(html_text)
    results: list[SearchResult] = []
    seen: set[str] = set()

    def add(href: str, title: str, snippet: str = "") -> None:
        resolved = _unwrap_google_url(href)
        if not resolved or is_search_engine_url(resolved):
            return
        if resolved in seen:
            return
        seen.add(resolved)
        results.append(SearchResult(
            url=resolved,
            title=" ".join((title or "").split()),
            snippet=" ".join((snippet or "").split())[:400],
            engine=engine,
            query=query,
            page=page,
            metadata={
                "source_kind": "search",
                "discovery": "google_direct",
                "route": route,
            },
        ))

    # 1) Classic / modern: <a href=...><h3>Title</h3></a>
    for h3 in root.find_all("h3"):
        anchor = None
        node = h3.parent
        hops = 0
        while node is not None and hops < 5:
            if not getattr(node, "is_text", False) and node.tag == "a" and node.get("href"):
                anchor = node
                break
            if not getattr(node, "is_text", False):
                inner = node.find("a")
                if inner is not None and inner.get("href"):
                    anchor = inner
                    break
            node = node.parent
            hops += 1
        if anchor is None:
            continue
        href = anchor.get("href") or ""
        title = h3.get_text()
        snippet = ""
        container = _nearest_result_container(h3)
        if container is not None:
            for cls in ("VwiC3b", "IsZvec", "lEBKkf", "yXK7lf", "MUxGbd", "aCOpRe"):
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
                    snippet = text[:360]
        add(href, title, snippet)

    if results:
        return results

    # 2) Fallback: redirect links or external links without h3 wrappers
    for anchor in root.find_all("a"):
        href = anchor.get("href") or ""
        if not href:
            continue
        looks_redirect = href.startswith(("/url?", "/goto?")) or "google.com/url?" in href
        external = href.startswith("http") and not is_search_engine_url(href)
        if not (looks_redirect or external):
            continue
        resolved = _unwrap_google_url(href)
        if not resolved or is_search_engine_url(resolved):
            continue
        title = anchor.get_text().strip()
        if len(title) < 2:
            continue
        snippet = ""
        parent = anchor.parent
        if parent is not None:
            text = parent.get_text()
            if title and text.startswith(title):
                text = text[len(title):].strip(" -–—|")
            if len(text) > 10:
                snippet = text[:360]
        add(href, title, snippet)
    return results


def _as_bool(value: Any, default: bool = True) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value or "").strip().lower()
    if text in ("false", "0", "no", "off", "none", "disabled"):
        return False
    if text in ("true", "1", "yes", "on", "enabled", ""):
        return default
    return default


def find_browser_executable(config: Any = None) -> str:
    configured = ""
    if config is not None:
        configured = str(config.get("search.google_browser_executable", "") or "").strip()
    configured = configured or os.environ.get("DORKHIT_BROWSER_EXECUTABLE", "").strip() or os.environ.get("CHROME_PATH", "").strip()
    if configured and Path(configured).expanduser().exists():
        return str(Path(configured).expanduser())
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"):
        found = shutil.which(name)
        if found:
            return found
    # Playwright's cached Chromium (if present) — useful when playwright Python is installed later.
    cache = Path.home() / ".cache" / "ms-playwright"
    if cache.is_dir():
        for path in sorted(cache.glob("chromium-*/chrome-linux*/chrome"), reverse=True):
            if path.exists():
                return str(path)
        for path in sorted(cache.glob("chromium_headless_shell-*/chrome-headless-shell-linux*/chrome-headless-shell"), reverse=True):
            if path.exists():
                return str(path)
    return ""


class GoogleWebClient:
    """Live direct Google search (HTTP first, optional Playwright browser fallback)."""

    name = "google_web"

    def __init__(self, config: Any, *, enabled_override: bool | None = None):
        self.config = config
        self.enabled = _as_bool(config.get("search.google_web", True), True) if enabled_override is None else bool(enabled_override)
        self.tld = str(config.get("search.google_tld", "com") or "com").strip().strip(".")
        self.lang = str(config.get("search.google_lang", "en") or "en").strip()
        self.country = str(config.get("search.google_country", "") or "").strip().lower()
        self.timeout = min(max(float(config.get("general.timeout", 15) or 15), 5.0), 40.0)
        self.delay = max(0.0, float(config.get("search.google_delay", 1.5) or 0.0))
        self.browser_mode = str(config.get("search.google_browser", "auto") or "auto").strip().lower()
        self.headless = _as_bool(config.get("search.google_headless", True), True)
        self.profile_dir = str(config.get("search.google_profile", "") or "").strip()
        self._lock = threading.Lock()
        self._last_request = 0.0
        self._blocked_reason = ""

    # -- helpers ---------------------------------------------------------
    def _build_url(self, query: str, limit: int, page: int = 0) -> str:
        from urllib.parse import urlencode

        params: dict[str, Any] = {
            "q": query,
            "num": max(1, min(int(limit or 10), 20)),
            "hl": self.lang,
            "safe": "off",
        }
        if self.country:
            params["gl"] = self.country
        if page:
            params["start"] = max(0, int(page) * 10)
        return f"https://www.google.{self.tld}/search?{urlencode(params)}"

    def _headers(self) -> dict[str, str]:
        headers = {
            "User-Agent": _DEFAULT_UA,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": f"{self.lang},en;q=0.8",
            "Cache-Control": "no-cache",
            "Pragma": "no-cache",
            "Upgrade-Insecure-Requests": "1",
            "Sec-Fetch-Dest": "document",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "none",
            "Sec-Fetch-User": "?1",
        }
        return headers

    def _wait_turn(self) -> None:
        if self.delay <= 0:
            return
        elapsed = time.monotonic() - self._last_request
        if elapsed < self.delay:
            time.sleep(self.delay - elapsed)
        self._last_request = time.monotonic()

    def _playwright_available(self) -> bool:
        if self.browser_mode in ("off", "none", "false", "disabled", "0"):
            return False
        try:
            import playwright.sync_api  # noqa: F401
            return True
        except Exception:
            return False

    def _http_fetch(self, url: str) -> tuple[int, str, str]:
        """Returns (status_code, html_text, final_url). Prefers curl_cffi when installed."""
        if _as_bool(self.config.get("search.google_impersonate", True), True):
            try:
                from curl_cffi import requests as cffi_requests  # type: ignore
                response = cffi_requests.get(
                    url, headers=self._headers(), timeout=self.timeout, allow_redirects=True,
                    impersonate="chrome",
                )
                return int(response.status_code), response.text or "", str(getattr(response, "url", "") or url)
            except ImportError:
                pass
            except Exception:
                pass
        try:
            response = requests.get(
                url, headers=self._headers(), cookies=COOKIE_CONSENT_VALUES,
                timeout=self.timeout, allow_redirects=True,
            )
        except requests.RequestException as exc:
            raise GoogleWebError(f"Google direct network error: {type(exc).__name__}: {exc}",
                                 reason="network_error") from exc
        return int(response.status_code), response.text or "", str(getattr(response, "url", "") or url)

    def _interpret(self, html_text: str, final_url: str, status_code: int, query: str, limit: int, page: int,
                   route: str) -> list[SearchResult]:
        reason, message = detect_google_block(html_text, final_url, status_code)
        if reason:
            raise GoogleWebError(f"{message} [google_web:{route}]", reason=reason)
        results = parse_google_html(html_text, query=query, page=page, engine=self.name, route=route)
        if results:
            return results[: max(1, int(limit or 10))]
        if _looks_empty_results(html_text):
            return []
        raise GoogleWebError(
            f"Google returned a page without parseable results [google_web:{route} layout/JS wall]",
            reason="unparseable",
        )

    def _search_http(self, query: str, limit: int, page: int) -> list[SearchResult]:
        url = self._build_url(query, limit, page)
        status, text, final_url = self._http_fetch(url)
        return self._interpret(text, final_url, status, query, limit, page, "http")

    def _search_browser(self, query: str, limit: int, page: int) -> list[SearchResult]:
        if not self._playwright_available():
            raise GoogleWebError(
                "Google blocked the direct HTTP request and Playwright is not installed; "
                "install with: pip install 'dorkhit[browser]' (then: playwright install chromium)",
                reason="browser_unavailable",
            )
        try:
            from playwright.sync_api import sync_playwright  # type: ignore
        except Exception as exc:
            raise GoogleWebError(
                "Google blocked the direct HTTP request and Playwright is unavailable; "
                "install with: pip install 'dorkhit[browser]'",
                reason="browser_unavailable",
            ) from exc
        url = self._build_url(query, limit, page)
        profile = Path(self.profile_dir).expanduser() if self.profile_dir else Path(self.config.cache_dir) / "google-browser-profile"
        profile.mkdir(parents=True, exist_ok=True)
        executable = find_browser_executable(self.config)
        launch_args = ["--no-sandbox", "--disable-dev-shm-usage", "--disable-blink-features=AutomationControlled"]
        context = None
        try:
            with sync_playwright() as pw:
                launch_kwargs: dict[str, Any] = {
                    "user_data_dir": str(profile),
                    "headless": self.headless,
                    "args": launch_args,
                    "locale": self.lang,
                    "viewport": {"width": 1366, "height": 900},
                }
                if executable:
                    launch_kwargs["executable_path"] = executable
                context = pw.chromium.launch_persistent_context(**launch_kwargs)
                page_obj = context.pages[0] if context.pages else context.new_page()
                status = 200
                try:
                    response = page_obj.goto(url, wait_until="domcontentloaded", timeout=int(self.timeout * 1000))
                    if response is not None:
                        status = int(response.status)
                except Exception:
                    pass
                # Give JS-rendered results a moment to appear.
                try:
                    page_obj.wait_for_selector("div#search a h3, div#rso, div.MjjYud, text=did not match any documents",
                                               timeout=min(8000, int(self.timeout * 1000)))
                except Exception:
                    pass
                # Consent page (some regions): click accept if present.
                try:
                    for label in ("Accept all", "I agree", "Accept"):
                        button = page_obj.get_by_role("button", name=label, exact=False)
                        if button.count() > 0:
                            button.first.click(timeout=2000)
                            page_obj.wait_for_load_state("domcontentloaded", timeout=5000)
                            break
                except Exception:
                    pass
                html_text = page_obj.content()
                final_url = str(page_obj.url)
                # If captcha/consent appears and the browser is visible, allow the human time to solve it.
                if not self.headless:
                    deadline = time.monotonic() + max(15.0, self.timeout)
                    while time.monotonic() < deadline:
                        reason, _ = detect_google_block(html_text, final_url, status)
                        if parse_google_html(html_text, query=query, page=page, engine=self.name, route="browser"):
                            break
                        if _looks_empty_results(html_text):
                            break
                        if reason not in ("captcha", "consent_wall", "js_required", "browser_unsupported"):
                            break
                        time.sleep(1.0)
                        try:
                            html_text = page_obj.content()
                            final_url = str(page_obj.url)
                        except Exception:
                            break
                return self._interpret(html_text, final_url, status, query, limit, page, "browser")
        except GoogleWebError:
            raise
        except Exception as exc:
            raise GoogleWebError(f"Google browser search failed: {type(exc).__name__}: {exc}",
                                 reason="browser_error") from exc
        finally:
            if context is not None:
                try:
                    context.close()
                except Exception:
                    pass

    # -- public API ------------------------------------------------------
    def search(self, query: str, *, limit: int = 10, page: int = 0) -> list[SearchResult]:
        if not self.enabled:
            raise GoogleWebError("Direct Google search is disabled (search.google_web=false)", reason="disabled")
        limit = max(1, min(int(limit or 10), 20))
        with self._lock:
            if self._blocked_reason:
                raise GoogleWebError(self._blocked_reason, reason="blocked")
            self._wait_turn()
            try:
                if self.browser_mode in ("always", "playwright", "browser"):
                    return self._search_browser(query, limit, page)
                try:
                    return self._search_http(query, limit, page)
                except GoogleWebError as http_error:
                    if self._playwright_available() and self.browser_mode in ("auto", "always", "playwright", "browser"):
                        try:
                            return self._search_browser(query, limit, page)
                        except GoogleWebError as browser_error:
                            message = f"{http_error}; browser fallback failed: {browser_error}"
                            raise GoogleWebError(message, reason=http_error.reason) from browser_error
                    if self.browser_mode in ("auto", "required") and http_error.reason not in ("network_error",):
                        hint = ""
                        if not self._playwright_available() and self.browser_mode == "auto":
                            hint = (" Hint: install the optional browser extra "
                                    "(pip install 'dorkhit[browser]' && playwright install chromium) "
                                    "or configure Google CSE / Bing / Brave / SearXNG keys.")
                        raise GoogleWebError(str(http_error) + hint, reason=http_error.reason) from http_error
                    raise
            except GoogleWebError as exc:
                message = str(exc)
                low = message.lower()
                if any(token in low for token in (
                    "captcha", "unusual traffic", "javascript", "js wall", "consent",
                    "rate limited", "forbidden", "blocked", "not supported", "unparseable",
                )):
                    self._blocked_reason = message
                raise


__all__ = [
    "GoogleWebClient", "GoogleWebError", "parse_google_html", "detect_google_block",
    "find_browser_executable", "COOKIE_CONSENT_VALUES",
]
