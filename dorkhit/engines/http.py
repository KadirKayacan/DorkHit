"""HTTP layer: sessions, UA rotation, proxy pool, rate limiting and block detection."""

from __future__ import annotations

import os
import random
import shutil
import subprocess
import sys
import threading
import time
import webbrowser
from typing import Any
from urllib.parse import quote_plus

import requests

from ..config import Config
from ..utils import ProxyPool, RateLimiter, random_ua


class NetworkError(RuntimeError):
    pass


def detect_block_reason(text: str, url: str = "", status: int = 200) -> str:
    """Roughly detects whether a response is a bot block; empty string means clean."""
    if status == 429:
        return "rate_limited"
    if status == 407:
        return "proxy_auth"
    low = (text or "").lower()
    url_low = (url or "").lower()
    if "/sorry/" in url_low or "google.com/sorry" in url_low or "showcaptcha" in url_low:
        return "captcha"
    if status == 403:
        if any(k in low for k in ("captcha", "just a moment", "attention required", "access denied",
                                  "anubis_challenge", "anubis_version", "ecosia firewall", "making sure you're not a bot")):
            return "challenge"
        return "forbidden"
    if any(k in low for k in ("unusual traffic", "our systems have detected", "not a robot", "recaptcha", "g-recaptcha", "hcaptcha")):
        return "captcha"
    if "enablejs" in low or "turn on javascript" in low or "javascript is disabled" in low:
        return "js_required"
    if ("before you continue" in low and "consent" in low) or "consent.google." in low:
        return "consent_wall"
    if any(k in low for k in ("just a moment...", "checking your browser", "verifying your browser", "cf-chl",
                              "security check - substation", "ddos-guard", "anubis_challenge", "anubis_version",
                              "ecosia firewall", "making sure you're not a bot", "proof-of-work")):
        return "challenge"
    if "captcha" in low and ("<title>captcha" in low or "captcha</title>" in low or "captcha image" in low or "verification" in low):
        return "captcha"
    return ""


def browser_open_command() -> list[str] | None:
    """Returns a command usable to open a URL on a desktop environment."""
    if sys.platform.startswith("linux") and shutil.which("termux-open-url"):
        return ["termux-open-url"]
    return None


def open_in_browser(url: str) -> bool:
    try:
        cmd = browser_open_command()
        if cmd:
            subprocess.Popen(cmd + [url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return True
        return bool(webbrowser.open(url))
    except Exception:
        return False


def manual_captcha_bridge(url: str, engine_name: str = "engine", timeout: float = 180.0) -> bool:
    """Gives the user time to solve a captcha in an interactive terminal.

    Tries to open a browser and waits for Enter. Non-interactive terminals return
    False immediately so automation never hangs.
    """
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return False
    print(f"\n[!] {engine_name} requested human verification (captcha / JS wall).")
    print(f"    Open this URL in a browser to solve it: {url}")
    opened = open_in_browser(url)
    print(f"    {'Browser opened.' if opened else 'Could not open a browser; open the URL manually.'}")
    print("    Press Enter to continue after solving (type 'n' and Enter to cancel).")
    try:
        answer = input("    Continue? [Enter/n]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer not in ("n", "no", "hayir", "q")


class HttpClient:
    """requests.Session wrapper; each thread uses its own session."""

    def __init__(
        self,
        config: Config,
        engine_name: str = "http",
        rate_limiter: RateLimiter | None = None,
        proxy_pool: ProxyPool | None = None,
    ):
        self.config = config
        self.engine_name = engine_name
        self.timeout = float(config.get("general.timeout", 15) or 15)
        self.delay = float(config.get("general.delay", 1.5) or 0)
        self.verify = not bool(config.get("general.insecure", False))
        self.proxy_pool = proxy_pool or ProxyPool.from_value(config.get("general.proxy"))
        self.rate_limiter = rate_limiter or RateLimiter(self.delay)
        self._custom_ua = str(config.get("general.user_agent", "") or "").strip()
        self._local = threading.local()
        self.last_content: str = ""

    # -- oturum ----------------------------------------------------------
    def _session(self) -> requests.Session:
        session = getattr(self._local, "session", None)
        if session is None:
            session = requests.Session()
            session.headers.update({
                "User-Agent": self._custom_ua or random_ua(),
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7",
                "Accept-Language": "en-US,en;q=0.9,tr;q=0.8",
                "Cache-Control": "no-cache",
                "Pragma": "no-cache",
                "Connection": "keep-alive",
            })
            extra_headers = self.config.get("general.headers", {}) or {}
            if isinstance(extra_headers, dict):
                for key, value in extra_headers.items():
                    if key and value:
                        session.headers[str(key)] = str(value)
            self._local.session = session
        return session

    def set_cookie(self, name: str, value: str, domain: str) -> None:
        session = self._session()
        try:
            session.cookies.set(name, value, domain=domain)
        except Exception:
            pass

    def rotate_ua(self) -> str:
        ua = self._custom_ua or random_ua()
        self._session().headers["User-Agent"] = ua
        return ua

    def clear_cookies(self) -> None:
        self._session().cookies.clear()

    # -- requests --------------------------------------------------------
    def request(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
        retries: int = 1,
        allow_redirects: bool = True,
        rate_key: str | None = None,
        min_interval: float | None = None,
        use_rate_limit: bool = True,
        impersonate: bool = False,
    ) -> requests.Response:
        session = self._session()
        req_timeout = float(timeout if timeout is not None else self.timeout)
        attempts = max(0, int(retries)) + 1
        last_exc: Exception | None = None

        for attempt in range(attempts):
            if use_rate_limit:
                self.rate_limiter.wait(rate_key or self.engine_name, min_interval)
            proxy = self.proxy_pool.next()
            req_headers = dict(headers or {})
            try:
                response = session.request(
                    method.upper(), url,
                    params=params, data=data,
                    headers=req_headers or None,
                    timeout=req_timeout,
                    allow_redirects=allow_redirects,
                    proxies=proxy,
                    verify=self.verify,
                )
            except requests.RequestException as exc:
                last_exc = exc
                if attempt < attempts - 1:
                    time.sleep(1.2 * (attempt + 1) + random.uniform(0, 0.5))
                    continue
                raise NetworkError(f"{type(exc).__name__}: {exc}") from exc

            if response.status_code == 429:
                # Rate limited: return immediately so the engine manager can cool
                # this engine down and move on instead of hammering it with retries.
                return response
            if response.status_code in (500, 502, 503, 504) and attempt < attempts - 1:
                wait = float(response.headers.get("Retry-After") or 0)
                if not wait or wait > 15:
                    wait = 1.5 * (attempt + 1)
                time.sleep(wait + random.uniform(0, 0.8))
                continue
            return response
        raise NetworkError(str(last_exc or "request failed"))

    def get(self, url: str, **kwargs: Any) -> requests.Response:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> requests.Response:
        return self.request("POST", url, **kwargs)


def search_url_for(engine: str, query: str) -> str:
    """Builds a search URL to show to the user (captcha bridge, etc.)."""
    q = quote_plus(query)
    templates = {
        "google": "https://www.google.com/search?q={q}",
        "duckduckgo": "https://duckduckgo.com/?q={q}",
        "bing": "https://www.bing.com/search?q={q}",
        "brave": "https://search.brave.com/search?q={q}",
        "mojeek": "https://www.mojeek.com/search?q={q}",
        "yahoo": "https://search.yahoo.com/search?p={q}",
    }
    return templates.get(engine, templates["google"]).format(q=q)
