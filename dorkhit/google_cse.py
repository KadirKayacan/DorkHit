"""Optional Google Programmable Search (CSE) client.

Keyless target-scoped dorking works without any API key through discovery.py.
Configuring GOOGLE_API_KEY + GOOGLE_CX additionally enables global web search
and broadens target scans with live search-engine results.
"""

from __future__ import annotations

from typing import Any

import requests

from .config import Config
from .models import SearchResult

CSE_URL = "https://www.googleapis.com/customsearch/v1"


class GoogleCSEError(RuntimeError):
    pass


class GoogleCSEClient:
    def __init__(self, config: Config):
        self.config = config
        self.api_key = str(config.secret("keys.google_api_key") or "").strip()
        self.cx = str(config.secret("keys.google_cx") or "").strip()
        self.timeout = min(max(float(config.get("general.timeout", 15) or 15), 5.0), 30.0)

    @property
    def enabled(self) -> bool:
        return bool(self.api_key and self.cx)

    def search(self, query: str, *, limit: int = 10) -> list[SearchResult]:
        if not self.enabled:
            raise GoogleCSEError("Google CSE API keys are not configured")
        params = {
            "key": self.api_key,
            "cx": self.cx,
            "q": query,
            "num": max(1, min(int(limit or 10), 10)),
            "hl": "en",
        }
        try:
            response = requests.get(CSE_URL, params=params, timeout=self.timeout,
                                    headers={"Accept": "application/json"})
        except requests.RequestException as exc:
            raise GoogleCSEError(f"network error: {type(exc).__name__}") from exc
        if response.status_code == 403:
            try:
                message = ((response.json().get("error") or {}).get("message") or "")
            except ValueError:
                message = ""
            reason = "quota exceeded" if "quota" in message.lower() or "limit" in message.lower() else "forbidden"
            raise GoogleCSEError(f"{reason} (HTTP 403)")
        if response.status_code == 429:
            raise GoogleCSEError("rate limited (HTTP 429)")
        if response.status_code != 200:
            raise GoogleCSEError(f"HTTP {response.status_code}")
        try:
            data: dict[str, Any] = response.json()
        except ValueError as exc:
            raise GoogleCSEError("invalid JSON response") from exc
        out: list[SearchResult] = []
        for item in data.get("items") or []:
            if not isinstance(item, dict):
                continue
            url = str(item.get("link") or "").strip()
            if not url.startswith(("http://", "https://")):
                continue
            out.append(SearchResult(
                url=url,
                title=str(item.get("title") or ""),
                snippet=str(item.get("snippet") or ""),
                engine="google",
                query=query,
                metadata={
                    "source_kind": "search",
                    "discovery": "google_cse",
                    "display_link": item.get("displayLink") or "",
                    "mime": item.get("mime") or "",
                    "file_format": item.get("fileFormat") or "",
                },
            ))
        return out


__all__ = ["GoogleCSEClient", "GoogleCSEError"]
