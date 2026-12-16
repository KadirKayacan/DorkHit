"""Abstract search engine class and shared helpers."""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from typing import Any

from ..config import Config
from ..models import EngineHealth, EngineResponse, SearchResult
from ..utils import RateLimiter
from .http import HttpClient


class BaseEngine(ABC):
    name: str = "base"
    display_name: str = "Base"
    supports_pages: bool = True

    def __init__(self, config: Config, http: HttpClient | None = None, rate_limiter: RateLimiter | None = None):
        self.config = config
        self.rate_limiter = rate_limiter or RateLimiter(float(config.get("general.delay", 1.5) or 1.5))
        self.http = http or HttpClient(config, self.name, rate_limiter=self.rate_limiter)

    @abstractmethod
    def search(self, query: str, page: int = 0, limit: int = 10, **kwargs: Any) -> EngineResponse:
        raise NotImplementedError

    def health(self) -> EngineHealth:
        started = time.monotonic()
        try:
            resp = self.search("example.com", page=0, limit=5)
            elapsed = time.monotonic() - started
            if resp.blocked:
                return EngineHealth(self.name, False, f"blocked: {resp.block_reason}", 0, elapsed, True)
            if resp.error:
                return EngineHealth(self.name, False, resp.error[:160], len(resp.results), elapsed)
            return EngineHealth(self.name, bool(resp.results), f"{len(resp.results)} results", len(resp.results), elapsed)
        except Exception as exc:  # pragma: no cover - ag hatasi
            return EngineHealth(self.name, False, f"{type(exc).__name__}: {exc}"[:160], 0, time.monotonic() - started)

    # -- helpers ---------------------------------------------------------
    def make_response(
        self,
        query: str,
        page: int = 0,
        *,
        results: list[SearchResult] | None = None,
        blocked: bool = False,
        block_reason: str = "",
        error: str = "",
        started: float | None = None,
        raw_count: int | None = None,
        route: str = "",
    ) -> EngineResponse:
        elapsed = (time.monotonic() - started) if started else 0.0
        return EngineResponse(
            results=results or [],
            engine=self.name,
            query=query,
            page=page,
            blocked=blocked,
            block_reason=block_reason,
            error=error,
            elapsed=elapsed,
            raw_count=len(results or []) if raw_count is None else raw_count,
            route=route,
        )

    def make_result(self, url: str, title: str = "", snippet: str = "", *, query: str = "", page: int = 0,
                    metadata: dict[str, Any] | None = None) -> SearchResult:
        meta = dict(metadata or {})
        meta.setdefault("source_kind", "search")
        return SearchResult(
            url=url,
            title=title or "",
            snippet=snippet or "",
            engine=self.name,
            query=query,
            page=page,
            metadata=meta,
        )
