"""Engine registry, fallback chain, `multi` fan-out and deep-source search."""

from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable

from ..config import Config
from ..models import EngineHealth, EngineResponse, SearchResult
from ..relevance import filter_relevant
from ..utils import RateLimiter, canonicalize_url
from .base import BaseEngine
from .bing import BingEngine
from .brave import BraveEngine
from .duckduckgo import DuckDuckGoEngine
from .google import GoogleEngine
from .http import HttpClient
from .indexes import (
    SourceResponse, commoncrawl_search, github_code_search, grep_app_search,
    urlscan_search, wayback_search,
)
from .mojeek import MojeekEngine
from .searx import SearXNGEngine, discover_instances
from .yahoo import YahooEngine

ENGINE_CLASSES: dict[str, type[BaseEngine]] = {
    "google": GoogleEngine,
    "duckduckgo": DuckDuckGoEngine,
    "bing": BingEngine,
    "brave": BraveEngine,
    "searx": SearXNGEngine,
    "mojeek": MojeekEngine,
    "yahoo": YahooEngine,
}
AUTO_ORDER = ["google", "duckduckgo", "bing", "brave", "searx", "mojeek", "yahoo"]
MULTI_NAMES = {"multi", "all", "fanout"}
ENGINE_ALIASES = {
    "ddg": "duckduckgo", "duck": "duckduckgo", "duckduckgo": "duckduckgo",
    "searxng": "searx", "searx": "searx",
    "google-cse": "google", "google_cse": "google", "g": "google",
    "bing": "bing", "brave": "brave", "mojeek": "mojeek", "yahoo": "yahoo",
}
LEGACY_ENGINES = {"quality": "auto", "scored": "auto", "best": "auto"}


def normalize_engine_name(name: str | None) -> str:
    key = (name or "").strip().lower()
    return ENGINE_ALIASES.get(key, key)


@dataclass
class ChainEvent:
    engine: str
    kind: str          # info | blocked | error | fallback | deep
    message: str


@dataclass
class ChainResult:
    query: str
    results: list[SearchResult] = field(default_factory=list)
    engines_used: list[str] = field(default_factory=list)
    events: list[ChainEvent] = field(default_factory=list)
    blocked_engines: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    elapsed: float = 0.0


@dataclass
class _EngineRun:
    engine: str
    results: list[SearchResult] = field(default_factory=list)
    events: list[tuple[str, str, str]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    blocked: bool = False
    skipped: bool = False


class EngineManager:
    """Lazily creates engines and manages fallback cooldowns and parallel modes."""

    def __init__(self, config: Config, rate_limiter: RateLimiter | None = None):
        self.config = config
        self.rate_limiter = rate_limiter or RateLimiter(float(config.get("general.delay", 1.5) or 1.5))
        self._engines: dict[str, BaseEngine] = {}
        self._cooldowns: dict[str, float] = {}
        self._cooldown_seconds = float(config.get("general.engine_cooldown", 180) or 180)
        self._cooldown_lock = threading.Lock()
        self._deep_cooldowns: dict[str, float] = {}
        self._deep_cooldown_seconds = float(config.get("general.deep_cooldown", 300) or 300)
        self._engine_lock = threading.Lock()

    def get_engine(self, name: str) -> BaseEngine:
        name = normalize_engine_name(name)
        if name not in ENGINE_CLASSES:
            raise ValueError(f"Unknown engine: {name}. Valid engines: {', '.join(ENGINE_CLASSES)}")
        with self._engine_lock:
            engine = self._engines.get(name)
            if engine is None:
                engine = ENGINE_CLASSES[name](self.config, rate_limiter=self.rate_limiter)
                self._engines[name] = engine
        return engine

    def google_ready(self) -> bool:
        """Whether Google is likely usable via CSE keys or Playwright."""
        if self.config.secret("keys.google_api_key") and self.config.secret("keys.google_cx"):
            return True
        if self.config.get("general.google_playwright", False):
            return True
        return False

    def multi_engine_names(self) -> list[str]:
        configured = self.config.get("general.multi_engines") or []
        names: list[str] = []
        for raw in configured:
            name = normalize_engine_name(str(raw))
            if name in ENGINE_CLASSES and name not in names:
                names.append(name)
        if names:
            return names
        return list(AUTO_ORDER)

    def is_multi(self, engine: str | None) -> bool:
        return (engine or "").strip().lower() in MULTI_NAMES

    def resolve_chain(self, engine: str | None = "auto", fallback: bool = True) -> list[str]:
        name = (engine or "auto").strip().lower()
        name = LEGACY_ENGINES.get(name, name)
        if name in MULTI_NAMES:
            return self.multi_engine_names()
        google_ready = self.google_ready()
        if name in ("auto", ""):
            # Without CSE keys or Playwright, direct Google scraping is reliably
            # blocked (JS wall), so it is only tried when explicitly requested.
            order = list(AUTO_ORDER) if google_ready else [e for e in AUTO_ORDER if e != "google"]
            return order if fallback else [order[0]]
        if name not in ENGINE_ALIASES and name not in ENGINE_CLASSES:
            raise ValueError(f"Unknown engine: {engine}. Valid engines: auto, multi, {', '.join(ENGINE_CLASSES)}")
        canonical = normalize_engine_name(name)
        if not fallback:
            return [canonical]
        others = [e for e in AUTO_ORDER if e != canonical]
        if canonical != "google" and not google_ready:
            others = [e for e in others if e != "google"]
        return [canonical] + others

    # -- single engine run (thread-safe) ---------------------------------
    def _run_engine(self, engine_name: str, query: str, pages: int, limit: int,
                    respect_cooldown: bool = True) -> _EngineRun:
        run = _EngineRun(engine=engine_name)

        def note(kind: str, message: str) -> None:
            run.events.append((engine_name, kind, message))

        if respect_cooldown:
            with self._cooldown_lock:
                cool_until = self._cooldowns.get(engine_name, 0.0)
            if cool_until > time.monotonic():
                run.skipped = True
                note("info", f"temporarily skipped (cooldown {int(cool_until - time.monotonic())}s)")
                return run
        try:
            eng = self.get_engine(engine_name)
        except Exception as exc:
            run.errors.append(f"{engine_name}: {exc}")
            note("error", f"engine failed to start: {exc}")
            return run

        local: dict[str, SearchResult] = {}
        ordered: list[SearchResult] = []
        for page in range(pages):
            try:
                response: EngineResponse = eng.search(query, page=page, limit=10)
            except Exception as exc:
                response = eng.make_response(query, page, error=f"{type(exc).__name__}: {exc}")
            if response.blocked:
                run.blocked = True
                note("blocked", f"page {page + 1}: {response.block_reason or 'blocked'}")
                # Any block (captcha, rate limit, HTTP error, region wall) means the
                # engine is unusable right now; cool it down so later queries in the
                # same scan do not pay the latency again.
                with self._cooldown_lock:
                    self._cooldowns[engine_name] = time.monotonic() + self._cooldown_seconds
                break
            if response.error:
                run.errors.append(f"{engine_name}: {response.error}")
                note("error", f"page {page + 1}: {response.error}")
                with self._cooldown_lock:
                    self._cooldowns[engine_name] = time.monotonic() + self._cooldown_seconds
                break
            if not response.results:
                if page == 0:
                    note("info", "no results")
                break
            relevant = filter_relevant(response.results, query)
            if not relevant:
                note("blocked", f"page {page + 1}: irrelevant results (engine may be poisoned or serving the wrong region)")
                run.blocked = True
                with self._cooldown_lock:
                    self._cooldowns[engine_name] = time.monotonic() + self._cooldown_seconds
                break
            if len(relevant) < len(response.results):
                note("info", f"relevance filter: dropped {len(response.results) - len(relevant)} irrelevant results")
            with self._cooldown_lock:
                self._cooldowns.pop(engine_name, None)
            added_this_page = 0
            for result in relevant:
                key = canonicalize_url(result.url) or result.url
                if key in local:
                    local[key].merge_from(result)
                    continue
                result.metadata.setdefault("seen_in", [engine_name])
                local[key] = result
                ordered.append(result)
                added_this_page += 1
                if limit and len(ordered) >= limit:
                    break
            if limit and len(ordered) >= limit:
                break
            if len(relevant) < 5 or added_this_page == 0:
                break
        run.results = ordered
        if ordered:
            note("info", f"{len(ordered)} results")
        return run

    # -- single query: fallback chain or multi fan-out -------------------
    def search_chain(
        self,
        query: str,
        *,
        engine: str = "auto",
        pages: int = 1,
        limit: int = 0,
        allow_fallback: bool = True,
        on_event: Callable[[ChainEvent], None] | None = None,
    ) -> ChainResult:
        started = time.monotonic()
        multi = self.is_multi(engine)
        chain = self.resolve_chain(engine, fallback=allow_fallback)
        out = ChainResult(query=query)
        pages = max(1, int(pages or 1))

        def emit(engine_name: str, kind: str, message: str) -> None:
            event = ChainEvent(engine_name, kind, message)
            out.events.append(event)
            if on_event:
                try:
                    on_event(event)
                except Exception:
                    pass

        if multi:
            self._search_multi(query, chain, pages, limit, out, emit)
            out.elapsed = time.monotonic() - started
            return out

        respect_cooldown = len(chain) > 1
        for index, engine_name in enumerate(chain):
            run = self._run_engine(engine_name, query, pages, limit, respect_cooldown=respect_cooldown)
            for eng_name, kind, message in run.events:
                emit(eng_name, kind, message)
            out.errors.extend(run.errors)
            if run.blocked:
                out.blocked_engines.append(engine_name)
            if run.results:
                self._merge_into(out, run.results, limit)
                if engine_name not in out.engines_used:
                    out.engines_used.append(engine_name)
                break
            if index + 1 < len(chain):
                emit(engine_name, "fallback", f"next engine: {chain[index + 1]}")
            if limit and len(out.results) >= limit:
                break
        out.elapsed = time.monotonic() - started
        return out

    def _search_multi(self, query: str, chain: list[str], pages: int, limit: int,
                      out: ChainResult, emit: Callable[[str, str, str], None]) -> None:
        if not chain:
            return
        workers = max(1, min(len(chain), int(self.config.get("general.multi_workers", 6) or 6)))
        runs: dict[str, _EngineRun] = {}
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(self._run_engine, name, query, pages, limit, True): name
                for name in chain
            }
            for future, name in futures.items():
                try:
                    runs[name] = future.result()
                except Exception as exc:
                    runs[name] = _EngineRun(engine=name, errors=[f"{name}: {type(exc).__name__}: {exc}"],
                                            events=[(name, "error", f"{type(exc).__name__}: {exc}")])
        contribution: list[str] = []
        for engine_name in chain:
            run = runs.get(engine_name)
            if run is None:
                continue
            for eng_name, kind, message in run.events:
                emit(eng_name, kind, message)
            out.errors.extend(run.errors)
            if run.blocked:
                out.blocked_engines.append(engine_name)
            if run.skipped:
                continue
            if run.results:
                added = self._merge_into(out, run.results, limit)
                if added > 0:
                    contribution.append(f"{engine_name}: {added}")
                    if engine_name not in out.engines_used:
                        out.engines_used.append(engine_name)
        if contribution:
            emit("multi", "info", "merged results -> " + ", ".join(contribution))

    @staticmethod
    def _merge_into(out: ChainResult, results: list[SearchResult], limit: int) -> int:
        """Merges results by canonical URL and returns the number of new unique results."""
        existing = {canonicalize_url(r.url) or r.url: r for r in out.results}
        added = 0
        for result in results:
            key = canonicalize_url(result.url) or result.url
            current = existing.get(key)
            if current is not None:
                current.merge_from(result)
                continue
            if limit and len(out.results) >= limit:
                continue
            result.metadata.setdefault("seen_in", [result.engine])
            existing[key] = result
            out.results.append(result)
            added += 1
        return added

    # -- deep sources (archives / indexes / code) ------------------------
    def deep_search(
        self,
        query: str,
        *,
        target: str | None = None,
        sources: list[str] | None = None,
        limit: int = 100,
    ) -> tuple[list[SearchResult], list[ChainEvent]]:
        configured = self.config.get("general.deep_sources") or ["wayback", "commoncrawl", "urlscan"]
        wanted = [s.lower() for s in (sources or configured)]
        events: list[ChainEvent] = []
        combined: list[SearchResult] = []
        seen: set[str] = set()

        def skip_cooled(source: str, key: str) -> bool:
            if not key:
                return False
            with self._cooldown_lock:
                until = self._deep_cooldowns.get(key, 0.0)
            if until > time.monotonic():
                events.append(ChainEvent(source, "info",
                                         f"temporarily skipped (source cooldown {int(until - time.monotonic())}s)"))
                return True
            return False

        jobs: list[tuple[str, str, Callable[[], SourceResponse]]] = []
        for source in wanted:
            if source == "wayback":
                if not skip_cooled("wayback", "wayback"):
                    jobs.append(("wayback", "wayback", lambda: wayback_search(query, target=target, limit=limit, config=self.config)))
            elif source == "commoncrawl":
                if not skip_cooled("commoncrawl", "commoncrawl"):
                    jobs.append(("commoncrawl", "commoncrawl", lambda: commoncrawl_search(query, target=target, limit=limit, config=self.config)))
            elif source == "urlscan":
                if not skip_cooled("urlscan", "urlscan"):
                    jobs.append(("urlscan", "urlscan", lambda: urlscan_search(query, target=target, limit=limit)))
            elif source in ("grepapp", "grep.app", "code"):
                term = _code_search_term(query, target)
                if term:
                    if not skip_cooled("grep.app", "grep.app"):
                        jobs.append(("grep.app", "grep.app", lambda t=term: grep_app_search(t, limit=min(limit, 30))))
                    token = self.config.secret("keys.github_token")
                    if token and not skip_cooled("github", "github"):
                        jobs.append(("github", "github", lambda t=term, k=token: github_code_search(t, k, limit=min(limit, 30))))
                else:
                    events.append(ChainEvent(source, "info", "no term for code search"))
            elif source == "github":
                token = self.config.secret("keys.github_token")
                term = _code_search_term(query, target)
                if term and token:
                    if not skip_cooled("github", "github"):
                        jobs.append(("github", "github", lambda t=term, k=token: github_code_search(t, k, limit=min(limit, 30))))
                elif term:
                    events.append(ChainEvent("github", "info", "GITHUB_TOKEN is not configured"))

        responses: dict[str, SourceResponse] = {}
        if jobs:
            with ThreadPoolExecutor(max_workers=min(4, len(jobs))) as pool:
                futures = {pool.submit(fn): (source, key) for source, key, fn in jobs}
                for future, (source, key) in futures.items():
                    try:
                        resp = future.result()
                    except Exception as exc:
                        resp = SourceResponse(source=source, error=f"{type(exc).__name__}: {exc}"[:160])
                    responses[source + "|" + key] = resp

        for source, key, _ in jobs:
            resp = responses.get(source + "|" + key)
            if resp is None:
                continue
            if resp.error:
                events.append(ChainEvent(resp.source, "error", resp.error))
                if key:
                    with self._cooldown_lock:
                        self._deep_cooldowns[key] = time.monotonic() + self._deep_cooldown_seconds
            elif resp.note and not resp.results:
                events.append(ChainEvent(resp.source, "info", resp.note))
            for result in resp.results:
                canonical = canonicalize_url(result.url) or result.url
                if canonical in seen:
                    continue
                seen.add(canonical)
                combined.append(result)
            if resp.results:
                with self._cooldown_lock:
                    self._deep_cooldowns.pop(key, None)
                events.append(ChainEvent(resp.source, "deep", f"{len(resp.results)} results"))
        return combined, events

    # -- health ----------------------------------------------------------
    def health_all(self, engines: list[str] | None = None, parallel: bool = True) -> list[EngineHealth]:
        names = engines or [normalize_engine_name(n) for n in AUTO_ORDER]
        results: list[EngineHealth] = []
        if parallel:
            with ThreadPoolExecutor(max_workers=min(6, len(names) or 1)) as pool:
                futures = {name: pool.submit(self.get_engine(name).health) for name in names}
                for name in names:
                    try:
                        results.append(futures[name].result(timeout=45))
                    except Exception as exc:
                        results.append(EngineHealth(name, False, f"{type(exc).__name__}: {exc}"[:160]))
        else:
            for name in names:
                results.append(self.get_engine(name).health())
        return results


def _code_search_term(query: str, target: str | None = None) -> str:
    from ..query import extract_query_info

    info = extract_query_info(query)
    domain = target or (info.sites[0] if info.sites else "")
    if domain:
        return domain.lstrip("*.")
    for keyword in info.keywords:
        if len(keyword) >= 4:
            return keyword
    return ""


__all__ = [
    "BaseEngine", "EngineManager", "ChainEvent", "ChainResult", "ENGINE_CLASSES", "AUTO_ORDER",
"MULTI_NAMES", "HttpClient", "GoogleEngine", "DuckDuckGoEngine", "BingEngine",
    "SearXNGEngine", "BraveEngine", "MojeekEngine", "YahooEngine", "SourceResponse", "discover_instances",
    "wayback_search", "commoncrawl_search", "urlscan_search", "grep_app_search", "github_code_search",
    "normalize_engine_name",
]
