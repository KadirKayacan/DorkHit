"""Motor kayit defteri, cok katmanli geri cekilme zinciri ve `multi` fan-out modu."""

from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from ..config import Config
from ..models import EngineHealth, EngineResponse, SearchResult
from ..relevance import filter_relevant
from ..utils import RateLimiter, canonicalize_url
from .base import BaseEngine
from .bing import BingEngine
from .brave import BraveEngine
from .duckduckgo import DuckDuckGoEngine
from .ecosia import EcosiaEngine
from .google import GoogleEngine
from .http import HttpClient
from .indexes import (
    SourceResponse, commoncrawl_search, get_subdomains, github_code_search, grep_app_search,
    shodan_internetdb, urlscan_search, wayback_search,
)
from .mojeek import MojeekEngine
from .qwant import QwantEngine
from .searx import SearXNGEngine, discover_instances
from .startpage import StartpageEngine
from .wiby import WibyEngine
from .yahoo import YahooEngine
from .yandex import YandexEngine

ENGINE_CLASSES: dict[str, type[BaseEngine]] = {
    "google": GoogleEngine,
    "duckduckgo": DuckDuckGoEngine,
    "bing": BingEngine,
    "searx": SearXNGEngine,
    "brave": BraveEngine,
    "mojeek": MojeekEngine,
    "yahoo": YahooEngine,
    "startpage": StartpageEngine,
    "ecosia": EcosiaEngine,
    "yandex": YandexEngine,
    "qwant": QwantEngine,
    "wiby": WibyEngine,
}
# Geri cekilme zinciri sirasi (Google anahtari yoksa asagidaki AUTO_NO_GOOGLE kullanilir).
AUTO_ORDER = [
    "google", "duckduckgo", "bing", "searx", "brave", "mojeek", "yahoo",
    "startpage", "ecosia", "yandex", "qwant", "wiby",
]
AUTO_NO_GOOGLE = [
    "duckduckgo", "bing", "searx", "brave", "mojeek", "yahoo",
    "startpage", "ecosia", "yandex", "qwant", "wiby", "google",
]
MULTI_NAMES = {"multi", "all", "fanout", "hepsi", "birlestir", "combine"}
QUALITY_NAMES = {"quality", "kalite", "best", "smart"}
# Sifir gecmis varken motorlarin baslangic guven puanlari (quality motor secimi icin).
ENGINE_PRIORS = {
    "google": 85.0, "duckduckgo": 90.0, "bing": 85.0, "searx": 80.0, "brave": 78.0,
    "mojeek": 72.0, "yahoo": 68.0, "startpage": 60.0, "ecosia": 58.0, "yandex": 55.0,
    "qwant": 50.0, "wiby": 45.0,
}
STATS_FIELDS = ("runs", "success", "empty", "blocked", "errors", "results", "total_elapsed", "last_blocked", "last_success")
ENGINE_ALIASES = {
    "ddg": "duckduckgo", "duck": "duckduckgo", "duckduckgo": "duckduckgo",
    "searxng": "searx", "searx": "searx",
    "google-cse": "google", "google_cse": "google", "g": "google",
    "bing": "bing", "brave": "brave", "mojeek": "mojeek", "yahoo": "yahoo",
    "startpage": "startpage", "ecosia": "ecosia", "yandex": "yandex",
    "qwant": "qwant", "wiby": "wiby",
}
DEEP_SOURCES = {"wayback", "commoncrawl", "urlscan", "github", "grepapp", "grep.app", "code"}
BLOCK_COOLDOWN_REASONS = {"captcha", "rate_limited", "anomaly_wall", "challenge", "forbidden", "anti_bot"}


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
    """Motorlari tembel olusturur, geri cekilme zincirini ve `multi` birlesimini yonetir."""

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
        self._stats_path = Path(config.cache_dir) / "engine_stats.json"
        self._stats_lock = threading.Lock()
        self._stats: dict[str, dict[str, float]] = self._load_stats()

    # -- motor guvenilirlik istatistikleri (quality profili) -------------
    def _load_stats(self) -> dict[str, dict[str, float]]:
        try:
            if self._stats_path.exists():
                raw = json.loads(self._stats_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    out: dict[str, dict[str, float]] = {}
                    for name, row in raw.items():
                        if name in ENGINE_CLASSES and isinstance(row, dict):
                            out[name] = {k: (float(row.get(k, 0.0) or 0.0)) for k in STATS_FIELDS}
                    return out
        except (OSError, ValueError, TypeError):
            pass
        return {}

    def save_stats(self) -> None:
        try:
            with self._stats_lock:
                payload = json.dumps(self._stats, ensure_ascii=False, indent=1, sort_keys=True)
            self._stats_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._stats_path.with_suffix(".tmp")
            tmp.write_text(payload, encoding="utf-8")
            tmp.replace(self._stats_path)
        except OSError:
            pass

    def update_engine_stats(self, name: str, *, results_count: int = 0, blocked: bool = False,
                            error: bool = False, empty: bool = False, elapsed: float = 0.0) -> None:
        """Bir motor calistirmasinin sonucunu istatistiklere isler (quality siralamasi icin)."""
        name = normalize_engine_name(name)
        if name not in ENGINE_CLASSES:
            return
        now = time.time()
        with self._stats_lock:
            row = self._stats.setdefault(name, {k: 0.0 for k in STATS_FIELDS})
            row["runs"] = row.get("runs", 0.0) + 1.0
            row["total_elapsed"] = row.get("total_elapsed", 0.0) + max(0.0, float(elapsed or 0.0))
            if results_count > 0:
                row["success"] = row.get("success", 0.0) + 1.0
                row["results"] = row.get("results", 0.0) + float(results_count)
                row["last_success"] = now
            if blocked:
                row["blocked"] = row.get("blocked", 0.0) + 1.0
                row["last_blocked"] = now
            if error:
                row["errors"] = row.get("errors", 0.0) + 1.0
            if empty and not blocked and not error and results_count <= 0:
                row["empty"] = row.get("empty", 0.0) + 1.0

    def reset_stats(self) -> None:
        with self._stats_lock:
            self._stats.clear()
        try:
            if self._stats_path.exists():
                self._stats_path.unlink()
        except OSError:
            pass

    def _prior_for(self, name: str) -> float:
        if name == "google" and not self.google_ready():
            return 40.0
        return float(ENGINE_PRIORS.get(name, 50.0))

    def quality_scores(self) -> dict[str, float]:
        """Motor basina 0-100 guvenilirlik puani: basari, engel/hata orani, hiz ve gecmis."""
        now = time.monotonic()
        with self._stats_lock:
            stats = {k: dict(v) for k, v in self._stats.items()}
        with self._cooldown_lock:
            cooldowns = dict(self._cooldowns)
        scores: dict[str, float] = {}
        for name in ENGINE_CLASSES:
            prior = self._prior_for(name)
            st = stats.get(name) or {}
            runs = float(st.get("runs", 0.0) or 0.0)
            if runs <= 0:
                score = prior
            else:
                success = float(st.get("success", 0.0))
                blocked = float(st.get("blocked", 0.0))
                errors = float(st.get("errors", 0.0))
                empty = float(st.get("empty", 0.0))
                success_rate = (success + 1.0) / (runs + 2.0)
                reliability = (success - 0.85 * blocked - 0.70 * errors - 0.15 * empty) / runs
                avg_time = float(st.get("total_elapsed", 0.0)) / runs
                time_factor = max(0.0, 1.0 - min(avg_time, 20.0) / 25.0)
                score = 100.0 * (0.65 * reliability + 0.20 * success_rate + 0.15 * time_factor) + 0.10 * prior
            if cooldowns.get(name, 0.0) > now:
                score -= 40.0
            scores[name] = round(max(0.0, min(130.0, score)), 2)
        return scores

    def quality_ranking(self) -> list[str]:
        scores = self.quality_scores()
        order = {name: i for i, name in enumerate(AUTO_ORDER)}
        return sorted(ENGINE_CLASSES, key=lambda n: (-scores.get(n, 0.0), order.get(n, 99), n))

    def engine_info(self) -> dict[str, Any]:
        scores = self.quality_scores()
        ranking = self.quality_ranking()
        now = time.monotonic()
        with self._stats_lock:
            stats = {k: dict(v) for k, v in self._stats.items()}
        with self._cooldown_lock:
            cooldowns = dict(self._cooldowns)
        rows: list[dict[str, Any]] = []
        for name in AUTO_ORDER:
            st = stats.get(name) or {}
            runs = int(st.get("runs", 0) or 0)
            avg = (float(st.get("total_elapsed", 0) or 0) / runs) if runs else 0.0
            rows.append({
                "engine": name,
                "rank": ranking.index(name) + 1,
                "score": scores.get(name, 0.0),
                "runs": runs,
                "success": int(st.get("success", 0) or 0),
                "empty": int(st.get("empty", 0) or 0),
                "blocked": int(st.get("blocked", 0) or 0),
                "errors": int(st.get("errors", 0) or 0),
                "results": int(st.get("results", 0) or 0),
                "avg_elapsed": round(avg, 2),
                "cooldown": max(0, int(cooldowns.get(name, 0.0) - now)),
            })
        return {
            "engine_mode": self.config.get("general.engine", "quality"),
            "quality_top_n": int(self.config.get("general.quality_top_n", 4) or 4),
            "ranking": ranking,
            "stats_file": str(self._stats_path),
            "engines": rows,
        }

    def get_engine(self, name: str) -> BaseEngine:
        name = normalize_engine_name(name)
        if name not in ENGINE_CLASSES:
            raise ValueError(f"Bilinmeyen motor: {name}. Gecerli motorlar: {', '.join(ENGINE_CLASSES)}")
        with self._engine_lock:
            engine = self._engines.get(name)
            if engine is None:
                cls = ENGINE_CLASSES[name]
                engine = cls(self.config, rate_limiter=self.rate_limiter)
                self._engines[name] = engine
        return engine

    def google_ready(self) -> bool:
        """Google'in anahtar/playwright olmadan dogrudan kullanilabilme ihtimali."""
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

    def is_quality(self, engine: str | None) -> bool:
        return (engine or "").strip().lower() in QUALITY_NAMES

    def resolve_chain(self, engine: str | None = "auto", fallback: bool = True) -> list[str]:
        name = (engine or "auto").strip().lower()
        if name in QUALITY_NAMES:
            return self.quality_ranking()
        if name in MULTI_NAMES:
            return self.multi_engine_names()
        if name in ("auto", ""):
            order = list(AUTO_ORDER) if self.google_ready() else list(AUTO_NO_GOOGLE)
            if not fallback:
                return [order[0]]
            return order
        if name not in ENGINE_ALIASES and name not in ENGINE_CLASSES:
            raise ValueError(f"Bilinmeyen motor: {engine}. Gecerli motorlar: quality, auto, multi, {', '.join(ENGINE_CLASSES)}")
        canonical = normalize_engine_name(name)
        if not fallback:
            return [canonical]
        others = [e for e in AUTO_ORDER if e != canonical]
        # Google anahtari/playwright yoksa fallback zincirinde son siraya alinsin.
        if canonical != "google" and not self.google_ready():
            others = [e for e in others if e != "google"] + ["google"]
        return [canonical] + others

    # -- tek motor calistirma (thread-safe) ------------------------------
    def _run_engine(self, engine_name: str, query: str, pages: int, limit: int,
                    respect_cooldown: bool = True) -> _EngineRun:
        started = time.monotonic()
        run = _EngineRun(engine=engine_name)

        def note(kind: str, message: str) -> None:
            run.events.append((engine_name, kind, message))

        if respect_cooldown:
            with self._cooldown_lock:
                cool_until = self._cooldowns.get(engine_name, 0.0)
            if cool_until > time.monotonic():
                run.skipped = True
                note("info", f"gecici olarak atlandi (cooldown {int(cool_until - time.monotonic())} sn)")
                return run
        try:
            eng = self.get_engine(engine_name)
        except Exception as exc:
            run.errors.append(f"{engine_name}: {exc}")
            note("error", f"motor baslatilamadi: {exc}")
            self.update_engine_stats(engine_name, error=True, elapsed=time.monotonic() - started)
            return run

        local: dict[str, SearchResult] = {}
        ordered: list[SearchResult] = []
        for page in range(pages):
            try:
                response: EngineResponse = eng.search(query, page=page, limit=10)
            except Exception as exc:  # beklenmeyen motor hatasi zinciri kirmasin
                response = eng.make_response(query, page, error=f"{type(exc).__name__}: {exc}")
            if response.blocked:
                run.blocked = True
                note("blocked", f"sayfa {page + 1}: {response.block_reason or 'engellendi'}")
                if response.block_reason in BLOCK_COOLDOWN_REASONS:
                    with self._cooldown_lock:
                        self._cooldowns[engine_name] = time.monotonic() + self._cooldown_seconds
                break
            if response.error:
                run.errors.append(f"{engine_name}: {response.error}")
                note("error", f"sayfa {page + 1}: {response.error}")
                break
            if not response.results:
                if page == 0:
                    note("info", "sonuc yok")
                break
            raw_count = len(response.results)
            relevant = filter_relevant(response.results, query)
            if not relevant:
                note("blocked", f"sayfa {page + 1}: ilgisiz sonuclar (motor zehirlenmis veya yanlis bolge olabilir)")
                run.blocked = True
                with self._cooldown_lock:
                    self._cooldowns[engine_name] = time.monotonic() + self._cooldown_seconds
                break
            if len(relevant) < raw_count:
                note("info", f"alaka filtresi: {raw_count - len(relevant)} ilgisiz sonuc elendi")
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
        elapsed = time.monotonic() - started
        self.update_engine_stats(
            engine_name,
            results_count=len(ordered),
            blocked=run.blocked,
            error=bool(run.errors and not ordered and not run.blocked),
            empty=(not ordered and not run.blocked and not run.errors),
            elapsed=elapsed,
        )
        if ordered:
            note("info", f"{len(ordered)} sonuc")
        return run

    # -- tek sorgu: zincir, multi fan-out veya quality -------------------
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
        quality = self.is_quality(engine)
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

        if quality:
            self._search_quality(query, chain, pages, limit, allow_fallback, out, emit)
            out.elapsed = time.monotonic() - started
            return out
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
                break  # Sonuc geldi; diger motorlari denemeye gerek yok.
            if index + 1 < len(chain):
                emit(engine_name, "fallback", f"sonraki motor: {chain[index + 1]}")
            if limit and len(out.results) >= limit:
                break
        out.elapsed = time.monotonic() - started
        return out

    def _search_quality(self, query: str, ranked: list[str], pages: int, limit: int,
                        allow_fallback: bool, out: ChainResult,
                        emit: Callable[[str, str, str], None]) -> None:
        """Guvenilirlik puani en yuksek motorlari fan-out ile dener; sonuc yoksa alt tierlere duser."""
        if not ranked:
            return
        top_n = max(1, int(self.config.get("general.quality_top_n", 4) or 4))
        scores = self.quality_scores()
        preview = ", ".join(f"{name}({int(scores.get(name, 0))})" for name in ranked[:max(top_n, 5)])
        emit("quality", "info", f"kalite siralamasi: {preview}")
        if not allow_fallback:
            tiers = [ranked[:1]]
        else:
            tiers = [ranked[i:i + top_n] for i in range(0, len(ranked), top_n)]
        for tier_index, tier in enumerate(tiers):
            if not tier:
                continue
            if tier_index > 0:
                emit("quality", "fallback", f"ust tier sonuc vermedi; sonraki motorlar deneniyor: {', '.join(tier)}")
            else:
                emit("quality", "info", f"secilen motorlar: {', '.join(tier)}")
            self._search_multi(query, tier, pages, limit, out, emit)
            if out.results:
                return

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
                except Exception as exc:  # beklenmeyen thread hatasi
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
            emit("multi", "info", "birlestirilen sonuclar -> " + ", ".join(contribution))

    @staticmethod
    def _merge_into(out: ChainResult, results: list[SearchResult], limit: int) -> int:
        """Sonuclari kanonik URL'ye gore birlestirir; eklenen tekil sonuc sayisini dondurur."""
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

    # -- derin kaynaklar ------------------------------------------------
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

        def merge(resp: SourceResponse, cooldown_key: str = "") -> None:
            if resp.error:
                events.append(ChainEvent(resp.source, "error", resp.error))
                low = resp.error.lower()
                if cooldown_key and (resp.blocked or any(m in low for m in ("http 5", "zaman butcesi", "http 429", "rate", "offline"))):
                    with self._cooldown_lock:
                        self._deep_cooldowns[cooldown_key] = time.monotonic() + self._deep_cooldown_seconds
            elif resp.note and not resp.results:
                events.append(ChainEvent(resp.source, "info", resp.note))
            for result in resp.results:
                key = canonicalize_url(result.url) or result.url
                if key in seen:
                    continue
                seen.add(key)
                combined.append(result)
            if resp.results:
                with self._cooldown_lock:
                    self._deep_cooldowns.pop(cooldown_key, None)
                events.append(ChainEvent(resp.source, "deep", f"{len(resp.results)} sonuc"))

        def skip_cooled(source: str, cooldown_key: str) -> bool:
            if not cooldown_key:
                return False
            with self._cooldown_lock:
                until = self._deep_cooldowns.get(cooldown_key, 0.0)
            if until > time.monotonic():
                events.append(ChainEvent(source, "info",
                                         f"gecici olarak atlandi (kaynak cooldown {int(until - time.monotonic())} sn)"))
                return True
            return False

        for source in wanted:
            if source == "wayback":
                if skip_cooled("wayback", "wayback"):
                    continue
                merge(wayback_search(query, target=target, limit=limit, config=self.config), "wayback")
            elif source == "commoncrawl":
                if skip_cooled("commoncrawl", "commoncrawl"):
                    continue
                merge(commoncrawl_search(query, target=target, limit=limit, config=self.config), "commoncrawl")
            elif source == "urlscan":
                if skip_cooled("urlscan", "urlscan"):
                    continue
                merge(urlscan_search(query, target=target, limit=limit), "urlscan")
            elif source in ("grepapp", "grep.app", "code"):
                info_term = _code_search_term(query, target)
                if info_term:
                    if not skip_cooled("grep.app", "grep.app"):
                        merge(grep_app_search(info_term, limit=min(limit, 30)), "grep.app")
                    token = self.config.secret("keys.github_token")
                    if token and not skip_cooled("github", "github"):
                        merge(github_code_search(info_term, token, limit=min(limit, 30)), "github")
                else:
                    events.append(ChainEvent(source, "info", "kod aramasi icin terim yok"))
            elif source == "github":
                token = self.config.secret("keys.github_token")
                info_term = _code_search_term(query, target)
                if info_term and token:
                    if not skip_cooled("github", "github"):
                        merge(github_code_search(info_term, token, limit=min(limit, 30)), "github")
                elif info_term:
                    events.append(ChainEvent("github", "info", "GITHUB_TOKEN ayarli degil"))
        return combined, events

    # -- saglik ---------------------------------------------------------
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
    "AUTO_NO_GOOGLE", "MULTI_NAMES", "QUALITY_NAMES", "ENGINE_PRIORS", "HttpClient",
    "GoogleEngine", "DuckDuckGoEngine", "BingEngine",
    "SearXNGEngine", "BraveEngine", "MojeekEngine", "YahooEngine", "StartpageEngine", "EcosiaEngine",
    "YandexEngine", "QwantEngine", "WibyEngine", "SourceResponse", "discover_instances",
    "wayback_search", "commoncrawl_search", "urlscan_search", "grep_app_search", "github_code_search",
    "get_subdomains", "shodan_internetdb", "normalize_engine_name",
]
