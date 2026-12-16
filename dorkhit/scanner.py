"""Tarama orkestratoru: sorgu seti olusturma, paralel yurutme, derin kaynaklar, dogrulama, raporlama."""

from __future__ import annotations

import json
import random
import re
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path
from typing import Any

from rich.console import Console

from .config import Config
from .dorks.catalog import DorkCatalog
from .engines import ChainEvent, EngineManager
from .models import QueryItem, ScanSummary, SearchResult
from .query import (
    apply_exclusions, apply_scope, extract_query_info, normalize_query_text, relax_variants,
    scope_query_items, validate_query,
)
from .report import build_report_data, export_scan, render_events, render_scan_summary, render_results_table
from .storage import Storage
from .utils import canonicalize_url, is_search_engine_url, normalize_domain, root_domain, truncate

DEFAULT_RUN_OPTIONS: dict[str, Any] = {
    "engine": "auto",
    "pages": 1,
    "workers": 3,
    "limit_per_query": 0,
    "allow_fallback": True,
    "deep": False,
    "deep_sources": None,
    "deep_limit": 100,
    "verify": False,
    "verify_wayback": False,
    "smart": False,
    "min_results": 1,
    "max_relaxed": 2,
    "shuffle": False,
    "limit_queries": 0,
    "output_dir": "",
    "report_formats": ["html", "json", "csv", "md"],
    "stream_jsonl": "",
    "target": "",
    "label": "",
    "auto_report": True,
    "exclude_domains": [],
}


def _same_site(site: str, target: str) -> bool:
    site = site.lower().lstrip("*.")
    target = target.lower()
    if not site or not target:
        return False
    return site == target or site.endswith("." + target) or target.endswith("." + site) or root_domain(site) == root_domain(target)


def deep_domain(query: str, target: str | None) -> str:
    """Bu sorgu icin arsiv/tarama indekslerinde aranacak alan adini belirler.

    Ucuncu taraf sitelere (ornek: site:github.com "hedef.com") yonelen dork'larda
    arsiv taramasi anlamsiz oldugu icin bos dondurur.
    """
    info = extract_query_info(query)
    if info.sites:
        site = info.sites[0].lstrip("*.")
        if target and not _same_site(site, target):
            return ""
        return site
    return normalize_domain(target) if target else ""


class Scanner:
    def __init__(self, config: Config, store: Storage, manager: EngineManager | None = None,
                 console: Console | None = None, *, quiet: bool = False):
        self.config = config
        self.store = store
        self.console = console or Console(stderr=False)
        self.quiet = quiet
        self.manager = manager or EngineManager(config)
        self._print_lock = threading.Lock()
        self._stream_lock = threading.Lock()
        self._stream_handle = None

    # -- bildirim --------------------------------------------------------
    def _notify(self, message: str, style: str = "") -> None:
        if self.quiet:
            return
        with self._print_lock:
            try:
                self.console.print(f"[{style}]{message}[/{style}]" if style else message)
            except Exception:
                pass

    # -- sorgu seti olusturma -------------------------------------------
    def build_target_queries(self, target: str, profile: str, options: dict[str, Any]) -> tuple[list[QueryItem], dict[str, Any]]:
        catalog = DorkCatalog(self.config)
        for path in options.get("dork_files") or []:
            catalog.add_custom_file(path)
        source = str(options.get("source") or "builtin").lower()
        info: dict[str, Any] = {"source": source, "profile": profile or "full"}
        dorks = catalog.search(
            profile=profile or "full",
            category=options.get("category"),
            tags=options.get("tags") or None,
            severity=options.get("severity"),
            source=source,
            text=options.get("dork_search"),
        )
        info["catalog_matches"] = len(dorks)
        items = scope_query_items(dorks, target)
        extra_queries: list[str] = list(options.get("extra_queries") or [])
        for idx, raw in enumerate(extra_queries, start=1):
            raw = raw.strip()
            if not raw:
                continue
            query = raw if re.search(r"\bsite:", raw, re.I) else f"site:{normalize_domain(target)} {raw}"
            items.append(QueryItem(query=normalize_query_text(query), source="extra", title=raw[:60], category="Ek Sorgu"))

        # Gecersiz (error seviyeli) sorgulari at, tekrarlari birlestir
        exclusions = list(options.get("exclude_domains") or [])
        valid: list[QueryItem] = []
        seen: set[str] = set()
        skipped = 0
        for item in items:
            query = apply_exclusions(normalize_query_text(item.query), exclusions)
            if not query:
                continue
            issues = validate_query(query)
            if any(issue.level == "error" for issue in issues):
                skipped += 1
                continue
            if query in seen:
                continue
            seen.add(query)
            item.query = query
            valid.append(item)
        info["skipped_invalid"] = skipped

        limit = int(options.get("limit_queries") or 0)
        if limit > 0:
            valid = valid[:limit]
        if options.get("shuffle"):
            random.shuffle(valid)
        info["total"] = len(valid)
        return valid, info

    def build_search_queries(self, queries: list[str], options: dict[str, Any]) -> list[QueryItem]:
        items: list[QueryItem] = []
        seen: set[str] = set()
        exclusions = list(options.get("exclude_domains") or [])
        for raw in queries:
            query = apply_exclusions(normalize_query_text(raw), exclusions)
            if not query:
                continue
            if query in seen:
                continue
            seen.add(query)
            items.append(QueryItem(query=query, source="manual", title=truncate(query, 60), category="Manuel Sorgu"))
        limit = int(options.get("limit_queries") or 0)
        if limit > 0:
            items = items[:limit]
        return items

    # -- genel giris -----------------------------------------------------
    def run(
        self,
        queries: list[QueryItem] | None = None,
        *,
        options: dict[str, Any] | None = None,
        kind: str = "search",
        target: str = "",
        profile: str = "",
        resume_scan_id: int | None = None,
    ) -> ScanSummary:
        opts = dict(DEFAULT_RUN_OPTIONS)
        opts.update(options or {})
        opts["engine"] = opts.get("engine") or "auto"
        opts["workers"] = max(1, int(opts.get("workers") or 1))
        opts["pages"] = max(1, int(opts.get("pages") or 1))
        opts["deep_limit"] = max(1, int(opts.get("deep_limit") or 100))
        target = normalize_domain(target) if target else ""
        opts["target"] = target
        started = time.monotonic()
        new_results = 0

        if opts.get("stream_jsonl"):
            try:
                path = Path(opts["stream_jsonl"]).expanduser()
                path.parent.mkdir(parents=True, exist_ok=True)
                self._stream_handle = path.open("a", encoding="utf-8")
            except OSError as exc:
                self._notify(f"[!] JSONL akis dosyasi acilamadi: {exc}", "yellow")
                self._stream_handle = None

        if resume_scan_id is not None:
            scan = self.store.get_scan(resume_scan_id)
            if scan is None:
                raise ValueError(f"Devam ettirilecek tarama bulunamadi: #{resume_scan_id}")
            scan_id = int(scan["id"])
            self.store.reset_incomplete(scan_id)
            self.store.update_scan(scan_id, status="running")
            pending = self.store.pending_queries(scan_id)
            self._notify(f"[*] Tarama #{scan_id} devam ettiriliyor: {len(pending)} bekleyen sorgu", "cyan")
        else:
            items = list(queries or [])
            scan_id = self.store.create_scan(kind, target, profile, opts, total_queries=len(items))
            if items:
                self.store.add_queries(scan_id, items)
            pending = self.store.pending_queries(scan_id)
            label = target or opts.get("label") or (items[0].query if items else "")
            self._notify(f"[*] Tarama #{scan_id} basladi • {len(items)} sorgu • motor={opts['engine']} • "
                         f"derin={'acik' if opts.get('deep') else 'kapali'}"
                         + (f" • hedef={target}" if target else ""), "cyan")

        total = len(pending)
        done = 0
        stop_event = threading.Event()
        interrupted = False

        if pending:
            with ThreadPoolExecutor(max_workers=min(opts["workers"], max(1, total))) as pool:
                futures = {
                    pool.submit(self._process_query, scan_id, qrow, opts, stop_event): qrow for qrow in pending
                }
                try:
                    pending_futures = set(futures.keys())
                    while pending_futures:
                        finished, pending_futures = wait(pending_futures, timeout=0.5, return_when=FIRST_COMPLETED)
                        for future in finished:
                            qrow = futures[future]
                            try:
                                new_count, result_count, engines, status = future.result()
                            except Exception as exc:  # guvenlik agi
                                new_count, result_count, engines, status = 0, 0, [], "error"
                                self.store.add_event(scan_id, qrow.get("id"), "", "error", f"{type(exc).__name__}: {exc}")
                            new_results += int(new_count)
                            done += 1
                            suffix = f" • {', '.join(engines)}" if engines else ""
                            style = "green" if result_count else "dim"
                            if status == "blocked":
                                style = "yellow"
                            self._notify(f"[{done}/{total}] {truncate(qrow['query'], 78)} -> "
                                         f"{result_count} sonuc{suffix} [{status}]", style)
                except KeyboardInterrupt:
                    interrupted = True
                    stop_event.set()
                    self._notify("\n[!] Kesme sinyali alindi; calisan sorgular tamamlanana kadar bekleniyor...", "yellow")
                    for pending_future in list(futures):
                        pending_future.cancel()

        elapsed = time.monotonic() - started

        # Dogrulama (kesilmediyse)
        if opts.get("verify") and not interrupted:
            rows = [r for r in self.store.get_results(scan_id) if not r.get("verified_at")]
            if rows:
                self._notify(f"[*] {len(rows)} sonuc HTTP ile dogrulaniyor...", "cyan")
                from .enrich import verify_result_rows
                try:
                    verify_result_rows(
                        self.store, rows, workers=max(4, min(16, opts["workers"] * 4)),
                        timeout=float(self.config.get("general.timeout", 15) or 10),
                        insecure=bool(self.config.get("general.insecure", False)),
                        check_wayback=bool(opts.get("verify_wayback")),
                    )
                except KeyboardInterrupt:
                    interrupted = True
                    self._notify("[!] Dogrulama kesildi.", "yellow")

        final_status = "interrupted" if interrupted else "done"
        try:
            data = build_report_data(self.store, scan_id)
            stats = dict(data["stats"])
        except Exception:
            stats = {}
        queries_state = self.store.get_query_counts(scan_id)
        stats["elapsed"] = round(elapsed, 2)
        stats["query_status"] = queries_state
        total_queries = sum(queries_state.values())
        done_queries = sum(v for k, v in queries_state.items() if k in ("done", "blocked", "error", "skipped"))
        results_total = len(self.store.get_results(scan_id))
        self.store.update_scan(
            scan_id, status=final_status, stats_json=stats, done_queries=done_queries,
            total_queries=total_queries, result_count=results_total,
            finished_at=time.time() if not interrupted else None,
        )

        output_files: list[str] = []
        out_dir = opts.get("output_dir") or ""
        if not out_dir and opts.get("auto_report", True):
            out_dir = str(self.config.reports_dir / f"scan-{scan_id}")
        if out_dir:
            formats = opts.get("report_formats") or ["html", "json", "csv", "md"]
            try:
                output_files = export_scan(self.store, scan_id, out_dir, formats)
                if not self.quiet:
                    self._notify(f"[+] Raporlar yazildi: {out_dir}", "green")
            except Exception as exc:
                self._notify(f"[!] Rapor yazilamadi: {exc}", "red")

        if self._stream_handle is not None:
            try:
                self._stream_handle.close()
            except Exception:
                pass
            self._stream_handle = None

        save_stats = getattr(self.manager, "save_stats", None)
        if callable(save_stats):
            try:
                save_stats()
            except Exception:
                pass

        summary = ScanSummary(
            scan_id=scan_id, status=final_status, queries_total=total_queries, queries_done=done_queries,
            results_total=results_total, new_results=new_results, elapsed=round(elapsed, 2),
            stats=stats, output_files=output_files,
        )
        return summary

    # -- tek sorgu islemi ------------------------------------------------
    def _process_query(self, scan_id: int, qrow: dict[str, Any], opts: dict[str, Any],
                       stop_event: threading.Event) -> tuple[int, int, list[str], str]:
        if stop_event.is_set():
            return 0, 0, [], "pending"
        query_id = int(qrow["id"])
        query = qrow["query"]
        self.store.mark_query_started(query_id)
        started = time.monotonic()
        local: dict[str, SearchResult] = {}
        engines_used: list[str] = []
        blocked_engines: list[str] = []
        errors: list[str] = []

        def add_results(new_results: list[SearchResult]) -> None:
            for result in new_results:
                if not result.url or not result.url.startswith(("http://", "https://")):
                    continue
                if is_search_engine_url(result.url):
                    continue
                key = canonicalize_url(result.url) or result.url
                result.metadata.setdefault("query", query)
                result.metadata.setdefault("seen_in", [result.engine])
                if key in local:
                    local[key].merge_from(result)
                else:
                    local[key] = result

        try:
            # 1) Arama motoru zinciri
            chain = self.manager.search_chain(
                query, engine=opts["engine"], pages=opts["pages"],
                limit=int(opts.get("limit_per_query") or 0),
                allow_fallback=bool(opts.get("allow_fallback", True)),
            )
            for event in chain.events:
                self.store.add_event(scan_id, query_id, event.engine, event.kind, event.message)
            add_results(chain.results)
            for name in chain.engines_used:
                if name not in engines_used:
                    engines_used.append(name)
            for name in chain.blocked_engines:
                if name not in blocked_engines:
                    blocked_engines.append(name)
            errors.extend(chain.errors)

            # 2) Akilli gevsetme (yetersiz sonuc varsa)
            if opts.get("smart") and len(local) < int(opts.get("min_results") or 1):
                variants = relax_variants(query, max_variants=int(opts.get("max_relaxed") or 2))
                for variant in variants:
                    if stop_event.is_set():
                        break
                    v_chain = self.manager.search_chain(
                        variant, engine=opts["engine"], pages=1, limit=0,
                        allow_fallback=bool(opts.get("allow_fallback", True)),
                    )
                    self.store.add_event(scan_id, query_id, "smart", "info", f"gevsetilmis sorgu: {variant}")
                    for event in v_chain.events:
                        self.store.add_event(scan_id, query_id, event.engine, event.kind, event.message)
                    for result in v_chain.results:
                        result.metadata["relaxed_from"] = query
                        result.metadata["variant"] = variant
                    add_results(v_chain.results)
                    for name in v_chain.engines_used:
                        if name not in engines_used:
                            engines_used.append(name)
                    if len(local) >= max(int(opts.get("min_results") or 1), 1):
                        break

            # 3) Derin kaynaklar (arsiv / tarama indeksi / kod)
            if opts.get("deep") and not stop_event.is_set():
                domain = deep_domain(query, opts.get("target") or None)
                if domain:
                    deep_results, deep_events = self.manager.deep_search(
                        query, target=domain, sources=opts.get("deep_sources"), limit=int(opts.get("deep_limit") or 100),
                    )
                    for event in deep_events:
                        self.store.add_event(scan_id, query_id, event.engine, event.kind, event.message)
                        if event.kind == "error":
                            errors.append(f"{event.engine}: {event.message}")
                    add_results(deep_results)
                    for result in deep_results:
                        if result.engine not in engines_used:
                            engines_used.append(result.engine)
                else:
                    info = extract_query_info(query)
                    reason = "ucuncu taraf site hedefle uyusmuyor" if info.sites else "hedef alan adi yok"
                    self.store.add_event(scan_id, query_id, "deep", "info", f"arsiv kaynaklari atlandi ({reason})")
        except Exception as exc:
            errors.append(f"{type(exc).__name__}: {exc}")
            self.store.add_event(scan_id, query_id, "", "error", f"sorgu islenirken hata: {exc}")

        # 4) Veritabanina yaz + JSONL akis
        new_count = 0
        for result in local.values():
            try:
                inserted, _row_id = self.store.upsert_result(scan_id, query_id, result)
                if inserted:
                    new_count += 1
                    if self._stream_handle is not None:
                        payload = result.to_dict()
                        payload["scan_id"] = scan_id
                        with self._stream_lock:
                            self._stream_handle.write(json.dumps(payload, ensure_ascii=False, default=str) + "\n")
                            self._stream_handle.flush()
            except Exception as exc:
                errors.append(f"db: {exc}")

        elapsed = time.monotonic() - started
        if engines_used:
            status = "done"
        elif blocked_engines:
            status = "blocked"
        else:
            status = "done"
        error_text = "; ".join(errors[:3])
        self.store.finish_query(query_id, status, engines_used, len(local), error=error_text, elapsed=elapsed)
        return new_count, len(local), engines_used, status

    # -- kolaylik: tek seferlik hedef taramasi ---------------------------
    def scan_target(self, target: str, profile: str, options: dict[str, Any] | None = None) -> ScanSummary:
        opts = dict(DEFAULT_RUN_OPTIONS)
        opts.update(options or {})
        queries, build_info = self.build_target_queries(target, profile, opts)
        opts["label"] = target
        if not self.quiet:
            self._notify(f"[*] Katalog: {build_info.get('catalog_matches', 0)} dork eslesti, "
                         f"{build_info.get('total', 0)} gecerli sorgu hazir"
                         + (f" ({build_info.get('skipped_invalid')} gecersiz atlandi)" if build_info.get("skipped_invalid") else ""),
                         "cyan")
        return self.run(queries, options=opts, kind="target", target=target, profile=profile)


def print_scan_result(store: Storage, summary: ScanSummary, console: Console, *, show_results: int = 20,
                      show_snippet: bool = False, events: bool = True) -> None:
    """Bir tarama bittikten sonra konsol ozetini basar."""
    data = build_report_data(store, summary.scan_id)
    render_scan_summary(console, data)
    results = data["results"]
    if results and show_results:
        render_results_table(console, results, limit=show_results, show_snippet=show_snippet)
    if events:
        render_events(console, data["events"])
    if summary.output_files:
        console.print("\n[bold]Rapor dosyalari:[/bold]")
        for path in summary.output_files:
            console.print(f"  • {path}")
