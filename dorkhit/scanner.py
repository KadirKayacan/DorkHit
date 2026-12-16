"""Scan orchestrator: query building, parallel execution, archive fallback, verification and reports."""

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
from .relevance import filter_relevant
from .report import build_report_data, export_scan
from .storage import Storage
from .ui import footer, render_events, render_results, render_scan_summary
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
    "archive_fallback": True,
}


def _same_site(site: str, target: str) -> bool:
    site = site.lower().lstrip("*.")
    target = target.lower()
    if not site or not target:
        return False
    return site == target or site.endswith("." + target) or target.endswith("." + site) or root_domain(site) == root_domain(target)


def deep_domain(query: str, target: str | None) -> str:
    """Returns the domain to use for archive/index lookups, or '' when not applicable.

    Third-party site dorks (e.g. site:github.com "example.com") are skipped because
    archive URL filtering would not reflect the dork intent.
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
        self.console = console or Console()
        self.quiet = quiet
        self.manager = manager or EngineManager(config)
        self._print_lock = threading.Lock()
        self._stream_lock = threading.Lock()
        self._stream_handle = None

    # -- output helpers --------------------------------------------------
    def _notify(self, message: str, style: str = "") -> None:
        """Single-line progress/log output (never wraps into adjacent results)."""
        if self.quiet:
            return
        with self._print_lock:
            try:
                width = max(40, self.console.width or 80)
                clean = " ".join(str(message).split())
                if len(clean) > width - 1:
                    clean = clean[: width - 2].rstrip() + "…"
                self.console.print(clean, style=style or None, markup=False, highlight=False, no_wrap=True, overflow="ellipsis", crop=True)
            except Exception:
                pass

    # -- query building --------------------------------------------------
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
        for raw in extra_queries:
            raw = raw.strip()
            if not raw:
                continue
            query = raw if re.search(r"(?:^|\s)site:", raw, re.I) else f"site:{normalize_domain(target)} {raw}"
            items.append(QueryItem(query=normalize_query_text(query), source="extra", title=raw[:60], category="Extra query"))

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
            if not query or query in seen:
                continue
            seen.add(query)
            items.append(QueryItem(query=query, source="manual", title=truncate(query, 60), category="Manual query"))
        limit = int(options.get("limit_queries") or 0)
        if limit > 0:
            items = items[:limit]
        return items

    # -- main entry ------------------------------------------------------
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
        opts["engine"] = str(opts.get("engine") or "auto").strip().lower()
        opts["workers"] = max(1, int(opts.get("workers") or 1))
        opts["pages"] = max(1, int(opts.get("pages") or 1))
        opts["deep_limit"] = max(1, int(opts.get("deep_limit") or 100))
        resolve_chain = getattr(self.manager, "resolve_chain", None)
        if callable(resolve_chain):
            resolve_chain(opts["engine"])  # fail fast on an invalid engine name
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
                self._notify(f"Could not open JSONL stream file: {exc}", "yellow")
                self._stream_handle = None

        if resume_scan_id is not None:
            scan = self.store.get_scan(resume_scan_id)
            if scan is None:
                raise ValueError(f"Scan to resume was not found: #{resume_scan_id}")
            scan_id = int(scan["id"])
            self.store.reset_incomplete(scan_id)
            self.store.update_scan(scan_id, status="running")
            pending = self.store.pending_queries(scan_id)
            self._notify(f"Resuming scan #{scan_id}: {len(pending)} pending queries", "cyan")
        else:
            items = list(queries or [])
            scan_id = self.store.create_scan(kind, target, profile, opts, total_queries=len(items))
            if items:
                self.store.add_queries(scan_id, items)
            pending = self.store.pending_queries(scan_id)
            deep_state = "on" if opts.get("deep") else "off"
            target_text = f" · target {target}" if target else ""
            self._notify(f"Scan #{scan_id} started · {len(items)} queries · engine={opts['engine']} · deep={deep_state}{target_text}", "cyan")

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
                            except Exception as exc:
                                new_count, result_count, engines, status = 0, 0, [], "error"
                                self.store.add_event(scan_id, qrow.get("id"), "", "error", f"{type(exc).__name__}: {exc}")
                            new_results += int(new_count)
                            done += 1
                            style = "green" if result_count else "dim"
                            if status == "blocked":
                                style = "yellow"
                            source_text = f" ({', '.join(engines[:3])})" if engines else ""
                            self._notify(f"[{done}/{total}] {result_count:>3} results{source_text}  {qrow['query']}", style)
                except KeyboardInterrupt:
                    interrupted = True
                    stop_event.set()
                    self._notify("Interrupt received; waiting for running queries to finish...", "yellow")
                    for pending_future in list(futures):
                        future.cancel()

        elapsed = time.monotonic() - started

        # Verification (skipped when interrupted)
        if opts.get("verify") and not interrupted:
            rows = [r for r in self.store.get_results(scan_id) if not r.get("verified_at")]
            if rows:
                self._notify(f"Verifying {len(rows)} results via HTTP...", "cyan")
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
                    self._notify("Verification interrupted.", "yellow")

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
            except Exception as exc:
                self._notify(f"Could not write reports: {exc}", "red")

        if self._stream_handle is not None:
            try:
                self._stream_handle.close()
            except Exception:
                pass
            self._stream_handle = None

        return ScanSummary(
            scan_id=scan_id, status=final_status, queries_total=total_queries, queries_done=done_queries,
            results_total=results_total, new_results=new_results, elapsed=round(elapsed, 2),
            stats=stats, output_files=output_files,
        )

    # -- single query processing ----------------------------------------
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

            # Smart relaxation when too few results
            if opts.get("smart") and len(local) < int(opts.get("min_results") or 1):
                variants = relax_variants(query, max_variants=int(opts.get("max_relaxed") or 2))
                for variant in variants:
                    if stop_event.is_set():
                        break
                    v_chain = self.manager.search_chain(
                        variant, engine=opts["engine"], pages=1, limit=0,
                        allow_fallback=bool(opts.get("allow_fallback", True)),
                    )
                    self.store.add_event(scan_id, query_id, "smart", "info", f"relaxed query: {variant}")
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

            # Deep sources (archives / scan indexes / code)
            if opts.get("deep") and not stop_event.is_set():
                domain = deep_domain(query, opts.get("target") or None)
                if domain:
                    deep_results, deep_events = self.manager.deep_search(
                        query, target=domain, sources=opts.get("deep_sources"), limit=int(opts.get("deep_limit") or 100),
                    )
                    deep_results = filter_relevant(deep_results, query)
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
                    reason = "third-party site does not match target" if info.sites else "no target domain"
                    self.store.add_event(scan_id, query_id, "deep", "info", f"deep sources skipped ({reason})")

            # Automatic archive fallback: when search engines return nothing for a
            # target-scoped query, archive/index sources still provide evidence.
            if (not local and not opts.get("deep") and opts.get("archive_fallback", True)
                    and not stop_event.is_set()):
                domain = deep_domain(query, opts.get("target") or None)
                if domain:
                    fb_results, fb_events = self.manager.deep_search(
                        query, target=domain, sources=opts.get("fallback_sources") or ["wayback", "urlscan"],
                        limit=int(opts.get("deep_limit") or 100),
                    )
                    fb_results = filter_relevant(fb_results, query)
                    for event in fb_events:
                        self.store.add_event(scan_id, query_id, event.engine, event.kind, event.message)
                        if event.kind == "error":
                            errors.append(f"{event.engine}: {event.message}")
                    if fb_results:
                        add_results(fb_results)
                        for result in fb_results:
                            if result.engine not in engines_used:
                                engines_used.append(result.engine)
                        self.store.add_event(scan_id, query_id, "archive", "info",
                                             f"archive fallback returned {len(fb_results)} results")
        except Exception as exc:
            errors.append(f"{type(exc).__name__}: {exc}")
            self.store.add_event(scan_id, query_id, "", "error", f"query failed: {exc}")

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
        status = "done" if engines_used else ("blocked" if blocked_engines else "done")
        error_text = "; ".join(errors[:3])
        self.store.finish_query(query_id, status, engines_used, len(local), error=error_text, elapsed=elapsed)
        return new_count, len(local), engines_used, status

    # -- convenience: single target scan ---------------------------------
    def scan_target(self, target: str, profile: str, options: dict[str, Any] | None = None) -> ScanSummary:
        opts = dict(DEFAULT_RUN_OPTIONS)
        opts.update(options or {})
        queries, build_info = self.build_target_queries(target, profile, opts)
        opts["label"] = target
        if not self.quiet:
            skipped = build_info.get("skipped_invalid") or 0
            self._notify(f"Catalog: {build_info.get('catalog_matches', 0)} dorks matched, {build_info.get('total', 0)} valid queries"
                         + (f" ({skipped} invalid skipped)" if skipped else ""), "cyan")
        return self.run(queries, options=opts, kind="target", target=target, profile=profile)


def print_scan_result(store: Storage, summary: ScanSummary, console: Console, *, show_results: int = 15,
                      show_snippet: bool = False, events: bool = True) -> None:
    """Prints a clean, compact result view for a finished scan."""
    data = build_report_data(store, summary.scan_id)
    console.print()
    render_scan_summary(console, data, output_files=summary.output_files)
    results = data["results"]
    if results and show_results:
        console.print()
        render_results(console, results, limit=show_results, show_snippet=show_snippet)
    if events:
        render_events(console, data["events"])
    console.print()
    footer(console)
