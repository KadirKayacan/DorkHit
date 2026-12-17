"""Scan orchestrator: target URL discovery, local dork matching, verification and reports."""

from __future__ import annotations

import copy as _copy
import re
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from typing import Any, Callable

from rich.console import Console

from .config import Config
from .discovery import DiscoveryResult, discover_inventory
from .dorks.catalog import DorkCatalog
from .google_cse import GoogleCSEClient, GoogleCSEError
from .matching import match_inventory
from .models import QueryItem, ScanSummary, SearchResult
from .query import (
    apply_exclusions, extract_query_info, normalize_query_text, scope_query_items, validate_query,
)
from .report import build_report_data, export_scan
from .search_engines import SearchEngineError, build_search_clients
from .scoring import priority_score, severity_rank
from .suggest import generate_suggestions, suggestions_to_query_items
from .storage import Storage
from .ui import footer, render_results, render_scan_summary
from .utils import canonicalize_url, is_search_engine_url, normalize_domain, truncate

DEFAULT_RUN_OPTIONS: dict[str, Any] = {
    "workers": 3,
    "limit_per_query": 50,
    "verify": False,
    "verify_limit": 80,
    "limit_queries": 0,
    "output_dir": "",
    "report_formats": ["html", "json", "csv", "md"],
    "target": "",
    "label": "",
    "auto_report": True,
    "exclude_domains": [],
    "monitor_baseline": None,
    "google_web": None,
    "wayback_limit": None,
}


def _same_site(site: str, target: str) -> bool:
    site = site.lower().lstrip("*.")
    target = target.lower()
    if not site or not target:
        return False
    return site == target or site.endswith("." + target) or target.endswith("." + site)


class Scanner:
    def __init__(self, config: Config, store: Storage, console: Console | None = None, *,
                 quiet: bool = False, verbose: bool = False,
                 discovery_fn: Callable[..., DiscoveryResult] | None = None,
                 cse: GoogleCSEClient | None = None,
                 search_clients: list[Any] | None = None):
        self.config = config
        self.store = store
        self.console = console or Console()
        self.quiet = quiet
        self.verbose = verbose
        self.discovery_fn = discovery_fn or discover_inventory
        if search_clients is not None:
            self.search_clients = list(search_clients)
            self.cse = cse if cse is not None else next(
                (c for c in self.search_clients if str(getattr(c, "name", "google")) == "google"),
                GoogleCSEClient(config),
            )
        elif cse is not None:
            # Explicit client injection (tests/embedding) controls the Google path;
            # still honor separately configured optional APIs.
            extras = [
                c for c in build_search_clients(config)
                if str(getattr(c, "name", "")) not in ("google", "google_web")
            ]
            self.search_clients = [c for c in [cse, *extras] if getattr(c, "enabled", False)] or [cse]
            self.cse = cse
        else:
            self.cse = GoogleCSEClient(config)
            self.search_clients = build_search_clients(config)
        self._print_lock = threading.Lock()
        self._cse_lock = threading.Lock()
        self._engine_disabled: dict[str, str] = {}
        self._cse_disabled = False
        self._cse_disabled_reason = ""

    @property
    def search_enabled(self) -> bool:
        return any(bool(getattr(client, "enabled", False)) for client in self.search_clients)

    # -- output helpers --------------------------------------------------
    def _notify(self, message: str, style: str = "") -> None:
        if self.quiet:
            return
        with self._print_lock:
            try:
                width = max(40, self.console.width or 80)
                clean = " ".join(str(message).split())
                if len(clean) > width - 1:
                    clean = clean[: width - 2].rstrip() + "…"
                self.console.print(clean, style=style or None, markup=False, highlight=False,
                                   no_wrap=True, overflow="ellipsis", crop=True)
            except Exception:
                pass

    # -- query building --------------------------------------------------
    def build_target_queries(self, target: str, profile: str, options: dict[str, Any]) -> tuple[list[QueryItem], dict[str, Any]]:
        catalog = DorkCatalog(self.config, plugin_paths=options.get("plugin_paths") or None)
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

        suggest_enabled = options.get("suggest")
        if suggest_enabled is None:
            suggest_enabled = bool(self.config.get("general.suggest", False))
        if suggest_enabled:
            limit = int(options.get("suggest_limit") or self.config.get("general.suggest_limit", 10) or 10)
            suggestions = generate_suggestions(target, self.config, limit=limit)
            info["suggestions"] = len(suggestions)
            items.extend(suggestions_to_query_items(suggestions))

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
        opts["workers"] = max(1, int(opts.get("workers") or 1))
        opts["limit_per_query"] = max(0, int(opts.get("limit_per_query") or 0))
        opts["verify_limit"] = max(1, int(opts.get("verify_limit") or 80))
        target = normalize_domain(target) if target else ""
        opts["target"] = target
        started = time.monotonic()
        new_results = 0
        self._cse_disabled = False
        self._cse_disabled_reason = ""
        self._engine_disabled = {}
        google_web_pref = opts.get("google_web")
        if google_web_pref is not None:
            from .google_web import GoogleWebClient
            existing = [c for c in self.search_clients if str(getattr(c, "name", "")) != "google_web"]
            if bool(google_web_pref):
                client = GoogleWebClient(self.config, enabled_override=True)
                insert_at = 1 if existing and str(getattr(existing[0], "name", "")) == "google" else 0
                self.search_clients = existing[:insert_at] + [client] + existing[insert_at:]
            else:
                self.search_clients = existing

        discovered: DiscoveryResult | None = None
        if resume_scan_id is not None:
            scan = self.store.get_scan(resume_scan_id)
            if scan is None:
                raise ValueError(f"Scan to resume was not found: #{resume_scan_id}")
            scan_id = int(scan["id"])
            target = target or normalize_domain(scan.get("target") or "")
            opts["target"] = target
            self.store.reset_incomplete(scan_id)
            self.store.update_scan(scan_id, status="running")
            pending = self.store.pending_queries(scan_id)
            self._notify(f"Resuming scan #{scan_id}: {len(pending)} pending queries", "cyan")
        else:
            items = list(queries or [])
            if not target and not self.search_enabled:
                raise ValueError(
                    "Global web search requires an optional search API "
                    "(Google CSE keys, Bing, Brave or SearXNG). Configure one with 'dorkhit config set' "
                    "or environment variables. "
                    "Tip: queries containing site:example.com work without keys via URL discovery."
                )
            scan_id = self.store.create_scan(kind, target, profile, opts, total_queries=len(items))
            if items:
                self.store.add_queries(scan_id, items)
            pending = self.store.pending_queries(scan_id)
            target_text = f" · target {target}" if target else ""
            self._notify(f"Scan #{scan_id} started · {len(items)} queries{target_text}", "cyan")

        if target:
            if not self.quiet:
                self._notify(f"Discovering public URLs for {target} (URLScan, Wayback, robots/sitemap/homepage)...", "dim")
            timeout = float(opts.get("timeout") or self.config.get("general.timeout", 15) or 15)
            discovery_config = self.config
            extra_plugin_paths = list(opts.get("plugin_paths") or [])
            wayback_limit_override = opts.get("wayback_limit")
            if extra_plugin_paths or wayback_limit_override is not None:
                data = _copy.deepcopy(self.config.data)
                if extra_plugin_paths:
                    plugin_section = data.setdefault("plugins", {})
                    configured = plugin_section.get("paths") or []
                    if isinstance(configured, str):
                        configured = [configured]
                    merged_paths = list(configured)
                    for path in extra_plugin_paths:
                        if path not in merged_paths:
                            merged_paths.append(path)
                    plugin_section["paths"] = merged_paths
                if wayback_limit_override is not None:
                    data.setdefault("sources", {})["wayback_limit"] = max(1, int(wayback_limit_override))
                discovery_config = Config(data, self.config.home, self.config.config_file)
            try:
                discovered = self.discovery_fn(target, discovery_config, timeout=timeout,
                                               queries=[q["query"] for q in pending])
            except Exception as exc:
                discovered = DiscoveryResult(target=target)
                discovered.sources = {"discovery": {"ok": False, "count": 0, "error": str(exc)[:200], "elapsed": 0.0}}
            for name, status in discovered.sources.items():
                kind_event = "info" if status.get("ok") else "warning"
                if status.get("ok"):
                    msg = f"{status.get('count', 0)} URLs in {status.get('elapsed', 0)}s"
                else:
                    msg = f"unavailable: {status.get('error', 'no data')}"
                self.store.add_event(scan_id, None, name, kind_event, msg)
            self.store.add_event(scan_id, None, "inventory", "info",
                                 f"{len(discovered.entries)} unique URLs collected")
            if not self.quiet:
                parts = []
                for name in discovered.sources:
                    status = discovered.sources.get(name)
                    if status is None:
                        continue
                    if status.get("ok"):
                        parts.append(f"{name} {status.get('count', 0)}")
                summary = f"Inventory: {len(discovered.entries)} unique URLs"
                if parts:
                    summary += " · " + " · ".join(parts)
                if discovered.elapsed:
                    summary += f" · {discovered.elapsed:.1f}s"
                self._notify(summary, "cyan")

        total = len(pending)
        done = 0
        stop_event = threading.Event()
        interrupted = False

        if pending:
            with ThreadPoolExecutor(max_workers=min(opts["workers"], max(1, total))) as pool:
                futures = {
                    pool.submit(self._process_query, scan_id, qrow, opts, stop_event, discovered): qrow
                    for qrow in pending
                }
                try:
                    pending_futures = set(futures.keys())
                    while pending_futures:
                        finished, pending_futures = wait(pending_futures, timeout=0.5, return_when=FIRST_COMPLETED)
                        for future in finished:
                            qrow = futures[future]
                            try:
                                new_count, result_count, sources, status = future.result()
                            except Exception as exc:
                                new_count, result_count, sources, status = 0, 0, [], "error"
                                self.store.add_event(scan_id, qrow.get("id"), "", "error",
                                                     f"{type(exc).__name__}: {exc}")
                            new_results += int(new_count)
                            done += 1
                            if result_count or self.verbose:
                                source_text = f" ({', '.join(sources[:3])})" if sources else ""
                                self._notify(f"[{done}/{total}] {result_count:>3} results{source_text}  {qrow['query']}",
                                             "green" if result_count else "dim")
                except KeyboardInterrupt:
                    interrupted = True
                    stop_event.set()
                    self._notify("Interrupt received; waiting for running queries to finish...", "yellow")
                    for pending_future in list(futures):
                        future.cancel()

        elapsed = time.monotonic() - started

        if opts.get("verify") and not interrupted:
            rows = [r for r in self.store.get_results(scan_id) if not r.get("verified_at")]
            if rows:
                rows = rows[: opts["verify_limit"]]
                self._notify(f"Verifying {len(rows)} results via HTTP...", "cyan")
                from .enrich import verify_result_rows
                try:
                    verify_result_rows(
                        self.store, rows,
                        workers=max(4, min(16, opts["workers"] * 4)),
                        timeout=min(float(self.config.get("general.timeout", 15) or 15), 12.0),
                        insecure=bool(self.config.get("general.insecure", False)),
                        max_bytes=int(self.config.get("general.verify_max_bytes", 1048576) or 0),
                        hard_max_bytes=int(self.config.get("general.verify_hard_max_bytes", 16777216) or 16777216),
                        check_false_positive=bool(self.config.get("general.verify_false_positive", True)),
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
        if discovered is not None:
            stats["inventory"] = {
                "size": len(discovered.entries),
                "elapsed": discovered.elapsed,
                "sources": {
                    name: {"ok": bool(st.get("ok")), "count": int(st.get("count") or 0),
                           "error": st.get("error") or ""}
                    for name, st in discovered.sources.items()
                },
            }
        baseline = opts.get("monitor_baseline")
        if baseline is not None and int(baseline) != scan_id:
            try:
                from .monitor import diff_scans
                stats["changes"] = diff_scans(self.store, int(baseline), scan_id)
            except Exception:
                pass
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

        return ScanSummary(
            scan_id=scan_id, status=final_status, queries_total=total_queries, queries_done=done_queries,
            results_total=results_total, new_results=new_results, elapsed=round(elapsed, 2),
            stats=stats, output_files=output_files,
        )

    # -- single query processing ----------------------------------------
    def _process_query(self, scan_id: int, qrow: dict[str, Any], opts: dict[str, Any],
                       stop_event: threading.Event, discovered: DiscoveryResult | None
                       ) -> tuple[int, int, list[str], str]:
        if stop_event.is_set():
            return 0, 0, [], "pending"
        query_id = int(qrow["id"])
        query = qrow["query"]
        self.store.mark_query_started(query_id)
        started = time.monotonic()
        local: dict[str, SearchResult] = {}
        sources: list[str] = []
        errors: list[str] = []
        query_severity = str(qrow.get("severity") or "medium").lower()

        def add_results(new_results: list[SearchResult]) -> None:
            for result in new_results:
                if not result.url or not result.url.startswith(("http://", "https://")):
                    continue
                if is_search_engine_url(result.url):
                    continue
                key = canonicalize_url(result.url) or result.url
                result.metadata.setdefault("query", query)
                result.metadata.setdefault("seen_in", [result.engine])
                previous = str(result.metadata.get("severity") or "low")
                if severity_rank(query_severity) > severity_rank(previous):
                    result.metadata["severity"] = query_severity
                else:
                    result.metadata.setdefault("severity", previous)
                for label in [result.engine] + list(result.metadata.get("seen_in") or []):
                    if label and label not in sources:
                        sources.append(label)
                if key in local:
                    local[key].merge_from(result)
                else:
                    local[key] = result

        limit = int(opts.get("limit_per_query") or 0)
        try:
            if discovered is not None:
                matched = match_inventory(query, discovered.entries, limit=limit)
                add_results(matched)
            for client in self.search_clients:
                if not getattr(client, "enabled", False):
                    continue
                if limit and len(local) >= limit:
                    break
                engine_name = str(getattr(client, "name", "google") or "google")
                with self._cse_lock:
                    disabled_reason = self._engine_disabled.get(engine_name, "")
                if disabled_reason:
                    self.store.add_event(scan_id, query_id, engine_name, "info",
                                         f"skipped: {disabled_reason}")
                    continue
                remaining = (limit - len(local)) if limit else 10
                try:
                    engine_results = client.search(query, limit=min(10, max(1, remaining)))
                    add_results(engine_results)
                except (GoogleCSEError, SearchEngineError) as exc:
                    message = str(exc)
                    errors.append(f"{engine_name}: {message}")
                    self.store.add_event(scan_id, query_id, engine_name, "error", message)
                    low_message = message.lower()
                    if any(token in low_message for token in (
                        "quota", "forbidden", "not configured", "unauthorized", "rate limited",
                        "invalid api key", "insufficient", "captcha", "unusual traffic",
                        "javascript", "js wall", "consent", "blocked", "challenge",
                        "unparseable", "browser unavailable", "layout", "network error",
                    )):
                        with self._cse_lock:
                            self._engine_disabled[engine_name] = message
                            if engine_name == "google":
                                self._cse_disabled = True
                                self._cse_disabled_reason = message
        except Exception as exc:
            errors.append(f"{type(exc).__name__}: {exc}")
            self.store.add_event(scan_id, query_id, "", "error", f"query failed: {exc}")

        if local:
            self.store.add_event(scan_id, query_id, "match", "info", f"{len(local)} results")

        new_count = 0
        for result in local.values():
            try:
                inserted, _row_id = self.store.upsert_result(scan_id, query_id, result)
                if inserted:
                    new_count += 1
            except Exception as exc:
                errors.append(f"db: {exc}")

        elapsed = time.monotonic() - started
        status = "done"
        error_text = "; ".join(errors[:3])
        self.store.finish_query(query_id, status, sources, len(local), error=error_text, elapsed=elapsed)
        return new_count, len(local), sources, status

    # -- convenience: single target scan ---------------------------------
    def scan_target(self, target: str, profile: str, options: dict[str, Any] | None = None) -> ScanSummary:
        opts = dict(DEFAULT_RUN_OPTIONS)
        opts.update(options or {})
        queries, build_info = self.build_target_queries(target, profile, opts)
        opts["label"] = target
        if not self.quiet:
            skipped = build_info.get("skipped_invalid") or 0
            self._notify(
                f"Catalog: {build_info.get('catalog_matches', 0)} dorks matched, {build_info.get('total', 0)} valid queries"
                + (f" ({skipped} invalid skipped)" if skipped else ""),
                "cyan",
            )
        return self.run(queries, options=opts, kind="target", target=target, profile=profile)


def print_scan_result(store: Storage, summary: ScanSummary, console: Console, *, show_results: int = 15,
                      show_snippet: bool = False) -> None:
    """Prints a clean, compact result view for a finished scan."""
    data = build_report_data(store, summary.scan_id)
    console.print()
    render_scan_summary(console, data, output_files=summary.output_files)
    results = data["results"]
    if results and show_results:
        verdict_rank = {"confirmed": 0, "probable": 1, "informational": 2, "not_confirmed": 3, "error": 4}

        def rank(row: dict[str, Any]) -> tuple[int, int, int]:
            verification = ((row.get("metadata") or {}).get("verification") or {})
            validation = verification.get("validation") if isinstance(verification, dict) else None
            verdict = str((validation or {}).get("verdict") or "unverified")
            return (-int(row.get("priority_score") or priority_score(row)), verdict_rank.get(verdict, 5), 0)

        results = sorted(results, key=rank)
        console.print()
        render_results(console, results, limit=show_results, show_snippet=show_snippet)
    console.print()
    footer(console)
