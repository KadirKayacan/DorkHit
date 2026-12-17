"""DorkHit command line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table

from . import __developer_handle__, __tagline__, __version__
from .config import Config, load_config, parse_set_value
from .cve import build_cve_report, extract_cves, verify_cves
from .dorks import DorkCatalog
from .google_cse import GoogleCSEClient
from .models import QueryItem, ScanSummary
from .query import extract_query_info, search_url, validate_query
from .recon import run_recon
from .report import export_scan, write_single_report
from .scanner import Scanner, print_scan_result
from .scoring import enrich_result
from .search_engines import build_search_clients, describe_search_clients
from .storage import Storage
from .benchmark import run_benchmark
from .controlled import run_controlled_test
from .monitor import diff_scans, has_important_changes
from .plugins import load_plugins
from .suggest import generate_suggestions
from .ui import (
    banner, footer, print_json, render_changes, render_cves, render_dorks_table, render_queries_table,
    render_recon, render_results, render_scans_table, render_validation,
)
from .utils import beautiful_host, normalize_domain, truncate

EPILOG = f"""\
Examples:
  dorkhit scan example.com                         target exposure scan (default profile: quick)
  dorkhit scan example.com --profile full --verify
  dorkhit google 'site:example.com ext:env'        query Google directly (no API key)
  dorkhit search 'site:example.com ext:env'        target-scoped dork (no API key needed)
  dorkhit search 'intitle:"index of" "parent directory"'   global dork (direct Google or search API)
  dorkhit monitor example.com                      scan and diff against previous snapshot
  dorkhit diff 3 4                                 compare two stored scans
  dorkhit suggest example.com --discover           target-specific dork suggestions
  dorkhit recon example.com --brute                subdomains, DNS, live hosts, TLS
  dorkhit cve CVE-2024-3400                        verify a CVE (NVD + KEV + EPSS)
  dorkhit results last --verdict confirmed         filter stored results
  dorkhit report last -f html --open               export a report
  dorkhit dorks update                             download GHDB (7,944+ dorks)
  dorkhit benchmark                                offline accuracy/performance benchmark
  dorkhit selftest                                 controlled local end-to-end HTTP fixture test
  dorkhit doctor                                   dependencies, keys and source status

Developer: {__developer_handle__}
"""


@dataclass
class Ctx:
    args: argparse.Namespace
    cfg: Config
    console: Console


# ---------------------------------------------------------------------------
# Arguments
# ---------------------------------------------------------------------------
def add_global_flags(parser: argparse.ArgumentParser, suppress: bool = False) -> None:
    default = argparse.SUPPRESS if suppress else None
    parser.add_argument("--workspace", default=default, metavar="DIR",
                        help="DorkHit workspace (default: ~/.dorkhit or DORKHIT_HOME)")
    parser.add_argument("--config", default=default, metavar="FILE", help="Alternative config.toml path")
    parser.add_argument("--no-color", action="store_true", default=(argparse.SUPPRESS if suppress else False),
                        help="Disable colors")
    parser.add_argument("-v", "--verbose", action="store_true", default=(argparse.SUPPRESS if suppress else False))
    parser.add_argument("--debug", action="store_true", default=(argparse.SUPPRESS if suppress else False),
                        help="Show tracebacks on error")


def add_run_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--exclude-domain", action="append", default=None, metavar="DOMAIN",
                        help="Exclude a domain from every query (-site:DOMAIN); repeatable")
    parser.add_argument("--limit", type=int, default=None, dest="limit_per_query",
                        help="Max results per query (default: 50; 0 = unlimited)")
    parser.add_argument("--limit-queries", type=int, default=None, help="Max queries to run")
    parser.add_argument("--workers", type=int, default=None, help="Parallel query workers (default: 3)")
    parser.add_argument("--timeout", type=float, default=None, help="Network timeout in seconds")
    parser.add_argument("--verify", action=argparse.BooleanOptionalAction, default=None,
                        help="Fetch matched URLs and attach evidence-based verdicts (default: on)")
    parser.add_argument("-o", "--output-dir", default=None, help="Directory for report files")
    parser.add_argument("--formats", default=None, help="Report formats: html,json,jsonl,csv,md,txt,sarif or all")
    parser.add_argument("--no-report", action="store_true", help="Do not write report files automatically")
    parser.add_argument("-s", "--silent", action="store_true", help="Print only result URLs")
    parser.add_argument("--json", dest="json_output", action="store_true", help="Machine-readable JSON output")
    parser.add_argument("--show", type=int, default=15, help="Results shown on screen (default: 15)")
    parser.add_argument("--snippets", action="store_true", help="Show snippets under each result")
    parser.add_argument("--plugin", action="append", default=None, metavar="PATH",
                        help="Extra plugin file or directory to load (repeatable)")
    parser.add_argument("--google-web", action=argparse.BooleanOptionalAction, default=None,
                        help="Query Google directly (default: on; configure with search.google_web)")
    parser.add_argument("--wayback-limit", type=int, default=None, metavar="N",
                        help="Max archived URLs to fetch from Wayback CDX (default: 10000; paginated)")


# ---------------------------------------------------------------------------
# Context and options
# ---------------------------------------------------------------------------
def build_context(args: argparse.Namespace) -> Ctx:
    cfg = load_config(getattr(args, "workspace", None), getattr(args, "config", None))
    width = None
    if not sys.stdout.isatty():
        try:
            width = int(os.environ.get("DORKHIT_WIDTH", "120"))
        except ValueError:
            width = 120
    console = Console(no_color=bool(getattr(args, "no_color", False)), highlight=False, width=width)
    return Ctx(args=args, cfg=cfg, console=console)


def build_run_options(args: argparse.Namespace, cfg: Config) -> dict[str, Any]:
    formats_raw = getattr(args, "formats", None)
    if formats_raw:
        formats = [f.strip().lower() for f in str(formats_raw).split(",") if f.strip()]
    else:
        formats = list(cfg.get("output.report_formats") or ["html", "json", "csv", "md"])
    verify_arg = getattr(args, "verify", None)
    verify = bool(cfg.get("general.verify", True)) if verify_arg is None else bool(verify_arg)
    limit_arg = getattr(args, "limit_per_query", None)
    limit = int(cfg.get("general.limit_per_query", 50) or 50) if limit_arg is None else int(limit_arg)
    suggest_arg = getattr(args, "suggest", None)
    suggest = bool(cfg.get("general.suggest", False)) if suggest_arg is None else bool(suggest_arg)
    google_web_arg = getattr(args, "google_web", None)
    return {
        "workers": int(getattr(args, "workers", None) or cfg.get("general.workers", 3) or 3),
        "timeout": float(getattr(args, "timeout", None) or cfg.get("general.timeout", 15) or 15),
        "limit_per_query": max(0, limit),
        "verify": verify,
        "verify_limit": int(cfg.get("general.verify_limit", 80) or 80),
        "limit_queries": int(getattr(args, "limit_queries", None) or 0),
        "output_dir": getattr(args, "output_dir", None) or "",
        "report_formats": formats,
        "auto_report": (not bool(getattr(args, "no_report", False))) and bool(cfg.get("general.auto_report", True)),
        "target": "",
        "suggest": suggest,
        "suggest_limit": int(cfg.get("general.suggest_limit", 10) or 10),
        "plugin_paths": [str(p) for p in (getattr(args, "plugin", None) or []) if str(p).strip()],
        "google_web": google_web_arg,
        "wayback_limit": getattr(args, "wayback_limit", None),
        "exclude_domains": [d.strip() for d in (getattr(args, "exclude_domain", None) or []) if d.strip()],
    }


def _open_store(cfg: Config) -> Storage:
    return Storage(cfg.db_path)


def _resolve_scan_id(store: Storage, value: str | int | None) -> int:
    if value is None or str(value).lower() in ("last", "latest", "-1"):
        scan = store.latest_scan()
        if scan is None:
            raise ValueError("No scans yet. Run 'dorkhit scan' or 'dorkhit search' first.")
        return int(scan["id"])
    try:
        scan_id = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"Invalid scan ID: {value} (example: 3 or last)")
    if store.get_scan(scan_id) is None:
        raise ValueError(f"Scan not found: #{scan_id}")
    return scan_id


def _host_value(value: str, keep_www: bool = False) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    candidate = raw if "://" in raw else "http://" + raw
    host = beautiful_host(candidate).strip(".")
    if not host:
        return ""
    if not keep_www and host.startswith("www."):
        host = host[4:]
    return host


def _emit_scan_output(store: Storage, summary: ScanSummary, args: argparse.Namespace, ctx: Ctx) -> int:
    rows = store.get_results(summary.scan_id)
    if getattr(args, "json_output", False):
        print_json({"summary": summary.to_dict(), "results": rows, "output_files": summary.output_files})
    elif getattr(args, "silent", False):
        for row in rows:
            print(row.get("url") or "")
    else:
        print_scan_result(store, summary, ctx.console, show_results=int(getattr(args, "show", 15) or 15),
                          show_snippet=bool(getattr(args, "snippets", False)))
    return 0


# ---------------------------------------------------------------------------
# Handlers
# ---------------------------------------------------------------------------
def _effective_search_available(args: argparse.Namespace, cfg: Config) -> bool:
    """Accounts for the --google-web/--no-google-web CLI override."""
    flag = getattr(args, "google_web", None)
    clients = build_search_clients(cfg)
    if flag is True:
        return True
    if flag is False:
        clients = [c for c in clients if str(getattr(c, "name", "")) != "google_web"]
    return any(bool(getattr(client, "enabled", False)) for client in clients)


def cmd_search(args: argparse.Namespace, ctx: Ctx) -> int:
    queries = list(getattr(args, "query", None) or []) + list(getattr(args, "query_pos", None) or [])
    if not queries and not sys.stdin.isatty():
        queries = [line.strip() for line in sys.stdin if line.strip()]
    if not queries:
        ctx.console.print("A query is required, e.g.: dorkhit search 'site:example.com ext:env'", markup=False)
        return 2
    options = build_run_options(args, ctx.cfg)
    quiet = bool(args.silent or args.json_output)
    store = _open_store(ctx.cfg)
    try:
        scanner = Scanner(ctx.cfg, store, console=ctx.console, quiet=quiet,
                          verbose=bool(getattr(args, "verbose", False)))
        items = scanner.build_search_queries(queries, options)
        for item in items:
            for issue in validate_query(item.query):
                if issue.level == "error":
                    ctx.console.print(f"Invalid query skipped: {item.query} ({issue.message})", markup=False)
        if not items:
            ctx.console.print("No valid queries left.", markup=False)
            return 2
        # Target-scoped queries run through keyless URL discovery. A single
        # site: domain is enough; global queries require a search API.
        site_domains: list[str] = []
        for item in items:
            info = extract_query_info(item.query)
            for site in info.sites[:1]:
                domain = normalize_domain(site)
                if domain and domain not in site_domains:
                    site_domains.append(domain)
        target = site_domains[0] if len(site_domains) == 1 else ""
        if not target and not _effective_search_available(args, ctx.cfg):
            ctx.console.print(
                "Direct Google search is disabled (search.google_web=false or --no-google-web) and no search API "
                "is configured (Google CSE keys, Bing, Brave or SearXNG). Enable one with:\n"
                "  dorkhit config set search.google_web=true\n"
                "  dorkhit config set keys.google_api_key=YOUR_KEY && dorkhit config set keys.google_cx=YOUR_CX\n"
                "  dorkhit config set keys.bing_api_key=YOUR_KEY   # or keys.brave_api_key / search.searx_url\n"
                "Tip: target-scoped queries such as \"site:example.com ext:env\" work without any key.",
                markup=False,
            )
            return 2
        if len(site_domains) > 1 and not _effective_search_available(args, ctx.cfg):
            ctx.console.print(
                "Queries reference multiple different site: domains. Run one site per command "
                "or enable direct Google / configure a search API (Google CSE keys, Bing, Brave or SearXNG).",
                markup=False,
            )
            return 2
        summary = scanner.run(items, options=options, kind="search", target=target, profile="")
        return _emit_scan_output(store, summary, args, ctx)
    finally:
        store.close()


def _load_scan_targets(raw_targets: list[str] | None, positional: list[str] | None, target_file: str | None) -> list[str]:
    targets: list[str] = []

    def add(value: str, keep_www: bool = False) -> None:
        host = _host_value(value, keep_www=keep_www)
        if host and host not in targets:
            targets.append(host)

    for raw in positional or []:
        add(raw)
    for raw in raw_targets or []:
        add(raw)
    if target_file:
        path = Path(target_file).expanduser()
        if not path.exists():
            raise FileNotFoundError(f"Target file not found: {path}")
        text = path.read_text(encoding="utf-8", errors="ignore").strip()
        parsed: Any = None
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict) and isinstance(parsed.get("subdomains"), list):
            if parsed.get("domain"):
                add(str(parsed["domain"]))
            for item in parsed["subdomains"]:
                if isinstance(item, str):
                    add(item, keep_www=True)
        elif isinstance(parsed, list):
            for item in parsed:
                if isinstance(item, str):
                    add(item, keep_www=True)
        else:
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                for token in line.replace(",", " ").split():
                    add(token, keep_www=True)
    return targets


def cmd_scan(args: argparse.Namespace, ctx: Ctx) -> int:
    options = build_run_options(args, ctx.cfg)
    options.update({
        "dork_files": list(args.dork_file or []),
        "category": args.category,
        "severity": args.severity,
        "source": args.source,
        "extra_queries": list(args.extra_query or []),
    })
    quiet = bool(args.silent or args.json_output)
    store = _open_store(ctx.cfg)
    try:
        scanner = Scanner(ctx.cfg, store, console=ctx.console, quiet=quiet,
                          verbose=bool(getattr(args, "verbose", False)))
        if getattr(args, "resume", None):
            scan_id = _resolve_scan_id(store, args.resume)
            summary = scanner.run(options=options, resume_scan_id=scan_id)
            return _emit_scan_output(store, summary, args, ctx)

        try:
            targets = _load_scan_targets(args.target, getattr(args, "target_pos", None), getattr(args, "target_file", None))
        except FileNotFoundError as exc:
            ctx.console.print(str(exc), markup=False)
            return 2
        if not targets:
            ctx.console.print("A target is required, e.g.: dorkhit scan example.com", markup=False)
            return 2
        if args.dry_run:
            dry_results: list[dict[str, Any]] = []
            for target in targets:
                items, build_info = scanner.build_target_queries(target, args.profile, options)
                if args.json_output:
                    dry_results.append({"info": build_info, "target": target, "profile": args.profile,
                                        "queries": [item.to_dict() for item in items]})
                elif args.silent:
                    for item in items:
                        print(item.query)
                else:
                    ctx.console.print(f"Dry run: target={target} · profile={args.profile} · source={args.source} · "
                                      f"{build_info.get('catalog_matches', 0)} matched · {build_info.get('total', 0)} valid queries",
                                      markup=False)
                    render_queries_table(ctx.console, items, limit=args.show if args.show > 0 else 60)
            if args.json_output:
                print_json(dry_results[0] if len(dry_results) == 1 else dry_results)
            elif not args.silent:
                footer(ctx.console)
            return 0

        summaries: list[ScanSummary] = []
        for target in targets:
            summary = scanner.scan_target(target, args.profile, options)
            if summary.queries_total == 0 and not quiet:
                ctx.console.print("No queries generated for this profile/filters.", markup=False)
            summaries.append(summary)
        if len(summaries) == 1:
            return _emit_scan_output(store, summaries[0], args, ctx)
        if args.json_output:
            print_json({"scans": [{"summary": s.to_dict(), "results": store.get_results(s.scan_id),
                                   "output_files": s.output_files} for s in summaries]})
        elif args.silent:
            seen_urls: set[str] = set()
            for summary in summaries:
                for row in store.get_results(summary.scan_id):
                    url = row.get("url") or ""
                    if url and url not in seen_urls:
                        seen_urls.add(url)
                        print(url)
        else:
            for summary in summaries:
                print_scan_result(store, summary, ctx.console, show_results=int(args.show or 15),
                                  show_snippet=bool(args.snippets))
        return 0
    finally:
        store.close()


def cmd_dorks(args: argparse.Namespace, ctx: Ctx) -> int:
    cfg = ctx.cfg
    catalog = DorkCatalog(cfg)
    sub = args.dorks_command
    if sub == "list":
        limit = args.limit if args.limit and args.limit > 0 else None
        dorks = catalog.search(profile=args.profile, category=args.category, severity=args.severity,
                               source=args.source, text=args.search, limit=limit)
        if args.json_output:
            print_json({"count": len(dorks), "dorks": [d.to_dict() for d in dorks]})
        else:
            render_dorks_table(ctx.console, dorks, limit=args.limit, show_query=True)
            ctx.console.print(f"{len(dorks)} dorks shown · source={args.source}", markup=False)
            footer(ctx.console)
        return 0
    if sub == "stats":
        stats = catalog.stats()
        categories = catalog.categories(args.source)
        profiles = catalog.profiles()
        if args.json_output:
            print_json({"stats": stats, "categories": categories, "profiles": profiles, "ghdb_meta": catalog.ghdb_meta})
            return 0
        updated = catalog.ghdb_meta.get("updated_at")
        updated_text = time.strftime("%Y-%m-%d %H:%M", time.localtime(updated)) if updated else "not downloaded yet"
        ctx.console.print(f"Built-in dorks: {stats['builtin']} · Custom: {stats['custom']} · Plugin: {stats.get('plugin', 0)} · "
                          f"GHDB: {stats['ghdb']} (updated: {updated_text}) · Total: {stats['total']} · "
                          f"Categories: {stats['categories']}", markup=False)
        table = Table(title="Profiles", header_style="bold cyan")
        table.add_column("Profile", no_wrap=True)
        table.add_column("Dorks", justify="right", no_wrap=True)
        for name, count in profiles.items():
            table.add_row(name, str(count))
        ctx.console.print(table)
        footer(ctx.console)
        return 0
    if sub == "show":
        dork = catalog.get(args.id)
        if dork is None:
            ctx.console.print(f"Dork not found: {args.id}", markup=False)
            return 1
        if args.json_output:
            print_json({"dork": dork.to_dict(), "issues": [i.__dict__ for i in validate_query(dork.query)]})
            return 0
        ctx.console.print(f"{dork.id} · {dork.title}", markup=False)
        ctx.console.print(f"Category: {dork.category} · Mode: {dork.mode} · Severity: {dork.severity} · Source: {dork.source}", markup=False)
        ctx.console.print(f"Query: {dork.query}", markup=False)
        ctx.console.print(f"Google: {search_url(dork.query, 'google')}", markup=False)
        render_validation(ctx.console, dork.query)
        footer(ctx.console)
        return 0
    if sub == "update":
        ctx.console.print("Downloading GHDB (exploit-db)...", markup=False)
        try:
            count = catalog.update_ghdb()
            ctx.console.print(f"GHDB updated: {count} dorks -> {cfg.ghdb_path}", markup=False)
            footer(ctx.console)
            return 0
        except Exception as exc:
            ctx.console.print(f"GHDB update failed: {exc}", markup=False)
            return 1
    if sub == "export":
        dorks = catalog.search(profile=args.profile, category=args.category, severity=args.severity,
                               source=args.source, text=args.search)
        fmt = args.format.lower()
        if fmt == "json":
            text = json.dumps({"count": len(dorks), "dorks": [d.to_dict() for d in dorks]}, ensure_ascii=False, indent=2)
        elif fmt == "jsonl":
            text = "\n".join(json.dumps(d.to_dict(), ensure_ascii=False) for d in dorks) + "\n"
        else:
            lines: list[str] = []
            for d in dorks:
                lines.append(f"# [{d.category}] {d.title} ({d.id}, {d.severity})")
                lines.append(d.query)
            text = "\n".join(lines) + "\n"
        if args.output:
            path = Path(args.output).expanduser()
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            ctx.console.print(f"{len(dorks)} dorks written: {path}", markup=False)
        else:
            print(text, end="")
        return 0
    ctx.console.print("Unknown dorks subcommand.", markup=False)
    return 2


def _load_domain_list(args: argparse.Namespace) -> list[str]:
    domains: list[str] = []

    def add(raw: str) -> None:
        domain = normalize_domain(raw)
        if domain and domain not in domains:
            domains.append(domain)

    for raw in getattr(args, "domain_pos", None) or []:
        add(raw)
    for raw in getattr(args, "domain", None) or []:
        add(raw)
    file_path = getattr(args, "file", None)
    if file_path:
        path = Path(file_path).expanduser()
        if not path.exists():
            raise FileNotFoundError(f"Domain file not found: {path}")
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            for token in line.replace(",", " ").split():
                add(token)
    return domains


def _resolve_output_paths(output_arg: str | None, domains: list[str], reports_dir: Path, ts: int) -> list[Path | None]:
    if not output_arg:
        return [reports_dir / f"recon-{d}-{ts}.json" for d in domains]
    base = Path(output_arg).expanduser()
    if len(domains) == 1:
        return [base]
    if "{domain}" in str(output_arg):
        return [Path(str(output_arg).replace("{domain}", d)).expanduser() for d in domains]
    if base.suffix.lower() != ".json" or (base.exists() and base.is_dir()):
        return [base / f"recon-{d}.json" for d in domains]
    return [base.parent / f"{base.stem}-{d}{base.suffix}" for d in domains]


def cmd_recon(args: argparse.Namespace, ctx: Ctx) -> int:
    try:
        domains = _load_domain_list(args)
    except FileNotFoundError as exc:
        ctx.console.print(str(exc), markup=False)
        return 2
    if not domains:
        ctx.console.print("A target domain is required, e.g.: dorkhit recon example.com", markup=False)
        return 2
    sources = None
    raw_sources = getattr(args, "sources", None)
    if raw_sources:
        sources = [s.strip().lower() for s in str(raw_sources).split(",") if s.strip()]
    json_mode = bool(getattr(args, "json_output", False))
    ts = int(time.time())
    output_arg = getattr(args, "output", None)
    paths = _resolve_output_paths(output_arg, domains, ctx.cfg.reports_dir, ts)
    if json_mode and not output_arg:
        paths = [None] * len(domains)
    results: list[dict[str, Any]] = []
    keyword_args = dict(
        live=not bool(getattr(args, "no_live", False)),
        timeout=float(getattr(args, "timeout", None) or ctx.cfg.get("general.timeout", 8) or 8),
        workers=int(getattr(args, "workers", None) or 8),
        max_hosts=int(getattr(args, "max_hosts", 0) or 0),
        brute=bool(getattr(args, "brute", False)),
        wordlist=getattr(args, "wordlist", None),
        sources=sources,
        resolve_dns=not bool(getattr(args, "no_doh", False)),
        max_dns_hosts=int(getattr(args, "max_dns_hosts", None) or 250),
    )
    for domain, path in zip(domains, paths):
        data = run_recon(ctx.cfg, domain, **keyword_args)
        results.append(data)
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(data, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
        if not json_mode:
            render_recon(ctx.console, data)
            if path is not None:
                ctx.console.print(f"JSON saved: {path}", markup=False)
    if json_mode:
        print_json(results[0] if len(results) == 1 else results)
    else:
        footer(ctx.console)
    return 0


def _monitor_run_options(args: argparse.Namespace, ctx: Ctx) -> dict[str, Any]:
    options = build_run_options(args, ctx.cfg)
    options.update({
        "dork_files": list(getattr(args, "dork_file", None) or []),
        "category": getattr(args, "category", None),
        "severity": getattr(args, "severity", None),
        "source": getattr(args, "source", "builtin"),
        "extra_queries": list(getattr(args, "extra_query", None) or []),
    })
    return options


def cmd_monitor(args: argparse.Namespace, ctx: Ctx) -> int:
    targets = _load_scan_targets(getattr(args, "target", None), getattr(args, "target_pos", None), None)
    if not targets:
        ctx.console.print("A target is required, e.g.: dorkhit monitor example.com", markup=False)
        return 2
    quiet = bool(args.silent or args.json_output)
    store = _open_store(ctx.cfg)
    try:
        scanner = Scanner(ctx.cfg, store, console=ctx.console, quiet=quiet,
                          verbose=bool(getattr(args, "verbose", False)))
        explicit_baseline = None
        if getattr(args, "compare", None):
            explicit_baseline = _resolve_scan_id(store, args.compare)
        summaries: list[ScanSummary] = []
        changes_list: list[dict[str, Any] | None] = []
        exit_code = 0
        for target in targets:
            baseline = explicit_baseline
            if baseline is None:
                previous = store.find_previous_scan(target)
                baseline = int(previous["id"]) if previous else None
            options = _monitor_run_options(args, ctx)
            options["monitor_baseline"] = baseline
            summary = scanner.scan_target(target, args.profile, options)
            summaries.append(summary)
            changes = summary.stats.get("changes")
            changes_list.append(changes)
            if getattr(args, "fail_on_new", False) and has_important_changes(changes):
                exit_code = 2
        if args.json_output:
            if len(summaries) == 1:
                payload: Any = {
                    "summary": summaries[0].to_dict(),
                    "results": store.get_results(summaries[0].scan_id),
                    "changes": changes_list[0],
                    "output_files": summaries[0].output_files,
                }
            else:
                payload = {"scans": [
                    {"summary": s.to_dict(), "results": store.get_results(s.scan_id),
                     "changes": c, "output_files": s.output_files}
                    for s, c in zip(summaries, changes_list)
                ]}
            print_json(payload)
            return exit_code
        if args.silent:
            seen: set[str] = set()
            for summary, changes in zip(summaries, changes_list):
                if changes:
                    for entry in (changes.get("added") or []) + (changes.get("changed") or []):
                        url = str(entry.get("url") or "")
                        if url and url not in seen:
                            seen.add(url)
                            print(url)
                else:
                    for row in store.get_results(summary.scan_id):
                        url = row.get("url") or ""
                        if url and url not in seen:
                            seen.add(url)
                            print(url)
            return exit_code
        for summary, changes in zip(summaries, changes_list):
            print_scan_result(store, summary, ctx.console, show_results=int(args.show or 15),
                              show_snippet=bool(args.snippets))
            ctx.console.print()
            render_changes(ctx.console, changes)
        footer(ctx.console)
        return exit_code
    finally:
        store.close()


def cmd_diff(args: argparse.Namespace, ctx: Ctx) -> int:
    store = _open_store(ctx.cfg)
    try:
        old_id = _resolve_scan_id(store, args.old_scan)
        new_id = _resolve_scan_id(store, args.new_scan or "last")
        if old_id == new_id:
            ctx.console.print("Both scans are the same; choose two different scan IDs.", markup=False)
            return 2
        changes = diff_scans(store, old_id, new_id)
        if args.json_output:
            print_json(changes)
        else:
            render_changes(ctx.console, changes)
            footer(ctx.console)
        if getattr(args, "fail_on_new", False) and has_important_changes(changes):
            return 2
        return 0
    finally:
        store.close()


def cmd_suggest(args: argparse.Namespace, ctx: Ctx) -> int:
    from .discovery import discover_inventory
    from .ui import render_suggestions

    targets: list[str] = []
    for raw in getattr(args, "target_pos", None) or []:
        host = _host_value(raw)
        if host and host not in targets:
            targets.append(host)
    if not targets:
        ctx.console.print("A target is required, e.g.: dorkhit suggest example.com", markup=False)
        return 2
    limit = max(1, int(getattr(args, "limit", 15) or 15))
    all_payload: list[dict[str, Any]] = []
    for target in targets:
        inventory = None
        discovery_note = ""
        if getattr(args, "discover", False):
            try:
                discovered = discover_inventory(
                    target, ctx.cfg,
                    timeout=float(ctx.cfg.get("general.timeout", 15) or 15), queries=[],
                )
                inventory = discovered.entries
                ok_sources = [name for name, st in discovered.sources.items() if st.get("ok")]
                discovery_note = f"{len(inventory)} URLs seen in {', '.join(ok_sources) or 'no source'}"
            except Exception as exc:
                discovery_note = f"discovery failed: {exc}"
        suggestions = generate_suggestions(target, ctx.cfg, inventory=inventory, limit=limit)
        if getattr(args, "json_output", False):
            all_payload.append({"target": target, "discovery": discovery_note,
                                "count": len(suggestions),
                                "suggestions": [s.to_dict() for s in suggestions]})
        else:
            if discovery_note:
                ctx.console.print(f"Discovery: {discovery_note}", markup=False)
            render_suggestions(ctx.console, suggestions, target)
    if getattr(args, "json_output", False):
        print_json(all_payload[0] if len(all_payload) == 1 else all_payload)
    else:
        footer(ctx.console)
    return 0


def cmd_cve(args: argparse.Namespace, ctx: Ctx) -> int:
    ids: list[str] = []
    for raw in getattr(args, "ids", None) or []:
        for token in str(raw).split(","):
            token = token.strip()
            if not token:
                continue
            found = extract_cves(token)
            ids.extend(found or [token])
    if ids:
        results = verify_cves(ids, ctx.cfg, refresh=bool(args.refresh), polite=not bool(getattr(args, "no_delay", False)))
        if args.json_output:
            print_json({"cves": results})
        else:
            ctx.console.print()
            render_cves(ctx.console, results)
            footer(ctx.console)
        return 0
    store = _open_store(ctx.cfg)
    try:
        scan_id = _resolve_scan_id(store, args.scan or "last")
        rows = store.get_results(scan_id)
        report = build_cve_report(rows, ctx.cfg, refresh=bool(args.refresh), polite=not bool(getattr(args, "no_delay", False)))
        if args.json_output:
            print_json({"scan_id": scan_id, "summary": report["summary"], "cves": report["cves"]})
        else:
            ctx.console.print(f"Scan #{scan_id}", markup=False)
            render_cves(ctx.console, report)
            footer(ctx.console)
        return 0
    finally:
        store.close()


def cmd_report(args: argparse.Namespace, ctx: Ctx) -> int:
    store = _open_store(ctx.cfg)
    try:
        scan_id = _resolve_scan_id(store, args.scan)
        if args.formats:
            formats = [f.strip().lower() for f in args.formats.split(",") if f.strip()]
            out_dir = args.output or str(ctx.cfg.reports_dir / f"scan-{scan_id}")
            files = export_scan(store, scan_id, out_dir, formats)
        else:
            fmt = (args.format or "html").lower()
            if args.output:
                files = [write_single_report(store, scan_id, args.output, fmt)]
            else:
                files = export_scan(store, scan_id, str(ctx.cfg.reports_dir / f"scan-{scan_id}"), [fmt])
        if args.json_output:
            print_json({"scan_id": scan_id, "files": files})
        else:
            ctx.console.print(f"Report for scan #{scan_id}:", markup=False)
            for path in files:
                ctx.console.print(f"  {path}", markup=False)
            footer(ctx.console)
        if args.open:
            html_file = next((f for f in files if f.endswith(".html")), files[0] if files else "")
            if html_file:
                import webbrowser
                webbrowser.open("file://" + str(Path(html_file).resolve()))
        return 0
    finally:
        store.close()


def cmd_results(args: argparse.Namespace, ctx: Ctx) -> int:
    store = _open_store(ctx.cfg)
    try:
        if args.scan is None:
            scans = store.list_scans(limit=args.limit if args.limit and args.limit > 0 else 20)
            if args.json_output:
                print_json(scans)
            else:
                render_scans_table(ctx.console, scans)
                footer(ctx.console)
            return 0
        scan_id = _resolve_scan_id(store, args.scan)
        query_severity = {q.get("id"): q.get("severity") for q in store.get_queries(scan_id)}
        rows = [
            enrich_result(row, query_severity.get(row.get("query_id")))
            for row in store.get_results(scan_id, engine=args.source, domain=args.domain, status=args.status,
                                         source_kind=args.source_kind, limit=None)
        ]
        if getattr(args, "severity", None):
            wanted_severity = str(args.severity).lower()
            rows = [row for row in rows if str(row.get("severity") or "low").lower() == wanted_severity]
        if getattr(args, "min_priority", None) is not None:
            threshold = int(args.min_priority)
            rows = [row for row in rows if int(row.get("priority_score") or 0) >= threshold]
        if getattr(args, "sort", "default") == "priority":
            rows = sorted(rows, key=lambda row: (-int(row.get("priority_score") or 0), str(row.get("url") or "")))
        if args.verdict:
            wanted = args.verdict.lower()
            filtered = []
            for row in rows:
                verification = ((row.get("metadata") or {}).get("verification") or {})
                validation = verification.get("validation") if isinstance(verification, dict) else None
                verdict = str((validation or {}).get("verdict") or "unverified")
                if verdict == wanted:
                    filtered.append(row)
            rows = filtered
        if args.limit and args.limit > 0:
            rows = rows[: args.limit]
        if args.json_output:
            print_json({"scan_id": scan_id, "count": len(rows), "results": rows})
        elif args.urls_only:
            for row in rows:
                print(row.get("url") or "")
        else:
            ctx.console.print(f"Scan #{scan_id} · {len(rows)} results", markup=False)
            render_results(ctx.console, rows, limit=args.limit if args.limit and args.limit > 0 else len(rows),
                           show_snippet=args.snippets)
            footer(ctx.console)
        return 0
    finally:
        store.close()


def cmd_config(args: argparse.Namespace, ctx: Ctx) -> int:
    cfg = ctx.cfg
    sub = args.config_command
    if sub == "show":
        if args.json_output:
            print_json(cfg.masked_dict())
        else:
            ctx.console.print(json.dumps(cfg.masked_dict(), ensure_ascii=False, indent=2), markup=False)
        return 0
    if sub == "path":
        payload = {"home": str(cfg.home), "config": str(cfg.config_file), "database": str(cfg.db_path),
                   "cache": str(cfg.cache_dir), "reports": str(cfg.reports_dir), "ghdb": str(cfg.ghdb_path)}
        if args.json_output:
            print_json(payload)
        else:
            for key, value in payload.items():
                ctx.console.print(f"{key}: {value}", markup=False)
        return 0
    if sub == "get":
        if "." not in args.key:
            ctx.console.print("Key must be in 'section.key' form (e.g. general.engine)", markup=False)
            return 2
        value = cfg.get(args.key)
        if args.json_output:
            print_json(value)
        else:
            print(value if not isinstance(value, (dict, list)) else json.dumps(value, ensure_ascii=False))
        return 0
    if sub == "set":
        if "." not in args.key or "=" not in args.key:
            ctx.console.print("Usage: dorkhit config set section.key=value  (e.g. general.verify=false)", markup=False)
            return 2
        key, value = args.key.split("=", 1)
        section, _, name = key.partition(".")
        if not section or not name or section not in cfg.data:
            ctx.console.print(f"Invalid setting or section: {key}. Example: general.verify=false", markup=False)
            return 2
        parsed_value = parse_set_value(value)
        cfg.set(key, parsed_value)
        cfg.save()
        ctx.console.print(f"{key} = {parsed_value!r} saved -> {cfg.config_file}", markup=False)
        return 0
    if sub == "init":
        if cfg.config_file.exists() and not args.force:
            ctx.console.print(f"Config already exists: {cfg.config_file} (use --force to overwrite)", markup=False)
            return 0
        cfg.save()
        ctx.console.print(f"Default config written: {cfg.config_file}", markup=False)
        return 0
    return 2


def cmd_plugins(args: argparse.Namespace, ctx: Ctx) -> int:
    sub = getattr(args, "plugins_command", None)
    if sub == "validate":
        path = getattr(args, "path", None)
        if not path:
            ctx.console.print("A plugin path is required.", markup=False)
            return 2
        manager = load_plugins(ctx.cfg, extra_paths=[path], include_workspace=False)
        if getattr(args, "json_output", False):
            print_json(manager.to_dict())
        else:
            ctx.console.print(f"Plugin validation: {path}", markup=False)
            if not manager.plugins and manager.errors:
                for err in manager.errors:
                    ctx.console.print(f"  error: {err.get('error')}", markup=False)
            for plugin in manager.plugins:
                state = "ok" if not plugin.errors else "warning"
                ctx.console.print(
                    f"  [{state}] {plugin.name} v{plugin.version} · dorks={len(plugin.dorks)} · "
                    f"sources={', '.join(plugin.sources) or '-'}", markup=False)
                for err in plugin.errors:
                    ctx.console.print(f"      {err}", markup=False)
            footer(ctx.console)
        return 0 if manager.plugins and not manager.errors and all(not p.errors for p in manager.plugins) else 1
    manager = load_plugins(ctx.cfg, extra_paths=getattr(args, "plugin", None) or None)
    if getattr(args, "json_output", False):
        print_json(manager.to_dict())
        return 0
    if not manager.plugins and not manager.errors:
        ctx.console.print("No plugins loaded. Add Python files to ~/.dorkhit/plugins/ or use --plugin PATH.", markup=False)
        footer(ctx.console)
        return 0
    ctx.console.print(f"Plugins: {len(manager.plugins)} · dorks {len(manager.dorks)} · sources {len(manager.sources)}", markup=False)
    for plugin in manager.plugins:
        ctx.console.print(
            f"  {plugin.name} v{plugin.version} · dorks={len(plugin.dorks)} · "
            f"sources={', '.join(plugin.sources) or '-'} · {plugin.path}", markup=False)
        if plugin.description:
            ctx.console.print(f"    {plugin.description}", markup=False)
        for err in plugin.errors:
            ctx.console.print(f"    warning: {err}", markup=False)
    for err in manager.errors:
        ctx.console.print(f"  error ({err.get('path')}): {err.get('error')}", markup=False)
    footer(ctx.console)
    return 0


def cmd_benchmark(args: argparse.Namespace, ctx: Ctx) -> int:
    iterations = max(1, int(getattr(args, "iterations", 3) or 3))
    result = run_benchmark(iterations=iterations)
    if getattr(args, "output", None):
        path = Path(args.output).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(result, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8")
    if getattr(args, "json_output", False):
        print_json(result)
    else:
        accuracy = result["accuracy"]
        matching = accuracy["matching"]
        validation = accuracy["validation"]
        performance = result["performance"]
        ctx.console.print(f"DorkHit v{result['version']} · offline accuracy & performance benchmark", markup=False)
        ctx.console.print(
            f"Matching: accuracy {matching['accuracy']:.3f} · precision {matching['precision']:.3f} · "
            f"recall {matching['recall']:.3f} · F1 {matching['f1']:.3f} ({matching['total']} labelled cases)",
            markup=False,
        )
        ctx.console.print(
            f"Validation: exact accuracy {validation['exact_accuracy']:.3f} · positive precision "
            f"{validation['precision']:.3f} · recall {validation['recall']:.3f} · F1 {validation['f1']:.3f} "
            f"({validation['total']} labelled responses)",
            markup=False,
        )
        pm = performance["matching"]
        pv = performance["validation"]
        ps = performance["scan_pipeline"]
        ctx.console.print(
            f"Performance: matching {pm['queries_per_second']:.1f} queries/s ({pm['ms_per_query']:.2f} ms/query, "
            f"{pm['corpus_urls']} URLs/query) · validation {pv['cases_per_second']:.1f} cases/s · "
            f"scan pipeline {ps['queries_per_second']:.1f} queries/s ({ps['results_per_second']:.1f} results/s)",
            markup=False,
        )
        ctx.console.print(f"Quality gates: {'PASSED' if result['gates']['passed'] else 'FAILED'} "
                          f"({', '.join(k for k, v in result['gates']['checks'].items() if v) or 'none'})",
                          markup=False)
        if getattr(args, "output", None):
            ctx.console.print(f"Benchmark JSON saved: {Path(args.output).expanduser()}", markup=False)
        footer(ctx.console)
    if getattr(args, "strict", False) and not result["gates"]["passed"]:
        return 2
    return 0


def cmd_selftest(args: argparse.Namespace, ctx: Ctx) -> int:
    iterations = max(1, int(getattr(args, "iterations", 1) or 1))
    result = run_controlled_test(iterations=iterations)
    if getattr(args, "output", None):
        path = Path(args.output).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(result, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8")
    if getattr(args, "json_output", False):
        print_json(result)
    else:
        verification = result["verification"]
        scan = result.get("scan_pipeline") or {}
        ctx.console.print(f"DorkHit v{result['version']} · controlled local end-to-end test (loopback HTTP fixtures)", markup=False)
        ctx.console.print(
            f"Verification: precision {verification['precision']:.3f} · recall {verification['recall']:.3f} · "
            f"F1 {verification['f1']:.3f} ({verification['total']} labelled HTTP responses, "
            f"{verification['cases_per_second']:.0f} cases/s)",
            markup=False,
        )
        if scan:
            metrics = scan["metrics"]
            ctx.console.print(
                f"Scan pipeline: precision {metrics['precision']:.3f} · recall {metrics['recall']:.3f} · "
                f"F1 {metrics['f1']:.3f} · {scan['results']} matched URLs from {scan['inventory_entries']} fixtures · "
                f"{scan['queries']} queries · {scan['false_positives_suppressed']} wildcard false positive(s) suppressed · "
                f"{scan['reports_generated']} reports generated",
                markup=False,
            )
        ctx.console.print(f"Quality gates: {'PASSED' if result['gates']['passed'] else 'FAILED'}", markup=False)
        if getattr(args, "output", None):
            ctx.console.print(f"Controlled test JSON saved: {Path(args.output).expanduser()}", markup=False)
        footer(ctx.console)
    if getattr(args, "strict", False) and not result["gates"]["passed"]:
        return 2
    return 0


def cmd_doctor(args: argparse.Namespace, ctx: Ctx) -> int:
    cfg = ctx.cfg
    import importlib.util
    import platform

    def has_module(name: str) -> bool:
        try:
            return importlib.util.find_spec(name) is not None
        except Exception:
            return False

    cse = GoogleCSEClient(cfg)
    engines = describe_search_clients(cfg)
    plugin_manager = load_plugins(cfg)
    keys = {
        "google_cse": cse.enabled,
        "google_web": engines["google_web"]["enabled"],
        "bing_api_key": bool(cfg.secret("keys.bing_api_key")),
        "brave_api_key": bool(cfg.secret("keys.brave_api_key")),
        "searxng": engines["searxng"]["enabled"],
        "virustotal_api_key": bool(cfg.secret("keys.virustotal_api_key")),
        "otx_api_key": bool(cfg.secret("keys.otx_api_key")),
        "nvd_api_key": bool(cfg.secret("keys.nvd_api_key")),
    }
    info = {
        "tool": f"DorkHit {__version__}", "developer": __developer_handle__,
        "python": platform.python_version(), "platform": platform.platform(),
        "workspace": str(cfg.home), "config": str(cfg.config_file), "database": str(cfg.db_path),
    }
    optional = {"requests": has_module("requests"), "rich": has_module("rich")}
    internet = False
    internet_detail = "disabled"
    if not args.offline:
        try:
            import requests
            response = requests.get("https://example.com", timeout=8,
                                    headers={"User-Agent": f"DorkHit/{__version__}"})
            internet = response.status_code < 500
            internet_detail = f"HTTP {response.status_code}"
        except Exception as exc:
            internet_detail = f"{type(exc).__name__}: {exc}"[:120]
    discovery_sources = ["urlscan", "wayback", "commoncrawl", "robots/sitemap/homepage"] + sorted(plugin_manager.sources)
    payload = {"info": info, "deps": optional, "keys": keys,
               "discovery": discovery_sources,
               "plugins": plugin_manager.to_dict(),
               "search_engines": engines,
               "internet": {"ok": internet, "detail": internet_detail}}
    if args.json_output:
        print_json(payload)
        return 0
    banner(ctx.console)
    table = Table(title="System", header_style="bold cyan")
    table.add_column("Component", no_wrap=True)
    table.add_column("Value", ratio=3, overflow="fold")
    table.add_row("DorkHit", f"{__version__} (developer {__developer_handle__})")
    table.add_row("Python", info["python"])
    table.add_row("Workspace", info["workspace"])
    table.add_row("Config", f"{info['config']} ({'present' if cfg.config_file.exists() else 'not created'})")
    table.add_row("Internet", f"{'OK' if internet else 'NO'} ({internet_detail})")
    table.add_row("Keyless target discovery", "URLScan · paginated Wayback · Common Crawl · robots.txt · sitemap · homepage links")
    enabled_engines = [name for name, info in engines.items() if info["enabled"]]
    table.add_row("Search APIs (global search)", ", ".join(enabled_engines) if enabled_engines else
                  "not configured (optional: Google CSE keys, Bing, Brave or SearXNG)")
    browser = engines["google_web"].get("browser_executable") or ""
    table.add_row("Direct Google", (
        "enabled (search.google_web) · browser: " + (browser or "optional Playwright not detected")
        if engines["google_web"]["enabled"] else "disabled (search.google_web=false)"
    ))
    table.add_row("API keys", ", ".join(f"{k}={'yes' if v else 'no'}" for k, v in keys.items()))
    table.add_row("Plugins", f"{len(plugin_manager.plugins)} plugin(s), {len(plugin_manager.dorks)} dork(s), "
                  f"{len(plugin_manager.sources)} source(s)"
                  if plugin_manager.plugins else "none loaded (add files to ~/.dorkhit/plugins or use --plugin)")
    ctx.console.print(table)
    ctx.console.print("Target scans (dorkhit scan) and searches work without any API key: "
                      "Direct Google is used by default (disable with --no-google-web or search.google_web=false). "
                      "Optional Google CSE, Bing, Brave and SearXNG APIs broaden coverage.", markup=False)
    footer(ctx.console)
    return 0


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dorkhit",
        description=f"DorkHit v{__version__} — {__tagline__} · developer {__developer_handle__}",
        epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"DorkHit {__version__} (developer {__developer_handle__})")
    add_global_flags(parser)
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    def new_sub(name: str, help_text: str, **kwargs: Any) -> argparse.ArgumentParser:
        p = sub.add_parser(name, help=help_text, description=help_text, **kwargs)
        add_global_flags(p, suppress=True)
        return p

    # scan
    p = new_sub("scan", "Target exposure scan: discovers public URLs and matches dorks locally")
    p.add_argument("target_pos", nargs="*", help="Target domain(s), e.g. dorkhit scan example.com")
    p.add_argument("-t", "--target", action="append", default=[], metavar="DOMAIN", help="Target domain or URL (repeatable)")
    p.add_argument("--target-file", default=None, metavar="FILE", help="Target list file or recon JSON")
    p.add_argument("--profile", default="quick",
                   help="Profile: quick (default), bugbounty, osint, admin, exposed, creds, devops, full, ghdb")
    p.add_argument("--source", default="builtin", choices=["builtin", "custom", "plugin", "ghdb", "all"], help="Dork source (default: builtin)")
    p.add_argument("--category", default=None, help="Category filter")
    p.add_argument("--severity", default=None, choices=["low", "medium", "high", "critical"], help="Severity filter")
    p.add_argument("--dork-file", action="append", default=[], help="Custom dork file (.txt/.json/.jsonl)")
    p.add_argument("-q", "--extra-query", action="append", default=[], help="Extra query scoped to target")
    p.add_argument("--dry-run", action="store_true", help="Only show generated queries")
    p.add_argument("--suggest", action=argparse.BooleanOptionalAction, default=None,
                   help="Also add smart target-specific dork suggestions to the scan")
    p.add_argument("--resume", default=None, metavar="SCAN", help="Resume an interrupted scan (ID or 'last')")
    add_run_options(p)
    p.set_defaults(func=cmd_scan)

    # google
    p = new_sub("google", "Run dork queries directly on Google (live web search; no API key required)")
    p.add_argument("query_pos", nargs="*", help="Dork query (positional)")
    p.add_argument("-q", "--query", action="append", default=[], help="Dork query (repeatable; stdin also accepted)")
    add_run_options(p)
    p.set_defaults(func=cmd_search)

    # search
    p = new_sub("search", "Run dork queries: keyless for site:target queries, search API for global queries")
    p.add_argument("query_pos", nargs="*", help="Dork query (positional)")
    p.add_argument("-q", "--query", action="append", default=[], help="Dork query (repeatable; stdin also accepted)")
    add_run_options(p)
    p.set_defaults(func=cmd_search)

    # recon
    p = new_sub("recon", "Subdomain and host recon: passive sources, DoH DNS, live hosts, tech stack, TLS")
    p.add_argument("domain_pos", nargs="*", help="Target domain(s), e.g. dorkhit recon example.com")
    p.add_argument("-d", "--domain", action="append", default=[], metavar="DOMAIN", help="Target domain (repeatable)")
    p.add_argument("-f", "--file", default=None, metavar="FILE", help="File with target domains")
    p.add_argument("--no-live", action="store_true", help="Skip HTTP probing (subdomains + DNS only)")
    p.add_argument("--no-doh", action="store_true", help="Skip DoH DNS resolution and apex records")
    p.add_argument("--brute", action="store_true", help="Active subdomain brute-force over DoH")
    p.add_argument("--wordlist", default=None, metavar="FILE", help="Brute-force wordlist (default: built-in)")
    p.add_argument("--sources", default=None, metavar="LIST",
                   help="Passive sources: certspotter,crtsh,hackertarget,rapiddns,urlscan,wayback,subdomaincenter,virustotal,otx or all")
    p.add_argument("--workers", type=int, default=8, help="Parallel HTTP/brute workers (default: 8)")
    p.add_argument("--timeout", type=float, default=None, help="Timeout in seconds")
    p.add_argument("--max-hosts", type=int, default=0, help="Max hosts to probe over HTTP (0 = unlimited)")
    p.add_argument("--max-dns-hosts", type=int, default=250, help="Max hosts to resolve via DoH")
    p.add_argument("-o", "--output", default=None, help="Output JSON file (directory or {domain} template for multiple targets)")
    p.add_argument("--json", dest="json_output", action="store_true")
    p.set_defaults(func=cmd_recon)

    # monitor
    p = new_sub("monitor", "Scan a target and diff the results against the previous snapshot (continuous exposure monitoring)")
    p.add_argument("target_pos", nargs="*", help="Target domain(s), e.g. dorkhit monitor example.com")
    p.add_argument("-t", "--target", action="append", default=[], metavar="DOMAIN", help="Target domain (repeatable)")
    p.add_argument("--profile", default="quick",
                   help="Profile: quick (default), bugbounty, osint, admin, exposed, creds, devops, full, ghdb")
    p.add_argument("--source", default="builtin", choices=["builtin", "custom", "plugin", "ghdb", "all"], help="Dork source (default: builtin)")
    p.add_argument("--category", default=None, help="Category filter")
    p.add_argument("--severity", default=None, choices=["low", "medium", "high", "critical"], help="Severity filter")
    p.add_argument("--dork-file", action="append", default=[], help="Custom dork file (.txt/.json/.jsonl)")
    p.add_argument("-q", "--extra-query", action="append", default=[], help="Extra query scoped to target")
    p.add_argument("--compare", default=None, metavar="SCAN", help="Compare against a specific stored scan (ID or 'last'); default: previous scan of same target")
    p.add_argument("--fail-on-new", action="store_true",
                   help="Exit with code 2 when new or changed high/critical priority findings appear")
    add_run_options(p)
    p.set_defaults(func=cmd_monitor)

    # diff
    p = new_sub("diff", "Compare two stored scans and show added, removed and changed results")
    p.add_argument("old_scan", help="Older scan ID (or 'last')")
    p.add_argument("new_scan", nargs="?", default="last", help="Newer scan ID or 'latest'/'last' (default: last)")
    p.add_argument("--fail-on-new", action="store_true", help="Exit with code 2 on high/critical new or changed findings")
    p.add_argument("--json", dest="json_output", action="store_true")
    p.set_defaults(func=cmd_diff)

    # suggest
    p = new_sub("suggest", "Smart target-specific dork suggestions based on brand, TLD and observed tech")
    p.add_argument("target_pos", nargs="+", help="Target domain(s), e.g. dorkhit suggest example.com")
    p.add_argument("--discover", action="store_true",
                   help="Run passive URL discovery first and tailor suggestions to observed technology/paths")
    p.add_argument("--limit", type=int, default=15, help="Max suggestions per target (default: 15)")
    p.add_argument("--json", dest="json_output", action="store_true")
    p.set_defaults(func=cmd_suggest)

    # cve
    p = new_sub("cve", "Verify CVE IDs against NVD, CISA KEV and EPSS")
    p.add_argument("ids", nargs="*", help="CVE IDs, e.g. CVE-2024-3400 (comma separated or repeated)")
    p.add_argument("--scan", default=None, help="Verify CVEs mentioned in a stored scan (ID or 'last')")
    p.add_argument("--refresh", action="store_true", help="Ignore cache and refresh from sources")
    p.add_argument("--no-delay", action="store_true", help="Skip polite NVD rate limiting (use with an API key)")
    p.add_argument("--json", dest="json_output", action="store_true")
    p.set_defaults(func=cmd_cve)

    # results
    p = new_sub("results", "List scan history or filter results of a stored scan")
    p.add_argument("scan", nargs="?", default=None, help="Scan ID or 'last' (omit to list recent scans)")
    p.add_argument("--limit", type=int, default=50, help="Max rows to show (0 = unlimited)")
    p.add_argument("--source", default=None, help="Source filter (urlscan, wayback, sitemap, live, google...)")
    p.add_argument("--domain", default=None, help="Domain filter")
    p.add_argument("--status", default=None, help="HTTP filter: live, unverified or a status code")
    p.add_argument("--source-kind", default=None, help="Source kind: search, archive, index, live")
    p.add_argument("--verdict", default=None, choices=["confirmed", "probable", "informational", "not_confirmed", "error", "unverified"],
                   help="Validation verdict filter")
    p.add_argument("--severity", default=None, choices=["low", "medium", "high", "critical"],
                   help="Effective severity filter (after validation)")
    p.add_argument("--min-priority", type=int, default=None, help="Minimum priority score (0-100)")
    p.add_argument("--sort", default="default", choices=["default", "priority"], help="Result sort order")
    p.add_argument("--urls-only", action="store_true", help="Print URLs only")
    p.add_argument("--snippets", action="store_true", help="Show snippets")
    p.add_argument("--json", dest="json_output", action="store_true")
    p.set_defaults(func=cmd_results)

    # report
    p = new_sub("report", "Export a stored scan report (html/json/jsonl/csv/md/txt/sarif)")
    p.add_argument("scan", nargs="?", default="last", help="Scan ID or 'last' (default)")
    p.add_argument("-f", "--format", default=None, help="Single format: html,json,jsonl,csv,md,txt,sarif (default: html)")
    p.add_argument("--formats", default=None, help="Comma-separated formats (html,json,jsonl,csv,md,txt,sarif) or all")
    p.add_argument("-o", "--output", default=None, help="Output file (single format) or directory (multiple formats)")
    p.add_argument("--open", action="store_true", help="Open the HTML report in a browser")
    p.add_argument("--json", dest="json_output", action="store_true")
    p.set_defaults(func=cmd_report)

    # dorks
    p = new_sub("dorks", "Dork catalog: list, stats, show, GHDB update, export")
    dsub = p.add_subparsers(dest="dorks_command", metavar="SUBCOMMAND")
    dp = dsub.add_parser("list", help="List dorks")
    add_global_flags(dp, suppress=True)
    dp.add_argument("--profile", default=None)
    dp.add_argument("--category", default=None)
    dp.add_argument("--severity", default=None, choices=["low", "medium", "high", "critical"])
    dp.add_argument("--source", default="all", choices=["all", "builtin", "custom", "plugin", "ghdb"])
    dp.add_argument("--search", default=None, help="Text filter")
    dp.add_argument("--limit", type=int, default=50)
    dp.add_argument("--json", dest="json_output", action="store_true")
    dp.set_defaults(func=cmd_dorks)
    dp = dsub.add_parser("stats", help="Catalog statistics")
    add_global_flags(dp, suppress=True)
    dp.add_argument("--source", default="builtin", choices=["all", "builtin", "custom", "plugin", "ghdb"])
    dp.add_argument("--json", dest="json_output", action="store_true")
    dp.set_defaults(func=cmd_dorks)
    dp = dsub.add_parser("show", help="Show one dork and validate it")
    add_global_flags(dp, suppress=True)
    dp.add_argument("id", help="Dork ID (e.g. DH-010 or GHDB-2)")
    dp.add_argument("--json", dest="json_output", action="store_true")
    dp.set_defaults(func=cmd_dorks)
    dp = dsub.add_parser("update", help="Download the latest exploit-db GHDB dorks")
    add_global_flags(dp, suppress=True)
    dp.set_defaults(func=cmd_dorks)
    dp = dsub.add_parser("export", help="Export dorks (txt/json/jsonl)")
    add_global_flags(dp, suppress=True)
    dp.add_argument("--profile", default=None)
    dp.add_argument("--category", default=None)
    dp.add_argument("--severity", default=None, choices=["low", "medium", "high", "critical"])
    dp.add_argument("--source", default="builtin", choices=["all", "builtin", "custom", "plugin", "ghdb"])
    dp.add_argument("--search", default=None)
    dp.add_argument("--format", default="txt", choices=["txt", "json", "jsonl"])
    dp.add_argument("-o", "--output", default=None)
    dp.set_defaults(func=cmd_dorks)
    p.set_defaults(func=lambda args, ctx: (p.print_help(), 0)[1])

    # config
    p = new_sub("config", "View or change configuration (config.toml)")
    csub = p.add_subparsers(dest="config_command", metavar="SUBCOMMAND")
    cp = csub.add_parser("show", help="Show masked configuration")
    add_global_flags(cp, suppress=True)
    cp.add_argument("--json", dest="json_output", action="store_true")
    cp.set_defaults(func=cmd_config)
    cp = csub.add_parser("path", help="Show workspace paths")
    add_global_flags(cp, suppress=True)
    cp.add_argument("--json", dest="json_output", action="store_true")
    cp.set_defaults(func=cmd_config)
    cp = csub.add_parser("get", help="Read one setting")
    add_global_flags(cp, suppress=True)
    cp.add_argument("key")
    cp.add_argument("--json", dest="json_output", action="store_true")
    cp.set_defaults(func=cmd_config)
    cp = csub.add_parser("set", help="Write a setting: section.key=value")
    add_global_flags(cp, suppress=True)
    cp.add_argument("key", help="e.g. general.verify=false or keys.google_api_key=...")
    cp.set_defaults(func=cmd_config)
    cp = csub.add_parser("init", help="Create the default config file")
    add_global_flags(cp, suppress=True)
    cp.add_argument("--force", action="store_true")
    cp.set_defaults(func=cmd_config)
    p.set_defaults(func=lambda args, ctx: (p.print_help(), 0)[1])

    # plugins
    p = new_sub("plugins", "Manage local plugins (custom dorks and discovery sources)")
    psub = p.add_subparsers(dest="plugins_command", metavar="SUBCOMMAND")
    pp = psub.add_parser("list", help="List loaded plugins")
    add_global_flags(pp, suppress=True)
    pp.add_argument("--plugin", action="append", default=None, metavar="PATH", help="Extra plugin path (repeatable)")
    pp.add_argument("--json", dest="json_output", action="store_true")
    pp.set_defaults(func=cmd_plugins)
    pp = psub.add_parser("validate", help="Validate a plugin file or directory")
    add_global_flags(pp, suppress=True)
    pp.add_argument("path", help="Plugin file or directory")
    pp.add_argument("--json", dest="json_output", action="store_true")
    pp.set_defaults(func=cmd_plugins)
    p.add_argument("--plugin", action="append", default=None, metavar="PATH", help="Extra plugin path (repeatable)")
    p.add_argument("--json", dest="json_output", action="store_true")
    p.set_defaults(func=cmd_plugins)

    # benchmark
    p = new_sub("benchmark", "Run offline accuracy and performance benchmarks (deterministic, no network)")
    p.add_argument("--iterations", type=int, default=3, help="Performance measurement iterations (default: 3)")
    p.add_argument("-o", "--output", default=None, metavar="FILE", help="Write benchmark JSON to file")
    p.add_argument("--strict", action="store_true", help="Exit with code 2 if quality gates fail")
    p.add_argument("--json", dest="json_output", action="store_true")
    p.set_defaults(func=cmd_benchmark)

    # selftest
    p = new_sub("selftest", "Run controlled local end-to-end verification and scan tests (no external network)")
    p.add_argument("--iterations", type=int, default=1, help="Measurement iterations (default: 1)")
    p.add_argument("-o", "--output", default=None, metavar="FILE", help="Write controlled test JSON to file")
    p.add_argument("--strict", action="store_true", help="Exit with code 2 if quality gates fail")
    p.add_argument("--json", dest="json_output", action="store_true")
    p.set_defaults(func=cmd_selftest)

    # doctor
    p = new_sub("doctor", "System, dependency, API key and internet check")
    p.add_argument("--offline", action="store_true", help="Skip network checks")
    p.add_argument("--json", dest="json_output", action="store_true")
    p.set_defaults(func=cmd_doctor)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command or not hasattr(args, "func"):
        parser.print_help()
        return 0
    ctx = build_context(args)
    try:
        return int(args.func(args, ctx) or 0)
    except KeyboardInterrupt:
        ctx.console.print("\nCancelled.", markup=False)
        return 130
    except (ValueError, FileNotFoundError, RuntimeError) as exc:
        if getattr(args, "debug", False):
            traceback.print_exc()
        ctx.console.print(f"Error: {exc}", style="red", markup=False)
        return 1
    except Exception as exc:
        if getattr(args, "debug", False):
            traceback.print_exc()
        ctx.console.print(f"Unexpected error: {type(exc).__name__}: {exc}", style="red", markup=False)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
