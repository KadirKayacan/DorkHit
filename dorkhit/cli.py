"""DorkHit command line interface (English)."""

from __future__ import annotations

import argparse
import json
import os
import re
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
from .dorks import DorkCatalog, category_names, fetch_sitedorks, get_sites, load_sites_file
from .engines import ENGINE_CLASSES, EngineManager
from .models import QueryItem, ScanSummary
from .query import (
    build_query, expand_sites, generate_dorks, normalize_query_text, operator_variants, search_url, validate_query,
)
from .recipes import RECIPES, build_recipe_queries, recipe_names, recipe_summary, resolve_recipe_name
from .recon import run_recon
from .report import build_report_data, export_scan, write_single_report
from .scanner import Scanner, print_scan_result
from .storage import Storage
from .ui import (
    banner, footer, print_json, render_cves, render_dorks_table, render_health_table, render_queries_table,
    render_recon, render_results, render_scans_table, render_validation,
)
from .utils import beautiful_host, normalize_domain, truncate
from .web import serve_dashboard

EPILOG = f"""\
Examples:
  # Easiest: presets (webcams, city cameras, leaked documents, exposed secrets...)
  dorkhit find webcams
  dorkhit find city-cameras
  dorkhit find leaked-documents --site example.com

  # Plain-language search (no dork syntax needed)
  dorkhit find --site example.com --keyword password --filetype pdf --title report
  dorkhit find 'site:example.com ext:env'            # raw dork queries also work

  # Target scan, recon and CVE lookup
  dorkhit scan example.com
  dorkhit recon example.com --brute
  dorkhit cve CVE-2024-3400

  # Results, reports and configuration
  dorkhit results last --verdict confirmed
  dorkhit report last -f html --open
  dorkhit config show

Run 'dorkhit' with no arguments for the guided menu.
Developer: {__developer_handle__}
"""

OPERATOR_HELP = [
    ("site:", "Limit to a domain / subdomain", "site:example.com"),
    ("inurl:", "Text that must appear in the URL", "inurl:admin"),
    ("intitle:", "Text that must appear in the page title", 'intitle:"index of"'),
    ("intext:", "Text that must appear in the page body", 'intext:"password"'),
    ("filetype: / ext:", "File extension", "filetype:pdf, ext:sql"),
    ('"..."', "Exact phrase", '"confidential report"'),
    ("| or OR", "Any of the alternatives", "ext:env | ext:ini"),
    ("-", "Exclude", "-site:github.com"),
    ("( )", "Group expressions", "(site:a.com OR site:b.com)"),
    ("before: / after:", "Date range (YYYY-MM-DD)", "after:2025-01-01"),
    ("AROUND(n)", "Proximity search", "admin AROUND(3) login"),
    ("inanchor:", "Text in links pointing to the page", 'inanchor:"login"'),
]


@dataclass
class Ctx:
    args: argparse.Namespace
    cfg: Config
    console: Console


# ---------------------------------------------------------------------------
# Common arguments
# ---------------------------------------------------------------------------
def add_global_flags(parser: argparse.ArgumentParser, suppress: bool = False) -> None:
    default = argparse.SUPPRESS if suppress else None
    parser.add_argument("--workspace", default=default, metavar="DIR",
                        help="DorkHit workspace (default: ~/.dorkhit or DORKHIT_HOME)")
    parser.add_argument("--config", default=default, metavar="FILE", help="Alternative config.toml path")
    parser.add_argument("--no-color", action="store_true", default=(argparse.SUPPRESS if suppress else False),
                        help="Disable colors")
    parser.add_argument("-v", "--verbose", action="store_true", default=(argparse.SUPPRESS if suppress else False),
                        help="Verbose output")
    parser.add_argument("--debug", action="store_true", default=(argparse.SUPPRESS if suppress else False),
                        help="Show tracebacks on error")


def add_run_options(parser: argparse.ArgumentParser, *, target_mode: bool = False) -> None:
    parser.add_argument("-e", "--engine", default=None,
                        help="Engine mode: quality|auto|multi|google|duckduckgo|bing|searx|brave|mojeek|yahoo|startpage|ecosia|yandex|qwant|wiby (default: quality)")
    parser.add_argument("--quality-top", type=int, default=None, metavar="N",
                        help="How many top-ranked engines quality mode queries in parallel (default: 4)")
    parser.add_argument("--multi-engines", default=None, metavar="LIST",
                        help="Comma-separated engines for multi mode (e.g. duckduckgo,brave,mojeek,searx)")
    parser.add_argument("--exclude-domain", action="append", default=None, metavar="DOMAIN",
                        help="Exclude a domain from every query (-site:DOMAIN); may be repeated")
    parser.add_argument("-p", "--pages", type=int, default=None, help="Pages per engine (default: 1)")
    parser.add_argument("--workers", type=int, default=None, help="Parallel queries (default: 3)")
    parser.add_argument("--timeout", type=float, default=None, help="HTTP timeout in seconds")
    parser.add_argument("--delay", type=float, default=None, help="Minimum delay between requests in seconds")
    parser.add_argument("--proxy", default=None, help="Proxy URL or comma-separated pool (round-robin)")
    parser.add_argument("-H", "--header", action="append", default=None, metavar="NAME: VALUE",
                        help="Extra HTTP header (e.g. -H 'Cookie: a=b')")
    parser.add_argument("--captcha-bridge", action="store_true", help="Open browser and wait for user on captcha/JS walls")
    parser.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification")
    parser.add_argument("--deep", action="store_true",
                        help="Also search archive/index sources (Wayback, Common Crawl, URLScan)")
    parser.add_argument("--deep-sources", default=None,
                        help="Deep sources: wayback,commoncrawl,urlscan,grepapp,github")
    parser.add_argument("--deep-limit", type=int, default=None, help="Max results per deep source")
    parser.add_argument("--smart", action="store_true", help="Relax the query automatically when too few results are found")
    parser.add_argument("--min-results", type=int, default=None, help="Minimum results before smart relaxation triggers")
    parser.add_argument("--max-relaxed", type=int, default=None, help="Maximum relaxed variants to try")
    parser.add_argument("--verify", action="store_true",
                        help="Fetch every result and attach HTTP status, tech stack and an evidence-based exposure verdict")
    parser.add_argument("--verify-wayback", action="store_true", help="Also look up a Wayback snapshot during verification")
    parser.add_argument("--cve-check", action="store_true", help="Verify CVE IDs mentioned in result titles/snippets (off by default)")
    parser.add_argument("--no-fallback", action="store_true", help="Do not fall back to other engines/modes")
    parser.add_argument("--limit", type=int, default=None, dest="limit_per_query", help="Max results per query (0 = unlimited)")
    parser.add_argument("--limit-queries", type=int, default=None, help="Max queries to run")
    parser.add_argument("--shuffle", action="store_true", help="Shuffle query order")
    parser.add_argument("-o", "--output-dir", default=None, help="Directory for report files")
    parser.add_argument("--formats", "--format", dest="report_formats", default=None,
                        help="Report formats: html,json,jsonl,csv,md,txt or all")
    parser.add_argument("--no-report", action="store_true", help="Do not write report files automatically")
    parser.add_argument("--stream-jsonl", default=None, metavar="FILE", help="Append results to a JSONL file as they arrive")
    parser.add_argument("-s", "--silent", action="store_true", help="Print only result URLs (pipeline friendly)")
    parser.add_argument("--json", dest="json_output", action="store_true", help="Machine-readable JSON output")
    if target_mode:
        parser.add_argument("--dork-search", default=None, help="Text filter over catalog dorks")
    parser.add_argument("--show", type=int, default=15, help="Results shown on screen (default: 15)")
    parser.add_argument("--snippets", action="store_true", help="Show snippets under each result")


# ---------------------------------------------------------------------------
# Context and options
# ---------------------------------------------------------------------------
def build_context(args: argparse.Namespace) -> Ctx:
    cfg = load_config(getattr(args, "workspace", None), getattr(args, "config", None))
    for attr, path in [
        ("engine", "general.engine"), ("pages", "general.pages"), ("workers", "general.workers"),
        ("timeout", "general.timeout"), ("delay", "general.delay"), ("proxy", "general.proxy"),
        ("limit_per_query", "general.limit_per_query"), ("min_results", "general.min_results"),
        ("quality_top", "general.quality_top_n"),
    ]:
        value = getattr(args, attr, None)
        if value is not None:
            cfg.set(path, value)
    if getattr(args, "captcha_bridge", False):
        cfg.set("general.captcha_bridge", True)
    if getattr(args, "insecure", False):
        cfg.set("general.insecure", True)
    multi_engines = getattr(args, "multi_engines", None)
    if multi_engines:
        cfg.set("general.multi_engines", [m.strip().lower() for m in str(multi_engines).split(",") if m.strip()])
    headers = getattr(args, "header", None)
    if headers:
        merged = dict(cfg.get("general.headers", {}) or {})
        for raw in headers:
            if ":" in raw:
                key, value = raw.split(":", 1)
                if key.strip():
                    merged[key.strip()] = value.strip()
        cfg.set("general.headers", merged)
    width = None
    if not sys.stdout.isatty():
        try:
            width = int(os.environ.get("DORKHIT_WIDTH", "120"))
        except ValueError:
            width = 120
    console = Console(no_color=bool(getattr(args, "no_color", False)), highlight=False, width=width)
    return Ctx(args=args, cfg=cfg, console=console)


def build_run_options(args: argparse.Namespace, cfg: Config) -> dict[str, Any]:
    formats_raw = getattr(args, "report_formats", None)
    if formats_raw:
        formats = [f.strip().lower() for f in str(formats_raw).split(",") if f.strip()]
    else:
        formats = list(cfg.get("output.report_formats") or ["html", "json", "csv", "md"])
    deep_sources = None
    raw_sources = getattr(args, "deep_sources", None)
    if raw_sources:
        deep_sources = [s.strip().lower() for s in str(raw_sources).split(",") if s.strip()]
    return {
        "engine": cfg.get("general.engine", "quality") or "quality",
        "pages": int(cfg.get("general.pages", 1) or 1),
        "workers": int(cfg.get("general.workers", 3) or 3),
        "limit_per_query": int(cfg.get("general.limit_per_query", 0) or 0),
        "allow_fallback": not bool(getattr(args, "no_fallback", False)),
        "deep": bool(getattr(args, "deep", False)),
        "deep_sources": deep_sources,
        "deep_limit": int(getattr(args, "deep_limit", None) or cfg.get("general.deep_limit", 100) or 100),
        "verify": bool(getattr(args, "verify", False)),
        "verify_wayback": bool(getattr(args, "verify_wayback", False)),
        "smart": bool(getattr(args, "smart", False)),
        "min_results": int(cfg.get("general.min_results", 1) or 1),
        "max_relaxed": int(getattr(args, "max_relaxed", None) or 2),
        "shuffle": bool(getattr(args, "shuffle", False)),
        "limit_queries": int(getattr(args, "limit_queries", None) or 0),
        "output_dir": getattr(args, "output_dir", None) or "",
        "report_formats": formats,
        "auto_report": (not bool(getattr(args, "no_report", False))) and bool(cfg.get("general.auto_report", True)),
        "stream_jsonl": getattr(args, "stream_jsonl", None) or "",
        "target": "",
        "exclude_domains": [d.strip() for d in (getattr(args, "exclude_domain", None) or []) if d.strip()],
        "cve_check": bool(getattr(args, "cve_check", False)),
    }


def _open_store(cfg: Config) -> Storage:
    return Storage(cfg.db_path)


def _resolve_scan_id(store: Storage, value: str | int | None) -> int:
    if value is None or str(value).lower() in ("last", "latest", "-1"):
        scan = store.latest_scan()
        if scan is None:
            raise ValueError("No scans yet. Run 'dorkhit search' or 'dorkhit scan' first.")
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
# Command handlers
# ---------------------------------------------------------------------------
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
        scanner = Scanner(ctx.cfg, store, console=ctx.console, quiet=quiet)
        items = scanner.build_search_queries(queries, options)
        for item in items:
            for issue in validate_query(item.query):
                if issue.level == "error":
                    ctx.console.print(f"Invalid query skipped: {item.query} ({issue.message})", markup=False)
        if not items:
            ctx.console.print("No valid queries left.", markup=False)
            return 2
        summary = scanner.run(items, options=options, kind="search", target="", profile="")
        return _emit_scan_output(store, summary, args, ctx)
    finally:
        store.close()


def _load_scan_targets(raw_targets: list[str] | None, positional: list[str] | None, target_file: str | None) -> list[str]:
    """Collects targets from -t, positional arguments and a target file (text/JSON/recon JSON)."""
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
        elif isinstance(parsed, dict) and isinstance(parsed.get("subdomain_details"), list):
            for item in parsed["subdomain_details"]:
                if isinstance(item, dict) and item.get("host"):
                    add(str(item["host"]), keep_www=True)
        elif isinstance(parsed, list):
            for item in parsed:
                if isinstance(item, str):
                    add(item, keep_www=True)
                elif isinstance(item, dict):
                    for key in ("host", "domain", "target"):
                        if item.get(key):
                            add(str(item[key]), keep_www=True)
                            break
        else:
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                for token in line.replace(",", " ").split():
                    add(token, keep_www=True)
    return targets


def cmd_scan(args: argparse.Namespace, ctx: Ctx) -> int:
    try:
        targets = _load_scan_targets(args.target, getattr(args, "target_pos", None), getattr(args, "target_file", None))
    except FileNotFoundError as exc:
        ctx.console.print(str(exc), markup=False)
        return 2
    if not targets:
        ctx.console.print("A target is required, e.g.: dorkhit scan example.com", markup=False)
        return 2
    options = build_run_options(args, ctx.cfg)
    options.update({
        "dork_files": list(args.dork_file or []),
        "category": args.category,
        "tags": list(args.tag or []),
        "severity": args.severity,
        "source": args.source,
        "extra_queries": list(args.extra_query or []),
        "dork_search": getattr(args, "dork_search", None),
    })
    quiet = bool(args.silent or args.json_output)
    store = _open_store(ctx.cfg)
    try:
        scanner = Scanner(ctx.cfg, store, console=ctx.console, quiet=quiet)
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
                                      f"{build_info.get('catalog_matches', 0)} matched · {build_info.get('total', 0)} valid queries"
                                      + (f" · {build_info.get('skipped_invalid')} invalid skipped" if build_info.get("skipped_invalid") else ""),
                                      markup=False)
                    render_queries_table(ctx.console, items, limit=args.show if args.show > 0 else 60)
            if not args.json_output and not args.silent:
                footer(ctx.console)
            if args.json_output:
                print_json(dry_results[0] if len(dry_results) == 1 else dry_results)
            return 0

        summaries: list[ScanSummary] = []
        for target in targets:
            summary = scanner.scan_target(target, args.profile, options)
            if summary.queries_total == 0 and not quiet:
                ctx.console.print("No queries generated for this profile/filters. Try 'dorkhit dorks stats' or 'dorkhit recipes'.", markup=False)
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


def _parse_sites(raw_sites: list[str] | None) -> list[str]:
    sites: list[str] = []
    for raw in raw_sites or []:
        for part in str(raw).replace(" ", ",").split(","):
            host = _host_value(part, keep_www=True)
            if host and host not in sites:
                sites.append(host)
    return sites


def cmd_find(args: argparse.Namespace, ctx: Ctx) -> int:
    """Plain-language search builder and preset runner."""
    if getattr(args, "list_presets", False):
        return cmd_recipes(argparse.Namespace(name=None, json_output=args.json_output), ctx)

    # Raw dork queries passed to find (e.g. dorkhit find 'site:example.com ext:env')
    subjects = list(getattr(args, "subject", None) or [])
    raw_like = [t for t in subjects if re.search(r"\b(?:site|inurl|intitle|intext|allinurl|allintitle|allintext|filetype|ext|before|after|inanchor):", t, re.I) or "|" in t]
    if raw_like and not (args.preset or args.keyword or args.site or args.contains or args.title or args.url or args.filetype):
        options = build_run_options(args, ctx.cfg)
        if getattr(args, "no_verify", False):
            options["verify"] = False
        else:
            options["verify"] = True
        if getattr(args, "limit_per_query", None) is None:
            options["limit_per_query"] = 20
        store = _open_store(ctx.cfg)
        try:
            scanner = Scanner(ctx.cfg, store, console=ctx.console, quiet=bool(args.silent or args.json_output))
            items = scanner.build_search_queries(subjects, options)
            if not items:
                ctx.console.print("No valid queries.", markup=False)
                return 2
            if args.dry_run:
                if args.json_output:
                    print_json({"queries": [it.to_dict() for it in items]})
                elif args.silent:
                    for it in items:
                        print(it.query)
                else:
                    render_queries_table(ctx.console, items, limit=60)
                    footer(ctx.console)
                return 0
            summary = scanner.run(items, options=options, kind="find", target="", profile="dork")
            return _emit_scan_output(store, summary, args, ctx)
        finally:
            store.close()

    preset_names: list[str] = list(args.preset or [])
    keywords: list[str] = list(args.keyword or [])
    for token in subjects:
        # A positional word is treated as a preset name unless manual filters/keywords were already given.
        manual_filters_given = bool(keywords or args.contains or args.title or args.url or args.filetype
                                    or args.or_term or args.phrase or args.before or args.after)
        if not preset_names and resolve_recipe_name(token) and not manual_filters_given:
            preset_names.append(token)
        else:
            keywords.append(token)
    sites = _parse_sites(args.site)
    extra_fields = {
        "contains": list(args.contains or []), "title": list(args.title or []), "url": list(args.url or []),
        "filetype": list(args.filetype or []), "or_term": list(args.or_term or []),
    }
    has_manual = bool(keywords or any(extra_fields.values()) or args.before or args.after or args.phrase)

    # Guided mode for beginners when called with no filters in an interactive terminal
    if not preset_names and not has_manual and not sites:
        if sys.stdin.isatty() and sys.stdout.isatty():
            ctx.console.print("Guided search — press Enter to skip any question.", markup=False)
            try:
                site_in = input("  Site / domain (e.g. example.com): ").strip()
                if site_in:
                    sites = _parse_sites([site_in])
                kw_in = input("  Keywords (space separated, e.g. password backup): ").strip()
                keywords.extend(kw_in.split())
                text_in = input("  Text that must appear on the page (optional): ").strip()
                if text_in:
                    args.contains = [text_in]
                title_in = input("  Text in the page title (optional): ").strip()
                if title_in:
                    args.title = [title_in]
                url_in = input("  Text in the URL (e.g. admin, view.shtml; optional): ").strip()
                if url_in:
                    args.url = [url_in]
                ext_in = input("  File type(s), comma separated (pdf, docx, env, ...; optional): ").strip()
                if ext_in:
                    args.filetype = [ext_in]
                ctx.console.print(f"  Presets: {', '.join(recipe_names())}", markup=False)
                preset_in = input("  Or choose a preset by name (optional): ").strip()
                if preset_in:
                    preset_names.append(preset_in)
            except (EOFError, KeyboardInterrupt):
                return 130
            extra_fields = {
                "contains": list(args.contains or []), "title": list(args.title or []), "url": list(args.url or []),
                "filetype": list(args.filetype or []), "or_term": list(args.or_term or []),
            }
            has_manual = bool(keywords or any(extra_fields.values()) or args.before or args.after or args.phrase)
        else:
            ctx.console.print("Nothing to search. Examples:", markup=False)
            ctx.console.print("  dorkhit find webcams", markup=False)
            ctx.console.print("  dorkhit find city-cameras", markup=False)
            ctx.console.print("  dorkhit find leaked-documents --site example.com", markup=False)
            ctx.console.print("  dorkhit find --site example.com --keyword password --filetype pdf --title report", markup=False)
            ctx.console.print(f"Presets: {', '.join(recipe_names())}", markup=False)
            return 2

    resolved_presets: list[str] = []
    for raw in preset_names:
        resolved = resolve_recipe_name(raw)
        if not resolved:
            ctx.console.print(f"Unknown preset: {raw}. Run 'dorkhit recipes' to see available presets.", markup=False)
            return 2
        if resolved not in resolved_presets:
            resolved_presets.append(resolved)
    preset_names = resolved_presets

    items: list[QueryItem] = []
    seen: set[str] = set()

    def add_item(item: QueryItem) -> None:
        query = normalize_query_text(item.query)
        if not query or query in seen:
            return
        if any(issue.level == "error" for issue in validate_query(query)):
            return
        seen.add(query)
        item.query = query
        items.append(item)

    if preset_names:
        if sites:
            for site in sites:
                for item in build_recipe_queries(preset_names, target=site):
                    add_item(item)
        else:
            for item in build_recipe_queries(preset_names, target=None):
                add_item(item)

    if has_manual:
        for site in (sites or [None]):
            query = build_query(
                site=site, inurl=extra_fields["url"], intitle=extra_fields["title"], intext=extra_fields["contains"],
                filetype=extra_fields["filetype"], terms=keywords, phrases=[args.phrase] if args.phrase else None,
                or_terms=extra_fields["or_term"], exclude=args.exclude, before=args.before, after=args.after,
            )
            if not query:
                continue
            add_item(QueryItem(query=query, source="find", title="Custom search", category="Custom search"))
            if args.variants:
                for variant in operator_variants(query, max_variants=args.variants):
                    add_item(QueryItem(query=variant, source="find", title="Custom search (variant)", category="Custom search"))

    if not items:
        ctx.console.print("No queries could be built from the given filters.", markup=False)
        return 2

    options = build_run_options(args, ctx.cfg)
    if getattr(args, "no_verify", False):
        options["verify"] = False
    else:
        options["verify"] = True
    if getattr(args, "limit_per_query", None) is None:
        options["limit_per_query"] = 20
    options["label"] = ", ".join(preset_names) if preset_names else ", ".join(keywords[:3]) or "find"
    if options.get("shuffle"):
        import random as _random
        _random.shuffle(items)
    if int(options.get("limit_queries") or 0) > 0:
        items = items[: int(options["limit_queries"])]

    if args.dry_run:
        if args.json_output:
            print_json({"queries": [it.to_dict() for it in items], "sites": sites, "presets": preset_names})
        elif args.silent:
            for item in items:
                print(item.query)
        else:
            label = f"presets={','.join(preset_names)} " if preset_names else ""
            ctx.console.print(f"Dry run: {label}sites={','.join(sites) if sites else '-'} · {len(items)} queries", markup=False)
            render_queries_table(ctx.console, items, limit=args.show if args.show > 0 else 60)
            footer(ctx.console)
        return 0

    quiet = bool(args.silent or args.json_output)
    store = _open_store(ctx.cfg)
    try:
        scanner = Scanner(ctx.cfg, store, console=ctx.console, quiet=quiet)
        summary = scanner.run(items, options=options, kind="find", target=sites[0] if len(sites) == 1 else "",
                              profile="preset" if preset_names else "find")
        return _emit_scan_output(store, summary, args, ctx)
    finally:
        store.close()


def cmd_recipes(args: argparse.Namespace, ctx: Ctx) -> int:
    if args.name:
        name = resolve_recipe_name(args.name)
        if not name:
            ctx.console.print(f"Unknown preset: {args.name}. Run 'dorkhit recipes' to list available presets.", markup=False)
            return 2
        summary = recipe_summary(name)
        items = build_recipe_queries([name])
        if args.json_output:
            print_json({"recipe": summary, "queries": [item.to_dict() for item in items]})
            return 0
        ctx.console.print(f"{summary['title']}  ({name})", markup=False)
        ctx.console.print(summary["description"], markup=False)
        ctx.console.print(f"Tags: {', '.join(summary['tags']) or '-'} · {len(items)} queries", markup=False)
        table = Table(header_style="bold cyan")
        table.add_column("#", justify="right", style="dim", no_wrap=True)
        table.add_column("Mode", no_wrap=True)
        table.add_column("Severity", no_wrap=True)
        table.add_column("Query", ratio=1, overflow="fold")
        for idx, item in enumerate(items[:50], start=1):
            table.add_row(str(idx), item.mode, item.severity, item.query)
        ctx.console.print(table)
        return 0
    names = recipe_names()
    if args.json_output:
        print_json([recipe_summary(n) for n in names])
        return 0
    table = Table(title="Presets — use 'dorkhit find <preset> [--site domain]'", header_style="bold cyan")
    table.add_column("Preset", no_wrap=True, style="bold")
    table.add_column("Description", ratio=4, overflow="fold")
    table.add_column("Queries", justify="right", no_wrap=True)
    for name in names:
        summary = recipe_summary(name)
        table.add_row(name, summary["description"], str(summary["queries"]))
    ctx.console.print(table)
    ctx.console.print("Example: dorkhit find webcams   |   dorkhit find city-cameras   |   dorkhit recipes webcams", markup=False)
    return 0


def cmd_sitescan(args: argparse.Namespace, ctx: Ctx) -> int:
    categories = None
    want_sitedorks = False
    if args.sites and args.sites.strip().lower() not in ("all", "hepsi", "*"):
        categories = [c.strip().lower() for c in args.sites.split(",") if c.strip()]
        if any(c in ("sitedorks", "worldwide", "world-wide") for c in categories):
            want_sitedorks = True
            categories = [c for c in categories if c not in ("sitedorks", "worldwide", "world-wide")] or None
    sites = [] if (want_sitedorks and categories is None) else get_sites(categories)
    if want_sitedorks:
        if not ctx.cfg.sitedorks_path.exists():
            ctx.console.print("SiteDorks list not found. Run 'dorkhit dorks update --sites' first.", markup=False)
            return 2
        sites.extend([domain for domain, _ in load_sites_file(ctx.cfg.sitedorks_path)])
    if args.site_file:
        sites.extend([domain for domain, _ in load_sites_file(args.site_file)])
    seen: set[str] = set()
    sites = [s for s in sites if not (s in seen or seen.add(s))]
    if not sites:
        ctx.console.print("Site list is empty.", markup=False)
        return 2
    queries = expand_sites(args.query, sites, batch_size=args.batch)
    items = [QueryItem(query=q, source="sites", dork_id=f"SITES-{i:03d}", title=truncate(q, 60),
                       category="SiteDorks", mode="global") for i, q in enumerate(queries, start=1)]
    options = build_run_options(args, ctx.cfg)
    options["label"] = args.query
    quiet = bool(args.silent or args.json_output)
    store = _open_store(ctx.cfg)
    try:
        scanner = Scanner(ctx.cfg, store, console=ctx.console, quiet=quiet)
        if args.dry_run:
            if args.json_output:
                print_json({"sites": len(sites), "queries": [q.query for q in items]})
            else:
                ctx.console.print(f"{len(sites)} sites -> {len(items)} split queries (batch size {args.batch})", markup=False)
                render_queries_table(ctx.console, items, limit=50)
            return 0
        if not quiet:
            ctx.console.print(f"Searching {len(sites)} sites with {len(items)} split queries...", markup=False)
        summary = scanner.run(items, options=options, kind="sites", target="", profile="sitedorks")
        return _emit_scan_output(store, summary, args, ctx)
    finally:
        store.close()


def cmd_dorks(args: argparse.Namespace, ctx: Ctx) -> int:
    cfg = ctx.cfg
    catalog = DorkCatalog(cfg)
    sub = args.dorks_command
    if sub == "list":
        limit = args.limit if args.limit and args.limit > 0 else None
        dorks = catalog.search(profile=args.profile, category=args.category, tags=args.tag or None,
                               severity=args.severity, source=args.source, text=args.search, limit=limit)
        if args.json_output:
            print_json({"count": len(dorks), "dorks": [d.to_dict() for d in dorks]})
        else:
            render_dorks_table(ctx.console, dorks, limit=args.limit, show_query=True)
            ctx.console.print(f"{len(dorks)} dorks shown · source={args.source}", markup=False)
        return 0
    if sub == "stats":
        stats = catalog.stats()
        categories = catalog.categories(args.source)
        profiles = catalog.profiles()
        payload = {"stats": stats, "categories": categories, "profiles": profiles, "ghdb_meta": catalog.ghdb_meta}
        if args.json_output:
            print_json(payload)
            return 0
        updated = catalog.ghdb_meta.get("updated_at")
        updated_text = time.strftime("%Y-%m-%d %H:%M", time.localtime(updated)) if updated else "not downloaded yet"
        ctx.console.print(f"Built-in dorks: {stats['builtin']} · Custom file dorks: {stats['custom']} · "
                          f"GHDB dorks: {stats['ghdb']} (updated: {updated_text}) · Total: {stats['total']} · Categories: {stats['categories']}",
                          markup=False)
        table = Table(title="Profiles", header_style="bold cyan")
        table.add_column("Profile", no_wrap=True)
        table.add_column("Dorks", justify="right", no_wrap=True)
        for name, count in profiles.items():
            table.add_row(name, str(count))
        ctx.console.print(table)
        table = Table(title=f"Categories (source: {args.source})", header_style="bold cyan")
        table.add_column("Category", ratio=3)
        table.add_column("Count", justify="right", no_wrap=True)
        for name, count in categories.items():
            table.add_row(name, str(count))
        ctx.console.print(table)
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
        ctx.console.print(f"Profiles: {', '.join(dork.profiles)} · Tags: {', '.join(dork.tags) or '-'}", markup=False)
        ctx.console.print(f"Google: {search_url(dork.query, 'google')}", markup=False)
        render_validation(ctx.console, dork.query)
        return 0
    if sub == "update":
        if args.sites_only:
            args.sites = True
        if not args.sites_only:
            ctx.console.print("Downloading GHDB (exploit-db)...", markup=False)
            try:
                count = catalog.update_ghdb()
                ctx.console.print(f"GHDB updated: {count} dorks -> {cfg.ghdb_path}", markup=False)
            except Exception as exc:
                ctx.console.print(f"GHDB update failed: {exc}", markup=False)
                if not args.sites:
                    return 1
        if args.sites:
            ctx.console.print("Downloading SiteDorks WorldWide.csv...", markup=False)
            try:
                count = fetch_sitedorks(cfg.sitedorks_path)
                ctx.console.print(f"{count} sites downloaded -> {cfg.sitedorks_path}", markup=False)
            except Exception as exc:
                ctx.console.print(f"Site list download failed: {exc}", markup=False)
                return 1
        return 0
    if sub == "export":
        dorks = catalog.search(profile=args.profile, category=args.category, tags=args.tag or None,
                               severity=args.severity, source=args.source, text=args.search)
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


def cmd_build(args: argparse.Namespace, ctx: Ctx) -> int:
    if getattr(args, "list_operators", False):
        if args.json_output:
            print_json([{"operator": op, "description": desc, "example": ex} for op, desc, ex in OPERATOR_HELP])
            return 0
        table = Table(title="Supported dork operators", header_style="bold cyan", expand=True)
        table.add_column("Operator", style="bold cyan", no_wrap=True)
        table.add_column("Description", ratio=2)
        table.add_column("Example", ratio=2)
        for op, desc, ex in OPERATOR_HELP:
            table.add_row(op, desc, ex)
        ctx.console.print(table)
        return 0
    sites = list(args.site or [])
    if getattr(args, "target", None) and not sites:
        sites = [args.target]
    query = build_query(
        site=sites, inurl=args.inurl, intitle=args.intitle, intext=args.intext,
        filetype=args.filetype, terms=args.term, phrases=args.phrase, or_terms=args.or_term,
        exclude=args.exclude, before=args.before, after=args.after, extra=args.extra,
    )
    if not query:
        ctx.console.print("At least one operator or term is required. Example: dorkhit build -t example.com --inurl admin --filetype env", markup=False)
        return 2
    variants = operator_variants(query, max_variants=int(args.variants or 0)) if args.variants else []
    queries = variants if getattr(args, "only_variants", False) and variants else ([query] + variants)
    issues = validate_query(query)
    fmt = (args.format or "table").lower()
    if args.output:
        path = Path(args.output).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        if fmt == "json" or args.json_output:
            path.write_text(json.dumps({"query": query, "variants": variants, "queries": queries,
                                        "issues": [i.__dict__ for i in issues]}, ensure_ascii=False, indent=2), encoding="utf-8")
        else:
            path.write_text("\n".join(queries) + "\n", encoding="utf-8")
        ctx.console.print(f"{len(queries)} queries written: {path}", markup=False)
        return 0
    if args.json_output or fmt == "json":
        print_json({"query": query, "variants": variants, "queries": queries, "issues": [i.__dict__ for i in issues]})
        return 0
    if fmt == "txt":
        for item in queries:
            print(item)
        return 0
    table = Table(title="Generated dork", header_style="bold cyan", expand=True)
    table.add_column("#", justify="right", style="dim", width=4, no_wrap=True)
    table.add_column("Query", ratio=5, overflow="fold")
    table.add_column("Type", width=12, no_wrap=True)
    for idx, item in enumerate(queries, start=1):
        table.add_row(str(idx), item, "main" if item == query else "variant")
    ctx.console.print(table)
    for issue in issues:
        color = {"error": "red", "warning": "yellow", "info": "cyan"}.get(issue.level, "white")
        ctx.console.print(f"{issue.level}: {issue.message}", style=color, markup=False)
    ctx.console.print(f"Google: {search_url(query, 'google')}", markup=False)
    return 0


def cmd_generate(args: argparse.Namespace, ctx: Ctx) -> int:
    keywords = list(args.keyword or [])
    exts = [e.strip() for e in (args.ext or "").split(",") if e.strip()]
    items = generate_dorks(keywords, exts, target=args.target, limit=args.limit)
    if args.output:
        path = Path(args.output).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        if args.format == "json" or args.json_output:
            path.write_text(json.dumps([it.to_dict() for it in items], ensure_ascii=False, indent=2), encoding="utf-8")
        else:
            path.write_text("\n".join(it.query for it in items) + "\n", encoding="utf-8")
        ctx.console.print(f"{len(items)} dorks generated: {path}", markup=False)
        return 0
    if args.format == "txt":
        for it in items:
            print(it.query)
        return 0
    if args.format == "json" or args.json_output:
        print_json([it.to_dict() for it in items])
        return 0
    render_queries_table(ctx.console, items, limit=max(60, len(items)))
    ctx.console.print(f"{len(items)} dorks generated.", markup=False)
    return 0


def _load_domain_list(args: argparse.Namespace) -> list[str]:
    domains: list[str] = []

    def add(raw: str) -> None:
        domain = normalize_domain(raw)
        if domain and domain not in domains:
            domains.append(domain)

    for raw in getattr(args, "domains_pos", None) or []:
        add(raw)
    for raw in getattr(args, "domain", None) or []:
        add(raw)
    file_path = getattr(args, "file", None)
    if file_path:
        path = Path(file_path).expanduser()
        if not path.exists():
            raise FileNotFoundError(f"Domain file not found: {path}")
        text = path.read_text(encoding="utf-8", errors="ignore").strip()
        parsed: Any = None
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = None
        if isinstance(parsed, list):
            for item in parsed:
                if isinstance(item, str):
                    add(item)
                elif isinstance(item, dict) and item.get("domain"):
                    add(str(item["domain"]))
        elif isinstance(parsed, dict) and parsed.get("domain"):
            add(str(parsed["domain"]))
        else:
            for line in text.splitlines():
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
        search_subs=bool(getattr(args, "search_subs", False)),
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


def cmd_subdomains(args: argparse.Namespace, ctx: Ctx) -> int:
    args.no_live = True
    return cmd_recon(args, ctx)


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
        scan_id = _resolve_scan_id(store, args.scan)
        rows = store.get_results(scan_id, engine=args.engine, domain=args.domain, status=args.status,
                                 source_kind=args.source_kind, limit=None)
        if getattr(args, "verdict", None):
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


def cmd_scans(args: argparse.Namespace, ctx: Ctx) -> int:
    store = _open_store(ctx.cfg)
    try:
        scans = store.list_scans(limit=args.limit)
        if args.json_output:
            print_json(scans)
        else:
            render_scans_table(ctx.console, scans)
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
            ctx.console.print("Usage: dorkhit config set section.key=value  (e.g. general.engine=duckduckgo)", markup=False)
            return 2
        key, value = args.key.split("=", 1)
        section, _, name = key.partition(".")
        if not section or not name:
            ctx.console.print("Key must be in 'section.key=value' form.", markup=False)
            return 2
        if section not in cfg.data:
            ctx.console.print(f"Unknown section: {section}. Valid sections: {', '.join(k for k, v in cfg.data.items() if isinstance(v, dict))}", markup=False)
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


def cmd_sites(args: argparse.Namespace, ctx: Ctx) -> int:
    sub = args.sites_command
    if sub == "list":
        from .dorks.sites import SITE_CATEGORIES
        if args.json_output:
            print_json({k: len(v) for k, v in SITE_CATEGORIES.items()})
            return 0
        table = Table(title="Site collections", header_style="bold cyan")
        table.add_column("Category", no_wrap=True)
        table.add_column("Sites", justify="right", no_wrap=True)
        table.add_column("Examples", ratio=3, overflow="fold")
        for name in category_names():
            domains = SITE_CATEGORIES[name]
            table.add_row(name, str(len(domains)), ", ".join(domains[:5]) + (" ..." if len(domains) > 5 else ""))
        ctx.console.print(table)
        if ctx.cfg.sitedorks_path.exists():
            try:
                count = len(load_sites_file(ctx.cfg.sitedorks_path))
                ctx.console.print(f"Downloaded SiteDorks list: {count} sites ({ctx.cfg.sitedorks_path})", markup=False)
            except Exception:
                pass
        return 0
    if sub == "show":
        from .dorks.sites import SITE_CATEGORIES
        name = args.category.lower()
        if name == "sitedorks":
            if not ctx.cfg.sitedorks_path.exists():
                ctx.console.print("sitedorks list not found. Run 'dorkhit dorks update --sites'.", markup=False)
                return 1
            rows = load_sites_file(ctx.cfg.sitedorks_path)
            if args.json_output:
                print_json(rows)
            else:
                for domain, cat in rows[: args.limit if args.limit > 0 else None]:
                    print(f"{domain},{cat}")
            return 0
        if name not in SITE_CATEGORIES:
            ctx.console.print(f"Unknown category: {name}. Valid: {', '.join(category_names())}", markup=False)
            return 2
        if args.json_output:
            print_json(SITE_CATEGORIES[name])
        else:
            for domain in SITE_CATEGORIES[name]:
                print(domain)
        return 0
    if sub == "import":
        rows = load_sites_file(args.file)
        if args.json_output:
            print_json({"count": len(rows), "sites": rows})
        else:
            ctx.console.print(f"{len(rows)} sites read from {args.file}", markup=False)
            cats: dict[str, int] = {}
            for _, cat in rows:
                cats[cat] = cats.get(cat, 0) + 1
            for cat, count in sorted(cats.items()):
                ctx.console.print(f"  {cat}: {count}", markup=False)
            ctx.console.print("Use with: dorkhit sitescan --site-file ...", markup=False)
        return 0
    return 2


def cmd_engines(args: argparse.Namespace, ctx: Ctx) -> int:
    manager = EngineManager(ctx.cfg)
    if getattr(args, "reset", False):
        manager.reset_stats()
        info = manager.engine_info()
        if args.json_output:
            print_json({"reset": True, "stats_file": info["stats_file"]})
        else:
            ctx.console.print(f"Engine reliability statistics reset: {info['stats_file']}", markup=False)
        return 0
    info = manager.engine_info()
    if args.json_output:
        print_json(info)
        return 0
    table = Table(title=f"Engines · mode={info['engine_mode']} · quality_top_n={info['quality_top_n']}", header_style="bold cyan")
    for column in ("#", "Engine", "Score", "History", "Avg time", "Cooldown"):
        table.add_column(column, no_wrap=(column != "History"), ratio=1 if column == "History" else None)
    for row in info["engines"]:
        cool = f"{row['cooldown']}s" if row["cooldown"] else "-"
        style = "green" if row["score"] >= 70 else ("yellow" if row["score"] >= 40 else "red")
        history = f"{row['runs']}/{row['success']}/{row['empty']}/{row['blocked']}/{row['errors']}"
        table.add_row(str(row["rank"]), row["engine"], Text(f"{row['score']:.1f}", style=style), history,
                      f"{row['avg_elapsed']:.2f}s" if row["runs"] else "-", cool)
    ctx.console.print(table)
    ctx.console.print(f"Ranking: {' > '.join(info['ranking'])}", markup=False)
    ctx.console.print("History: runs/success/empty/blocked/errors · quality queries the top-ranked engines in parallel "
                      "and falls back to the next tier when nothing is found.", markup=False)
    ctx.console.print(f"Stats file: {info['stats_file']}", markup=False)
    footer(ctx.console)
    return 0


def cmd_doctor(args: argparse.Namespace, ctx: Ctx) -> int:
    cfg = ctx.cfg
    import importlib.util
    import platform

    info = {
        "tool": f"DorkHit {__version__}", "developer": __developer_handle__,
        "python": platform.python_version(), "platform": platform.platform(),
        "workspace": str(cfg.home), "config": str(cfg.config_file), "database": str(cfg.db_path),
    }

    def has_module(name: str) -> bool:
        try:
            return importlib.util.find_spec(name) is not None
        except Exception:
            return False

    optional = {"playwright": has_module("playwright"), "curl_cffi": has_module("curl_cffi"), "socks (PySocks)": has_module("socks")}
    keys = {
        "google_cse": bool(cfg.secret("keys.google_api_key") and cfg.secret("keys.google_cx")),
        "github_token": bool(cfg.secret("keys.github_token")),
        "shodan_api_key": bool(cfg.secret("keys.shodan_api_key")),
        "virustotal_api_key": bool(cfg.secret("keys.virustotal_api_key")),
        "otx_api_key": bool(cfg.secret("keys.otx_api_key")),
        "nvd_api_key": bool(cfg.secret("keys.nvd_api_key")),
    }
    internet = False
    internet_detail = "disabled"
    if not args.offline:
        try:
            import requests
            response = requests.get("https://example.com", timeout=8, headers={"User-Agent": f"DorkHit/{__version__}"})
            internet = response.status_code < 500
            internet_detail = f"HTTP {response.status_code}"
        except Exception as exc:
            internet_detail = f"{type(exc).__name__}: {exc}"[:120]
    healths = []
    if not args.offline:
        manager = EngineManager(cfg)
        try:
            healths = manager.health_all(parallel=True)
        except Exception as exc:
            ctx.console.print(f"Health check failed: {exc}", markup=False)
    payload = {"info": info, "optional_deps": optional, "keys": keys,
               "internet": {"ok": internet, "detail": internet_detail}, "engines": [h.to_dict() for h in healths]}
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
    table.add_row("Database", info["database"])
    table.add_row("Internet", f"{'OK' if internet else 'NO'} ({internet_detail})")
    table.add_row("Optional packages", ", ".join(f"{k}={'yes' if v else 'no'}" for k, v in optional.items()))
    table.add_row("API keys", ", ".join(f"{k}={'yes' if v else 'no'}" for k, v in keys.items()))
    ctx.console.print(table)
    if healths:
        render_health_table(ctx.console, healths)
    ctx.console.print("Tips: for reliable Google results set GOOGLE_API_KEY + GOOGLE_CX (free CSE) or install Playwright "
                      "and enable general.google_playwright. Without keys, quality mode still combines the best working engines "
                      "and --deep adds archive sources. Use 'dorkhit find <preset>' for the easiest scans.", markup=False)
    footer(ctx.console)
    return 0


def cmd_web(args: argparse.Namespace, ctx: Ctx) -> int:
    store = _open_store(ctx.cfg)
    try:
        scan_id = None if args.scan is None else _resolve_scan_id(store, args.scan)
        serve_dashboard(store, scan_id, host=args.host, port=args.port, console=ctx.console)
        return 0
    finally:
        store.close()


def cmd_tui(args: argparse.Namespace, ctx: Ctx) -> int:
    from .tui import interactive_menu
    if not getattr(args, "no_banner", False):
        banner(ctx.console)
    store = _open_store(ctx.cfg)
    try:
        interactive_menu(ctx.cfg, ctx.console, store)
        return 0
    finally:
        store.close()


def cmd_engines_alias(args: argparse.Namespace, ctx: Ctx) -> int:  # pragma: no cover
    return cmd_engines(args, ctx)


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

    def new_sub(name: str, help_text: str, hidden: bool = False, **kwargs: Any) -> argparse.ArgumentParser:
        if hidden:
            p = sub.add_parser(name, description=help_text, **kwargs)
        else:
            p = sub.add_parser(name, help=help_text, description=help_text, **kwargs)
        add_global_flags(p, suppress=True)
        return p

    # find (easiest)
    p = new_sub("find", "Easiest way to search: presets or plain-language filters (keywords, title, filetype, site...)")
    p.add_argument("subject", nargs="*", help="Preset name (e.g. webcams, city-cameras, leaked-documents) and/or keywords")
    p.add_argument("--preset", action="append", default=[], help="Preset name (may be repeated; comma separated allowed? one per flag)")
    p.add_argument("--list-presets", action="store_true", help="List available presets")
    p.add_argument("--site", action="append", default=[], metavar="DOMAIN", help="Site/domain to scope to (comma separated or repeated)")
    p.add_argument("-k", "--keyword", action="append", default=[], metavar="TEXT", help="Keyword(s) to search for")
    p.add_argument("--contains", action="append", default=[], metavar="TEXT", help="Text that must appear on the page (intext:)")
    p.add_argument("--title", action="append", default=[], metavar="TEXT", help="Text in the page title (intitle:)")
    p.add_argument("--url", action="append", default=[], metavar="TEXT", help="Text in the URL (inurl:)")
    p.add_argument("--filetype", "--ext", dest="filetype", action="append", default=[], metavar="EXT", help="File type(s): pdf, docx, xlsx, env, sql...")
    p.add_argument("--or-term", dest="or_term", action="append", default=[], metavar="TEXT", help="Alternative term (OR)")
    p.add_argument("--phrase", default=None, metavar="TEXT", help="Exact phrase")
    p.add_argument("--exclude", action="append", default=[], metavar="DOMAIN", help="Exclude a domain or term")
    p.add_argument("--before", default=None, metavar="YYYY-MM-DD", help="before: date filter")
    p.add_argument("--after", default=None, metavar="YYYY-MM-DD", help="after: date filter")
    p.add_argument("--variants", nargs="?", type=int, const=5, default=0, metavar="N", help="Also add N operator syntax variants to manual query")
    p.add_argument("--no-verify", action="store_true", help="Skip HTTP verification/validation (on by default for find)")
    p.add_argument("--dry-run", action="store_true", help="Only show the queries that would run")
    add_run_options(p)
    p.set_defaults(func=cmd_find)

    # recipes
    p = new_sub("recipes", "List or inspect ready-made dork presets (webcams, city cameras, secrets, documents...)", hidden=True)
    p.add_argument("name", nargs="?", default=None, help="Preset name to inspect")
    p.add_argument("--json", dest="json_output", action="store_true")
    p.set_defaults(func=cmd_recipes)

    # search
    p = new_sub("search", "Run one or more dork queries (default engine mode: quality)", hidden=True)
    p.add_argument("query_pos", nargs="*", help="Dork query (positional)")
    p.add_argument("-q", "--query", action="append", default=[], help="Dork query (repeatable; stdin also accepted)")
    add_run_options(p)
    p.set_defaults(func=cmd_search)

    # scan
    p = new_sub("scan", "Target scan with the built-in dork catalog (default profile: quick)")
    p.add_argument("target_pos", nargs="*", help="Target domain(s), e.g. dorkhit scan example.com")
    p.add_argument("-t", "--target", action="append", default=[], metavar="DOMAIN", help="Target domain or URL (repeatable)")
    p.add_argument("--target-file", default=None, metavar="FILE", help="Target list: text lines, JSON array or DorkHit recon JSON")
    p.add_argument("--profile", default="quick",
                   help="Dork profile: quick (default), bugbounty, osint, admin, exposed, creds, devops, full, ghdb")
    p.add_argument("--source", default="builtin", choices=["builtin", "custom", "ghdb", "all"], help="Dork source (default: builtin)")
    p.add_argument("--category", default=None, help="Category filter (e.g. 'Exposed Secrets')")
    p.add_argument("--tag", action="append", default=[], help="Tag filter (repeatable)")
    p.add_argument("--severity", default=None, choices=["low", "medium", "high", "critical"], help="Severity filter")
    p.add_argument("--dork-file", action="append", default=[], help="Custom dork file (.txt/.json/.jsonl)")
    p.add_argument("-q", "--extra-query", action="append", default=[], help="Extra query scoped to target")
    p.add_argument("--dry-run", action="store_true", help="Only show generated queries")
    add_run_options(p, target_mode=True)
    p.set_defaults(func=cmd_scan)

    # sitescan
    p = new_sub("sitescan", "SiteDorks-style: run one dork across many sites in batches", hidden=True)
    p.add_argument("-q", "--query", required=True, help="Dork to run across sites")
    p.add_argument("--sites", default="all", help="Site categories (comma separated) or all: cloud,dev,paste,docs,social,forms,fin,ai,storage,orgs,comm,shortener,edu,tr,sitedorks")
    p.add_argument("--site-file", default=None, help="Extra site list (CSV domain,category or plain lines)")
    p.add_argument("--batch", type=int, default=6, help="Sites per query (default: 6)")
    p.add_argument("--dry-run", action="store_true", help="Only show generated queries")
    add_run_options(p)
    p.set_defaults(func=cmd_sitescan)

    # build
    p = new_sub("build", "Build a dork from operators and generate syntax variants", hidden=True, aliases=["query", "builder"])
    p.add_argument("-t", "--target", default=None, help="Target domain (added as site:)")
    p.add_argument("--site", action="append", default=[], help="site: value (repeatable)")
    p.add_argument("--inurl", action="append", default=[], help="inurl: value")
    p.add_argument("--intitle", action="append", default=[], help="intitle: value")
    p.add_argument("--intext", action="append", default=[], help="intext: value")
    p.add_argument("--filetype", action="append", default=[], help="File extension (comma separated for multiple)")
    p.add_argument("--term", action="append", default=[], help="Plain keyword")
    p.add_argument("--phrase", action="append", default=[], help="Exact phrase (quoted automatically)")
    p.add_argument("--or-term", dest="or_term", action="append", default=[], help="OR alternative")
    p.add_argument("--exclude", action="append", default=[], help="Domain or term to exclude")
    p.add_argument("--before", default=None, metavar="YYYY-MM-DD")
    p.add_argument("--after", default=None, metavar="YYYY-MM-DD")
    p.add_argument("--extra", action="append", default=[], help="Raw operator/term (e.g. 'AROUND(3)')")
    p.add_argument("--variants", nargs="?", type=int, const=5, default=0, metavar="N", help="Generate N equivalent syntax variants")
    p.add_argument("--only-variants", action="store_true", help="Print only variants")
    p.add_argument("--list-operators", action="store_true", help="Show the operator reference")
    p.add_argument("--format", default="table", choices=["table", "txt", "json"])
    p.add_argument("--json", dest="json_output", action="store_true")
    p.add_argument("-o", "--output", default=None)
    p.set_defaults(func=cmd_build)

    # generate
    p = new_sub("generate", "Generate dork sets from keywords, extensions and an optional target", hidden=True)
    p.add_argument("-t", "--target", default=None, help="Target domain (prefixed with site:)")
    p.add_argument("-k", "--keyword", action="append", required=True, help="Keyword (repeatable)")
    p.add_argument("--ext", default="", help="Comma-separated file extensions (pdf,docx,xlsx...)")
    p.add_argument("--limit", type=int, default=100, help="Maximum dorks to generate (default: 100)")
    p.add_argument("--format", default=None, choices=["txt", "json", "table"])
    p.add_argument("--json", dest="json_output", action="store_true")
    p.add_argument("-o", "--output", default=None)
    p.set_defaults(func=cmd_generate)

    # dorks
    p = new_sub("dorks", "Dork catalog: list, search, stats, GHDB update, export", hidden=True)
    dsub = p.add_subparsers(dest="dorks_command", metavar="SUBCOMMAND")
    dp = dsub.add_parser("list", help="List dorks")
    add_global_flags(dp, suppress=True)
    dp.add_argument("--profile", default=None)
    dp.add_argument("--category", default=None)
    dp.add_argument("--tag", action="append", default=[])
    dp.add_argument("--severity", default=None, choices=["low", "medium", "high", "critical"])
    dp.add_argument("--source", default="all", choices=["all", "builtin", "custom", "ghdb"])
    dp.add_argument("--search", default=None, help="Text filter in title/query/category")
    dp.add_argument("--limit", type=int, default=50)
    dp.add_argument("--json", dest="json_output", action="store_true")
    dp.set_defaults(func=cmd_dorks)
    dp = dsub.add_parser("stats", help="Catalog statistics")
    add_global_flags(dp, suppress=True)
    dp.add_argument("--source", default="builtin", choices=["all", "builtin", "custom", "ghdb"])
    dp.add_argument("--json", dest="json_output", action="store_true")
    dp.set_defaults(func=cmd_dorks)
    dp = dsub.add_parser("show", help="Show one dork and validate it")
    add_global_flags(dp, suppress=True)
    dp.add_argument("id", help="Dork ID (e.g. DH-010 or GHDB-2)")
    dp.add_argument("--json", dest="json_output", action="store_true")
    dp.set_defaults(func=cmd_dorks)
    dp = dsub.add_parser("update", help="Update GHDB (and optionally the SiteDorks list)")
    add_global_flags(dp, suppress=True)
    dp.add_argument("--sites", action="store_true", help="Also download SiteDorks WorldWide.csv")
    dp.add_argument("--sites-only", action="store_true", help="Download only the site list")
    dp.set_defaults(func=cmd_dorks)
    dp = dsub.add_parser("export", help="Export dorks (txt/json/jsonl)")
    add_global_flags(dp, suppress=True)
    dp.add_argument("--profile", default=None)
    dp.add_argument("--category", default=None)
    dp.add_argument("--tag", action="append", default=[])
    dp.add_argument("--severity", default=None, choices=["low", "medium", "high", "critical"])
    dp.add_argument("--source", default="builtin", choices=["all", "builtin", "custom", "ghdb"])
    dp.add_argument("--search", default=None)
    dp.add_argument("--format", default="txt", choices=["txt", "json", "jsonl"])
    dp.add_argument("-o", "--output", default=None)
    dp.set_defaults(func=cmd_dorks)
    p.set_defaults(func=lambda args, ctx: (p.print_help(), 0)[1])

    # recon
    p = new_sub("recon", "Target recon: multi-source subdomains, DoH DNS, live hosts, tech stack and TLS")
    p.add_argument("domains_pos", nargs="*", help="Target domain(s), e.g. dorkhit recon example.com")
    p.add_argument("-d", "--domain", action="append", default=[], metavar="DOMAIN", help="Target domain (repeatable)")
    p.add_argument("-f", "--file", default=None, metavar="FILE", help="File with target domains")
    p.add_argument("--no-live", action="store_true", help="Skip HTTP probing (subdomains + DNS only)")
    p.add_argument("--no-doh", action="store_true", help="Skip DoH DNS resolution and apex records")
    p.add_argument("--brute", action="store_true", help="Active subdomain brute-force with wordlist over DoH")
    p.add_argument("--wordlist", default=None, metavar="FILE", help="Brute-force wordlist (default: built-in list)")
    p.add_argument("--sources", default=None, metavar="LIST",
                   help="Passive sources: certspotter,crtsh,hackertarget,rapiddns,urlscan,wayback,subdomaincenter,commoncrawl,virustotal,otx,shodan or all")
    p.add_argument("--search-subs", action="store_true", help="Also collect subdomains from search-engine dorks (site:*.domain)")
    p.add_argument("--workers", type=int, default=8, help="Parallel HTTP/brute workers (default: 8)")
    p.add_argument("--timeout", type=float, default=None, help="Timeout in seconds")
    p.add_argument("--max-hosts", type=int, default=0, help="Max hosts to probe over HTTP (0 = unlimited)")
    p.add_argument("--max-dns-hosts", type=int, default=250, help="Max hosts to resolve via DoH (default: 250)")
    p.add_argument("-o", "--output", default=None, help="Output JSON file (directory or {domain} template for multiple targets)")
    p.add_argument("--json", dest="json_output", action="store_true")
    p.set_defaults(func=cmd_recon)

    # subdomains
    p = new_sub("subdomains", "Subdomain discovery only: passive sources + DoH + optional brute-force", hidden=True)
    p.add_argument("domains_pos", nargs="*", help="Target domain(s)")
    p.add_argument("-d", "--domain", action="append", default=[], metavar="DOMAIN", help="Target domain (repeatable)")
    p.add_argument("-f", "--file", default=None, metavar="FILE", help="File with target domains")
    p.add_argument("--brute", action="store_true", help="Active brute-force over DoH")
    p.add_argument("--wordlist", default=None, metavar="FILE", help="Brute-force wordlist")
    p.add_argument("--sources", default=None, metavar="LIST",
                   help="Passive sources: certspotter,crtsh,hackertarget,rapiddns,urlscan,wayback,subdomaincenter,commoncrawl,virustotal,otx,shodan or all")
    p.add_argument("--search-subs", action="store_true", help="Also collect subdomains from search-engine dorks")
    p.add_argument("--no-doh", action="store_true", help="Skip DoH resolution")
    p.add_argument("--workers", type=int, default=16, help="Brute-force parallelism (default: 16)")
    p.add_argument("--timeout", type=float, default=None, help="Timeout in seconds")
    p.add_argument("--max-dns-hosts", type=int, default=250, help="Max hosts to resolve via DoH")
    p.add_argument("-o", "--output", default=None, help="Output JSON file")
    p.add_argument("--json", dest="json_output", action="store_true")
    p.set_defaults(func=cmd_subdomains)

    # cve
    p = new_sub("cve", "Verify CVE IDs against NVD, CISA KEV and EPSS (or verify CVEs found in a scan)")
    p.add_argument("ids", nargs="*", help="CVE IDs, e.g. CVE-2024-3400 (comma separated or repeated)")
    p.add_argument("--scan", default=None, help="Verify CVEs found in a stored scan (ID or 'last')")
    p.add_argument("--refresh", action="store_true", help="Ignore cache and refresh from sources")
    p.add_argument("--no-delay", action="store_true", help="Skip polite NVD rate limiting (use with an API key)")
    p.add_argument("--json", dest="json_output", action="store_true")
    p.set_defaults(func=cmd_cve)

    # report
    p = new_sub("report", "Export a stored scan report (html/json/csv/md/txt/jsonl)")
    p.add_argument("scan", nargs="?", default="last", help="Scan ID or 'last' (default)")
    p.add_argument("-f", "--format", default=None, help="Single format: html,json,jsonl,csv,md,txt (default: html)")
    p.add_argument("--formats", default=None, help="Comma-separated formats or all")
    p.add_argument("-o", "--output", default=None, help="Output file (single format) or directory (multiple formats)")
    p.add_argument("--open", action="store_true", help="Open the HTML report in a browser")
    p.add_argument("--json", dest="json_output", action="store_true")
    p.set_defaults(func=cmd_report)

    # results
    p = new_sub("results", "List/filter results of a stored scan")
    p.add_argument("scan", nargs="?", default="last", help="Scan ID or 'last'")
    p.add_argument("--limit", type=int, default=50, help="Max results to show (0 = unlimited)")
    p.add_argument("--engine", default=None, help="Source filter (google, duckduckgo, wayback, urlscan...)")
    p.add_argument("--domain", default=None, help="Domain filter")
    p.add_argument("--status", default=None, help="HTTP filter: live, unverified or a status code (200, 403...)")
    p.add_argument("--source-kind", default=None, help="Source kind: search, archive, index, code")
    p.add_argument("--verdict", default=None, choices=["confirmed", "probable", "informational", "not_confirmed", "error", "unverified"],
                   help="Validation verdict filter")
    p.add_argument("--urls-only", action="store_true", help="Print URLs only")
    p.add_argument("--snippets", action="store_true", help="Show snippets")
    p.add_argument("--json", dest="json_output", action="store_true")
    p.set_defaults(func=cmd_results)

    # scans
    p = new_sub("scans", "List scan history", hidden=True)
    p.add_argument("--limit", type=int, default=20)
    p.add_argument("--json", dest="json_output", action="store_true")
    p.set_defaults(func=cmd_scans)

    # engines
    p = new_sub("engines", "Engine reliability scores, history and quality ranking", hidden=True)
    p.add_argument("--json", dest="json_output", action="store_true")
    p.add_argument("--reset", action="store_true", help="Reset reliability statistics")
    p.set_defaults(func=cmd_engines)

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
    cp.add_argument("key", help="e.g. general.engine=duckduckgo or keys.google_api_key=...")
    cp.set_defaults(func=cmd_config)
    cp = csub.add_parser("init", help="Create the default config file")
    add_global_flags(cp, suppress=True)
    cp.add_argument("--force", action="store_true")
    cp.set_defaults(func=cmd_config)
    p.set_defaults(func=lambda args, ctx: (p.print_help(), 0)[1])

    # sites
    p = new_sub("sites", "Site collections (SiteDorks-style)", hidden=True)
    ssub = p.add_subparsers(dest="sites_command", metavar="SUBCOMMAND")
    sp = ssub.add_parser("list", help="List categories")
    add_global_flags(sp, suppress=True)
    sp.add_argument("--json", dest="json_output", action="store_true")
    sp.set_defaults(func=cmd_sites)
    sp = ssub.add_parser("show", help="Show sites in a category")
    add_global_flags(sp, suppress=True)
    sp.add_argument("category")
    sp.add_argument("--limit", type=int, default=200)
    sp.add_argument("--json", dest="json_output", action="store_true")
    sp.set_defaults(func=cmd_sites)
    sp = ssub.add_parser("import", help="Validate and summarize a site file")
    add_global_flags(sp, suppress=True)
    sp.add_argument("file")
    sp.add_argument("--json", dest="json_output", action="store_true")
    sp.set_defaults(func=cmd_sites)
    p.set_defaults(func=lambda args, ctx: (p.print_help(), 0)[1])

    # doctor
    p = new_sub("doctor", "System, dependency, API key and engine health check")
    p.add_argument("--offline", action="store_true", help="Skip network checks")
    p.add_argument("--json", dest="json_output", action="store_true")
    p.set_defaults(func=cmd_doctor)

    # web
    p = new_sub("web", "Live web dashboard (auto-refreshing HTML while a scan runs)", hidden=True)
    p.add_argument("--scan", default="last", help="Scan ID or 'last'")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8787)
    p.set_defaults(func=cmd_web)

    # tui
    p = new_sub("tui", "Interactive menu", hidden=True)
    p.add_argument("--no-banner", action="store_true")
    p.set_defaults(func=cmd_tui)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        if sys.stdin.isatty() and sys.stdout.isatty():
            args = parser.parse_args((argv or []) + ["tui"])
        else:
            parser.print_help()
            return 0
    if not hasattr(args, "func"):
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
