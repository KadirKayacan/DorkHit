"""Minimal, professional interactive menu (English)."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.prompt import Confirm, Prompt
from rich.table import Table

from .config import Config, parse_set_value
from .cve import build_cve_report, extract_cves, verify_cves
from .engines import EngineManager
from .models import QueryItem
from .query import build_query
from .recipes import build_recipe_queries, recipe_names, resolve_recipe_name
from .recon import run_recon
from .report import export_scan
from .scanner import DEFAULT_RUN_OPTIONS, Scanner, print_scan_result
from .storage import Storage
from .ui import footer, render_cves, render_recon, render_scans_table


def _ask(question: str, default: str = "") -> str:
    return str(Prompt.ask(question, default=default)).strip()


def _confirm(question: str, default: bool = False) -> bool:
    return bool(Confirm.ask(question, default=default))


def _options(cfg: Config) -> dict[str, Any]:
    opts = dict(DEFAULT_RUN_OPTIONS)
    opts.update({
        "engine": cfg.get("general.engine", "quality") or "quality",
        "pages": int(cfg.get("general.pages", 1) or 1),
        "workers": int(cfg.get("general.workers", 3) or 3),
        "deep_limit": int(cfg.get("general.deep_limit", 100) or 100),
        "report_formats": list(cfg.get("output.report_formats") or ["html", "json", "csv", "md"]),
        "auto_report": bool(cfg.get("general.auto_report", True)),
        "cve_check": False,
    })
    return opts


def _menu(console: Console) -> None:
    table = Table.grid(padding=(0, 2))
    table.add_column(style="bold cyan", width=3, no_wrap=True)
    table.add_column(ratio=1)
    table.add_row("1", "Quick search      presets (webcams, city-cameras, documents...) or plain-language filters")
    table.add_row("2", "Target scan       scan a domain with the built-in catalog (quick profile)")
    table.add_row("3", "Recon             subdomains, DNS, live hosts, technology stack, TLS")
    table.add_row("4", "CVE lookup        verify CVE IDs (NVD + CISA KEV + EPSS) or latest scan")
    table.add_row("5", "History & reports list scans, export HTML report")
    table.add_row("6", "Settings & status configuration, developer info, engine health")
    table.add_row("0", "Exit")
    console.print(table)


def _quick_search(cfg: Config, console: Console, store: Storage) -> None:
    console.print("Presets: " + ", ".join(recipe_names()) + "  (press Enter to skip)", markup=False)
    preset = _ask("Preset (e.g. webcams, city-cameras, leaked-documents)", "")
    site = _ask("Site / domain (optional, e.g. example.com)", "")
    keywords = _ask("Keywords (optional, space separated)", "")
    filetypes = _ask("File types (optional: pdf, docx, env...)", "")
    title = _ask("Text in page title (optional)", "")
    raw = _ask("Or a raw dork query (optional, e.g. site:example.com ext:env)", "")
    if not any([preset, site, keywords, filetypes, title, raw]):
        console.print("Nothing selected.", markup=False)
        return
    if preset and not resolve_recipe_name(preset):
        console.print(f"Unknown preset: {preset}. Available: {', '.join(recipe_names())}", markup=False)
        return
    sites = [part.strip() for part in site.split(",") if part.strip()]
    items: list[QueryItem] = []
    seen: set[str] = set()

    def add(item: QueryItem) -> None:
        if item.query and item.query not in seen:
            seen.add(item.query)
            items.append(item)

    if raw:
        for query in raw.splitlines():
            query = query.strip()
            if query:
                add(QueryItem(query=query, source="manual", title=query[:60], category="Manual query"))
    if preset:
        name = resolve_recipe_name(preset)
        if sites:
            for s in sites:
                for item in build_recipe_queries([name], target=s):
                    add(item)
        else:
            for item in build_recipe_queries([name]):
                add(item)
    if keywords or filetypes or title:
        for s in (sites or [None]):
            query = build_query(site=s, intitle=[title] if title else None,
                                filetype=[filetypes] if filetypes else None,
                                terms=keywords.split() if keywords else None)
            if query:
                q = QueryItem(query=query, source="find", title="Custom search", category="Custom search")
                # apply scope for presets' auto behaviour already handled by build_query(site=...)
                add(q)
    if not items:
        console.print("No queries could be built.", markup=False)
        return
    opts = _options(cfg)
    opts.update({"verify": True, "limit_per_query": 20})
    scanner = Scanner(cfg, store, console=console)
    summary = scanner.run(items, options=opts, kind="find", target=sites[0] if len(sites) == 1 else "",
                          profile="preset" if preset else "find")
    print_scan_result(store, summary, console, show_results=10, show_snippet=False)


def _target_scan(cfg: Config, console: Console, store: Storage) -> None:
    target = _ask("Target domain", "")
    if not target:
        return
    profile = _ask("Profile [quick/bugbounty/osint/exposed/admin/creds/devops/full]", "quick").lower()
    deep = _confirm("Also search archive/index sources? (slower)", False)
    options = _options(cfg)
    options.update({"verify": True, "deep": deep})
    scanner = Scanner(cfg, store, console=console)
    summary = scanner.scan_target(target, profile, options)
    print_scan_result(store, summary, console, show_results=10, show_snippet=False)


def _recon(cfg: Config, console: Console) -> None:
    domain = _ask("Target domain", "")
    if not domain:
        return
    brute = _confirm("Run subdomain brute-force over DoH?", False)
    data = run_recon(cfg, domain, live=True, timeout=float(cfg.get("general.timeout", 8) or 8), brute=brute)
    render_recon(console, data)
    path = cfg.reports_dir / f"recon-{data.get('domain')}-{int(time.time())}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    console.print(f"JSON saved: {path}", markup=False)
    footer(console)


def _cve_lookup(cfg: Config, console: Console, store: Storage) -> None:
    raw = _ask("CVE ID(s) (comma separated) or 'last' for the latest scan", "CVE-2024-3400")
    if raw.strip().lower() in ("last", "son", ""):
        scan = store.latest_scan()
        if not scan:
            console.print("No scans yet.", markup=False)
            return
        report = build_cve_report(store.get_results(int(scan["id"])), cfg)
        render_cves(console, report)
        footer(console)
        return
    ids: list[str] = []
    for part in raw.replace(" ", ",").split(","):
        if part.strip():
            found = extract_cves(part.strip())
            ids.extend(found or [part.strip()])
    results = verify_cves(ids, cfg)
    console.print()
    render_cves(console, results)
    footer(console)


def _history(cfg: Config, console: Console, store: Storage) -> None:
    scans = store.list_scans(limit=15)
    render_scans_table(console, scans)
    if not scans:
        return
    raw = _ask("Scan ID to export as HTML/JSON/CSV/MD (empty = cancel)", "")
    if not raw:
        return
    try:
        scan_id = int(raw)
    except ValueError:
        console.print("Invalid ID.", markup=False)
        return
    if store.get_scan(scan_id) is None:
        console.print("Scan not found.", markup=False)
        return
    files = export_scan(store, scan_id, cfg.reports_dir / f"scan-{scan_id}", ["html", "json", "csv", "md"])
    for path in files:
        console.print(f"  {path}", markup=False)
    if _confirm("Open the HTML report in a browser?", False):
        import webbrowser
        html_file = next((f for f in files if f.endswith(".html")), files[0])
        webbrowser.open("file://" + str(Path(html_file).resolve()))
    footer(console)


def _settings(cfg: Config, console: Console) -> None:
    from . import __developer_handle__, __tagline__, __version__
    console.print(f"DorkHit v{__version__} · {__tagline__} · developed by {__developer_handle__}", markup=False)
    console.print(f"Workspace: {cfg.home}\nConfig:    {cfg.config_file}\nDatabase:  {cfg.db_path}", markup=False)
    keys = {"google_cse": bool(cfg.secret("keys.google_api_key") and cfg.secret("keys.google_cx")),
            "github": bool(cfg.secret("keys.github_token")), "shodan": bool(cfg.secret("keys.shodan_api_key")),
            "virustotal": bool(cfg.secret("keys.virustotal_api_key")), "otx": bool(cfg.secret("keys.otx_api_key")),
            "nvd": bool(cfg.secret("keys.nvd_api_key"))}
    console.print("API keys: " + ", ".join(f"{k}={'yes' if v else 'no'}" for k, v in keys.items()), markup=False)
    console.print(json.dumps(cfg.masked_dict(), ensure_ascii=False, indent=2), markup=False)
    raw = _ask("Change a setting (e.g. general.engine=duckduckgo; empty = cancel)", "")
    if raw and "=" in raw:
        key, value = raw.split("=", 1)
        section, _, name = key.strip().partition(".")
        if section in cfg.data and name:
            parsed = parse_set_value(value)
            cfg.set(f"{section}.{name}", parsed)
            cfg.save()
            console.print(f"{section}.{name} = {parsed!r} saved.", markup=False)
        else:
            console.print("Invalid key. Example: general.engine=duckduckgo", markup=False)
    if _confirm("Run engine health check now?", False):
        from .ui import render_health_table
        render_health_table(console, EngineManager(cfg).health_all(parallel=True))
    footer(console)


def interactive_menu(cfg: Config, console: Console, store: Storage) -> None:
    actions = {
        "1": lambda: _quick_search(cfg, console, store),
        "2": lambda: _target_scan(cfg, console, store),
        "3": lambda: _recon(cfg, console),
        "4": lambda: _cve_lookup(cfg, console, store),
        "5": lambda: _history(cfg, console, store),
        "6": lambda: _settings(cfg, console),
    }
    while True:
        console.print()
        _menu(console)
        try:
            choice = _ask("Choice", "0")
        except (EOFError, KeyboardInterrupt):
            console.print("\nExiting.", markup=False)
            return
        if choice in ("0", "q", "quit", "exit"):
            return
        action = actions.get(choice)
        if action is None:
            console.print("Invalid choice.", markup=False)
            continue
        try:
            action()
        except KeyboardInterrupt:
            console.print("\nCancelled.", markup=False)
        except Exception as exc:
            console.print(f"Error: {type(exc).__name__}: {exc}", markup=False)
        if not _confirm("Back to main menu?", True):
            return
