"""Interactive English menu for users who prefer prompts over flags."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

from .config import Config, parse_set_value
from .cve import build_cve_report, verify_cves
from .dorks import DorkCatalog, fetch_sitedorks
from .engines import EngineManager
from .query import build_query, generate_dorks, operator_variants, search_url, validate_query
from .recipes import RECIPES, build_recipe_queries, recipe_names, recipe_summary, resolve_recipe_name
from .recon import run_recon
from .report import export_scan
from .scanner import DEFAULT_RUN_OPTIONS, Scanner, print_scan_result
from .storage import Storage
from .ui import render_cves, render_dorks_table, render_health_table, render_queries_table, render_recon, render_scans_table


def _default_options(cfg: Config) -> dict[str, Any]:
    opts = dict(DEFAULT_RUN_OPTIONS)
    opts.update({
        "engine": cfg.get("general.engine", "quality") or "quality",
        "pages": int(cfg.get("general.pages", 1) or 1),
        "workers": int(cfg.get("general.workers", 3) or 3),
        "deep_limit": int(cfg.get("general.deep_limit", 100) or 100),
        "report_formats": list(cfg.get("output.report_formats") or ["html", "json", "csv", "md"]),
        "auto_report": bool(cfg.get("general.auto_report", True)),
        "cve_check": True,
    })
    return opts


def _ask(question: str, default: str = "") -> str:
    return str(Prompt.ask(question, default=default)).strip()


def _confirm(question: str, default: bool = False) -> bool:
    return bool(Confirm.ask(question, default=default))


def _menu_table() -> Table:
    table = Table(title="DorkHit Menu", header_style="bold cyan", show_header=False, box=None, padding=(0, 2))
    table.add_column("#", style="bold cyan", width=3, no_wrap=True)
    table.add_column("Action", ratio=1, no_wrap=True)
    table.add_column("Description", style="dim", ratio=2)
    rows = [
        ("1", "Guided search", "Answer a few simple questions (easiest, no dork syntax needed)"),
        ("2", "Presets", "Webcams, city cameras, documents, secrets, admin panels, ..."),
        ("3", "Dork search", "Run a custom dork query"),
        ("4", "Target scan", "Scan a domain with the built-in dork catalog (quick profile)"),
        ("5", "Catalog", "Browse the built-in and GHDB dorks"),
        ("6", "Dork generator", "Generate dorks from keywords and file types"),
        ("7", "Dork builder", "Build a dork from operators with syntax variants"),
        ("8", "Update GHDB", "Download exploit-db GHDB (and optional SiteDorks list)"),
        ("9", "History & reports", "View past scans, export/open reports"),
        ("10", "Recon", "Subdomains, DNS, live hosts, tech, TLS, takeover hints"),
        ("11", "CVE verification", "Verify CVE IDs with NVD + CISA KEV + EPSS"),
        ("12", "Engines", "Reliability scores, engine health and ranking"),
        ("13", "Settings", "View/change configuration (config.toml)"),
        ("0", "Exit", "Quit"),
    ]
    for number, name, desc in rows:
        table.add_row(number, name, desc)
    return table


def _run_items(cfg: Config, console: Console, store: Storage, items, opts: dict[str, Any], *, kind: str = "search",
               target: str = "", profile: str = "", show: int = 10) -> None:
    scanner = Scanner(cfg, store, console=console)
    summary = scanner.run(items, options=opts, kind=kind, target=target, profile=profile)
    print_scan_result(store, summary, console, show_results=show, show_snippet=False)


def _action_guided(cfg: Config, console: Console, store: Storage) -> None:
    console.print("Guided search - press Enter to skip any question.", markup=False)
    console.print(f"Presets: {', '.join(recipe_names())}", markup=False)
    preset = _ask("Preset name (optional)", "")
    site = _ask("Site / domain (optional, e.g. example.com)", "")
    keywords = _ask("Keywords (optional, space separated)", "")
    contains = _ask("Text that must appear on the page (optional)", "")
    title = _ask("Text in the page title (optional)", "")
    url = _ask("Text in the URL (optional)", "")
    filetypes = _ask("File types, comma separated (pdf, docx, env, ... optional)", "")
    if not any([preset, site, keywords, contains, title, url, filetypes]):
        console.print("Nothing selected.", markup=False)
        return
    items = []
    seen: set[str] = set()

    def add(item) -> None:
        if item.query not in seen:
            seen.add(item.query)
            items.append(item)

    if preset:
        name = resolve_recipe_name(preset)
        if not name:
            console.print(f"Unknown preset: {preset}", markup=False)
            return
        if site:
            for item in build_recipe_queries([name], target=site):
                add(item)
        else:
            for item in build_recipe_queries([name]):
                add(item)
    if any([keywords, contains, title, url, filetypes]):
        query = build_query(
            site=site or None, inurl=[url] if url else None, intitle=[title] if title else None,
            intext=[contains] if contains else None, filetype=[filetypes] if filetypes else None,
            terms=keywords.split() if keywords else None,
        )
        if query:
            from .models import QueryItem
            add(QueryItem(query=query, source="find", title="Custom search", category="Custom search"))
    if not items:
        console.print("No queries could be built.", markup=False)
        return
    opts = _default_options(cfg)
    opts.update({"verify": True, "limit_per_query": 20})
    _run_items(cfg, console, store, items, opts, kind="find", target=site, profile="preset" if preset else "find", show=10)


def _action_presets(cfg: Config, console: Console, store: Storage) -> None:
    table = Table(title="Presets", header_style="bold cyan")
    table.add_column("Preset", no_wrap=True, style="bold")
    table.add_column("Description", ratio=3)
    table.add_column("Queries", justify="right", no_wrap=True)
    for name in recipe_names():
        summary = recipe_summary(name)
        table.add_row(name, summary["description"], str(summary["queries"]))
    console.print(table)
    choice = _ask("Preset to run (or press Enter to cancel)", "")
    if not choice:
        return
    name = resolve_recipe_name(choice)
    if not name:
        console.print(f"Unknown preset: {choice}", markup=False)
        return
    site = _ask("Scope to a site/domain (optional)", "")
    if _confirm("Run now? (No = only show queries)", True):
        items = build_recipe_queries([name], target=site or None)
        opts = _default_options(cfg)
        opts.update({"verify": True, "limit_per_query": 20})
        _run_items(cfg, console, store, items, opts, kind="find", target=site, profile="preset", show=10)
    else:
        render_queries_table(console, build_recipe_queries([name], target=site or None), limit=60)


def _action_search(cfg: Config, console: Console, store: Storage) -> None:
    query = _ask("Dork query", 'intitle:"index of" "parent directory"')
    if not query:
        return
    engine = _ask("Engine mode [quality/auto/multi/google/duckduckgo/...]", cfg.get("general.engine", "quality") or "quality")
    deep = _confirm("Also search archive/index sources (Wayback, Common Crawl, URLScan)?", False)
    verify = _confirm("Verify results and classify exposure evidence?", False)
    options = _default_options(cfg)
    options.update({"engine": engine or "quality", "deep": deep, "verify": verify,
                    "verify_wayback": verify, "smart": _confirm("Relax query automatically if too few results?", False)})
    scanner = Scanner(cfg, store, console=console)
    items = scanner.build_search_queries([query], options)
    if not items:
        console.print("Invalid query.", markup=False)
        return
    _run_items(cfg, console, store, items, options, kind="search", show=10)


def _action_target(cfg: Config, console: Console, store: Storage) -> None:
    target = _ask("Target domain", "")
    if not target:
        return
    profile = _ask("Profile [quick/bugbounty/osint/admin/exposed/creds/devops/full]", "quick").lower()
    deep = _confirm("Also search archive/index sources? (slower)", False)
    verify = _confirm("Verify results and classify exposure evidence?", True)
    try:
        limit = int(_ask("Max queries (0 = unlimited)", "0"))
    except ValueError:
        limit = 0
    options = _default_options(cfg)
    options.update({"deep": deep, "verify": verify, "verify_wayback": verify, "limit_queries": max(0, limit)})
    scanner = Scanner(cfg, store, console=console)
    summary = scanner.scan_target(target, profile, options)
    print_scan_result(store, summary, console, show_results=10, show_snippet=False)


def _action_catalog(cfg: Config, console: Console) -> None:
    catalog = DorkCatalog(cfg)
    search = _ask("Text filter (empty = all)", "")
    profile = _ask("Profile (empty = all; e.g. quick, bugbounty, osint, creds, ghdb)", "")
    source = _ask("Source [builtin/all/ghdb/custom]", "builtin")
    dorks = catalog.search(profile=profile or None, source=source or "builtin", text=search or None)
    render_dorks_table(console, dorks, limit=30)
    console.print(f"{len(dorks)} dorks matched. Show details: dorkhit dorks show <ID>", markup=False)


def _action_generate(cfg: Config, console: Console) -> None:
    target = _ask("Target domain (optional)", "")
    keywords = _ask("Keywords (comma separated)", "confidential, password")
    exts = _ask("File types (comma separated, optional)", "pdf,docx,xlsx")
    items = generate_dorks([k.strip() for k in keywords.split(",") if k.strip()],
                           [e.strip() for e in exts.split(",") if e.strip()], target=target or None, limit=60)
    render_queries_table(console, items, limit=max(60, len(items)))
    out = _ask("Save to file (optional, e.g. dorks.txt)", "")
    if out:
        path = Path(out).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(item.query for item in items) + "\n", encoding="utf-8")
        console.print(f"{len(items)} dorks saved: {path}", markup=False)


def _action_build(cfg: Config, console: Console, store: Storage) -> None:
    target = _ask("Site / target domain (optional)", "")
    inurl = _ask("inurl: value (optional)", "")
    intitle = _ask("intitle: value (optional)", "")
    intext = _ask("intext: value (optional)", "")
    filetypes = _ask("File types (comma separated, optional)", "")
    terms = _ask("Keywords (space separated, optional)", "")
    phrases = _ask("Exact phrase (optional)", "")
    or_terms = _ask("OR alternatives (comma separated, optional)", "")
    excludes = _ask("Exclude domains/terms (comma separated, optional)", "")
    query = build_query(
        site=target or None,
        inurl=[inurl] if inurl else None,
        intitle=[intitle] if intitle else None,
        intext=[intext] if intext else None,
        filetype=[filetypes] if filetypes else None,
        terms=terms.split() if terms else None,
        phrases=[phrases] if phrases else None,
        or_terms=[o.strip() for o in or_terms.split(",") if o.strip()] or None,
        exclude=[e.strip() for e in excludes.split(",") if e.strip()] or None,
    )
    if not query:
        console.print("Empty query.", markup=False)
        return
    variants = operator_variants(query, max_variants=3)
    table = Table(title="Generated dork", header_style="bold cyan")
    table.add_column("#", justify="right", style="dim", no_wrap=True)
    table.add_column("Query", ratio=5)
    table.add_column("Type", no_wrap=True)
    table.add_row("1", query, "main")
    for idx, variant in enumerate(variants, start=2):
        table.add_row(str(idx), variant, "variant")
    console.print(table)
    for issue in validate_query(query):
        console.print(f"{issue.level}: {issue.message}", markup=False)
    if _confirm("Run this query now?", False):
        options = _default_options(cfg)
        options.update({"verify": True, "limit_per_query": 20})
        scanner = Scanner(cfg, store, console=console)
        _run_items(cfg, console, store, scanner.build_search_queries([query], options), options, kind="search")


def _action_ghdb(cfg: Config, console: Console) -> None:
    catalog = DorkCatalog(cfg)
    console.print("Downloading GHDB (exploit-db)...", markup=False)
    try:
        count = catalog.update_ghdb()
        console.print(f"GHDB updated: {count} dorks", markup=False)
    except Exception as exc:
        console.print(f"GHDB update failed: {exc}", markup=False)
    if _confirm("Also download the SiteDorks WorldWide site list?", False):
        try:
            count = fetch_sitedorks(cfg.sitedorks_path)
            console.print(f"{count} sites downloaded: {cfg.sitedorks_path}", markup=False)
        except Exception as exc:
            console.print(f"Site list download failed: {exc}", markup=False)


def _action_history(cfg: Config, console: Console, store: Storage) -> None:
    scans = store.list_scans(limit=15)
    render_scans_table(console, scans)
    if not scans:
        return
    raw = _ask("Scan ID to export (empty = cancel)", "")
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


def _action_recon(cfg: Config, console: Console) -> None:
    domain = _ask("Target domain", "")
    if not domain:
        return
    live = _confirm("Probe live hosts over HTTP (status, title, tech, TLS)?", True)
    brute = _confirm("Run wordlist brute-force over DoH?", False)
    wordlist = ""
    if brute:
        wordlist = _ask("Wordlist file (empty = built-in list)", "")
    search_subs = _confirm("Also collect subdomains from search-engine dorks? (slower)", False)
    data = run_recon(cfg, domain, live=live, timeout=float(cfg.get("general.timeout", 8) or 8),
                     brute=brute, wordlist=wordlist or None, search_subs=search_subs)
    render_recon(console, data)
    path = cfg.reports_dir / f"recon-{data.get('domain')}-{int(time.time())}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    console.print(f"JSON saved: {path}", markup=False)
    subs = data.get("subdomains") or []
    if subs and _confirm(f"Scan the {len(subs)} discovered subdomains with the quick profile?", False):
        target_file = cfg.reports_dir / f"targets-{data.get('domain')}-{int(time.time())}.txt"
        target_file.write_text("\n".join(subs) + "\n", encoding="utf-8")
        console.print(f"Target list saved: {target_file}", markup=False)
        console.print(f"Run: dorkhit scan --target-file {target_file} --profile quick --limit-queries 20", markup=False)


def _action_cve(cfg: Config, console: Console, store: Storage) -> None:
    raw = _ask("CVE ID(s) (comma separated) or 'last' for latest scan", "CVE-2024-3400")
    if raw.strip().lower() in ("last", "son", ""):
        scan = store.latest_scan()
        if not scan:
            console.print("No scans yet.", markup=False)
            return
        report = build_cve_report(store.get_results(int(scan["id"])), cfg)
        render_cves(console, report)
        return
    ids = [part.strip() for part in raw.replace(" ", ",").split(",") if part.strip()]
    results = verify_cves(ids, cfg)
    render_cves(console, results)


def _action_engines(cfg: Config, console: Console) -> None:
    manager = EngineManager(cfg)
    info = manager.engine_info()
    table = Table(title=f"Engines · mode={info['engine_mode']} · quality_top_n={info['quality_top_n']}", header_style="bold cyan")
    for column in ("#", "Engine", "Score", "History", "Avg time", "Cooldown"):
        table.add_column(column, no_wrap=(column != "History"), ratio=1 if column == "History" else None)
    for row in info["engines"]:
        style = "green" if row["score"] >= 70 else ("yellow" if row["score"] >= 40 else "red")
        table.add_row(str(row["rank"]), row["engine"], f"[{style}]{row['score']:.1f}[/{style}]",
                      f"{row['runs']}/{row['success']}/{row['empty']}/{row['blocked']}/{row['errors']}",
                      f"{row['avg_elapsed']:.2f}s" if row["runs"] else "-", f"{row['cooldown']}s" if row["cooldown"] else "-")
    console.print(table)
    if _confirm("Run engine health check now?", False):
        render_health_table(console, manager.health_all(parallel=True))


def _action_settings(cfg: Config, console: Console) -> None:
    console.print(json.dumps(cfg.masked_dict(), ensure_ascii=False, indent=2), markup=False)
    raw = _ask("Change a setting (e.g. general.engine=multi; empty = cancel)", "")
    if not raw or "=" not in raw:
        return
    key, value = raw.split("=", 1)
    section, _, name = key.strip().partition(".")
    if not section or not name or section not in cfg.data:
        console.print("Invalid key. Example: general.engine=multi", markup=False)
        return
    parsed = parse_set_value(value)
    cfg.set(f"{section}.{name}", parsed)
    cfg.save()
    console.print(f"{section}.{name} = {parsed!r} saved.", markup=False)


def interactive_menu(cfg: Config, console: Console, store: Storage) -> None:
    actions = {
        "1": lambda: _action_guided(cfg, console, store),
        "2": lambda: _action_presets(cfg, console, store),
        "3": lambda: _action_search(cfg, console, store),
        "4": lambda: _action_target(cfg, console, store),
        "5": lambda: _action_catalog(cfg, console),
        "6": lambda: _action_generate(cfg, console),
        "7": lambda: _action_build(cfg, console, store),
        "8": lambda: _action_ghdb(cfg, console),
        "9": lambda: _action_history(cfg, console, store),
        "10": lambda: _action_recon(cfg, console),
        "11": lambda: _action_cve(cfg, console, store),
        "12": lambda: _action_engines(cfg, console),
        "13": lambda: _action_settings(cfg, console),
    }
    while True:
        console.print()
        console.print(_menu_table())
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
        if _confirm("Back to main menu?", True) is False:
            return
