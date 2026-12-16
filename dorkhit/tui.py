"""Etkilesimli terminal menusu (rich tabanli, kolay kullanim)."""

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
from .dorks import DorkCatalog, fetch_sitedorks, get_sites
from .engines import EngineManager
from .query import build_query, generate_dorks, operator_variants, search_url, validate_query
from .recon import run_recon
from .report import export_scan, render_scans_table
from .scanner import DEFAULT_RUN_OPTIONS, Scanner, print_scan_result
from .storage import Storage
from .ui import render_dorks_table, render_health_table, render_queries_table, render_recon


def _default_options(cfg: Config) -> dict[str, Any]:
    opts = dict(DEFAULT_RUN_OPTIONS)
    opts.update({
        "engine": cfg.get("general.engine", "auto") or "auto",
        "pages": int(cfg.get("general.pages", 1) or 1),
        "workers": int(cfg.get("general.workers", 3) or 3),
        "deep_limit": int(cfg.get("general.deep_limit", 100) or 100),
        "report_formats": list(cfg.get("output.report_formats") or ["html", "json", "csv", "md"]),
        "auto_report": bool(cfg.get("general.auto_report", True)),
    })
    return opts


def _ask(question: str, default: str = "") -> str:
    return str(Prompt.ask(question, default=default)).strip()


def _confirm(question: str, default: bool = False) -> bool:
    return bool(Confirm.ask(question, default=default))


def _menu_table() -> Table:
    table = Table(title="DorkHit Menusu", header_style="bold cyan", show_header=False, box=None, padding=(0, 2))
    table.add_column("No", style="bold cyan", width=3)
    table.add_column("Islem", ratio=1)
    table.add_column("Aciklama", style="dim", ratio=2)
    rows = [
        ("1", "Hizli arama", "Tek dork calistir (motor zinciri + istege bagli derin kaynaklar)"),
        ("2", "Hedef taramasi", "Alan adi icin profil tabanli toplu dork taramasi"),
        ("3", "Dork katalogu", "Yerlesik/GHDB dorklarinda ara ve incele"),
        ("4", "Dork uretici", "Anahtar kelime, uzanti ve hedeften dork seti uret"),
        ("5", "GHDB guncelle", "exploit-db Google Hacking Database'ini indir"),
        ("6", "Gecmis ve rapor", "Eski taramalari gor, rapor uret"),
        ("7", "Hedef kesfi (recon)", "Alt alan adlari, canli hostlar, Shodan InternetDB"),
        ("8", "Sistem durumu", "Motor sagligi, ayarlar, API anahtarlari"),
        ("9", "Ayarlar", "config.toml degerlerini gor/degistir"),
        ("10", "Dork olusturucu", "Operatorlerden ozel dork ve yazim varyantlari uret"),
        ("0", "Cikis", "Programdan ayril"),
    ]
    for number, name, desc in rows:
        table.add_row(number, name, desc)
    return table


def _action_search(cfg: Config, console: Console, store: Storage) -> None:
    query = _ask("Dork sorgusu", "site:example.com intitle:index.of")
    if not query:
        return
    engine = _ask("Motor [auto/multi/google/duckduckgo/bing/searx/brave/mojeek/yahoo/startpage/ecosia/yandex/qwant/wiby]",
                  cfg.get("general.engine", "auto") or "auto")
    deep = _confirm("Derin kaynaklar (Wayback, Common Crawl, URLScan) taransin mi?", False)
    verify = _confirm("Sonuclar HTTP ile dogrulansin mi?", False)
    smart = _confirm("Yetersiz sonucta sorgu otomatik gevsetilsin mi?", False)
    try:
        pages = int(_ask("Sayfa sayisi", str(cfg.get("general.pages", 1))))
    except ValueError:
        pages = 1
    options = _default_options(cfg)
    options.update({"engine": engine or "auto", "pages": max(1, pages), "deep": deep, "verify": verify, "smart": smart})
    scanner = Scanner(cfg, store, console=console)
    items = scanner.build_search_queries([query], options)
    summary = scanner.run(items, options=options, kind="search", target="", profile="")
    print_scan_result(store, summary, console, show_results=15, show_snippet=True)


def _action_target(cfg: Config, console: Console, store: Storage) -> None:
    target = _ask("Hedef alan adi", "")
    if not target:
        return
    profile = _ask("Profil [quick/bugbounty/osint/admin/exposed/creds/full]", "bugbounty").lower()
    deep = _confirm("Derin kaynaklar taransin mi? (buyuk profillerde yavastir)", False)
    verify = _confirm("Sonuclar HTTP ile dogrulansin mi?", False)
    try:
        limit = int(_ask("En fazla sorgu (0=sinirsiz)", "0"))
    except ValueError:
        limit = 0
    options = _default_options(cfg)
    options.update({"deep": deep, "verify": verify, "limit_queries": max(0, limit)})
    scanner = Scanner(cfg, store, console=console)
    summary = scanner.scan_target(target, profile, options)
    print_scan_result(store, summary, console, show_results=20, show_snippet=False)


def _action_catalog(cfg: Config, console: Console) -> None:
    catalog = DorkCatalog(cfg)
    search = _ask("Metin filtresi (bos=hepsi)", "")
    profile = _ask("Profil (bos=hepsi; ornek: bugbounty, quick, osint, ghdb)", "")
    source = _ask("Kaynak [builtin/all/ghdb/custom]", "builtin")
    dorks = catalog.search(profile=profile or None, source=source or "builtin", text=search or None)
    render_dorks_table(console, dorks, limit=30)
    console.print(f"[dim]{len(dorks)} dork eslesti. Detay: dorkhit dorks show <ID>[/dim]")


def _action_generate(cfg: Config, console: Console) -> None:
    target = _ask("Hedef alan adi (bos=genel)", "")
    keywords = _ask("Anahtar kelimeler (virgulle)", "confidential, password")
    exts = _ask("Dosya uzantilari (virgulle, bos=yok)", "pdf,docx,xlsx")
    kws = [k.strip() for k in keywords.split(",") if k.strip()]
    exts_list = [e.strip() for e in exts.split(",") if e.strip()]
    items = generate_dorks(kws, exts_list, target=target or None, limit=60)
    render_queries_table(console, items, limit=max(60, len(items)))
    out = _ask("Dosyaya kaydet (bos=hayir, ornek: dorks.txt)", "")
    if out:
        path = Path(out).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(item.query for item in items) + "\n", encoding="utf-8")
        console.print(f"[green][+] {len(items)} dork kaydedildi: {path}[/green]")


def _action_ghdb(cfg: Config, console: Console) -> None:
    catalog = DorkCatalog(cfg)
    console.print("[*] GHDB indiriliyor (exploit-db, ~7.000+ dork)...", style="cyan")
    try:
        count = catalog.update_ghdb()
        console.print(f"[green][+] GHDB guncellendi: {count} dork[/green]")
    except Exception as exc:
        console.print(f"[red][!] GHDB guncellenemedi: {exc}[/red]")
    if _confirm("SiteDorks WorldWide site listesi de indirilsin mi?", False):
        try:
            count = fetch_sitedorks(cfg.sitedorks_path)
            console.print(f"[green][+] {count} site indirildi: {cfg.sitedorks_path}[/green]")
        except Exception as exc:
            console.print(f"[red][!] Site listesi indirilemedi: {exc}[/red]")


def _action_history(cfg: Config, console: Console, store: Storage) -> None:
    scans = store.list_scans(limit=15)
    if not scans:
        console.print("[yellow]Henuz tarama yok.[/yellow]")
        return
    render_scans_table(console, scans)
    raw = _ask("Rapor uretilecek tarama ID (bos=vazgec)", "")
    if not raw:
        return
    try:
        scan_id = int(raw)
    except ValueError:
        console.print("[red]Gecersiz ID.[/red]")
        return
    if store.get_scan(scan_id) is None:
        console.print("[red]Tarama bulunamadi.[/red]")
        return
    files = export_scan(store, scan_id, cfg.reports_dir / f"scan-{scan_id}", ["html", "json", "csv", "md"])
    console.print("[green][+] Raporlar hazir:[/green]")
    for path in files:
        console.print(f"  • {path}")
    if _confirm("HTML raporu tarayicida acilsin mi?", False):
        import webbrowser
        html_file = next((f for f in files if f.endswith(".html")), files[0])
        webbrowser.open("file://" + str(Path(html_file).resolve()))


def _action_recon(cfg: Config, console: Console) -> None:
    domain = _ask("Hedef alan adi", "")
    if not domain:
        return
    live = _confirm("Canli host taramasi yapilsin mi?", True)
    brute = _confirm("Alt alan adi brute-force (kelime listesi + DoH) yapilsin mi?", False)
    wordlist = ""
    if brute:
        wordlist = _ask("Kelime listesi dosyasi (bos=yerlesik liste)", "")
    search_subs = _confirm("Arama motoru dork'lariyla da (site:*.domain) alt alan adi toplansin mi? (yavas olabilir)", False)
    data = run_recon(cfg, domain, live=live, timeout=float(cfg.get("general.timeout", 8) or 8),
                     brute=brute, wordlist=wordlist or None, search_subs=search_subs)
    render_recon(console, data)
    path = cfg.reports_dir / f"recon-{data.get('domain')}-{int(time.time())}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    console.print(f"[green][+] Recon JSON: {path}[/green]")
    if _confirm("Bulunan alt alan adlariyla hizli dork taramasi baslatilsin mi?", False):
        subs = data.get("subdomains") or []
        if not subs:
            console.print("[yellow]Alt alan adi bulunamadi.[/yellow]")
            return
        target_file = cfg.reports_dir / f"targets-{data.get('domain')}-{int(time.time())}.txt"
        target_file.write_text("\n".join(subs) + "\n", encoding="utf-8")
        console.print(f"[green][+] Hedef listesi: {target_file}[/green]")
        console.print(f"[dim]Kullanmak icin: dorkhit scan --target-file {target_file} --profile quick --limit-queries 20[/dim]")


def _action_build(cfg: Config, console: Console, store: Storage) -> None:
    target = _ask("Hedef alan adi (site: icin, bos=yok)", "")
    inurl = _ask("inurl: degeri (bos=yok)", "")
    intitle = _ask("intitle: degeri (bos=yok)", "")
    intext = _ask("intext: degeri (bos=yok)", "")
    filetypes = _ask("Dosya uzantilari (virgulle, bos=yok)", "")
    terms = _ask("Anahtar kelimeler (boslukla, bos=yok)", "")
    phrases = _ask("Tam ifade (bos=yok)", "")
    or_terms = _ask("OR alternatifleri (virgulle, bos=yok)", "")
    excludes = _ask("Dislanacak alan adlari (virgulle, bos=yok)", "")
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
        console.print("[yellow]Bos sorgu.[/yellow]")
        return
    variants = operator_variants(query, max_variants=3)
    table = Table(title="Olusturulan Dork", header_style="bold cyan", expand=True)
    table.add_column("#", width=4, justify="right", style="dim")
    table.add_column("Sorgu", ratio=5, overflow="fold")
    table.add_column("Turu", width=10)
    table.add_row("1", query, "ana")
    for idx, variant in enumerate(variants, start=2):
        table.add_row(str(idx), variant, "varyant")
    console.print(table)
    for issue in validate_query(query):
        color = {"error": "red", "warning": "yellow", "info": "cyan"}.get(issue.level, "white")
        console.print(f"[{color}]{issue.level}:[/{color}] {issue.message}")
    console.print(f"[dim]Google: {search_url(query, 'google')}[/dim]")
    if _confirm("Bu sorguyu simdi aratalim mi?", False):
        options = _default_options(cfg)
        options.update({"engine": cfg.get("general.engine", "auto") or "auto"})
        scanner = Scanner(cfg, store, console=console)
        items = scanner.build_search_queries([query], options)
        summary = scanner.run(items, options=options, kind="search")
        print_scan_result(store, summary, console, show_results=15, show_snippet=True)


def _action_status(cfg: Config, console: Console) -> None:
    console.print(Panel(
        f"[bold]Calisma alani:[/bold] {cfg.home}\n"
        f"[bold]Config:[/bold] {cfg.config_file}\n"
        f"[bold]Google CSE:[/bold] {'hazir' if cfg.secret('keys.google_api_key') and cfg.secret('keys.google_cx') else 'yok'}\n"
        f"[bold]GitHub token:[/bold] {'var' if cfg.secret('keys.github_token') else 'yok'}    "
        f"[bold]Proxy:[/bold] {'var' if cfg.get('general.proxy') else 'yok'}",
        title="Sistem", border_style="cyan", expand=False,
    ))
    console.print("[*] Motor sagligi kontrol ediliyor... (birkac saniye surebilir)", style="cyan")
    manager = EngineManager(cfg)
    healths = manager.health_all(parallel=True)
    render_health_table(console, healths)


def _action_settings(cfg: Config, console: Console) -> None:
    console.print(Panel(json.dumps(cfg.masked_dict(), ensure_ascii=False, indent=2),
                        title=str(cfg.config_file), border_style="cyan"))
    raw = _ask("Ayar degistir (ornek: general.engine=duckduckgo; bos=vazgec)", "")
    if not raw or "=" not in raw:
        return
    key, value = raw.split("=", 1)
    section, _, name = key.strip().partition(".")
    if not section or not name or section not in cfg.data:
        console.print("[red]Gecersiz anahtar. Ornek: general.engine=duckduckgo[/red]")
        return
    parsed = parse_set_value(value)
    cfg.set(f"{section}.{name}", parsed)
    cfg.save()
    console.print(f"[green][+] {section}.{name} = {parsed!r} kaydedildi.[/green]")


def interactive_menu(cfg: Config, console: Console, store: Storage) -> None:
    """Ana etkilesimli menü döngüsü."""
    actions = {
        "1": lambda: _action_search(cfg, console, store),
        "2": lambda: _action_target(cfg, console, store),
        "3": lambda: _action_catalog(cfg, console),
        "4": lambda: _action_generate(cfg, console),
        "5": lambda: _action_ghdb(cfg, console),
        "6": lambda: _action_history(cfg, console, store),
        "7": lambda: _action_recon(cfg, console),
        "8": lambda: _action_status(cfg, console),
        "9": lambda: _action_settings(cfg, console),
        "10": lambda: _action_build(cfg, console, store),
    }
    while True:
        console.print()
        console.print(_menu_table())
        try:
            choice = _ask("Secim", "0")
        except (EOFError, KeyboardInterrupt):
            console.print("\n[dim]Cikiliyor.[/dim]")
            return
        if choice in ("0", "q", "quit", "exit", "cikis"):
            return
        action = actions.get(choice)
        if action is None:
            console.print("[yellow]Gecersiz secim.[/yellow]")
            continue
        try:
            action()
        except KeyboardInterrupt:
            console.print("\n[yellow]Islem iptal edildi.[/yellow]")
        except Exception as exc:
            console.print(f"[red][!] Hata: {type(exc).__name__}: {exc}[/red]")
        if _confirm("Ana menuye donulsun mu?", True) is False:
            return
