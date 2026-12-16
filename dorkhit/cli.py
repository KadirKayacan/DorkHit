"""DorkHit komut satiri arayuzu."""

from __future__ import annotations

import argparse
import json
import sys
import time
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from . import __tagline__, __version__
from .config import Config, load_config, parse_set_value
from .dorks import DorkCatalog, category_names, fetch_sitedorks, get_sites, load_sites_file
from .enrich import wayback_availability
from .engines import EngineManager
from .models import QueryItem, ScanSummary
from .query import build_query, expand_sites, generate_dorks, operator_variants, search_url, validate_query
from .recon import run_recon
from .report import (
    build_report_data, export_scan, render_results_table, render_scan_summary,
    render_scans_table, write_single_report,
)
from .scanner import Scanner, print_scan_result
from .storage import Storage
from .ui import (
    banner, print_json, render_dorks_table, render_health_table, render_queries_table, render_recon, render_validation,
)
from .utils import beautiful_host, normalize_domain, truncate
from .web import serve_dashboard

EPILOG = """\
Ornekler:
  # Tek dork ara (Google -> DDG -> ... otomatik geri cekilme + arsiv kaynaklari)
  dorkhit search -q 'site:example.com ext:env "DB_PASSWORD"' --deep --verify

  # Hedef taramasi: bug bounty profili, otomatik raporlarla
  dorkhit scan -t example.com --profile bugbounty --deep --verify

  # Sadece sorgulari uret (calistirmadan)
  dorkhit scan -t example.com --profile quick --dry-run

  # GHDB'yi guncelle (7.000+ dork) ve katalogda ara
  dorkhit dorks update
  dorkhit dorks list --source ghdb --search "phpmyadmin"

  # Tum motorlari ayni anda sorgula ve sonuclari birlestir (multi fan-out)
  dorkhit search -q 'intitle:"index of" "parent directory"' -e multi

  # Alt alan adi + DNS + canli host + teknoloji + Shodan InternetDB kesfi
  dorkhit recon -d example.com --brute
  dorkhit subdomains -d example.com --brute --search-subs
  dorkhit engines                              # motor guvenilirlik puanlari / gecmis

  # Operatorlerden ozel dork olustur ve yazim varyantlari uret
  dorkhit build -t example.com --inurl admin --filetype env,ini --variants 3

  # Recon JSON'undaki alt alan adlarini toplu taramaya ver
  dorkhit recon -d example.com -o recon.json
  dorkhit scan --target-file recon.json --profile quick --limit-queries 20

  # Sitedorks tarzi: bir dork'u onlarca sitede otomatik parcalayarak ara
  dorkhit sitescan -q '"password" filetype:pdf' --sites cloud,dev,paste

  # Raporu HTML olarak yeniden uret / tarayicida ac
  dorkhit report last -f html -o rapor.html
  dorkhit web --scan last
"""


@dataclass
class Ctx:
    args: argparse.Namespace
    cfg: Config
    console: Console


# ---------------------------------------------------------------------------
# Ortak argumanlar
# ---------------------------------------------------------------------------
def add_global_flags(parser: argparse.ArgumentParser, suppress: bool = False) -> None:
    default = argparse.SUPPRESS if suppress else None
    parser.add_argument("--workspace", default=default, metavar="DIR",
                        help="DorkHit calisma alani (varsayilan: ~/.dorkhit veya DORKHIT_HOME)")
    parser.add_argument("--config", default=default, metavar="DOSYA", help="Alternatif config.toml yolu")
    parser.add_argument("--no-color", action="store_true", default=(argparse.SUPPRESS if suppress else False),
                        help="Renkleri kapat")
    parser.add_argument("-v", "--verbose", action="store_true", default=(argparse.SUPPRESS if suppress else False),
                        help="Ayrintili cikti")
    parser.add_argument("--debug", action="store_true", default=(argparse.SUPPRESS if suppress else False),
                        help="Hata ayiklama (traceback goster)")


def add_run_options(parser: argparse.ArgumentParser, *, target_mode: bool = False) -> None:
    parser.add_argument("-e", "--engine", default=None,
                        help="Motor: quality|auto|multi|google|duckduckgo|bing|searx|brave|mojeek|yahoo|startpage|ecosia|yandex|qwant|wiby (varsayilan: quality)")
    parser.add_argument("--quality-top", type=int, default=None, metavar="N",
                        help="quality modunda ilk tierde sorgulanacak motor sayisi (varsayilan: 4)")
    parser.add_argument("--multi-engines", default=None, metavar="LISTE",
                        help="multi modunda sorgulanacak motorlar (virgulle; ornek: duckduckgo,brave,mojeek,searx)")
    parser.add_argument("--exclude-domain", action="append", default=None, metavar="ALANADI",
                        help="Sonuclardan dislanacak alan adi; sorgulara -site:ALANADI eklenir (birden fazla)")
    parser.add_argument("-p", "--pages", type=int, default=None, help="Motor basina sayfa sayisi (varsayilan: 1)")
    parser.add_argument("--workers", type=int, default=None, help="Paralel sorgu sayisi (varsayilan: 3)")
    parser.add_argument("--timeout", type=float, default=None, help="HTTP zaman asimi (saniye)")
    parser.add_argument("--delay", type=float, default=None, help="Istekler arasi minimum bekleme (saniye)")
    parser.add_argument("--proxy", default=None, help="Proxy URL'si veya virgulle ayrilmis liste (round-robin)")
    parser.add_argument("-H", "--header", action="append", default=None, metavar="AD: DEGER",
                        help="Ek HTTP basligi (ornek: -H 'Cookie: a=b')")
    parser.add_argument("--captcha-bridge", action="store_true", help="Captcha/JS duvarinda tarayici acip kullanici onayini bekle")
    parser.add_argument("--insecure", action="store_true", help="TLS sertifika dogrulamasini kapat")
    parser.add_argument("--deep", action="store_true",
                        help="Arama motorlarina ek olarak arsiv/tarama indekslerini de tara (Wayback, Common Crawl, URLScan)")
    parser.add_argument("--deep-sources", default=None,
                        help="Derin kaynaklar: wayback,commoncrawl,urlscan,grepapp,github (varsayilan config)")
    parser.add_argument("--deep-limit", type=int, default=None, help="Derin kaynak basina sonuc limiti")
    parser.add_argument("--smart", action="store_true", help="Yetersiz sonucta sorguyu otomatik gevsetip yeniden dene")
    parser.add_argument("--min-results", type=int, default=None, help="Akilli gevsetme icin minimum sonuc esigi")
    parser.add_argument("--max-relaxed", type=int, default=None, help="En fazla kac gevsetilmis varyant denenecek")
    parser.add_argument("--verify", action="store_true", help="Sonuclari HTTP ile dogrula (durum, baslik, sunucu)")
    parser.add_argument("--verify-wayback", action="store_true", help="Dogrulama sirasinda Wayback anlik goruntusu sorgula")
    parser.add_argument("--no-fallback", action="store_true", help="Motor engellenince diger motorlara gecme")
    parser.add_argument("--limit", type=int, default=None, dest="limit_per_query", help="Sorgu basina sonuc limiti (0=sinirsiz)")
    parser.add_argument("--limit-queries", type=int, default=None, help="En fazla kac sorgu calistirilacak")
    parser.add_argument("--shuffle", action="store_true", help="Sorgu sirasini karistir")
    parser.add_argument("-o", "--output-dir", default=None, help="Raporlarin yazilacagi dizin")
    parser.add_argument("--formats", "--format", dest="report_formats", default=None,
                        help="Rapor formatlari: html,json,jsonl,csv,md,txt veya all")
    parser.add_argument("--no-report", action="store_true", help="Otomatik rapor dosyalarini yazma")
    parser.add_argument("--stream-jsonl", default=None, metavar="DOSYA", help="Sonuclari anlik olarak JSONL dosyasina ekle")
    parser.add_argument("-s", "--silent", action="store_true", help="Sadece sonuc URL'lerini yazdir (boru hatti icin)")
    parser.add_argument("--json", dest="json_output", action="store_true", help="Makine okunur JSON cikti ver")
    if target_mode:
        parser.add_argument("--dork-search", default=None, help="Katalog dork'larinda metin filtresi")
    parser.add_argument("--show", type=int, default=20, help="Konsolda gosterilecek sonuc sayisi (varsayilan: 20)")
    parser.add_argument("--snippets", action="store_true", help="Konsol tablosunda ozetleri de goster")


# ---------------------------------------------------------------------------
# Baglam ve secenekler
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
    console = Console(no_color=bool(getattr(args, "no_color", False)), highlight=False)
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
    }


def _open_store(cfg: Config) -> Storage:
    return Storage(cfg.db_path)


def _resolve_scan_id(store: Storage, value: str | int | None) -> int:
    if value is None or str(value).lower() in ("last", "son", "latest", "-1"):
        scan = store.latest_scan()
        if scan is None:
            raise ValueError("Henuz kayitli tarama yok. Once 'dorkhit search' veya 'dorkhit scan' calistirin.")
        return int(scan["id"])
    try:
        scan_id = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"Gecersiz tarama kimligi: {value} (ornek: 3 veya last)")
    if store.get_scan(scan_id) is None:
        raise ValueError(f"Tarama bulunamadi: #{scan_id}")
    return scan_id


# ---------------------------------------------------------------------------
# Komut isleyicileri
# ---------------------------------------------------------------------------
def _emit_scan_output(store: Storage, summary: ScanSummary, args: argparse.Namespace, ctx: Ctx) -> int:
    rows = store.get_results(summary.scan_id)
    if getattr(args, "json_output", False):
        print_json({"summary": summary.to_dict(), "results": rows,
                    "output_files": summary.output_files})
    elif getattr(args, "silent", False):
        for row in rows:
            print(row.get("url") or "")
    else:
        print_scan_result(store, summary, ctx.console, show_results=int(getattr(args, "show", 20) or 20),
                          show_snippet=bool(getattr(args, "snippets", False)))
    return 0


def cmd_search(args: argparse.Namespace, ctx: Ctx) -> int:
    queries = list(args.query or [])
    if not queries and not sys.stdin.isatty():
        queries = [line.strip() for line in sys.stdin if line.strip()]
    if not queries:
        ctx.console.print("[red]Sorgu gerekli: -q 'site:example.com intitle:index'[/red]")
        return 2
    options = build_run_options(args, ctx.cfg)
    quiet = bool(args.silent or args.json_output)
    store = _open_store(ctx.cfg)
    try:
        scanner = Scanner(ctx.cfg, store, console=ctx.console, quiet=quiet)
        items = scanner.build_search_queries(queries, options)
        for item in items:
            issues = validate_query(item.query)
            for issue in issues:
                if issue.level == "error":
                    ctx.console.print(f"[red]Gecersiz sorgu atlandi:[/red] {item.query} ({issue.message})")
        if not items:
            ctx.console.print("[red]Gecerli sorgu kalmadi.[/red]")
            return 2
        summary = scanner.run(items, options=options, kind="search", target=options.get("target") or "", profile="")
        return _emit_scan_output(store, summary, args, ctx)
    finally:
        store.close()


def _load_scan_targets(raw_targets: list[str] | None, target_file: str | None) -> list[str]:
    """-t degerlerini ve (varsa) hedef dosyasini normalize edilmis tekil hedeflere cevirir.

    Hedef dosyasi: satir bazli liste, JSON dizi veya DorkHit recon JSON'u
    ({"domain": "...", "subdomains": [...]}) olabilir.
    """
    targets: list[str] = []

    def add(value: str, keep_www: bool = False) -> None:
        raw = str(value or "").strip()
        if not raw:
            return
        candidate = raw if "://" in raw else "http://" + raw
        host = beautiful_host(candidate).strip(".")
        if not host:
            return
        if not keep_www and host.startswith("www."):
            host = host[4:]
        if host and host not in targets:
            targets.append(host)

    for raw in raw_targets or []:
        add(raw)
    if target_file:
        path = Path(target_file).expanduser()
        if not path.exists():
            raise FileNotFoundError(f"Hedef dosyasi bulunamadi: {path}")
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
        targets = _load_scan_targets(args.target, getattr(args, "target_file", None))
    except FileNotFoundError as exc:
        ctx.console.print(f"[red]{exc}[/red]")
        return 2
    if not targets:
        ctx.console.print("[red]Gecerli bir hedef alan adi girin: -t example.com veya --target-file hedefler.txt[/red]")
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
                    ctx.console.print(Panel(
                        f"[bold]Hedef:[/bold] {target}    [bold]Profil:[/bold] {args.profile}    "
                        f"[bold]Kaynak:[/bold] {args.source}\n"
                        f"Katalog eslesmesi: {build_info.get('catalog_matches', 0)} • Gecerli sorgu: {build_info.get('total', 0)}"
                        + (f" • Atlandi: {build_info.get('skipped_invalid')}" if build_info.get("skipped_invalid") else ""),
                        title="Kuru Calistirma (dry-run)", border_style="cyan", expand=False,
                    ))
                    render_queries_table(ctx.console, items, limit=args.show if args.show > 0 else 60)
            if args.json_output:
                print_json(dry_results[0] if len(dry_results) == 1 else dry_results)
            return 0

        summaries: list[ScanSummary] = []
        for target in targets:
            summary = scanner.scan_target(target, args.profile, options)
            if summary.queries_total == 0 and not quiet:
                ctx.console.print("[yellow]Bu profil/filtrelerle sorgu uretilmedi. 'dorkhit dorks stats' ile profilleri kontrol edin.[/yellow]")
            summaries.append(summary)
        if len(summaries) == 1:
            return _emit_scan_output(store, summaries[0], args, ctx)
        if args.json_output:
            payload = []
            for summary in summaries:
                payload.append({
                    "summary": summary.to_dict(), "results": store.get_results(summary.scan_id),
                    "output_files": summary.output_files,
                })
            print_json({"scans": payload})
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
                print_scan_result(store, summary, ctx.console, show_results=int(args.show or 20),
                                  show_snippet=bool(args.snippets))
        return 0
    finally:
        store.close()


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
            ctx.console.print("[red]SiteDorks listesi yok. Once 'dorkhit dorks update --sites' calistirin.[/red]")
            return 2
        sites.extend([domain for domain, _ in load_sites_file(ctx.cfg.sitedorks_path)])
    if args.site_file:
        sites.extend([domain for domain, _ in load_sites_file(args.site_file)])
    seen: set[str] = set()
    sites = [s for s in sites if not (s in seen or seen.add(s))]
    if not sites:
        ctx.console.print("[red]Site listesi bos.[/red]")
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
                ctx.console.print(f"[bold]{len(sites)} site[/bold] -> [bold]{len(items)} parcali sorgu[/bold] "
                                  f"(parti boyutu {args.batch})")
                render_queries_table(ctx.console, items, limit=50)
            return 0
        if not quiet:
            ctx.console.print(f"[*] {len(sites)} site, {len(items)} parcali sorgu ile araniyor...", style="cyan")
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
            ctx.console.print(f"[dim]{len(dorks)} dork gosterildi • kaynak={args.source}[/dim]")
        return 0
    if sub == "stats":
        stats = catalog.stats()
        categories = catalog.categories(args.source)
        profiles = catalog.profiles()
        payload = {"stats": stats, "categories": categories, "profiles": profiles,
                   "ghdb_meta": catalog.ghdb_meta}
        if args.json_output:
            print_json(payload)
            return 0
        updated = catalog.ghdb_meta.get("updated_at")
        updated_text = time.strftime("%Y-%m-%d %H:%M", time.localtime(updated)) if updated else "henuz indirilmedi"
        ctx.console.print(Panel(
            f"[bold]Yerlesik dork:[/bold] {stats['builtin']}\n"
            f"[bold]Ozel dosya dork:[/bold] {stats['custom']}\n"
            f"[bold]GHDB dork:[/bold] {stats['ghdb']}  [dim](guncelleme: {updated_text})[/dim]\n"
            f"[bold]Toplam:[/bold] {stats['total']} • [bold]Kategori:[/bold] {stats['categories']}",
            title="Dork Katalogu", border_style="cyan", expand=False,
        ))
        table = Table(title="Profiller", header_style="bold cyan")
        table.add_column("Profil")
        table.add_column("Dork sayisi", justify="right")
        for name, count in profiles.items():
            table.add_row(name, str(count))
        ctx.console.print(table)
        table = Table(title=f"Kategoriler (kaynak: {args.source})", header_style="bold cyan", show_lines=False)
        table.add_column("Kategori", ratio=3)
        table.add_column("Adet", justify="right", width=6)
        for name, count in categories.items():
            table.add_row(name, str(count))
        ctx.console.print(table)
        return 0
    if sub == "show":
        dork = catalog.get(args.id)
        if dork is None:
            ctx.console.print(f"[red]Dork bulunamadi: {args.id}[/red]")
            return 1
        if args.json_output:
            print_json({"dork": dork.to_dict(), "issues": [i.__dict__ for i in validate_query(dork.query)]})
            return 0
        render_dorks_table(ctx.console, [dork], limit=1)
        ctx.console.print(f"[bold]Sorgu:[/bold] {dork.query}")
        ctx.console.print(f"[bold]Kaynak:[/bold] {dork.source} • [bold]Etiketler:[/bold] {', '.join(dork.tags) or '-'}")
        ctx.console.print(f"[bold]Profiller:[/bold] {', '.join(dork.profiles)}")
        if dork.description:
            ctx.console.print(f"[bold]Aciklama:[/bold] {dork.description}")
        ctx.console.print(f"[bold]Google:[/bold] {search_url(dork.query, 'google')}")
        ctx.console.print("[bold]Dogrulama:[/bold]")
        render_validation(ctx.console, dork.query)
        return 0
    if sub == "update":
        if args.sites_only:
            args.sites = True
        if not args.sites_only:
            ctx.console.print("[*] GHDB (exploit-db) indiriliyor...", style="cyan")
            try:
                count = catalog.update_ghdb()
                ctx.console.print(f"[green][+] GHDB guncellendi: {count} dork -> {cfg.ghdb_path}[/green]")
            except Exception as exc:
                ctx.console.print(f"[red][!] GHDB guncellenemedi: {exc}[/red]")
                if not args.sites:
                    return 1
        if args.sites:
            ctx.console.print("[*] SiteDorks WorldWide.csv indiriliyor...", style="cyan")
            try:
                count = fetch_sitedorks(cfg.sitedorks_path)
                ctx.console.print(f"[green][+] {count} site indirildi -> {cfg.sitedorks_path}[/green]")
            except Exception as exc:
                ctx.console.print(f"[red][!] Site listesi indirilemedi: {exc}[/red]")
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
            ctx.console.print(f"[green][+] {len(dorks)} dork yazildi: {path}[/green]")
        else:
            print(text, end="")
        return 0
    ctx.console.print("[red]Bilinmeyen dorks komutu.[/red]")
    return 2


def cmd_generate(args: argparse.Namespace, ctx: Ctx) -> int:
    keywords = [k for item in (args.keyword or []) for k in ([item] if isinstance(item, str) else item)]
    exts = [e.strip() for e in (args.ext or "").split(",") if e.strip()]
    items = generate_dorks(keywords, exts, target=args.target, limit=args.limit)
    if args.output:
        path = Path(args.output).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        if args.format == "json":
            path.write_text(json.dumps([it.to_dict() for it in items], ensure_ascii=False, indent=2), encoding="utf-8")
        else:
            path.write_text("\n".join(it.query for it in items) + "\n", encoding="utf-8")
        ctx.console.print(f"[green][+] {len(items)} dork uretildi: {path}[/green]")
        return 0
    if args.format == "txt" or args.json_output and args.format != "json":
        if args.json_output:
            print_json([it.to_dict() for it in items])
        else:
            for it in items:
                print(it.query)
        return 0
    if args.format == "json":
        print_json([it.to_dict() for it in items])
        return 0
    render_queries_table(ctx.console, items, limit=max(60, len(items)))
    ctx.console.print(f"[dim]{len(items)} dork uretildi.[/dim]")
    return 0


OPERATOR_HELP = [
    ("site:", "Belirli alan adi / alt alan adi", "site:example.com"),
    ("inurl:", "URL'de gecen ifade", "inurl:admin"),
    ("intitle:", "Sayfa basliginda gecen ifade", 'intitle:"index of"'),
    ("intext:", "Sayfa metninde gecen ifade", 'intext:"password"'),
    ("filetype: / ext:", "Dosya uzantisi", "filetype:pdf, ext:sql"),
    ('"..."', "Tam ifade eslesmesi", '"confidential report"'),
    ("| veya OR", "Alternatiflerden herhangi biri", "ext:env | ext:ini"),
    ("-", "Negasyon / dislama", "-site:github.com"),
    ("( )", "Gruplama", '(site:a.com OR site:b.com)'),
    ("before: / after:", "Tarih araligi (YYYY-MM-DD)", "after:2025-01-01"),
    ("AROUND(n)", "Yakinlik aramasi", "admin AROUND(3) login"),
    ("source: / inanchor:", "Kaynak / baglanti metni", 'inanchor:"giris"'),
]


def _load_domain_list(args: argparse.Namespace) -> list[str]:
    domains: list[str] = []

    def add(raw: str) -> None:
        domain = normalize_domain(raw)
        if domain and domain not in domains:
            domains.append(domain)

    for raw in getattr(args, "domain", None) or []:
        add(raw)
    file_path = getattr(args, "file", None)
    if file_path:
        path = Path(file_path).expanduser()
        if not path.exists():
            raise FileNotFoundError(f"Domain dosyasi bulunamadi: {path}")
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
        ctx.console.print(f"[red]{exc}[/red]")
        return 2
    if not domains:
        ctx.console.print("[red]Gecerli bir alan adi girin: -d example.com veya -f domains.txt[/red]")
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
    written: list[str] = []
    keyword_args = dict(
        live=not bool(getattr(args, "no_live", False)),
        timeout=float(getattr(args, "timeout", None) or ctx.cfg.get("general.timeout", 8) or 8),
        workers=int(getattr(args, "workers", None) or 8),
        max_hosts=int(getattr(args, "max_hosts", 0) or 0),
        check_shodan=not bool(getattr(args, "no_shodan", False)),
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
            written.append(str(path))
        if not json_mode:
            render_recon(ctx.console, data)
            if path is not None:
                ctx.console.print(f"[green][+] Recon JSON: {path}[/green]")
    if json_mode:
        print_json(results[0] if len(results) == 1 else results)
    return 0


def cmd_subdomains(args: argparse.Namespace, ctx: Ctx) -> int:
    """Yalnizca alt alan adi + DNS kesfi (HTTP/SHODAN olmadan)."""
    args.no_live = True
    args.no_shodan = True
    return cmd_recon(args, ctx)


def cmd_build(args: argparse.Namespace, ctx: Ctx) -> int:
    """Operator tabanli dork olusturucu ve yazim varyantlari."""
    if getattr(args, "list_operators", False):
        if args.json_output:
            print_json([{"operator": op, "description": desc, "example": ex} for op, desc, ex in OPERATOR_HELP])
            return 0
        table = Table(title="Desteklenen Dork Operatorleri", header_style="bold cyan", expand=True)
        table.add_column("Operator", style="bold cyan", no_wrap=True)
        table.add_column("Aciklama", ratio=2)
        table.add_column("Ornek", ratio=2)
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
        ctx.console.print("[red]En az bir operator veya terim gerekli. Ornek: dorkhit build -t example.com --inurl admin --filetype env[/red]")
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
        ctx.console.print(f"[green][+] {len(queries)} sorgu yazildi: {path}[/green]")
        return 0
    if args.json_output or fmt == "json":
        print_json({"query": query, "variants": variants, "queries": queries,
                    "issues": [i.__dict__ for i in issues]})
        return 0
    if fmt == "txt":
        for item in queries:
            print(item)
        return 0
    table = Table(title="Olusturulan Dork", header_style="bold cyan", expand=True)
    table.add_column("#", justify="right", style="dim", width=4)
    table.add_column("Sorgu", ratio=5, overflow="fold")
    table.add_column("Turu", width=12)
    for idx, item in enumerate(queries, start=1):
        table.add_row(str(idx), item, "ana sorgu" if item == query else "varyant")
    ctx.console.print(table)
    for issue in issues:
        color = {"error": "red", "warning": "yellow", "info": "cyan"}.get(issue.level, "white")
        ctx.console.print(f"[{color}]{issue.level}:[/{color}] {issue.message}")
    ctx.console.print(f"[dim]Google: {search_url(query, 'google')}[/dim]")
    return 0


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
                out_dir = str(ctx.cfg.reports_dir / f"scan-{scan_id}")
                files = export_scan(store, scan_id, out_dir, [fmt])
        if args.json_output:
            print_json({"scan_id": scan_id, "files": files})
        else:
            ctx.console.print(f"[green][+] Tarama #{scan_id} raporu hazir:[/green]")
            for path in files:
                ctx.console.print(f"  • {path}")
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
                                 source_kind=args.source_kind, limit=args.limit if args.limit and args.limit > 0 else None)
        if args.json_output:
            print_json({"scan_id": scan_id, "count": len(rows), "results": rows})
        elif args.urls_only:
            for row in rows:
                print(row.get("url") or "")
        else:
            render_results_table(ctx.console, rows, limit=max(len(rows), 1), show_snippet=args.snippets)
            ctx.console.print(f"[dim]Tarama #{scan_id} • {len(rows)} sonuc gosteriliyor[/dim]")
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
            ctx.console.print(Panel(json.dumps(cfg.masked_dict(), ensure_ascii=False, indent=2),
                                    title=str(cfg.config_file), border_style="cyan"))
        return 0
    if sub == "path":
        payload = {"home": str(cfg.home), "config": str(cfg.config_file), "database": str(cfg.db_path),
                   "cache": str(cfg.cache_dir), "reports": str(cfg.reports_dir), "ghdb": str(cfg.ghdb_path)}
        if args.json_output:
            print_json(payload)
        else:
            for key, value in payload.items():
                ctx.console.print(f"[bold]{key}:[/bold] {value}")
        return 0
    if sub == "get":
        if "." not in args.key:
            ctx.console.print("[red]Anahtar 'bolum.anahtar' biciminde olmali (ornek: general.engine)[/red]")
            return 2
        value = cfg.get(args.key)
        if args.json_output:
            print_json(value)
        else:
            print(value if not isinstance(value, (dict, list)) else json.dumps(value, ensure_ascii=False))
        return 0
    if sub == "set":
        if "." not in args.key or "=" not in args.key:
            ctx.console.print("[red]Kullanim: dorkhit config set bolum.anahtar=deger  (ornek: general.engine=duckduckgo)[/red]")
            return 2
        key, value = args.key.split("=", 1)
        section, _, name = key.partition(".")
        if not section or not name:
            ctx.console.print("[red]Anahtar 'bolum.anahtar=deger' biciminde olmali.[/red]")
            return 2
        if section not in cfg.data:
            ctx.console.print(f"[red]Bilinmeyen bolum: {section}. Gecerli bolumler: {', '.join(k for k, v in cfg.data.items() if isinstance(v, dict))}[/red]")
            return 2
        parsed_value = parse_set_value(value)
        cfg.set(key, parsed_value)
        cfg.save()
        ctx.console.print(f"[green][+] {key} = {parsed_value!r} kaydedildi -> {cfg.config_file}[/green]")
        return 0
    if sub == "init":
        if cfg.config_file.exists() and not args.force:
            ctx.console.print(f"[yellow]Config zaten var: {cfg.config_file} (uzerine yazmak icin --force)[/yellow]")
            return 0
        cfg.save()
        ctx.console.print(f"[green][+] Varsayilan config yazildi: {cfg.config_file}[/green]")
        return 0
    return 2


def cmd_sites(args: argparse.Namespace, ctx: Ctx) -> int:
    sub = args.sites_command
    if sub == "list":
        from .dorks.sites import SITE_CATEGORIES
        if args.json_output:
            print_json({k: len(v) for k, v in SITE_CATEGORIES.items()})
            return 0
        table = Table(title="Site Koleksiyonlari", header_style="bold cyan")
        table.add_column("Kategori")
        table.add_column("Site sayisi", justify="right")
        table.add_column("Ornekler", ratio=3, overflow="fold")
        for name in category_names():
            domains = SITE_CATEGORIES[name]
            table.add_row(name, str(len(domains)), ", ".join(domains[:5]) + (" ..." if len(domains) > 5 else ""))
        ctx.console.print(table)
        if ctx.cfg.sitedorks_path.exists():
            try:
                count = len(load_sites_file(ctx.cfg.sitedorks_path))
                ctx.console.print(f"[dim]Indirilmis SiteDorks listesi: {count} site ({ctx.cfg.sitedorks_path})[/dim]")
            except Exception:
                pass
        return 0
    if sub == "show":
        from .dorks.sites import SITE_CATEGORIES
        name = args.category.lower()
        if name == "sitedorks":
            if not ctx.cfg.sitedorks_path.exists():
                ctx.console.print("[red]sitedorks listesi yok. 'dorkhit dorks update --sites' calistirin.[/red]")
                return 1
            rows = load_sites_file(ctx.cfg.sitedorks_path)
            if args.json_output:
                print_json(rows)
            else:
                for domain, cat in rows[: args.limit if args.limit > 0 else None]:
                    print(f"{domain},{cat}")
            return 0
        if name not in SITE_CATEGORIES:
            ctx.console.print(f"[red]Bilinmeyen kategori: {name}. Gecerli: {', '.join(category_names())}[/red]")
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
            ctx.console.print(f"[green][+] {len(rows)} site okundu: {args.file}[/green]")
            cats: dict[str, int] = {}
            for _, cat in rows:
                cats[cat] = cats.get(cat, 0) + 1
            for cat, count in sorted(cats.items()):
                ctx.console.print(f"  • {cat}: {count}")
            ctx.console.print("[dim]Bu dosyayi 'dorkhit sitescan --site-file ...' ile kullanabilirsiniz.[/dim]")
        return 0
    return 2


def cmd_doctor(args: argparse.Namespace, ctx: Ctx) -> int:
    cfg = ctx.cfg
    import importlib.util
    import platform

    checks: list[dict[str, Any]] = []
    info = {
        "version": __version__, "python": platform.python_version(), "platform": platform.platform(),
        "workspace": str(cfg.home), "config": str(cfg.config_file), "database": str(cfg.db_path),
    }

    def has_module(name: str) -> bool:
        try:
            return importlib.util.find_spec(name) is not None
        except Exception:
            return False

    optional = {
        "playwright": has_module("playwright"),
        "curl_cffi": has_module("curl_cffi"),
        "socks (PySocks)": has_module("socks"),
    }
    keys = {
        "google_cse": bool(cfg.secret("keys.google_api_key") and cfg.secret("keys.google_cx")),
        "github_token": bool(cfg.secret("keys.github_token")),
        "shodan_api_key": bool(cfg.secret("keys.shodan_api_key")),
        "virustotal_api_key": bool(cfg.secret("keys.virustotal_api_key")),
        "otx_api_key": bool(cfg.secret("keys.otx_api_key")),
    }
    # Internet testi
    internet = False
    internet_detail = "kapali"
    if not args.offline:
        try:
            import requests
            response = requests.get("https://example.com", timeout=8, headers={"User-Agent": "DorkHit/1.0"})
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
            ctx.console.print(f"[red]Saglik kontrolu hatasi: {exc}[/red]")

    payload = {"info": info, "optional_deps": optional, "keys": keys,
               "internet": {"ok": internet, "detail": internet_detail},
               "engines": [h.to_dict() for h in healths]}
    if args.json_output:
        print_json(payload)
        return 0

    banner(ctx.console)
    table = Table(title="Sistem", header_style="bold cyan")
    table.add_column("Bilesen")
    table.add_column("Deger", ratio=3, overflow="fold")
    table.add_row("DorkHit", __version__)
    table.add_row("Python", info["python"])
    table.add_row("Calisma alani", info["workspace"])
    table.add_row("Config", f"{info['config']} ({'var' if cfg.config_file.exists() else 'yok'})")
    table.add_row("Veritabani", info["database"])
    table.add_row("Internet", f"{'OK' if internet else 'YOK'} ({internet_detail})")
    table.add_row("Opsiyonel paketler", ", ".join(f"{k}={'var' if v else 'yok'}" for k, v in optional.items()))
    table.add_row("API anahtarlari", ", ".join(f"{k}={'var' if v else 'yok'}" for k, v in keys.items()))
    ctx.console.print(table)
    if healths:
        render_health_table(ctx.console, healths)
    ctx.console.print(Panel(
        "Google icin en guvenilir yol: GOOGLE_API_KEY + GOOGLE_CX (ucretsiz CSE) veya "
        "'pip install playwright && playwright install chromium' + "
        "'dorkhit config set general.google_playwright=true'.\n"
        "Anahtar olmadan da DDG/Bing/SearX zinciri ve --deep arsiv kaynaklari calisir.\n"
        "GHDB: 'dorkhit dorks update' • Recon: 'dorkhit recon -d example.com'",
        title="Oneriler", border_style="cyan", expand=False,
    ))
    return 0


def cmd_engines(args: argparse.Namespace, ctx: Ctx) -> int:
    manager = EngineManager(ctx.cfg)
    if getattr(args, "reset", False):
        manager.reset_stats()
        info = manager.engine_info()
        if args.json_output:
            print_json({"reset": True, "stats_file": info["stats_file"]})
        else:
            ctx.console.print(f"[green][+] Motor guvenilirlik istatistikleri sifirlandi: {info['stats_file']}[/green]")
        return 0
    info = manager.engine_info()
    if args.json_output:
        print_json(info)
        return 0
    table = Table(
        title=f"Motorlar • mod={info['engine_mode']} • quality_top_n={info['quality_top_n']}",
        header_style="bold cyan",
    )
    table.add_column("#", justify="right", no_wrap=True)
    table.add_column("Motor", no_wrap=True)
    table.add_column("Skor", justify="right", no_wrap=True)
    table.add_column("Gecmis", ratio=1)
    table.add_column("Ort Sure", justify="right", no_wrap=True)
    table.add_column("Cooldown", justify="right", no_wrap=True)
    for row in info["engines"]:
        cool = f"{row['cooldown']} sn" if row["cooldown"] else "-"
        style = "green" if row["score"] >= 70 else ("yellow" if row["score"] >= 40 else "red")
        history = f"{row['runs']}/{row['success']}/{row['empty']}/{row['blocked']}/{row['errors']}"
        table.add_row(
            str(row["rank"]), row["engine"], f"[{style}]{row['score']:.1f}[/{style}]",
            history, f"{row['avg_elapsed']:.2f} sn" if row["runs"] else "-", cool,
        )
    ctx.console.print(table)
    ctx.console.print(f"[dim]Siralama: {' > '.join(info['ranking'])}[/dim]")
    ctx.console.print("[dim]Gecmis sutunu: calisma/basarili/bos/engel/hata • "
                      "'quality' ilk tierde en yuksek puanli motorlari paralel sorgular, sonuc yoksa alt tierlere duser.[/dim]")
    ctx.console.print(f"[dim]Istatistik dosyasi: {info['stats_file']}[/dim]")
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
    banner(ctx.console)
    store = _open_store(ctx.cfg)
    try:
        interactive_menu(ctx.cfg, ctx.console, store)
        return 0
    finally:
        store.close()


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dorkhit",
        description=f"DorkHit v{__version__} — {__tagline__}",
        epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"DorkHit {__version__}")
    add_global_flags(parser)
    sub = parser.add_subparsers(dest="command", metavar="KOMUT")

    def new_sub(name: str, help_text: str, **kwargs: Any) -> argparse.ArgumentParser:
        p = sub.add_parser(name, help=help_text, description=help_text, **kwargs)
        add_global_flags(p, suppress=True)
        return p

    # search
    p = new_sub("search", "Tek veya coklu dork sorgusu calistir (motor zinciri + istege bagli derin kaynaklar)")
    p.add_argument("-q", "--query", action="append", default=[], help="Dork sorgusu (birden fazla -q verilebilir; stdin de okunur)")
    add_run_options(p)
    p.set_defaults(func=cmd_search)

    # scan
    p = new_sub("scan", "Hedef alan adi/lar icin katalog tabanli toplu dork taramasi")
    p.add_argument("-t", "--target", action="append", default=[], metavar="ALANADI",
                   help="Hedef alan adi veya URL (birden fazla -t verilebilir)")
    p.add_argument("--target-file", default=None, metavar="DOSYA",
                   help="Hedef listesi: satir bazli metin, JSON dizi veya DorkHit recon JSON'u (alt alan adlariyla)")
    p.add_argument("--profile", default="bugbounty",
                   help="Dork profili: quick, bugbounty, osint, admin, exposed, creds, full, ghdb (varsayilan: bugbounty)")
    p.add_argument("--source", default="builtin", choices=["builtin", "custom", "ghdb", "all"],
                   help="Dork kaynagi (varsayilan: builtin)")
    p.add_argument("--category", default=None, help="Kategori filtresi (ornek: 'Yapilandirma & Sirlar')")
    p.add_argument("--tag", action="append", default=[], help="Etiket filtresi (birden fazla)")
    p.add_argument("--severity", default=None, choices=["low", "medium", "high", "critical"], help="Onem filtresi")
    p.add_argument("--dork-file", action="append", default=[], help="Ozel dork dosyasi (.txt/.json/.jsonl)")
    p.add_argument("-q", "--extra-query", action="append", default=[], help="Profile ek sorgu (hedefe site: ile uyarlanir)")
    p.add_argument("--dry-run", action="store_true", help="Sorgulari calistirmadan listele")
    add_run_options(p, target_mode=True)
    p.set_defaults(func=cmd_scan)

    # sitescan
    p = new_sub("sitescan", "SiteDorks tarzi: bir dork'u cok sayida sitede partiler halinde ara")
    p.add_argument("-q", "--query", required=True, help="Aranacak dork (ornek: '\"password\" filetype:pdf')")
    p.add_argument("--sites", default="all", help="Site kategorileri (virgulle) veya all: cloud,dev,paste,docs,social,forms,fin,ai,storage,orgs,comm,shortener,edu,tr; indirilen liste icin 'sitedorks'")
    p.add_argument("--site-file", default=None, help="Ek site listesi (CSV domain,kategori veya satir bazli)")
    p.add_argument("--batch", type=int, default=6, help="Sorgu basina site sayisi (varsayilan: 6)")
    p.add_argument("--dry-run", action="store_true", help="Sorgulari calistirmadan listele")
    add_run_options(p)
    p.set_defaults(func=cmd_sitescan)

    # dorks
    p = new_sub("dorks", "Dork katalogu: listele, ara, istatistik, GHDB guncelle, disa aktar")
    dsub = p.add_subparsers(dest="dorks_command", metavar="ALT_KOMUT")
    dp = dsub.add_parser("list", help="Dorklari listele")
    add_global_flags(dp, suppress=True)
    dp.add_argument("--profile", default=None)
    dp.add_argument("--category", default=None)
    dp.add_argument("--tag", action="append", default=[])
    dp.add_argument("--severity", default=None, choices=["low", "medium", "high", "critical"])
    dp.add_argument("--source", default="all", choices=["all", "builtin", "custom", "ghdb"])
    dp.add_argument("--search", default=None, help="Baslik/sorgu/kategori icinde metin ara")
    dp.add_argument("--limit", type=int, default=50)
    dp.add_argument("--json", dest="json_output", action="store_true")
    dp.set_defaults(func=cmd_dorks)
    dp = dsub.add_parser("stats", help="Katalog istatistikleri")
    add_global_flags(dp, suppress=True)
    dp.add_argument("--source", default="builtin", choices=["all", "builtin", "custom", "ghdb"])
    dp.add_argument("--json", dest="json_output", action="store_true")
    dp.set_defaults(func=cmd_dorks)
    dp = dsub.add_parser("show", help="Tek dork detayi ve dogrulama")
    add_global_flags(dp, suppress=True)
    dp.add_argument("id", help="Dork kimligi (ornek: DH-010 veya GHDB-2)")
    dp.add_argument("--json", dest="json_output", action="store_true")
    dp.set_defaults(func=cmd_dorks)
    dp = dsub.add_parser("update", help="GHDB (ve istege bagli SiteDorks listesi) guncelle")
    add_global_flags(dp, suppress=True)
    dp.add_argument("--sites", action="store_true", help="SiteDorks WorldWide.csv de indirilsin")
    dp.add_argument("--sites-only", action="store_true", help="Yalnizca site listesini indir")
    dp.set_defaults(func=cmd_dorks)
    dp = dsub.add_parser("export", help="Dorklari dosyaya aktar (txt/json/jsonl)")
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

    # generate
    p = new_sub("generate", "Anahtar kelime/uzanti/hedeften otomatik dork seti uret")
    p.add_argument("-t", "--target", default=None, help="Hedef alan adi (site: ile eklenir)")
    p.add_argument("-k", "--keyword", action="append", required=True, help="Anahtar kelime (birden fazla verilebilir)")
    p.add_argument("--ext", default="", help="Virgulle ayrilmis dosya uzantilari (pdf,docx,xlsx...)")
    p.add_argument("--limit", type=int, default=100, help="Uretilecek maksimum dork (varsayilan: 100)")
    p.add_argument("--format", default=None, choices=["txt", "json", "table"], help="Cikti bicimi")
    p.add_argument("--json", dest="json_output", action="store_true")
    p.add_argument("-o", "--output", default=None, help="Cikti dosyasi")
    p.set_defaults(func=cmd_generate)

    # build (dork olusturucu)
    p = new_sub("build", "Operatorlerden dork olustur ve yazim varyantlari uret", aliases=["query", "builder"])
    p.add_argument("-t", "--target", default=None, help="Hedef alan adi (site: olarak eklenir)")
    p.add_argument("--site", action="append", default=[], help="site: degeri (birden fazla)")
    p.add_argument("--inurl", action="append", default=[], help="inurl: degeri")
    p.add_argument("--intitle", action="append", default=[], help="intitle: degeri")
    p.add_argument("--intext", action="append", default=[], help="intext: degeri")
    p.add_argument("--filetype", action="append", default=[], help="Dosya uzantisi (virgulle birden fazla: pdf,docx)")
    p.add_argument("--term", action="append", default=[], help="Serbest anahtar kelime")
    p.add_argument("--phrase", action="append", default=[], help="Tam ifade (tirnaklanir)")
    p.add_argument("--or-term", dest="or_term", action="append", default=[], help="OR alternatifi (birden fazla verilebilir)")
    p.add_argument("--exclude", action="append", default=[], help="Disharida tutulacak alan adi/terim")
    p.add_argument("--before", default=None, metavar="YYYY-MM-DD", help="before: tarih filtresi")
    p.add_argument("--after", default=None, metavar="YYYY-MM-DD", help="after: tarih filtresi")
    p.add_argument("--extra", action="append", default=[], help="Ham operator/terim (ornek: 'AROUND(3)')")
    p.add_argument("--variants", nargs="?", type=int, const=5, default=0, metavar="N",
                   help="Ayni anlama gelen yazim varyantlari uret (varsayilan 5)")
    p.add_argument("--only-variants", action="store_true", help="Yalnizca varyantlari yazdir")
    p.add_argument("--list-operators", action="store_true", help="Desteklenen operator referansini goster")
    p.add_argument("--format", default="table", choices=["table", "txt", "json"], help="Cikti bicimi")
    p.add_argument("--json", dest="json_output", action="store_true")
    p.add_argument("-o", "--output", default=None, help="Cikti dosyasi")
    p.set_defaults(func=cmd_build)

    # recon
    p = new_sub("recon", "Hedef kesfi: coklu kaynak alt alan adlari, DoH DNS, canli hostlar, teknoloji, Shodan InternetDB")
    p.add_argument("-d", "--domain", action="append", default=[], metavar="ALANADI", help="Hedef alan adi (birden fazla verilebilir)")
    p.add_argument("-f", "--file", default=None, metavar="DOSYA", help="Hedef alan adi listesi dosyasi")
    p.add_argument("--no-live", action="store_true", help="Canli HTTP taramasini atla (alt alan adi + DNS kesfi)")
    p.add_argument("--no-shodan", action="store_true", help="Shodan InternetDB sorgusunu atla")
    p.add_argument("--no-doh", action="store_true", help="DoH DNS cozumlemesini ve apex DNS kayitlarini atla")
    p.add_argument("--brute", action="store_true", help="Kelime listesi ile aktif alt alan adi brute-force (DoH)")
    p.add_argument("--wordlist", default=None, metavar="DOSYA", help="Brute-force kelime listesi (varsayilan: yerlesik liste)")
    p.add_argument("--sources", default=None, metavar="LISTE",
                   help="Pasif kaynaklar: certspotter,crtsh,hackertarget,rapiddns,urlscan,wayback,subdomaincenter,commoncrawl,virustotal,otx,shodan veya all")
    p.add_argument("--search-subs", action="store_true",
                   help="Arama motoru dork'lariyla da (site:*.domain) alt alan adi topla (yavas olabilir)")
    p.add_argument("--workers", type=int, default=8, help="Paralel HTTP/brute is parcacigi (varsayilan: 8)")
    p.add_argument("--timeout", type=float, default=None, help="Zaman asimi (saniye)")
    p.add_argument("--max-hosts", type=int, default=0, help="HTTP ile taranacak en fazla host (0=sinirsiz)")
    p.add_argument("--max-dns-hosts", type=int, default=250, help="DoH ile cozulecek en fazla host (varsayilan: 250)")
    p.add_argument("-o", "--output", default=None, help="JSON cikti dosyasi (coklu hedefte dizin veya {domain} iceren yol)")
    p.add_argument("--json", dest="json_output", action="store_true")
    p.set_defaults(func=cmd_recon)

    # subdomains (recon'un yalnizca alt alan adi + DNS modu)
    p = new_sub("subdomains", "Alt alan adi kesfi: pasif kaynaklar + DoH + istege bagli brute-force")
    p.add_argument("-d", "--domain", action="append", default=[], metavar="ALANADI", help="Hedef alan adi (birden fazla verilebilir)")
    p.add_argument("-f", "--file", default=None, metavar="DOSYA", help="Hedef alan adi listesi dosyasi")
    p.add_argument("--brute", action="store_true", help="Kelime listesi ile aktif brute-force (DoH)")
    p.add_argument("--wordlist", default=None, metavar="DOSYA", help="Brute-force kelime listesi")
    p.add_argument("--sources", default=None, metavar="LISTE",
                   help="Pasif kaynaklar: certspotter,crtsh,hackertarget,rapiddns,urlscan,wayback,subdomaincenter,commoncrawl,virustotal,otx,shodan veya all")
    p.add_argument("--search-subs", action="store_true", help="Arama motoru dork'lariyla da alt alan adi topla")
    p.add_argument("--no-doh", action="store_true", help="DoH DNS cozumlemesini atla")
    p.add_argument("--workers", type=int, default=16, help="Brute-force paralellik (varsayilan: 16)")
    p.add_argument("--timeout", type=float, default=None, help="Zaman asimi (saniye)")
    p.add_argument("--max-dns-hosts", type=int, default=250, help="DoH ile cozulecek en fazla host")
    p.add_argument("-o", "--output", default=None, help="JSON cikti dosyasi")
    p.add_argument("--json", dest="json_output", action="store_true")
    p.set_defaults(func=cmd_subdomains)

    # report
    p = new_sub("report", "Kayitli bir taramanin raporunu uret (html/json/csv/md/txt/jsonl)")
    p.add_argument("scan", nargs="?", default="last", help="Tarama ID'si veya 'last' (varsayilan)")
    p.add_argument("-f", "--format", default=None, help="Tek format: html,json,jsonl,csv,md,txt (varsayilan: html)")
    p.add_argument("--formats", default=None, help="Virgulle ayrilmis coklu format veya all")
    p.add_argument("-o", "--output", default=None, help="Cikti dosyasi (tek format) veya dizin (coklu format)")
    p.add_argument("--open", action="store_true", help="HTML raporu tarayicida ac")
    p.add_argument("--json", dest="json_output", action="store_true")
    p.set_defaults(func=cmd_report)

    # results
    p = new_sub("results", "Kayitli taramanin sonuclarini listele/filtrele")
    p.add_argument("scan", nargs="?", default="last", help="Tarama ID'si veya 'last'")
    p.add_argument("--limit", type=int, default=50, help="Gosterilecek sonuc sayisi (0=sinirsiz)")
    p.add_argument("--engine", default=None, help="Motor/kaynak filtresi (google, duckduckgo, wayback, urlscan...)")
    p.add_argument("--domain", default=None, help="Domain filtresi")
    p.add_argument("--status", default=None, help="Dogrulama filtresi: live, unverified veya HTTP kodu (200, 403...)")
    p.add_argument("--source-kind", default=None, help="Kaynak turu: search, archive, index, code")
    p.add_argument("--urls-only", action="store_true", help="Yalnizca URL'leri yazdir")
    p.add_argument("--snippets", action="store_true", help="Ozetleri de goster")
    p.add_argument("--json", dest="json_output", action="store_true")
    p.set_defaults(func=cmd_results)

    # scans
    p = new_sub("scans", "Gecmis taramalari listele")
    p.add_argument("--limit", type=int, default=20)
    p.add_argument("--json", dest="json_output", action="store_true")
    p.set_defaults(func=cmd_scans)

    # config
    p = new_sub("config", "Yapilandirmayi goruntule/degistir (config.toml)")
    csub = p.add_subparsers(dest="config_command", metavar="ALT_KOMUT")
    cp = csub.add_parser("show", help="Maskelenmis yapilandirmayi goster")
    add_global_flags(cp, suppress=True)
    cp.add_argument("--json", dest="json_output", action="store_true")
    cp.set_defaults(func=cmd_config)
    cp = csub.add_parser("path", help="Calisma alani yollarini goster")
    add_global_flags(cp, suppress=True)
    cp.add_argument("--json", dest="json_output", action="store_true")
    cp.set_defaults(func=cmd_config)
    cp = csub.add_parser("get", help="Tek ayari oku")
    add_global_flags(cp, suppress=True)
    cp.add_argument("key")
    cp.add_argument("--json", dest="json_output", action="store_true")
    cp.set_defaults(func=cmd_config)
    cp = csub.add_parser("set", help="Ayar yaz: bolum.anahtar=deger")
    add_global_flags(cp, suppress=True)
    cp.add_argument("key", help="ornek: general.engine=duckduckgo veya keys.google_api_key=...")
    cp.set_defaults(func=cmd_config)
    cp = csub.add_parser("init", help="Varsayilan config dosyasini olustur")
    add_global_flags(cp, suppress=True)
    cp.add_argument("--force", action="store_true")
    cp.set_defaults(func=cmd_config)
    p.set_defaults(func=lambda args, ctx: (p.print_help(), 0)[1])

    # sites
    p = new_sub("sites", "Site koleksiyonlari (SiteDorks tarzi)")
    ssub = p.add_subparsers(dest="sites_command", metavar="ALT_KOMUT")
    sp = ssub.add_parser("list", help="Kategorileri listele")
    add_global_flags(sp, suppress=True)
    sp.add_argument("--json", dest="json_output", action="store_true")
    sp.set_defaults(func=cmd_sites)
    sp = ssub.add_parser("show", help="Kategorideki siteleri goster")
    add_global_flags(sp, suppress=True)
    sp.add_argument("category")
    sp.add_argument("--limit", type=int, default=200)
    sp.add_argument("--json", dest="json_output", action="store_true")
    sp.set_defaults(func=cmd_sites)
    sp = ssub.add_parser("import", help="Site dosyasini dogrula/ozetle")
    add_global_flags(sp, suppress=True)
    sp.add_argument("file")
    sp.add_argument("--json", dest="json_output", action="store_true")
    sp.set_defaults(func=cmd_sites)
    p.set_defaults(func=lambda args, ctx: (p.print_help(), 0)[1])

    # engines
    p = new_sub("engines", "Motor guvenilirlik puanlari, gecmis istatistikler ve kalite siralamasi")
    p.add_argument("--json", dest="json_output", action="store_true")
    p.add_argument("--reset", action="store_true", help="Guvenilirlik istatistiklerini sifirla")
    p.set_defaults(func=cmd_engines)

    # doctor
    p = new_sub("doctor", "Sistem, bagimlilik, API anahtari ve motor saglik kontrolu")
    p.add_argument("--offline", action="store_true", help="Ag testlerini atla")
    p.add_argument("--json", dest="json_output", action="store_true")
    p.set_defaults(func=cmd_doctor)

    # web
    p = new_sub("web", "Canli web panosu (tarama surerken otomatik yenilenen HTML)")
    p.add_argument("--scan", default="last", help="Tarama ID'si veya 'last'")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8787)
    p.set_defaults(func=cmd_web)

    # tui
    p = new_sub("tui", "Etkilesimli menuyu baslat")
    p.add_argument("--no-banner", action="store_true")
    p.set_defaults(func=cmd_tui)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        # Etkilesimli terminalde menuyu ac, degilse yardim goster.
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
        ctx.console.print("\n[yellow]Iptal edildi.[/yellow]")
        return 130
    except (ValueError, FileNotFoundError, RuntimeError) as exc:
        if getattr(args, "debug", False):
            traceback.print_exc()
        ctx.console.print(f"[red][!] {exc}[/red]")
        return 1
    except Exception as exc:  # pragma: no cover
        if getattr(args, "debug", False):
            traceback.print_exc()
        ctx.console.print(f"[red][!] Beklenmeyen hata: {type(exc).__name__}: {exc}[/red]")
        ctx.console.print("[dim]--debug ile ayrintili iz kopyasi alin.[/dim]")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
