"""Rich tabanli konsol arayuz yardimcilari."""

from __future__ import annotations

import json
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __tagline__, __version__
from .models import Dork, EngineHealth, QueryItem
from .query import QueryIssue, validate_query
from .report import SEVERITY_STYLE, engine_labels
from .utils import human_duration, truncate

BANNER = r"""
 ____             _   _ _   _ _   _
|  _ \  ___  _ __| | | | | | (_) |_
| | | |/ _ \| '__| |_| | |_| | | __|
| |_| | (_) | |  |  _  |  _  | | |_
|____/ \___/|_|  |_| |_|_| |_|_|\__|
"""


def banner(console: Console) -> None:
    text = Text(BANNER.strip("\n"), style="bold cyan")
    text.append(f"\n  v{__version__} • {__tagline__}\n", style="white")
    console.print(Panel(text, border_style="cyan", expand=False, padding=(0, 3)))


def render_dorks_table(console: Console, dorks: list[Dork], *, limit: int = 60, show_query: bool = True) -> None:
    if not dorks:
        console.print("[yellow]Eslesen dork yok.[/yellow]")
        return
    table = Table(header_style="bold cyan", expand=True)
    table.add_column("ID", no_wrap=True, style="dim")
    table.add_column("Kategori", ratio=2, overflow="fold")
    table.add_column("Baslik / Sorgu", ratio=5, overflow="fold")
    table.add_column("Mod", width=7)
    table.add_column("Onem", width=8)
    for dork in dorks[:limit]:
        if dork.source == "ghdb" or dork.title == dork.query:
            cell = Text(dork.query, style="cyan")
        elif show_query:
            cell = Text(dork.title, style="bold")
            cell.append("\n" + dork.query, style="cyan")
        else:
            cell = Text(dork.title, style="bold")
        style = SEVERITY_STYLE.get(dork.severity, "white")
        table.add_row(dork.id, dork.category, cell, dork.mode, f"[{style}]{dork.severity}[/{style}]")
    console.print(table)
    if len(dorks) > limit:
        console.print(f"[dim]... ve {len(dorks) - limit} dork daha (--limit ile artirin).[/dim]")


def render_queries_table(console: Console, items: list[QueryItem], *, limit: int = 60) -> None:
    table = Table(header_style="bold cyan", expand=True)
    table.add_column("#", justify="right", style="dim", width=4)
    table.add_column("Sorgu", ratio=5, overflow="fold")
    table.add_column("Kategori", ratio=2, overflow="fold")
    table.add_column("Onem", width=8)
    for idx, item in enumerate(items[:limit], start=1):
        style = SEVERITY_STYLE.get(item.severity, "white")
        table.add_row(str(idx), item.query, item.category, f"[{style}]{item.severity}[/{style}]")
    console.print(table)
    if len(items) > limit:
        console.print(f"[dim]... ve {len(items) - limit} sorgu daha.[/dim]")


def render_health_table(console: Console, healths: list[EngineHealth]) -> None:
    table = Table(header_style="bold cyan", title="Motor Saglik Kontrolu")
    table.add_column("Motor")
    table.add_column("Durum", justify="center")
    table.add_column("Sonuc", justify="right")
    table.add_column("Sure", justify="right")
    table.add_column("Detay", ratio=3, overflow="fold")
    for health in healths:
        if health.ok:
            state = "[green]AKTIF[/green]"
        elif health.blocked:
            state = "[yellow]ENGELLI[/yellow]"
        else:
            state = "[red]HATA[/red]"
        table.add_row(health.engine, state, str(health.results), human_duration(health.elapsed), health.detail or "-")
    console.print(table)


def render_recon(console: Console, data: dict[str, Any]) -> None:
    source_bits = []
    for name, info in (data.get("sources") or {}).items():
        if isinstance(info, dict):
            status = info.get("status", "")
            mark = "✓" if status == "ok" else ("•" if status == "empty" else ("–" if status == "skipped" else "✗"))
            source_bits.append(f"{name}:{info.get('count', 0)}{mark}")
    brute = data.get("bruteforce") or {}
    brute_text = ""
    if brute.get("enabled"):
        brute_text = f"\n[bold]Brute-force:[/bold] {brute.get('found', 0)} bulundu / {brute.get('checked', 0)} denendi (liste: {brute.get('wordlist_size', 0)})"
    wildcard = data.get("wildcard") or {}
    wildcard_text = ""
    if wildcard.get("detected"):
        wildcard_text = f"\n[bold]Wildcard DNS:[/bold] [yellow]var[/yellow] ({', '.join(wildcard.get('ips') or wildcard.get('cnames') or [])})"
    search_info = data.get("search_subs") or {}
    search_text = ""
    if search_info.get("enabled"):
        search_text = f"\n[bold]Arama dork'lari:[/bold] {search_info.get('found', 0)} host"
    console.print(Panel(
        f"[bold]Hedef:[/bold] {data.get('domain')}\n"
        f"[bold]Alt alan adi:[/bold] {data.get('subdomain_count', 0)} "
        f"(kaynak: {data.get('subdomain_source') or '-'})\n"
        f"[bold]Canli host:[/bold] {data.get('live_count', 0)}/{sum(1 for h in (data.get('hosts') or []) if h.get('status_code'))}"
        + brute_text + wildcard_text + search_text
        + (f"\n[dim]Kaynak durumlari: {' | '.join(source_bits)}[/dim]" if source_bits else ""),
        title="Recon Ozeti", border_style="cyan", expand=False,
    ))
    if data.get("notes"):
        console.print("[yellow]" + "; ".join(data["notes"]) + "[/yellow]")

    dns = data.get("dns") or {}
    if dns:
        dns_lines = []
        for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT"):
            values = dns.get(rtype) or []
            if values:
                dns_lines.append(f"[bold]{rtype}:[/bold] {', '.join(str(v) for v in values[:6])}"
                                 + (f" (+{len(values) - 6})" if len(values) > 6 else ""))
        if dns_lines:
            console.print(Panel("\n".join(dns_lines), title="Apex DNS Kayitlari (DoH)", border_style="cyan", expand=False))

    details = data.get("subdomain_details") or []
    if details:
        table = Table(title=f"Alt Alan Adlari ({len(details)})", header_style="bold cyan", expand=True)
        table.add_column("Host", ratio=3, overflow="fold")
        table.add_column("Kaynaklar", ratio=2, overflow="fold")
        table.add_column("IP / CNAME", ratio=3, overflow="fold")
        table.add_column("Takeover", width=9, justify="center")
        for item in details[:80]:
            addrs = list(item.get("ips") or []) or list(item.get("cnames") or [])
            addr = ", ".join(addrs[:3]) + (f" (+{len(addrs) - 3})" if len(addrs) > 3 else "") if addrs else "-"
            flag = ""
            if item.get("takeover_candidate"):
                flag = f"[bold red]⚠ {truncate(item.get('takeover_service') or 'aday', 12)}[/bold red]"
            table.add_row(item.get("host", ""), ", ".join(item.get("sources") or []) or "-", addr, flag or "-")
        console.print(table)
        if len(details) > 80:
            console.print(f"[dim]... ve {len(details) - 80} alt alan adi daha (JSON ciktisinda tamami var).[/dim]")

    hosts = data.get("hosts") or []
    if hosts:
        table = Table(title="Canli Host Taramasi", header_style="bold cyan", expand=True)
        table.add_column("Host", ratio=2, overflow="fold")
        table.add_column("Durum", width=6, justify="right")
        table.add_column("Baslik", ratio=3, overflow="fold")
        table.add_column("IP", width=15)
        table.add_column("Sunucu", ratio=1, overflow="fold")
        table.add_column("Teknoloji", ratio=2, overflow="fold")
        shown = 0
        for item in hosts:
            if not item.get("status_code"):
                continue
            code = int(item["status_code"])
            color = "green" if 200 <= code < 400 else "yellow" if code < 500 else "red"
            tech = ", ".join(item.get("tech") or []) or "-"
            takeover = f" [bold red]⚠{item.get('takeover_service') or 'takeover'}[/bold red]" if item.get("takeover_candidate") else ""
            table.add_row(item["host"], f"[{color}]{code}[/{color}]", truncate(item.get("page_title") or "-", 60),
                          item.get("ip") or "-", truncate(item.get("server") or "-", 24),
                          truncate(tech, 48) + takeover)
            shown += 1
            if shown >= 60:
                break
        if shown:
            console.print(table)
    shodan = data.get("shodan") or {}
    if shodan:
        table = Table(title="Shodan InternetDB (ucretsiz)", header_style="bold cyan", expand=True)
        table.add_column("IP")
        table.add_column("Acik Portlar", ratio=2, overflow="fold")
        table.add_column("Etiketler")
        table.add_column("Zafiyetler", ratio=2, overflow="fold")
        for ip, info in shodan.items():
            table.add_row(ip, ", ".join(str(p) for p in info.get("ports") or []) or "-",
                          ", ".join(info.get("tags") or []) or "-", ", ".join(info.get("vulns") or []) or "-")
        console.print(table)


def render_validation(console: Console, query: str) -> list[QueryIssue]:
    issues = validate_query(query)
    if not issues:
        console.print("[green]Sorgu gecerli.[/green]")
        return issues
    colors = {"error": "red", "warning": "yellow", "info": "cyan"}
    for issue in issues:
        console.print(f"[{colors.get(issue.level, 'white')}]{issue.level}:[/{colors.get(issue.level, 'white')}] {issue.message}")
    return issues


def print_json(payload: Any) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2, default=str))
