"""Raporlama: konsol tablolari ve JSON/JSONL/CSV/TXT/Markdown/HTML ciktilari."""

from __future__ import annotations

import csv
import html as html_lib
import json
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .query import search_url
from .utils import human_duration, truncate

SEVERITY_STYLE = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan"}
STATUS_STYLES = {
    "running": "yellow", "done": "green", "completed": "green", "interrupted": "magenta",
    "error": "red", "blocked": "red", "pending": "dim",
}


# ---------------------------------------------------------------------------
# Rapor verisi
# ---------------------------------------------------------------------------
def _iso(ts: float | None) -> str:
    if not ts:
        return ""
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def engine_labels(result: dict[str, Any]) -> list[str]:
    meta = result.get("metadata") or {}
    labels = list(meta.get("seen_in") or [])
    if not labels:
        labels = [result.get("engine") or "unknown"]
    elif result.get("engine") and result["engine"] not in labels:
        labels.insert(0, result["engine"])
    return labels


def build_report_data(store, scan_id: int) -> dict[str, Any]:
    scan = store.get_scan(scan_id)
    if scan is None:
        raise ValueError(f"Tarama bulunamadi: #{scan_id}")
    queries = store.get_queries(scan_id)
    results = store.get_results(scan_id)
    events = store.get_events(scan_id, limit=2000)

    engine_counter: Counter[str] = Counter()
    source_counter: Counter[str] = Counter()
    filetype_counter: Counter[str] = Counter()
    domain_counter: Counter[str] = Counter()
    status_counter: Counter[str] = Counter()
    for item in results:
        for label in engine_labels(item):
            engine_counter[label] += 1
        source_counter[item.get("source_kind") or "search"] += 1
        if item.get("filetype"):
            filetype_counter[item["filetype"]] += 1
        if item.get("domain"):
            domain_counter[item["domain"]] += 1
        if item.get("verified_at"):
            code = item.get("status_code")
            if code and 200 <= int(code) < 400:
                status_counter["live"] += 1
            elif code is None:
                status_counter["unreachable"] += 1
            else:
                status_counter["dead"] += 1
        else:
            status_counter["unverified"] += 1

    event_counter = Counter((e.get("kind") or "info") for e in events)
    query_counter = Counter((q.get("status") or "pending") for q in queries)
    categories: Counter[str] = Counter()
    for q in queries:
        categories[q.get("category") or "Genel"] += int(q.get("result_count") or 0)
    done_statuses = {"done", "blocked", "error", "skipped"}

    stats = {
        "unique_results": len(results),
        "queries_total": len(queries),
        "queries_done": int(sum(v for k, v in query_counter.items() if k in done_statuses)),
        "query_status": dict(query_counter),
        "engines": dict(engine_counter.most_common()),
        "source_kinds": dict(source_counter),
        "filetypes": dict(filetype_counter.most_common(15)),
        "top_domains": dict(domain_counter.most_common(15)),
        "verification": dict(status_counter),
        "events": dict(event_counter),
        "blocked_events": int(event_counter.get("blocked", 0)),
        "categories": dict(categories.most_common()),
    }
    if scan.get("stats"):
        stats.update({k: v for k, v in scan["stats"].items() if k in ("elapsed", "started_at")})
    return {"scan": scan, "queries": queries, "results": results, "events": events, "stats": stats}


# ---------------------------------------------------------------------------
# Konsol ciktilari
# ---------------------------------------------------------------------------
def render_scan_summary(console: Console, data: dict[str, Any]) -> None:
    scan = data["scan"]
    stats = data["stats"]
    status = scan.get("status", "")
    style = STATUS_STYLES.get(status, "white")
    title = f"Tarama #{scan.get('id')} • {scan.get('kind', '')}"
    if scan.get("target"):
        title += f" • {scan['target']}"
    lines = [
        f"[bold]Durum:[/bold] [{style}]{status}[/{style}]    "
        f"[bold]Profil:[/bold] {scan.get('profile') or '-'}    "
        f"[bold]Baslangic:[/bold] {_iso(scan.get('created_at'))}",
        f"[bold]Benzersiz sonuc:[/bold] {stats.get('unique_results', 0)}    "
        f"[bold]Sorgu:[/bold] {stats.get('queries_done', 0)}/{stats.get('queries_total', 0)}    "
        f"[bold]Engel olayi:[/bold] {stats.get('blocked_events', 0)}",
    ]
    if stats.get("engines"):
        engines = ", ".join(f"{k}: {v}" for k, v in stats["engines"].items())
        lines.append(f"[bold]Motor/kaynak dagilimi:[/bold] {engines}")
    if stats.get("verification"):
        ver = ", ".join(f"{k}={v}" for k, v in stats["verification"].items())
        lines.append(f"[bold]Dogrulama:[/bold] {ver}")
    console.print(Panel("\n".join(lines), title=title, border_style="cyan", expand=False))


def render_results_table(console: Console, results: list[dict[str, Any]], *, limit: int = 40, show_snippet: bool = False) -> None:
    if not results:
        console.print("[yellow]Sonuc yok.[/yellow]")
        return
    table = Table(show_lines=False, header_style="bold cyan", expand=True)
    table.add_column("#", justify="right", style="dim", width=4)
    table.add_column("Sonuc", ratio=4, overflow="fold")
    table.add_column("Motor / Kaynak", ratio=2, overflow="fold")
    table.add_column("Tur", width=8)
    table.add_column("Durum", width=8, justify="center")
    for idx, item in enumerate(results[:limit], start=1):
        title = item.get("title") or item.get("page_title") or "(baslik yok)"
        url = item.get("url") or ""
        text = Text()
        text.append(str(title)[:140], style="bold")
        text.append("\n" + str(url)[:160], style="blue")
        if show_snippet and item.get("snippet"):
            text.append("\n" + str(item["snippet"])[:220], style="dim")
        labels = ", ".join(engine_labels(item))
        kind = item.get("source_kind") or "search"
        engine_cell = f"{labels}\n[dim]{kind}[/dim]"
        code = item.get("status_code")
        if item.get("verified_at"):
            status_cell = f"[green]{code}[/green]" if code and 200 <= int(code) < 400 else f"[red]{code or 'hata'}[/red]"
        else:
            status_cell = "[dim]-[/dim]"
        table.add_row(str(idx), text, engine_cell, item.get("filetype") or "-", status_cell)
    console.print(table)
    if len(results) > limit:
        console.print(f"[dim]... ve {len(results) - limit} sonuc daha (tamami rapor dosyasinda / --limit ile artirin).[/dim]")


def render_events(console: Console, events: list[dict[str, Any]], limit: int = 25) -> None:
    interesting = [e for e in events if e.get("kind") in ("blocked", "error", "fallback")]
    if not interesting:
        return
    console.print("[bold]Motor olaylari (engel/hata/gecis):[/bold]")
    for event in interesting[-limit:]:
        color = {"blocked": "red", "error": "red", "fallback": "yellow"}.get(event.get("kind", ""), "dim")
        console.print(f"  [{color}]{event.get('kind')}[/{color}] [bold]{event.get('engine')}[/bold]: {truncate(str(event.get('message') or ''), 140)}")


def render_scans_table(console: Console, scans: list[dict[str, Any]]) -> None:
    table = Table(title="Tarama Gecmisi", header_style="bold cyan")
    table.add_column("ID", justify="right")
    table.add_column("Tarih", width=19)
    table.add_column("Tur")
    table.add_column("Hedef / Sorgu", ratio=3, overflow="fold")
    table.add_column("Profil")
    table.add_column("Durum")
    table.add_column("Sonuc", justify="right")
    for scan in scans:
        style = STATUS_STYLES.get(scan.get("status", ""), "white")
        target = scan.get("target") or (scan.get("options") or {}).get("label") or scan.get("kind", "")
        table.add_row(
            str(scan.get("id")),
            _iso(scan.get("created_at"))[:19],
            str(scan.get("kind", "")),
            truncate(str(target), 70),
            str(scan.get("profile") or "-"),
            f"[{style}]{scan.get('status')}[/{style}]",
            str(scan.get("unique_results", scan.get("result_count", 0))),
        )
    console.print(table)


# ---------------------------------------------------------------------------
# Disa aktarma
# ---------------------------------------------------------------------------
def _write(path: Path, text: str) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return str(path)


def export_json(data: dict[str, Any], path: Path) -> str:
    payload = {
        "scan": data["scan"],
        "stats": data["stats"],
        "queries": data["queries"],
        "results": data["results"],
        "events": data["events"],
        "generated_at": _iso(time.time()),
        "tool": "DorkHit",
    }
    return _write(path, json.dumps(payload, ensure_ascii=False, indent=2, default=str))


def export_jsonl(results: list[dict[str, Any]], path: Path) -> str:
    lines = [json.dumps(item, ensure_ascii=False, default=str) for item in results]
    return _write(path, "\n".join(lines) + ("\n" if lines else ""))


def export_csv(results: list[dict[str, Any]], path: Path) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    columns = ["url", "title", "snippet", "engine", "source_kind", "domain", "filetype", "archive_url",
               "status_code", "content_type", "server", "page_title", "verified_at", "seen_in", "query"]
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for item in results:
            row = {key: item.get(key, "") for key in columns}
            row["seen_in"] = ",".join(engine_labels(item))
            row["query"] = (item.get("metadata") or {}).get("query", "")
            writer.writerow(row)
    return str(path)


def export_txt(results: list[dict[str, Any]], path: Path) -> str:
    lines: list[str] = []
    for item in results:
        lines.append(item.get("url") or "")
        if item.get("title"):
            lines.append(f"  baslik: {item['title']}")
        if item.get("snippet"):
            lines.append(f"  ozet: {truncate(str(item['snippet']), 240)}")
        lines.append(f"  motor: {', '.join(engine_labels(item))} | tur: {item.get('source_kind', 'search')} | dosya: {item.get('filetype') or '-'}")
        if item.get("archive_url"):
            lines.append(f"  arsiv: {item['archive_url']}")
        if item.get("status_code"):
            lines.append(f"  durum: {item['status_code']} {item.get('page_title') or ''}")
        lines.append("")
    return _write(path, "\n".join(lines))


def export_markdown(data: dict[str, Any], path: Path) -> str:
    scan = data["scan"]
    stats = data["stats"]
    lines = [
        f"# DorkHit Raporu — Tarama #{scan.get('id')}",
        "",
        f"- **Durum:** {scan.get('status')}",
        f"- **Tur:** {scan.get('kind')}",
        f"- **Hedef:** {scan.get('target') or '-'}",
        f"- **Profil:** {scan.get('profile') or '-'}",
        f"- **Tarih:** {_iso(scan.get('created_at'))}",
        f"- **Benzersiz sonuc:** {stats.get('unique_results', 0)}",
        f"- **Tamamlanan sorgu:** {stats.get('queries_done', 0)}/{stats.get('queries_total', 0)}",
        f"- **Engel olayi:** {stats.get('blocked_events', 0)}",
        "",
        "## Motor / Kaynak Dagilimi",
        "",
    ]
    for engine, count in (stats.get("engines") or {}).items():
        lines.append(f"- {engine}: {count}")
    if stats.get("verification"):
        lines.append("")
        lines.append("## Dogrulama")
        lines.append("")
        for key, count in stats["verification"].items():
            lines.append(f"- {key}: {count}")
    lines += ["", "## Sonuclar", "", "| # | Baslik | URL | Motor | Dosya | Durum |", "|---|---|---|---|---|---|"]
    for idx, item in enumerate(data["results"], start=1):
        url = str(item.get("url") or "").replace("|", "%7C")
        title = str(item.get("title") or item.get("page_title") or "-").replace("|", "\\|")[:100]
        engines = ", ".join(engine_labels(item))
        status = str(item.get("status_code") or "-") if item.get("verified_at") else "-"
        lines.append(f"| {idx} | {title} | [{truncate(url, 90)}]({url}) | {engines} | {item.get('filetype') or '-'} | {status} |")
    lines += ["", "## Sorgular", ""]
    for q in data["queries"]:
        lines.append(f"- `[{q.get('status')}]` {q.get('query')} — {q.get('result_count', 0)} sonuc"
                     + (f" ({q.get('error')})" if q.get("error") else ""))
    lines.append("")
    return _write(path, "\n".join(lines))


HTML_CSS = """
:root{--bg:#0b1020;--panel:#111936;--panel2:#0f1730;--line:#22305c;--text:#e6edf7;--muted:#8ea0c7;--accent:#39d0ff;--accent2:#7c5cff;--green:#3ddc97;--red:#ff6b81;--yellow:#ffd166;--orange:#ff9f43}
*{box-sizing:border-box}body{margin:0;background:linear-gradient(180deg,#080d1c,#0b1020 40%);color:var(--text);font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;font-size:14px;line-height:1.45}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
.wrap{max-width:1400px;margin:0 auto;padding:24px}
header{display:flex;flex-wrap:wrap;justify-content:space-between;gap:16px;align-items:flex-end;margin-bottom:20px}
.brand{font-size:30px;font-weight:800;letter-spacing:-.5px;background:linear-gradient(90deg,var(--accent),var(--accent2));-webkit-background-clip:text;background-clip:text;color:transparent}
.brand small{font-size:13px;color:var(--muted);font-weight:500;-webkit-text-fill-color:var(--muted);margin-left:10px}
.meta{color:var(--muted);font-size:13px;text-align:right}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:16px 0 20px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.card .k{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.6px}
.card .v{font-size:26px;font-weight:700;margin-top:4px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px;margin-bottom:16px}
.panel h2{margin:0 0 10px;font-size:16px}
.bars{display:flex;flex-wrap:wrap;gap:8px}
.bar{background:var(--panel2);border:1px solid var(--line);border-radius:999px;padding:5px 11px;font-size:12px;color:var(--muted)}
.bar b{color:var(--text)}
.controls{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:12px}
input,select{background:var(--panel2);color:var(--text);border:1px solid var(--line);border-radius:8px;padding:9px 11px;font-size:13px;outline:none}
input:focus,select:focus{border-color:var(--accent)}
input[type=search]{flex:1;min-width:220px}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;vertical-align:top;padding:10px 8px;border-bottom:1px solid var(--line)}
th{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.6px;position:sticky;top:0;background:var(--panel)}
tr:hover td{background:#131d3f}
.t-title{font-weight:600;color:var(--text)}
.t-url{color:var(--accent);word-break:break-all;font-size:12.5px}
.t-snip{color:var(--muted);font-size:12.5px;margin-top:3px}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;border:1px solid var(--line);background:var(--panel2);color:var(--muted);margin:1px 3px 1px 0;white-space:nowrap}
.badge.engine{color:#cfe4ff;border-color:#2b4a86}
.badge.archive{color:#ffd9a8;border-color:#7a5522}
.badge.code{color:#d9c8ff;border-color:#5b3e9e}
.badge.ok{color:var(--green);border-color:#1f6b4a}
.badge.err{color:var(--red);border-color:#7a2f3c}
.muted{color:var(--muted)}.small{font-size:12px}.right{text-align:right}
details{margin-top:10px}summary{cursor:pointer;color:var(--accent)}
pre{white-space:pre-wrap;background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:10px;overflow:auto;max-height:380px}
footer{color:var(--muted);text-align:center;margin:26px 0 6px;font-size:12px}
@media(max-width:760px){.hide-sm{display:none}.wrap{padding:14px}}
"""

HTML_JS = """
(function(){
  const q=document.getElementById('q'), eng=document.getElementById('eng'), kind=document.getElementById('kind'), stat=document.getElementById('stat');
  const rows=Array.from(document.querySelectorAll('#results tbody tr'));
  const counter=document.getElementById('count');
  function apply(){
    const text=(q.value||'').toLowerCase(), e=eng.value, k=kind.value, s=stat.value;
    let shown=0;
    rows.forEach(r=>{
      const okText=!text || (r.dataset.search||'').includes(text);
      const okE=!e || (r.dataset.engine||'').split('|').includes(e);
      const okK=!k || r.dataset.kind===k;
      const okS=!s || r.dataset.status===s;
      const ok=okText&&okE&&okK&&okS;
      r.style.display=ok?'':'none';
      if(ok) shown++;
    });
    if(counter) counter.textContent=shown+' / '+rows.length+' sonuc gosteriliyor';
  }
  [q,eng,kind,stat].forEach(el=>{ if(el){ el.addEventListener('input',apply); el.addEventListener('change',apply);} });
  apply();
})();
"""


def _esc(value: Any) -> str:
    return html_lib.escape(str(value if value is not None else ""), quote=True)


def render_html(data: dict[str, Any], live_refresh: int = 0) -> str:
    scan = data["scan"]
    stats = data["stats"]
    results = data["results"]
    events = data["events"]
    queries = data["queries"]
    status = str(scan.get("status") or "")
    unique_engines = sorted(stats.get("engines", {}).keys())
    unique_kinds = sorted({str(r.get("source_kind") or "search") for r in results})
    live_count = (stats.get("verification") or {}).get("live", 0)
    archive_count = sum(1 for r in results if r.get("source_kind") in ("archive", "index", "code") or r.get("archive_url"))
    refresh = f'<meta http-equiv="refresh" content="{int(live_refresh)}">' if live_refresh else ""

    cards = [
        ("Benzersiz Sonuc", stats.get("unique_results", 0)),
        ("Tamamlanan Sorgu", f"{stats.get('queries_done', 0)}/{stats.get('queries_total', 0)}"),
        ("Canli Dogrulanan", live_count),
        ("Arsiv / Indeks / Kod", archive_count),
        ("Engellenen Motor Olayi", stats.get("blocked_events", 0)),
        ("Durum", status),
    ]
    cards_html = "".join(
        f'<div class="card"><div class="k">{_esc(k)}</div><div class="v">{_esc(v)}</div></div>' for k, v in cards
    )

    engine_bars = "".join(
        f'<span class="bar"><b>{_esc(k)}</b> · {v}</span>' for k, v in (stats.get("engines") or {}).items()
    )
    kind_bars = "".join(f'<span class="bar"><b>{_esc(k)}</b> · {v}</span>' for k, v in (stats.get("source_kinds") or {}).items())
    top_domains = "".join(f'<span class="bar"><b>{_esc(k)}</b> · {v}</span>' for k, v in (stats.get("top_domains") or {}).items())

    rows_html: list[str] = []
    for idx, item in enumerate(results, start=1):
        labels = engine_labels(item)
        kind = item.get("source_kind") or "search"
        title = item.get("title") or item.get("page_title") or "(baslik yok)"
        url = item.get("url") or ""
        snippet = item.get("snippet") or ""
        badges = "".join(f'<span class="badge engine">{_esc(lbl)}</span>' for lbl in labels)
        kind_cls = "archive" if kind in ("archive", "index") or item.get("archive_url") else ("code" if kind == "code" else "")
        badges += f'<span class="badge {kind_cls}">{_esc(kind)}</span>'
        if item.get("filetype"):
            badges += f'<span class="badge">{_esc(item["filetype"])}</span>'
        if item.get("verified_at"):
            code = item.get("status_code")
            if code and 200 <= int(code) < 400:
                status_cell = f'<span class="badge ok">{_esc(code)}</span>'
                status_key = "live"
            else:
                status_cell = f'<span class="badge err">{_esc(code or "hata")}</span>'
                status_key = "dead"
        else:
            status_cell = '<span class="muted">-</span>'
            status_key = "unverified"
        links = f'<a href="{_esc(url)}" target="_blank" rel="noopener noreferrer">Hedef</a>'
        if item.get("archive_url"):
            links += f' · <a href="{_esc(item["archive_url"])}" target="_blank" rel="noopener noreferrer">Arsiv</a>'
        else:
            links += f' · <a href="https://web.archive.org/web/*/{_esc(url)}" target="_blank" rel="noopener noreferrer">Wayback</a>'
        links += f' · <a href="{_esc(search_url((item.get("metadata") or {}).get("query", ""), "google"))}" target="_blank" rel="noopener noreferrer">Sorgu</a>'
        page_title = item.get("page_title") or ""
        extra_meta = ""
        if page_title and page_title != title:
            extra_meta += f'<div class="muted small">Sayfa basligi: {_esc(page_title)}</div>'
        dom = item.get("domain") or ""
        search_blob = " ".join([title, url, snippet, " ".join(labels), kind, dom, page_title, str(item.get("filetype") or "")]).lower()
        rows_html.append(
            f'<tr data-engine="{_esc("|".join(labels))}" data-kind="{_esc(kind)}" data-status="{status_key}" data-search="{_esc(search_blob)}">'
            f'<td class="muted right">{idx}</td>'
            f'<td><div class="t-title">{_esc(title)}</div>'
            f'<div class="t-url"><a href="{_esc(url)}" target="_blank" rel="noopener noreferrer">{_esc(url)}</a></div>'
            + (f'<div class="t-snip">{_esc(truncate(snippet, 300))}</div>' if snippet else "")
            + extra_meta +
            f'<div class="small" style="margin-top:5px">{links}</div></td>'
            f'<td>{badges}</td>'
            f'<td class="hide-sm">{_esc(dom)}</td>'
            f'<td>{status_cell}</td>'
            f'</tr>'
        )
    if not rows_html:
        rows_html.append('<tr><td colspan="5" class="muted">Henuz sonuc yok.</td></tr>')

    event_rows = "".join(
        f"<tr><td class='muted small'>{_esc(_iso(e.get('ts'))[:19])}</td><td>{_esc(e.get('engine'))}</td>"
        f"<td>{_esc(e.get('kind'))}</td><td>{_esc(e.get('message'))}</td></tr>"
        for e in events[-200:]
    )
    query_rows = "".join(
        f"<tr><td class='muted small'>{_esc(q.get('status'))}</td><td>{_esc(q.get('category'))}</td>"
        f"<td><code>{_esc(q.get('query'))}</code></td><td>{_esc(', '.join(q.get('engines') or []))}</td>"
        f"<td class='right'>{_esc(q.get('result_count', 0))}</td><td class='small muted'>{_esc(q.get('error') or '')}</td></tr>"
        for q in queries
    )
    engine_options = "".join(f'<option value="{_esc(e)}">{_esc(e)}</option>' for e in unique_engines)
    kind_options = "".join(
        f'<option value="{_esc(k)}">{_esc({"search": "Arama motoru", "archive": "Arsiv", "index": "Tarama indeksi", "code": "Kod"}.get(k, k))}</option>'
        for k in unique_kinds
    )
    target_text = scan.get("target") or "-"
    html_doc = f"""<!doctype html>
<html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
{refresh}<title>DorkHit Raporu — Tarama #{_esc(scan.get('id'))}</title><style>{HTML_CSS}</style></head>
<body><div class="wrap">
<header><div><div class="brand">DorkHit <small>OSINT / Dorking Raporu</small></div>
<div class="muted small">Google sinirlarinin otesine gecen cok katmanli motor</div></div>
<div class="meta">Tarama <b>#{_esc(scan.get('id'))}</b> · {_esc(scan.get('kind'))} · Profil: {_esc(scan.get('profile') or '-')}<br>
Hedef: <b>{_esc(target_text)}</b><br>{_esc(_iso(scan.get('created_at')))}</div></header>
<div class="cards">{cards_html}</div>
<div class="panel"><h2>Motor ve Kaynak Dagilimi</h2><div class="bars">{engine_bars}{kind_bars}</div>
<div style="height:10px"></div><div class="bars">{top_domains}</div></div>
<div class="panel"><h2>Sonuclar</h2>
<div class="controls"><input id="q" type="search" placeholder="Baslik, URL, ozet, domain ara...">
<select id="eng"><option value="">Tum motorlar</option>{engine_options}</select>
<select id="kind"><option value="">Tum kaynak turleri</option>{kind_options}</select>
<select id="stat"><option value="">Dogrulama (tumu)</option><option value="live">Canli (2xx/3xx)</option><option value="dead">Erisilemedi / hata</option><option value="unverified">Dogrulanmamis</option></select>
<span id="count" class="muted small" style="align-self:center"></span></div>
<table id="results"><thead><tr><th>#</th><th>Sonuc</th><th>Motor / Tur</th><th class="hide-sm">Domain</th><th>Durum</th></tr></thead>
<tbody>{''.join(rows_html)}</tbody></table></div>
<div class="panel"><details><summary>Motor olaylari ({len(events)})</summary>
<table><thead><tr><th>Zaman</th><th>Motor</th><th>Tur</th><th>Mesaj</th></tr></thead><tbody>{event_rows or '<tr><td colspan="4" class="muted">Olay yok.</td></tr>'}</tbody></table></details>
<details><summary>Sorgular ({len(queries)})</summary>
<table><thead><tr><th>Durum</th><th>Kategori</th><th>Sorgu</th><th>Motorlar</th><th class="right">Sonuc</th><th>Hata</th></tr></thead><tbody>{query_rows or '<tr><td colspan="6" class="muted">Sorgu yok.</td></tr>'}</tbody></table></details></div>
<footer>DorkHit tarafindan uretildi · {_esc(_iso(time.time()))}</footer>
</div><script>{HTML_JS}</script></body></html>"""
    return html_doc


def export_html(data: dict[str, Any], path: Path, live_refresh: int = 0) -> str:
    return _write(path, render_html(data, live_refresh=live_refresh))


def export_scan(store, scan_id: int, output_dir: str | Path, formats: list[str] | None = None) -> list[str]:
    data = build_report_data(store, scan_id)
    out_dir = Path(output_dir).expanduser()
    out_dir.mkdir(parents=True, exist_ok=True)
    wanted = [f.strip().lower() for f in (formats or ["html", "json", "csv", "md"]) if f.strip()]
    if "all" in wanted or "hepsi" in wanted:
        wanted = ["html", "json", "jsonl", "csv", "md", "txt"]
    base = out_dir / f"scan-{scan_id}"
    files: list[str] = []
    for fmt in wanted:
        if fmt == "html":
            files.append(export_html(data, Path(f"{base}-report.html")))
        elif fmt == "json":
            files.append(export_json(data, Path(f"{base}-results.json")))
        elif fmt == "jsonl":
            files.append(export_jsonl(data["results"], Path(f"{base}-results.jsonl")))
        elif fmt == "csv":
            files.append(export_csv(data["results"], Path(f"{base}-results.csv")))
        elif fmt == "md" or fmt == "markdown":
            files.append(export_markdown(data, Path(f"{base}-summary.md")))
        elif fmt == "txt":
            files.append(export_txt(data["results"], Path(f"{base}-results.txt")))
    return files


def write_single_report(store, scan_id: int, output: str | Path, fmt: str) -> str:
    data = build_report_data(store, scan_id)
    path = Path(output).expanduser()
    fmt = fmt.lower()
    if fmt == "html":
        return export_html(data, path)
    if fmt == "json":
        return export_json(data, path)
    if fmt == "jsonl":
        return export_jsonl(data["results"], path)
    if fmt == "csv":
        return export_csv(data["results"], path)
    if fmt in ("md", "markdown"):
        return export_markdown(data, path)
    if fmt == "txt":
        return export_txt(data["results"], path)
    raise ValueError(f"Desteklenmeyen rapor formati: {fmt}")
