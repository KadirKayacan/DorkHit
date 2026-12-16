"""Report data aggregation and exports: JSON, JSONL, CSV, TXT, Markdown, self-contained HTML."""

from __future__ import annotations

import csv
import html as html_lib
import json
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __developer_handle__, __tagline__, __version__
from .query import search_url
from .utils import human_duration, truncate

SEVERITY_STYLE = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan"}
STATUS_STYLES = {
    "running": "yellow", "done": "green", "completed": "green", "interrupted": "magenta",
    "error": "red", "blocked": "red", "pending": "dim",
}
CVE_STATUS_LABEL = {
    "verified": "NVD: verified",
    "verified_known_exploited": "NVD: verified, known exploited (KEV)",
    "not_found": "NVD: NOT FOUND",
    "unverified": "NVD: unverified",
    "invalid": "invalid CVE ID",
}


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


def validation_of(result: dict[str, Any]) -> dict[str, Any]:
    meta = result.get("metadata") or {}
    verification = meta.get("verification") if isinstance(meta, dict) else None
    if isinstance(verification, dict) and isinstance(verification.get("validation"), dict):
        return verification["validation"]
    return {}


def build_report_data(store, scan_id: int) -> dict[str, Any]:
    scan = store.get_scan(scan_id)
    if scan is None:
        raise ValueError(f"Scan not found: #{scan_id}")
    queries = store.get_queries(scan_id)
    results = store.get_results(scan_id)
    events = store.get_events(scan_id, limit=2000)

    engine_counter: Counter[str] = Counter()
    source_counter: Counter[str] = Counter()
    filetype_counter: Counter[str] = Counter()
    domain_counter: Counter[str] = Counter()
    status_counter: Counter[str] = Counter()
    verdict_counter: Counter[str] = Counter()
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
            validation = validation_of(item)
            verdict_counter[str(validation.get("verdict") or "unknown")] += 1
        else:
            status_counter["unverified"] += 1
            verdict_counter["unverified"] += 1

    event_counter = Counter((e.get("kind") or "info") for e in events)
    query_counter = Counter((q.get("status") or "pending") for q in queries)
    categories: Counter[str] = Counter()
    for q in queries:
        categories[q.get("category") or "General"] += int(q.get("result_count") or 0)
    done_statuses = {"done", "blocked", "error", "skipped"}
    saved_stats = scan.get("stats") or {}

    stats: dict[str, Any] = {
        "unique_results": len(results),
        "queries_total": len(queries),
        "queries_done": int(sum(v for k, v in query_counter.items() if k in done_statuses)),
        "query_status": dict(query_counter),
        "engines": dict(engine_counter.most_common()),
        "source_kinds": dict(source_counter),
        "filetypes": dict(filetype_counter.most_common(15)),
        "top_domains": dict(domain_counter.most_common(15)),
        "verification": dict(status_counter),
        "validation": dict(verdict_counter),
        "events": dict(event_counter),
        "blocked_events": int(event_counter.get("blocked", 0)),
        "categories": dict(categories.most_common()),
        "cves": saved_stats.get("cves") or [],
        "cve_summary": saved_stats.get("cve_summary") or {},
    }
    if saved_stats.get("elapsed") is not None:
        stats["elapsed"] = saved_stats.get("elapsed")
    return {"scan": scan, "queries": queries, "results": results, "events": events, "stats": stats}


# ---------------------------------------------------------------------------
# Export helpers
# ---------------------------------------------------------------------------
def _write(path: Path, text: str) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return str(path)


def export_json(data: dict[str, Any], path: Path) -> str:
    payload = {
        "tool": f"DorkHit {__version__}",
        "developer": __developer_handle__,
        "generated_at": _iso(time.time()),
        "scan": data["scan"],
        "stats": data["stats"],
        "queries": data["queries"],
        "results": data["results"],
        "events": data["events"],
        "cves": data["stats"].get("cves", []),
        "cve_summary": data["stats"].get("cve_summary", {}),
    }
    return _write(path, json.dumps(payload, ensure_ascii=False, indent=2, default=str))


def export_jsonl(results: list[dict[str, Any]], path: Path) -> str:
    lines = [json.dumps(item, ensure_ascii=False, default=str) for item in results]
    return _write(path, "\n".join(lines) + ("\n" if lines else ""))


def export_csv(results: list[dict[str, Any]], path: Path) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    columns = [
        "url", "title", "snippet", "engine", "source_kind", "domain", "filetype", "archive_url",
        "status_code", "content_type", "server", "page_title", "verified_at", "verdict",
        "validation_kind", "confidence", "evidence", "cves", "seen_in", "query",
    ]
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for item in results:
            validation = validation_of(item)
            verification = ((item.get("metadata") or {}).get("verification") or {})
            row = {key: item.get(key, "") for key in columns}
            row["seen_in"] = ",".join(engine_labels(item))
            row["query"] = (item.get("metadata") or {}).get("query", "")
            row["verdict"] = validation.get("verdict", "")
            row["validation_kind"] = validation.get("kind", "")
            row["confidence"] = validation.get("confidence", "") if validation else ""
            row["evidence"] = "; ".join(validation.get("evidence") or []) if validation else ""
            row["cves"] = ",".join(verification.get("cves") or []) if isinstance(verification, dict) else ""
            writer.writerow(row)
    return str(path)


def export_txt(results: list[dict[str, Any]], path: Path) -> str:
    lines: list[str] = []
    for item in results:
        lines.append(item.get("url") or "")
        if item.get("title"):
            lines.append(f"  title: {item['title']}")
        if item.get("snippet"):
            lines.append(f"  snippet: {truncate(str(item['snippet']), 240)}")
        lines.append(f"  sources: {', '.join(engine_labels(item))} | kind: {item.get('source_kind', 'search')} | filetype: {item.get('filetype') or '-'}")
        if item.get("archive_url"):
            lines.append(f"  archive: {item['archive_url']}")
        if item.get("status_code"):
            lines.append(f"  http: {item['status_code']} {item.get('page_title') or ''}")
        validation = validation_of(item)
        if validation:
            lines.append(f"  verdict: {validation.get('verdict')} ({validation.get('kind')}, {validation.get('confidence')}%) "
                         f"evidence: {'; '.join(validation.get('evidence') or [])}")
        lines.append("")
    return _write(path, "\n".join(lines))


def export_markdown(data: dict[str, Any], path: Path) -> str:
    scan = data["scan"]
    stats = data["stats"]
    lines = [
        f"# DorkHit Report — Scan #{scan.get('id')}",
        "",
        f"Generated by DorkHit {__version__} · developer {__developer_handle__}",
        "",
        f"- **Status:** {scan.get('status')}",
        f"- **Type:** {scan.get('kind')}",
        f"- **Target:** {scan.get('target') or '-'}",
        f"- **Profile:** {scan.get('profile') or '-'}",
        f"- **Date:** {_iso(scan.get('created_at'))}",
        f"- **Unique results:** {stats.get('unique_results', 0)}",
        f"- **Completed queries:** {stats.get('queries_done', 0)}/{stats.get('queries_total', 0)}",
        f"- **Blocked events:** {stats.get('blocked_events', 0)}",
        "",
        "## Sources",
        "",
    ]
    for engine, count in (stats.get("engines") or {}).items():
        lines.append(f"- {engine}: {count}")
    if stats.get("validation"):
        lines += ["", "## Validation", ""]
        for key, count in stats["validation"].items():
            lines.append(f"- {key}: {count}")
    cves = stats.get("cves") or []
    if cves:
        lines += ["", "## CVE Verification", "",
                  "> " + str((stats.get("cve_summary") or {}).get("note") or ""), "",
                  "| CVE | Verification | CVSS | KEV | EPSS | Context | Mentions |", "|---|---|---|---|---|---|---|"]
        for entry in cves:
            verification = entry.get("verification") or {}
            context = "reference" if entry.get("contexts") == ["reference"] else "mention"
            lines.append(
                f"| [{entry.get('id')}]({verification.get('nvd_url') or ''}) | "
                f"{CVE_STATUS_LABEL.get(str(verification.get('verification')), verification.get('verification'))} | "
                f"{verification.get('cvss_score') or '-'} {verification.get('severity') or ''} | "
                f"{'yes' if verification.get('kev') is True else ('no' if verification.get('kev') is False else 'unknown')} | "
                f"{verification.get('epss') if verification.get('epss') is not None else '-'} | {context} | {entry.get('mention_count', 0)} |"
            )
    lines += ["", "## Results", "", "| # | Title | URL | Sources | Verdict | HTTP |", "|---|---|---|---|---|---|"]
    for idx, item in enumerate(data["results"], start=1):
        url = str(item.get("url") or "").replace("|", "%7C")
        title = str(item.get("title") or item.get("page_title") or "-").replace("|", "\\|")[:100]
        validation = validation_of(item)
        verdict = f"{validation.get('verdict')} ({validation.get('kind')}, {validation.get('confidence')}%)" if validation else "unverified"
        status = str(item.get("status_code") or "-") if item.get("verified_at") else "-"
        lines.append(f"| {idx} | {title} | [{truncate(url, 90)}]({url}) | {', '.join(engine_labels(item))} | {verdict} | {status} |")
    lines += ["", "## Queries", ""]
    for q in data["queries"]:
        lines.append(f"- `[{q.get('status')}]` {q.get('query')} — {q.get('result_count', 0)} results"
                     + (f" ({q.get('error')})" if q.get("error") else ""))
    lines.append("")
    return _write(path, "\n".join(lines))


HTML_CSS = """
:root{--bg:#0a0f1f;--panel:#111a33;--panel2:#0e1630;--line:#223057;--text:#e6edf7;--muted:#8ea0c7;--accent:#39d0ff;--accent2:#7c5cff;--green:#3ddc97;--red:#ff6b81;--yellow:#ffd166;--orange:#ff9f43}
*{box-sizing:border-box}body{margin:0;background:linear-gradient(180deg,#070c1a,#0a0f1f 40%);color:var(--text);font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;font-size:14px;line-height:1.45}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
.wrap{max-width:1400px;margin:0 auto;padding:24px}
header{display:flex;flex-wrap:wrap;justify-content:space-between;gap:16px;align-items:flex-end;margin-bottom:18px}
.brand{font-size:30px;font-weight:800;letter-spacing:-.5px;background:linear-gradient(90deg,var(--accent),var(--accent2));-webkit-background-clip:text;background-clip:text;color:transparent}
.brand small{font-size:13px;color:var(--muted);font-weight:500;-webkit-text-fill-color:var(--muted);margin-left:10px}
.meta{color:var(--muted);font-size:13px;text-align:right}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:14px 0 18px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:13px 15px}
.card .k{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.6px}
.card .v{font-size:24px;font-weight:700;margin-top:4px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px;margin-bottom:16px}
.panel h2{margin:0 0 10px;font-size:16px}
.bars{display:flex;flex-wrap:wrap;gap:8px}
.bar{background:var(--panel2);border:1px solid var(--line);border-radius:999px;padding:5px 11px;font-size:12px;color:var(--muted)}
.bar b{color:var(--text)}
.controls{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:12px}
input,select{background:var(--panel2);color:var(--text);border:1px solid var(--line);border-radius:8px;padding:9px 11px;font-size:13px;outline:none}
input:focus,select:focus{border-color:var(--accent)}
input[type=search]{flex:1;min-width:200px}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;vertical-align:top;padding:10px 8px;border-bottom:1px solid var(--line)}
th{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.6px;background:var(--panel)}
tr:hover td{background:#131d3f}
.t-title{font-weight:600;color:var(--text)}.t-url{color:var(--accent);word-break:break-all;font-size:12.5px}
.t-snip{color:var(--muted);font-size:12.5px;margin-top:3px}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;border:1px solid var(--line);background:var(--panel2);color:var(--muted);margin:1px 3px 1px 0;white-space:nowrap}
.badge.engine{color:#cfe4ff;border-color:#2b4a86}.badge.archive{color:#ffd9a8;border-color:#7a5522}.badge.code{color:#d9c8ff;border-color:#5b3e9e}
.badge.ok{color:var(--green);border-color:#1f6b4a}.badge.err{color:var(--red);border-color:#7a2f3c}
.badge.confirmed{color:#062;background:#3ddc97;border-color:#3ddc97;font-weight:700}.badge.probable{color:var(--green);border-color:#1f6b4a}
.badge.info{color:var(--accent);border-color:#2b4a86}.badge.notconfirmed{color:var(--red);border-color:#7a2f3c}.badge.unverified{color:var(--muted)}
.cve-verified{color:var(--green)}.cve-kev{color:var(--red);font-weight:700}.cve-notfound{color:var(--yellow)}.note{color:var(--muted);font-size:12px;margin-top:8px}
.muted{color:var(--muted)}.small{font-size:12px}.right{text-align:right}
details{margin-top:10px}summary{cursor:pointer;color:var(--accent)}
footer{color:var(--muted);text-align:center;margin:24px 0 6px;font-size:12px}
@media(max-width:760px){.hide-sm{display:none}.wrap{padding:14px}}
"""

HTML_JS = """
(function(){
  const els=['q','eng','kind','stat','verdict'].map(id=>document.getElementById(id));
  const rows=Array.from(document.querySelectorAll('#results tbody tr'));
  const counter=document.getElementById('count');
  function apply(){
    const text=(els[0].value||'').toLowerCase();
    let shown=0;
    rows.forEach(r=>{
      const okText=!text||(r.dataset.search||'').includes(text);
      const okE=!els[1].value||(r.dataset.engine||'').split('|').includes(els[1].value);
      const okK=!els[2].value||r.dataset.kind===els[2].value;
      const okS=!els[3].value||r.dataset.status===els[3].value;
      const okV=!els[4].value||r.dataset.verdict===els[4].value;
      const ok=okText&&okE&&okK&&okS&&okV;
      r.style.display=ok?'':'none';
      if(ok) shown++;
    });
    if(counter) counter.textContent=shown+' / '+rows.length+' results shown';
  }
  els.forEach(el=>{if(el){el.addEventListener('input',apply);el.addEventListener('change',apply);}});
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
    validation = stats.get("validation") or {}
    cves = stats.get("cves") or []
    cve_summary = stats.get("cve_summary") or {}
    refresh = f'<meta http-equiv="refresh" content="{int(live_refresh)}">' if live_refresh else ""

    cards = [
        ("Unique results", stats.get("unique_results", 0)),
        ("Queries", f"{stats.get('queries_done', 0)}/{stats.get('queries_total', 0)}"),
        ("Confirmed findings", validation.get("confirmed", 0)),
        ("Probable findings", validation.get("probable", 0)),
        ("Archive / index / code", sum(1 for r in results if r.get("source_kind") in ("archive", "index", "code") or r.get("archive_url"))),
        ("Blocked events", stats.get("blocked_events", 0)),
    ]
    cards_html = "".join(
        f'<div class="card"><div class="k">{_esc(k)}</div><div class="v">{_esc(v)}</div></div>' for k, v in cards
    )
    engine_bars = "".join(f'<span class="bar"><b>{_esc(k)}</b> · {v}</span>' for k, v in (stats.get("engines") or {}).items())
    validation_bars = "".join(f'<span class="bar"><b>{_esc(k)}</b> · {v}</span>' for k, v in validation.items())
    top_domains = "".join(f'<span class="bar"><b>{_esc(k)}</b> · {v}</span>' for k, v in (stats.get("top_domains") or {}).items())

    rows_html: list[str] = []
    for idx, item in enumerate(results, start=1):
        labels = engine_labels(item)
        kind = item.get("source_kind") or "search"
        title = item.get("title") or item.get("page_title") or "(untitled)"
        url = item.get("url") or ""
        snippet = item.get("snippet") or ""
        badges = "".join(f'<span class="badge engine">{_esc(lbl)}</span>' for lbl in labels)
        kind_cls = "archive" if kind in ("archive", "index") or item.get("archive_url") else ("code" if kind == "code" else "")
        badges += f'<span class="badge {kind_cls}">{_esc(kind)}</span>'
        if item.get("filetype"):
            badges += f'<span class="badge">{_esc(item["filetype"])}</span>'
        validation = validation_of(item)
        verdict = str(validation.get("verdict") or ("unverified" if not item.get("verified_at") else "unknown"))
        if validation:
            kind_label = str(validation.get("kind") or "")
            conf = validation.get("confidence")
            css = verdict.replace("_", "")
            badges += (f'<span class="badge {_esc(css)}">{_esc(verdict.replace("_", " ").upper())}: {_esc(kind_label)}'
                       + (f' ({_esc(conf)}%)' if conf is not None else '') + '</span>')
        else:
            badges += '<span class="badge unverified">UNVERIFIED</span>'
        if item.get("verified_at"):
            code = item.get("status_code")
            if code and 200 <= int(code) < 400:
                status_cell = f'<span class="badge ok">{_esc(code)}</span>'
                status_key = "live"
            else:
                status_cell = f'<span class="badge err">{_esc(code or "failed")}</span>'
                status_key = "dead"
        else:
            status_cell = '<span class="muted">-</span>'
            status_key = "unverified"
        info = item.get("metadata") or {}
        query_text = info.get("query", "") if isinstance(info, dict) else ""
        links = f'<a href="{_esc(url)}" target="_blank" rel="noopener noreferrer">Open</a>'
        if item.get("archive_url"):
            links += f' · <a href="{_esc(item["archive_url"])}" target="_blank" rel="noopener noreferrer">Archive</a>'
        else:
            links += f' · <a href="https://web.archive.org/web/*/{_esc(url)}" target="_blank" rel="noopener noreferrer">Wayback</a>'
        if query_text:
            links += f' · <a href="{_esc(search_url(str(query_text), "google"))}" target="_blank" rel="noopener noreferrer">Query</a>'
        evidence = ""
        if validation.get("evidence"):
            evidence = f'<div class="muted small">evidence: {_esc("; ".join(validation["evidence"][:3]))}</div>'
        extra_meta = ""
        if item.get("page_title") and item["page_title"] != title:
            extra_meta += f'<div class="muted small">page title: {_esc(item["page_title"])}</div>'
        search_blob = " ".join([title, url, snippet, " ".join(labels), kind, str(item.get("domain") or ""),
                                str(item.get("page_title") or ""), str(item.get("filetype") or ""), verdict]).lower()
        rows_html.append(
            f'<tr data-engine="{_esc("|".join(labels))}" data-kind="{_esc(kind)}" data-status="{status_key}" '
            f'data-verdict="{_esc(verdict)}" data-search="{_esc(search_blob)}">'
            f'<td class="muted right">{idx}</td>'
            f'<td><div class="t-title">{_esc(title)}</div>'
            f'<div class="t-url"><a href="{_esc(url)}" target="_blank" rel="noopener noreferrer">{_esc(url)}</a></div>'
            + (f'<div class="t-snip">{_esc(truncate(snippet, 300))}</div>' if snippet else "")
            + extra_meta + evidence +
            f'<div class="small" style="margin-top:5px">{links}</div></td>'
            f'<td>{badges}</td>'
            f'<td class="hide-sm">{_esc(item.get("domain") or "")}</td>'
            f'<td>{status_cell}</td></tr>'
        )
    if not rows_html:
        rows_html.append('<tr><td colspan="5" class="muted">No results yet.</td></tr>')

    cve_html = ""
    if cves:
        cve_rows = []
        for entry in cves:
            verification = entry.get("verification") or {}
            vstatus = str(verification.get("verification") or "unverified")
            label = CVE_STATUS_LABEL.get(vstatus, vstatus)
            css = "cve-verified" if vstatus in ("verified", "verified_known_exploited") else ("cve-notfound" if vstatus == "not_found" else "cve-kev")
            kev = "yes" if verification.get("kev") is True else ("no" if verification.get("kev") is False else "unknown")
            cvss = f"{verification.get('cvss_score') or '-'} {verification.get('severity') or ''}".strip()
            epss = f"{float(verification['epss']) * 100:.2f}%" if verification.get("epss") is not None else "-"
            contexts = entry.get("contexts") or []
            context_text = "reference (advisory page)" if contexts == ["reference"] else "mention on non-advisory page"
            cve_rows.append(
                f'<tr><td><b>{_esc(entry.get("id"))}</b><br><span class="{css}">{_esc(label)}</span></td>'
                f'<td>{_esc(cvss)}</td><td>{"yes" if kev == "yes" else _esc(kev)}</td><td>{_esc(epss)}</td>'
                f'<td>{_esc(context_text)}</td><td>{_esc(entry.get("mention_count", 0))}</td>'
                f'<td>{_esc(truncate(str(verification.get("description") or ""), 220))}</td></tr>'
            )
        cve_html = (
            '<div class="panel"><h2>CVE Verification</h2>'
            '<table><thead><tr><th>CVE</th><th>CVSS</th><th>KEV</th><th>EPSS</th><th>Context</th><th>Mentions</th><th>Description</th></tr></thead>'
            f'<tbody>{"".join(cve_rows)}</tbody></table>'
            f'<div class="note">{_esc(cve_summary.get("note") or "")}</div></div>'
        )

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
        f'<option value="{_esc(k)}">{_esc({"search": "Search engine", "archive": "Archive", "index": "Scan index", "code": "Code"}.get(k, k))}</option>'
        for k in unique_kinds
    )
    target_text = scan.get("target") or "-"
    html_doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
{refresh}<title>DorkHit Report — Scan #{_esc(scan.get('id'))}</title><style>{HTML_CSS}</style></head>
<body><div class="wrap">
<header><div><div class="brand">DorkHit <small>Dorking &amp; OSINT Report</small></div>
<div class="muted small">{_esc(__tagline__)} · by {_esc(__developer_handle__)}</div></div>
<div class="meta">Scan <b>#{_esc(scan.get('id'))}</b> · {_esc(scan.get('kind'))} · Profile: {_esc(scan.get('profile') or '-')}<br>
Target: <b>{_esc(target_text)}</b><br>{_esc(_iso(scan.get('created_at')))} · status: <b>{_esc(status)}</b></div></header>
<div class="cards">{cards_html}</div>
<div class="panel"><h2>Sources and Validation</h2><div class="bars">{engine_bars}{validation_bars}</div>
<div style="height:10px"></div><div class="bars">{top_domains}</div></div>
{cve_html}
<div class="panel"><h2>Results</h2>
<div class="controls"><input id="q" type="search" placeholder="Search title, URL, snippet, domain...">
<select id="eng"><option value="">All sources</option>{engine_options}</select>
<select id="kind"><option value="">All source kinds</option>{kind_options}</select>
<select id="stat"><option value="">HTTP status (all)</option><option value="live">Live (2xx/3xx)</option><option value="dead">Dead / failed</option><option value="unverified">Unverified</option></select>
<select id="verdict"><option value="">Validation (all)</option><option value="confirmed">Confirmed</option><option value="probable">Probable</option><option value="informational">Informational</option><option value="not_confirmed">Not confirmed</option><option value="unverified">Unverified</option></select>
<span id="count" class="muted small" style="align-self:center"></span></div>
<table id="results"><thead><tr><th>#</th><th>Result</th><th>Sources &amp; Validation</th><th class="hide-sm">Domain</th><th>HTTP</th></tr></thead>
<tbody>{''.join(rows_html)}</tbody></table></div>
<div class="panel"><details><summary>Engine events ({len(events)})</summary>
<table><thead><tr><th>Time</th><th>Engine</th><th>Kind</th><th>Message</th></tr></thead><tbody>{event_rows or '<tr><td colspan="4" class="muted">No events.</td></tr>'}</tbody></table></details>
<details><summary>Queries ({len(queries)})</summary>
<table><thead><tr><th>Status</th><th>Category</th><th>Query</th><th>Engines</th><th class="right">Results</th><th>Error</th></tr></thead><tbody>{query_rows or '<tr><td colspan="6" class="muted">No queries.</td></tr>'}</tbody></table></details></div>
<footer>Generated by DorkHit {_esc(__version__)} · developer {_esc(__developer_handle__)} · {_esc(_iso(time.time()))}</footer>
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
        elif fmt in ("md", "markdown"):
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
    raise ValueError(f"Unsupported report format: {fmt}")


__all__ = [
    "SEVERITY_STYLE", "STATUS_STYLES", "engine_labels", "validation_of", "build_report_data",
    "export_json", "export_jsonl", "export_csv", "export_txt", "export_markdown", "export_html",
    "render_html", "export_scan", "write_single_report",
]
