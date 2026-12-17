"""Clean, English console renderers built on Rich Text (no fragile markup interpolation)."""

from __future__ import annotations

import json
import re
import textwrap
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __developer_handle__, __tagline__, __version__
from .models import Dork, QueryItem
from .query import QueryIssue, validate_query
from .report import engine_labels
from .scoring import enrich_result
from .utils import human_duration, truncate

SEVERITY_STYLE = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan"}
VERDICT_STYLE = {
    "confirmed": "bold green", "probable": "green", "informational": "cyan",
    "not_confirmed": "red", "error": "red",
}
VERDICT_LABEL = {
    "confirmed": "CONFIRMED", "probable": "PROBABLE", "informational": "INFO",
    "not_confirmed": "NOT CONFIRMED", "error": "ERROR",
}
CVE_STATUS_STYLE = {
    "verified": "green", "verified_known_exploited": "bold red",
    "not_found": "yellow", "unverified": "yellow", "invalid": "red",
}
CVE_STATUS_LABEL = {
    "verified": "NVD verified",
    "verified_known_exploited": "NVD verified · KEV",
    "not_found": "NVD not found (invalid, reserved or rejected?)",
    "unverified": "NVD unverified (lookup failed)",
    "invalid": "invalid CVE ID",
}


def banner(console: Console) -> None:
    lines = Text()
    lines.append(f"DorkHit v{__version__}\n", style="bold cyan")
    lines.append(f"{__tagline__}\n", style="white")
    lines.append(f"by {__developer_handle__}", style="dim")
    console.print(Panel(lines, border_style="cyan", expand=False, padding=(0, 2)))


def footer(console: Console) -> None:
    """Consistent developer credit shown at the end of human-readable output."""
    _line(console, (f"DorkHit v{__version__} · developed by {__developer_handle__}", "dim"))


def _print(console: Console, text: Text) -> None:
    """Single-line output that never wraps into neighbouring lines."""
    console.print(text, no_wrap=True, overflow="ellipsis", crop=True)


def _line(console: Console, *parts: tuple[str, str]) -> None:
    text = Text()
    for content, style in parts:
        text.append(content, style=style)
    _print(console, text)


def _fit(text: str, width: int) -> str:
    text = " ".join(str(text or "").split())
    if width <= 1:
        return ""
    if len(text) <= width:
        return text
    return text[: max(0, width - 1)].rstrip() + "…"


def _wrap(text: str, width: int, max_lines: int = 2) -> list[str]:
    clean = " ".join(str(text or "").split())
    if not clean:
        return []
    lines = textwrap.wrap(clean, width=max(20, width)) or [clean]
    if len(lines) > max_lines:
        lines = lines[:max_lines]
        lines[-1] = lines[-1][: max(0, len(lines[-1]) - 1)] + "…"
    return lines


# ---------------------------------------------------------------------------
# Result lists
# ---------------------------------------------------------------------------
def validation_summary(item: dict[str, Any]) -> tuple[str, str] | None:
    """Returns (label, style) for the verification/validation badge of a result row."""
    meta = item.get("metadata") or {}
    verification = meta.get("verification") if isinstance(meta, dict) else None
    if not isinstance(verification, dict):
        return None
    validation = verification.get("validation") or {}
    verdict = str(validation.get("verdict") or "")
    kind = str(validation.get("kind") or "")
    confidence = validation.get("confidence")
    if verdict in VERDICT_STYLE:
        label = f"{VERDICT_LABEL[verdict]}: {kind}"
        if confidence is not None:
            label += f" ({confidence}%)"
        return label, VERDICT_STYLE[verdict]
    return None, ""


def render_results(console: Console, results: list[dict[str, Any]], *, limit: int = 15,
                   show_snippet: bool = False, title: str | None = None) -> None:
    """Renders results as clean, numbered blocks (title / URL / meta / optional snippet)."""
    if not results:
        _line(console, ("No results.", "yellow"))
        return
    width = max(40, console.width or 80)
    if title:
        _line(console, (title, "bold cyan"))
    shown = results[:limit] if limit and limit > 0 else results
    index_width = len(str(len(shown)))
    for idx, item in enumerate(shown, start=1):
        item_title = (item.get("title") or item.get("page_title") or "(untitled)").strip()
        url = str(item.get("url") or "").strip()
        prefix = f"{idx:>{index_width}}. "
        indent = " " * len(prefix)
        title_text = Text()
        title_text.append(prefix, style="bold cyan")
        title_text.append(_fit(item_title, width - len(prefix)), style="bold")
        _print(console, title_text)
        _line(console, (indent, ""), (_fit(url, width - len(indent)), "cyan"))

        labels = engine_labels(item)
        meta = Text()
        meta.append(indent, style="")
        meta.append(_fit(", ".join(labels), max(16, width // 3)), style="magenta")
        pieces = [str(item.get("source_kind") or "search")]
        if item.get("filetype"):
            pieces.append(str(item["filetype"]))
        if item.get("verified_at"):
            code = item.get("status_code")
            pieces.append(f"HTTP {code}" if code else "HTTP failed")
        else:
            pieces.append("unverified")
        for piece in pieces:
            meta.append(" · ", style="dim")
            meta.append(piece, style="dim")
        badge = validation_summary(item)
        if badge and badge[0]:
            meta.append(" · ", style="dim")
            meta.append(str(badge[0]), style=str(badge[1]))
        if "severity" not in item:
            item = enrich_result(item, item.get("query_severity"))
        sev = str(item.get("severity") or "").lower()
        if sev:
            meta.append(" · ", style="dim")
            meta.append(f"{sev.upper()} {item.get('priority_score', 0)}/100",
                        style=SEVERITY_STYLE.get(sev, "dim"))
        _print(console, meta)

        if item.get("archive_url"):
            _line(console, (indent, ""), (_fit("archive: " + str(item["archive_url"]), width - len(indent)), "dim"))
        if show_snippet and item.get("snippet"):
            for snippet_line in _wrap(str(item["snippet"]), width - len(indent) - 2, max_lines=2):
                _line(console, (indent + "  ", ""), (snippet_line, "dim"))
        if idx != len(shown):
            _line(console, ("", ""))
    remaining = len(results) - len(shown)
    if remaining > 0:
        _line(console, (f"... {remaining} more result(s) not shown. Use --show {len(results)} or open the report.", "dim"))


def render_dorks_table(console: Console, dorks: list[Dork], *, limit: int = 50, show_query: bool = True) -> None:
    if not dorks:
        _line(console, ("No matching dorks.", "yellow"))
        return
    table = Table(header_style="bold cyan", expand=True)
    table.add_column("ID", no_wrap=True, style="dim")
    table.add_column("Category", ratio=2, overflow="fold")
    table.add_column("Title / Query", ratio=5, overflow="fold")
    table.add_column("Mode", width=7, no_wrap=True)
    table.add_column("Severity", width=9, no_wrap=True)
    for dork in dorks[:limit]:
        if dork.source == "ghdb" or dork.title == dork.query:
            cell = Text(dork.query, style="cyan")
        elif show_query:
            cell = Text(dork.title, style="bold")
            cell.append("\n" + dork.query, style="cyan")
        else:
            cell = Text(dork.title, style="bold")
        table.add_row(dork.id, dork.category, cell, dork.mode, Text(dork.severity, style=SEVERITY_STYLE.get(dork.severity, "")))
    console.print(table)
    if len(dorks) > limit:
        _line(console, (f"... and {len(dorks) - limit} more dorks (use --limit to show more).", "dim"))


def render_queries_table(console: Console, items: list[QueryItem], *, limit: int = 60, title: str | None = None) -> None:
    if not items:
        _line(console, ("No queries generated.", "yellow"))
        return
    table = Table(title=title, header_style="bold cyan", expand=True)
    table.add_column("#", justify="right", style="dim", width=4, no_wrap=True)
    table.add_column("Query", ratio=5, overflow="fold")
    table.add_column("Category", ratio=2, overflow="fold")
    table.add_column("Severity", width=9, no_wrap=True)
    for idx, item in enumerate(items[:limit], start=1):
        table.add_row(str(idx), item.query, item.category, Text(item.severity, style=SEVERITY_STYLE.get(item.severity, "")))
    console.print(table)
    if len(items) > limit:
        _line(console, (f"... and {len(items) - limit} more queries.", "dim"))


def render_suggestions(console: Console, suggestions: list[Any], target: str) -> None:
    if not suggestions:
        _line(console, (f"No suggestions for {target}.", "yellow"))
        return
    _line(console, (f"Smart dork suggestions · {target} · {len(suggestions)}", "bold cyan"))
    width = max(40, console.width or 80)
    for idx, item in enumerate(suggestions, start=1):
        style = SEVERITY_STYLE.get(str(item.severity).lower(), "")
        head = Text()
        head.append(f"{idx:>2}. ", style="bold cyan")
        head.append(str(item.title or "Suggestion"), style="bold")
        head.append(f"  [{str(item.severity).upper()}]", style=style)
        head.append(f"  score {item.score:.0f}", style="dim")
        _print(console, head)
        _line(console, ("    ", ""), (_fit(item.query, width - 4), "cyan"))
        reason = str(item.reason or "")
        if reason:
            _line(console, ("    ", ""), (_fit(item.reason + " · " + item.category, width - 4), "dim"))


def render_validation(console: Console, query: str) -> list[QueryIssue]:
    issues = validate_query(query)
    if not issues:
        _line(console, ("Query is valid.", "green"))
        return issues
    colors = {"error": "red", "warning": "yellow", "info": "cyan"}
    for issue in issues:
        _line(console, (f"{issue.level}: ", colors.get(issue.level, "white")), (issue.message, "white"))
    return issues


def print_json(payload: Any) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2, default=str))


# ---------------------------------------------------------------------------
# Change tracking
# ---------------------------------------------------------------------------
def render_changes(console: Console, changes: dict[str, Any] | None, *, limit: int = 30) -> None:
    if not changes:
        _line(console, ("No baseline scan available yet; this scan is the first snapshot.", "dim"))
        return
    width = max(40, console.width or 80)
    summary = changes.get("summary") or {}
    old_id = changes.get("old_scan_id")
    new_id = changes.get("new_scan_id")
    header = Text()
    header.append(f"Exposure changes · scan #{old_id} → #{new_id}", style="bold cyan")
    header.append(
        f" · +{summary.get('added', 0)} added · -{summary.get('removed', 0)} removed · "
        f"~{summary.get('changed', 0)} changed · ={summary.get('unchanged', 0)} unchanged",
        style="dim",
    )
    _print(console, header)

    added = changes.get("added") or []
    changed = changes.get("changed") or []
    removed = changes.get("removed") or []
    if not added and not changed and not removed:
        _line(console, ("No exposure changes detected.", "green"))
        return
    for label, entries, symbol, indent_color in (
        ("New", added, "+", "green"),
        ("Changed", changed, "~", "yellow"),
        ("Removed", removed, "-", "magenta"),
    ):
        if not entries:
            continue
        _line(console, (f"{label} ({len(entries)})", "bold"))
        for entry in entries[:limit]:
            sev = str(entry.get("severity") or "low").lower()
            text = Text()
            text.append(f"  {symbol} ", style=f"bold {indent_color}")
            text.append(f"[{sev.upper()}] ", style=SEVERITY_STYLE.get(sev, ""))
            text.append(f"{entry.get('priority_score', 0)}/100  ", style="dim")
            text.append(_fit(str(entry.get("url") or ""), max(24, width - 38)), style="cyan")
            detail = str(entry.get("verdict") or "")
            if entry.get("changes"):
                parts = []
                for change in entry.get("changes") or []:
                    field = str(change.get("field") or "")
                    if field == "content_sha256":
                        parts.append("content changed")
                    else:
                        parts.append(f"{field}: {change.get('from')} → {change.get('to')}")
                detail = "; ".join(parts)
            if detail:
                text.append("  " + _fit(detail, max(12, width // 2)), style="dim")
            _print(console, text)
        if len(entries) > limit:
            _line(console, (f"  ... and {len(entries) - limit} more {label.lower()} findings.", "dim"))


# ---------------------------------------------------------------------------
# Scan summary and events
# ---------------------------------------------------------------------------
def render_scan_summary(console: Console, data: dict[str, Any], output_files: list[str] | None = None) -> None:
    scan = data["scan"]
    stats = data["stats"]
    width = max(40, console.width or 80)
    status = str(scan.get("status") or "")
    status_style = {"done": "green", "completed": "green", "interrupted": "yellow", "running": "cyan"}.get(status, "white")
    target = scan.get("target") or ""
    header = Text()
    header.append(f"Scan #{scan.get('id')} ", style="bold cyan")
    header.append(status, style=status_style)
    if target:
        header.append(f" · target {target}", style="bold")
    if scan.get("profile"):
        header.append(f" · profile {scan['profile']}", style="dim")
    _print(console, header)

    elapsed = stats.get("elapsed")
    matched = stats.get("matched_queries", 0)
    line = (f"{stats.get('unique_results', 0)} unique results · {matched}/{stats.get('queries_total', 0)} queries matched")
    if elapsed:
        line += f" · {human_duration(float(elapsed))}"
    _line(console, (line, ""))

    validation = stats.get("validation") or {}
    if validation:
        parts = [f"{key.replace('_', ' ')} {value}" for key, value in validation.items() if value]
        _line(console, ("Verification: ", "dim"), (_fit(" · ".join(parts), width - 14), ""))
    severity = stats.get("severity") or {}
    if severity:
        parts = [f"{key} {value}" for key, value in severity.items() if value]
        _line(console, ("Severity: ", "dim"), (_fit(" · ".join(parts), width - 10), ""))

    inventory = stats.get("inventory") or {}
    if inventory:
        inv_parts = [f"{inventory.get('size', 0)} URLs"]
        inv_sources = inventory.get("sources") or {}
        ordered = [n for n in ("live", "urlscan", "wayback", "commoncrawl") if n in inv_sources]
        ordered += [n for n in inv_sources if n not in ordered]
        for name in ordered:
            src = inv_sources.get(name)
            if src:
                inv_parts.append(f"{name} {src.get('count', 0)}" if src.get("ok") else f"{name} unavailable")
        _line(console, ("Inventory: ", "dim"), (_fit(" · ".join(inv_parts), width - 11), ""))

    engines = stats.get("engines") or {}
    if engines:
        top = " · ".join(f"{name} {count}" for name, count in list(engines.items())[:8])
        _line(console, ("Found via: ", "dim"), (_fit(top, width - 10), ""))

    query_errors = [
        f"{q.get('query', '')[:48]} → {q.get('error')}"
        for q in (data.get("queries") or []) if q.get("error")
    ]
    if query_errors:
        _line(console, ("Warnings: ", "yellow"), (_fit("; ".join(query_errors[:3]), width - 10), "yellow"))

    if stats.get("unique_results", 0) == 0:
        target_text = str(scan.get("target") or "")
        if inventory and int(inventory.get("size", 0)) > 0:
            hint = (f"No matching URLs found among {inventory.get('size')} discovered target URLs. "
                    "Try --profile full, add -q/--extra-query, enable --google-web, or configure search API keys.")
        elif not target_text:
            hint = ("No results returned by the search client(s). If direct Google was blocked "
                    "(captcha/JavaScript wall), install the browser extra "
                    "(pip install 'dorkhit[browser]' && playwright install chromium), use a residential proxy/VPN, "
                    "or configure Google CSE / Bing / Brave / SearXNG keys (see 'dorkhit doctor').")
        else:
            hint = ("No public URLs were discovered for this target (URLScan, Wayback, live sources and search "
                    "clients returned no data). Check the domain or try again later.")
        _line(console, (_fit(hint, width), "yellow"))

    changes = stats.get("changes") or {}
    if changes:
        csum = changes.get("summary") or {}
        _line(console, ("Changes: ", "dim"),
              (_fit(f"+{csum.get('added', 0)} added · -{csum.get('removed', 0)} removed · "
                    f"~{csum.get('changed', 0)} changed · ={csum.get('unchanged', 0)} unchanged "
                    f"(baseline scan #{changes.get('old_scan_id')})", width - 9), ""))

    if output_files:
        _line(console, ("Reports: ", "dim"), (_fit(output_files[0].rsplit("/", 1)[0] if "/" in output_files[0] else "", width - 9), "dim"))
        for path in output_files[:4]:
            _line(console, ("  " + _fit(path, width - 2), "dim"))


# ---------------------------------------------------------------------------
# CVE verification
# ---------------------------------------------------------------------------
def cve_verification_text(verification: dict[str, Any]) -> tuple[str, str]:
    status = str(verification.get("verification") or "unverified")
    label = CVE_STATUS_LABEL.get(status, status)
    style = CVE_STATUS_STYLE.get(status, "yellow")
    extras: list[str] = []
    if verification.get("cvss_score") is not None:
        severity = verification.get("severity") or ""
        extras.append(f"CVSS {verification['cvss_score']} {severity}".strip())
    if verification.get("kev") is True and str(verification.get("kev_ransomware") or "").lower() == "known":
        extras.append("ransomware use")
    if verification.get("epss") is not None:
        try:
            extras.append(f"EPSS {float(verification['epss']) * 100:.1f}%")
        except (TypeError, ValueError):
            pass
    if extras:
        label += " · " + " · ".join(extras)
    return label, style


def render_cves(console: Console, cve_data: dict[str, Any] | list[dict[str, Any]], *, limit: int = 10) -> None:
    if isinstance(cve_data, list):
        entries = [{"id": item.get("id", "?"), "verification": item, "mention_count": 0, "contexts": [], "mentions": []}
                   for item in cve_data]
        summary = {}
    else:
        entries = cve_data.get("cves") or []
        summary = cve_data.get("summary") or {}
    if not entries:
        _line(console, ("No CVE identifiers found.", "dim"))
        return
    width = max(40, console.width or 80)
    header = f"CVE verification ({len(entries)} unique"
    if summary:
        header += f" · {summary.get('verified_in_nvd', 0)} in NVD · {summary.get('known_exploited', 0)} known exploited"
    header += ")"
    _line(console, (header, "bold cyan"))
    for entry in entries[:limit]:
        verification = entry.get("verification") or {}
        status_text, status_style = cve_verification_text(verification)
        text = Text()
        text.append(f"  {entry.get('id', '?')}", style="bold")
        text.append("  " + status_text, style=status_style)
        contexts = entry.get("contexts") or []
        if contexts:
            context_label = "reference" if contexts == ["reference"] else "mention (non-advisory page)"
            text.append(f"  [{context_label}]", style="dim")
        _print(console, text)
        description = str(verification.get("description") or "").strip()
        if description:
            _line(console, ("    " + _fit(description, width - 4), "dim"))
        if entry.get("mention_count"):
            _line(console, (f"    mentioned in {entry['mention_count']} result(s)", "dim"))
        if entry.get("contexts") == ["mention"]:
            _line(console, ("    context: mentioned on a non-advisory page (not proof the site is vulnerable)", "yellow"))
        elif entry.get("contexts") == ["reference"]:
            _line(console, ("    context: advisory/database reference page (not evidence the target is vulnerable)", "dim"))
        elif entry.get("contexts"):
            _line(console, ("    context: includes non-advisory mentions (a CVE mention is not proof of vulnerability)", "yellow"))
    if len(entries) > limit:
        _line(console, (f"  ... and {len(entries) - limit} more CVEs (included in reports).", "dim"))
    _line(console, ("Note: a CVE mention in a search result is not proof that the referenced site is vulnerable.", "dim"))


# ---------------------------------------------------------------------------
# Recon
# ---------------------------------------------------------------------------
def render_recon(console: Console, data: dict[str, Any]) -> None:
    width = max(40, console.width or 80)
    header = Text()
    header.append(f"Recon · {data.get('domain')}", style="bold cyan")
    header.append(
        f" · {data.get('subdomain_count', 0)} subdomains · {data.get('live_count', 0)} live"
        + (f" · {data.get('elapsed', 0)}s" if data.get("elapsed") is not None else ""),
        style="dim",
    )
    _print(console, header)

    sources = data.get("sources") or {}
    if sources:
        bits: list[tuple[str, str]] = []
        for name in sorted(sources):
            info = sources[name]
            if not isinstance(info, dict):
                continue
            status = info.get("status", "")
            mark = "ok" if status == "ok" else ("0" if status == "empty" else ("skip" if status == "skipped" else "ERR"))
            style = "green" if status == "ok" else ("dim" if status in ("empty", "skipped") else "red")
            bits.append((f"{name} {info.get('count', 0)} ({mark})", style))
            bits.append((" · ", "dim"))
        text = Text()
        text.append("Sources: ", style="dim")
        for content, style in bits[:-1]:
            text.append(content, style=style)
        _print(console, text)

    details = data.get("subdomain_details") or []
    if details:
        _line(console, (f"Subdomains ({len(details)}):", "bold"))
        for item in details[:40]:
            addrs = list(item.get("ips") or []) or list(item.get("cnames") or [])
            addr_text = ", ".join(addrs[:2]) + (f" (+{len(addrs) - 2})" if len(addrs) > 2 else "") if addrs else "-"
            text = Text()
            text.append("  " + _fit(item.get("host", ""), max(20, width // 2 - 2)), style="")
            src = ",".join(item.get("sources") or [])
            text.append("  [" + _fit(src, 34) + "]", style="dim")
            text.append("  " + _fit(addr_text, max(10, width - 60)), style="dim")
            if item.get("takeover_candidate"):
                text.append("  takeover: " + str(item.get("takeover_service") or "?"), style="bold red")
            _print(console, text)
        if len(details) > 40:
            _line(console, (f"  ... and {len(details) - 40} more (full list in JSON output).", "dim"))

    dns = data.get("dns") or {}
    if dns:
        parts = []
        for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT"):
            values = dns.get(rtype) or []
            if values:
                parts.append(f"{rtype}: " + ", ".join(str(v) for v in values[:4]) + (f" (+{len(values) - 4})" if len(values) > 4 else ""))
        _line(console, ("DNS  ", "bold"), (_fit(" · ".join(parts), width - 5), "dim"))

    hosts = data.get("hosts") or []
    live = [h for h in hosts if h.get("status_code")]
    if live:
        _line(console, (f"Live hosts ({len(live)}):", "bold"))
        for item in live[:30]:
            code = int(item.get("status_code") or 0)
            color = "green" if 200 <= code < 400 else ("yellow" if code < 500 else "red")
            text = Text()
            text.append(f"  {code} ", style=color)
            text.append(_fit(str(item.get("url") or item.get("host") or ""), max(24, width // 2)), style="")
            text.append("  " + _fit(str(item.get("page_title") or "-"), 28), style="dim")
            tech = ", ".join(item.get("tech") or []) or item.get("server") or "-"
            text.append("  " + _fit(tech, max(12, width - 60)), style="dim")
            if item.get("takeover_candidate"):
                text.append("  takeover: " + str(item.get("takeover_service") or "?"), style="bold red")
            _print(console, text)
        if len(live) > 30:
            _line(console, (f"  ... and {len(live) - 30} more live hosts.", "dim"))
    for note in data.get("notes") or []:
        if note:
            _line(console, ("Note: " + _fit(str(note), width - 6), "yellow"))


def render_scans_table(console: Console, scans: list[dict[str, Any]]) -> None:
    if not scans:
        _line(console, ("No scans yet.", "yellow"))
        return
    table = Table(title="Scan history", header_style="bold cyan")
    table.add_column("ID", justify="right", no_wrap=True)
    table.add_column("Date (UTC)", no_wrap=True)
    table.add_column("Type", no_wrap=True)
    table.add_column("Target / Label", ratio=3, overflow="fold")
    table.add_column("Profile", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Results", justify="right", no_wrap=True)
    for scan in scans:
        created = ""
        if scan.get("created_at"):
            from datetime import datetime, timezone
            created = datetime.fromtimestamp(float(scan["created_at"]), tz=timezone.utc).strftime("%Y-%m-%d %H:%M")
        status = str(scan.get("status") or "")
        style = {"done": "green", "completed": "green", "interrupted": "yellow", "running": "cyan", "error": "red"}.get(status, "white")
        target = scan.get("target") or (scan.get("options") or {}).get("label") or scan.get("kind", "")
        table.add_row(
            str(scan.get("id")), created, str(scan.get("kind") or ""), truncate(str(target), 70),
            str(scan.get("profile") or "-"), Text(status, style=style),
            str(scan.get("unique_results", scan.get("result_count", 0))),
        )
    console.print(table)


__all__ = [
    "banner", "footer", "render_results", "render_dorks_table", "render_queries_table",
    "render_scans_table",
    "render_validation", "render_suggestions", "print_json", "render_scan_summary", "render_cves",
    "render_recon", "render_changes", "validation_summary", "VERDICT_STYLE", "SEVERITY_STYLE",
]
