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
from .models import Dork, EngineHealth, QueryItem
from .query import QueryIssue, validate_query
from .report import engine_labels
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


def render_health_table(console: Console, healths: list[EngineHealth]) -> None:
    table = Table(header_style="bold cyan", title="Engine health check")
    table.add_column("Engine", no_wrap=True)
    table.add_column("State", justify="center", no_wrap=True)
    table.add_column("Results", justify="right", no_wrap=True)
    table.add_column("Time", justify="right", no_wrap=True)
    table.add_column("Detail", ratio=3, overflow="fold")
    for health in healths:
        if health.ok:
            state = Text("ACTIVE", style="green")
        elif health.blocked:
            state = Text("BLOCKED", style="yellow")
        else:
            state = Text("ERROR", style="red")
        table.add_row(health.engine, state, str(health.results), human_duration(health.elapsed), health.detail or "-")
    console.print(table)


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
    line = (f"{stats.get('unique_results', 0)} unique results · {stats.get('queries_done', 0)}/{stats.get('queries_total', 0)} queries"
            f" · {stats.get('blocked_events', 0)} blocked events")
    if elapsed:
        line += f" · {human_duration(float(elapsed))}"
    _line(console, (line, ""))

    validation = stats.get("validation") or {}
    if validation:
        parts = [f"{key.replace('_', ' ')} {value}" for key, value in validation.items() if value]
        _line(console, ("Verification: ", "dim"), (_fit(" · ".join(parts), width - 14), ""))

    engines = stats.get("engines") or {}
    if engines:
        top = " · ".join(f"{name} {count}" for name, count in list(engines.items())[:8])
        _line(console, ("Sources: ", "dim"), (_fit(top, width - 9), ""))

    cve_summary = stats.get("cve_summary") or {}
    if cve_summary.get("unique_cves"):
        parts = [f"{cve_summary['unique_cves']} unique"]
        if cve_summary.get("verified_in_nvd"):
            parts.append(f"{cve_summary['verified_in_nvd']} in NVD")
        if cve_summary.get("known_exploited"):
            parts.append(f"{cve_summary['known_exploited']} known exploited")
        if cve_summary.get("not_found_in_nvd"):
            parts.append(f"{cve_summary['not_found_in_nvd']} not found")
        _line(console, ("CVEs: ", "dim"), (_fit(" · ".join(parts), width - 6), ""))

    if stats.get("unique_results", 0) == 0:
        _line(console, ("No results were returned. Most engines may be blocked or rate-limited from this network; "
                        "try again later, use --engine auto, add a proxy, or configure Google CSE keys "
                        "(see 'dorkhit doctor').", "yellow"))

    if output_files:
        _line(console, ("Reports: ", "dim"), (_fit(output_files[0].rsplit("/", 1)[0] if "/" in output_files[0] else "", width - 9), "dim"))
        for path in output_files[:4]:
            _line(console, ("  " + _fit(path, width - 2), "dim"))


def render_events(console: Console, events: list[dict[str, Any]], limit: int = 4) -> None:
    interesting = [e for e in events if e.get("kind") in ("blocked", "error")]
    if not interesting:
        return
    width = max(40, console.width or 80)
    grouped: dict[tuple[str, str], str] = {}
    for event in interesting:
        key = (str(event.get("engine") or "?"), str(event.get("kind") or "error"))
        grouped[key] = str(event.get("message") or "")
    parts: list[tuple[str, str]] = []
    shown = 0
    for (engine, kind), message in list(grouped.items()):
        if shown >= limit:
            break
        reason = re.sub(r"^page \d+:\s*", "", message).strip()
        parts.append((f"{engine} ({_fit(reason or kind, 22)})", "red" if kind == "error" else "yellow"))
        parts.append((" · ", "dim"))
        shown += 1
    text = Text()
    text.append("Blocked/failed: ", style="dim")
    remaining = len(grouped) - shown
    for content, style in parts[:-1]:
        text.append(content, style=style)
    if remaining > 0:
        text.append(f"+{remaining} more", style="dim")
    _print(console, text)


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
    "banner", "footer", "render_results", "render_dorks_table", "render_queries_table", "render_health_table",
    "render_scans_table",
    "render_validation", "print_json", "render_scan_summary", "render_events", "render_cves",
    "render_recon", "validation_summary", "VERDICT_STYLE", "SEVERITY_STYLE",
]
