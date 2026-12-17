"""Controlled end-to-end tests against a local HTTP fixture server.

Spins up a loopback-only HTTP server with labelled endpoints (secrets, files,
soft-404 and wildcard traps), runs real HTTP verification and a real Scanner +
SQLite pipeline against it, and returns accuracy/performance metrics. No
external network or API key is used.
"""

from __future__ import annotations

import io
import json
import tempfile
import threading
import time
import zipfile
import zlib
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from . import __version__
from .config import load_config
from .discovery import DiscoveryResult
from .enrich import verify_url
from .models import QueryItem, SearchResult
from .report import build_report_data, export_scan
from .scanner import Scanner
from .storage import Storage

GATES = {
    "verification_precision_min": 0.95,
    "verification_recall_min": 0.95,
    "scan_precision_min": 0.95,
    "scan_recall_min": 0.90,
}


def _make_pdf(text: str) -> bytes:
    content = f"BT /F1 12 Tf ({text}) Tj ET".encode("latin-1", "ignore")
    stream = zlib.compress(content)
    return (b"%PDF-1.4\n1 0 obj\n<< /Length " + str(len(stream)).encode() + b" >>\nstream\n"
            + stream + b"\nendstream\nendobj\n%%EOF")


def _make_docx(text: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml",
                    f"<w:document><w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>")
        zf.writestr("docProps/core.xml", "<cp:coreProperties><dc:creator>Fixture Author</dc:creator></cp:coreProperties>")
    return buf.getvalue()


def _make_xlsx(text: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", '<workbook><sheets><sheet name="Sheet1" sheetId="1"/></sheets></workbook>')
        zf.writestr("xl/sharedStrings.xml", f"<sst><si><t>{text}</t></si></sst>")
        zf.writestr("xl/worksheets/sheet1.xml", '<worksheet><sheetData><row><c t="s"><v>0</v></c></row></sheetData></worksheet>')
    return buf.getvalue()


WILDCARD_BODY = b"DB_HOST=localhost\nDB_USER=admin\nDB_PASSWORD=S3cur3Wildcard\nSECRET_KEY=sec_wildcard_9f8e7d6c\n"


def _fixture_routes() -> dict[str, tuple[int, str, bytes, bool]]:
    """path -> (status, content-type, body, expected_positive)"""
    return {
        "/.env": (200, "text/plain", b"DB_HOST=localhost\nDB_USER=admin\nDB_PASSWORD=S3cur3Pass!\nSECRET_KEY=sec_9f8e7d6c5b4a\n", True),
        "/backup.sql": (200, "application/sql", b"-- dump\nCREATE TABLE users (id int);\nINSERT INTO users VALUES (1);\n", True),
        "/id_rsa": (200, "text/plain", b"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAFixtureKeyMaterial\n-----END RSA PRIVATE KEY-----\n", True),
        "/.git/config": (200, "text/plain", b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n", True),
        "/uploads/report.pdf": (200, "application/pdf",
                                _make_pdf("Confidential report api_key=sk-proj-abcdefghijklmnopqrstuvwxyz123456"), True),
        "/uploads/customers.docx": (200, "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                                    _make_docx("Contact john.doe@company.com about the renewal"), True),
        "/uploads/leads.xlsx": (200, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                _make_xlsx("AKIAABCDEFGHIJKLMNOP"), True),
        "/api/config.json": (200, "application/json",
                             b'{"database": {"db_password": "S3cur3Pass!", "host": "db.internal"}}', True),
        "/api/config.xml": (200, "application/xml",
                            b"<config><password>S3cur3Pass!</password><db_host>localhost</db_host></config>", True),
        "/config/settings.cfg": (200, "text/plain",
                                 b"DB_PASSWORD=S3cur3Pass!\nAPI_TOKEN=tok_live_9f8e7d6c5b4a\n", True),
        "/login": (200, "text/html",
                   b'<html><title>Login</title><body><form><input name="user"><input type="password"></form></body></html>', False),
        "/about": (200, "text/html", b"<html><title>About</title><body>Company information.</body></html>", False),
        "/missing/.env": (200, "text/html",
                          b"<html><head><title>404 Not Found</title></head><body>Page not found</body></html>", False),
        "/wildcard/fake.env": (200, "text/plain", WILDCARD_BODY, False),
    }


def _start_server(routes: dict[str, tuple[int, str, bytes, bool]]):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            path = urlsplit(self.path).path
            if path.startswith("/wildcard/"):
                status, ctype, body = 200, "text/plain", WILDCARD_BODY
            elif path in routes:
                status, ctype, body, _ = routes[path]
            else:
                status, ctype, body = 404, "text/html", b"<html><head><title>404 Not Found</title></head><body>Not found</body></html>"
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                try:
                    self.wfile.write(body)
                except BrokenPipeError:
                    pass

        def do_HEAD(self) -> None:  # noqa: N802
            self.do_GET()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _prf(tp: int, fp: int, fn: int, tn: int) -> dict[str, Any]:
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    total = tp + fp + fn + tn
    accuracy = (tp + tn) / total if total else 0.0
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(precision, 4), "recall": round(recall, 4),
        "f1": round(f1, 4), "accuracy": round(accuracy, 4),
    }


def run_controlled_test(*, iterations: int = 1, include_scan: bool = True) -> dict[str, Any]:
    """Runs controlled verification and end-to-end scan metrics against loopback fixtures."""
    runs = max(1, int(iterations))
    routes = _fixture_routes()
    server, thread = _start_server(routes)
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        # 1) Verification-level controlled cases (real HTTP, including false-positive control probes).
        tp = fp = fn = tn = 0
        failures: list[dict[str, Any]] = []
        verified_cases = 0
        started = time.perf_counter()
        for _ in range(runs):
            for path, (_status, _ctype, _body, expected_positive) in routes.items():
                info = verify_url(
                    base + path, timeout=5.0, check_false_positive=True, max_bytes=1024 * 1024,
                )
                verified_cases += 1
                validation = info.get("validation") or {}
                verdict = str(validation.get("verdict") or "error")
                positive = verdict in ("confirmed", "probable")
                if expected_positive and positive:
                    tp += 1
                elif expected_positive and not positive:
                    fn += 1
                    failures.append({"path": path, "expected": "positive", "actual": verdict, "kind": validation.get("kind")})
                elif not expected_positive and positive:
                    fp += 1
                    failures.append({"path": path, "expected": "negative", "actual": verdict, "kind": validation.get("kind")})
                else:
                    tn += 1
        verify_elapsed = max(time.perf_counter() - started, 1e-9)
        verification_metrics = _prf(tp, fp, fn, tn)
        verification_metrics.update({
            "total": verified_cases,
            "failures": failures,
            "elapsed_s": round(verify_elapsed, 4),
            "cases_per_second": round(verified_cases / verify_elapsed, 1),
        })

        # 2) Real Scanner pipeline against the controlled HTTP server.
        scan_result: dict[str, Any] = {}
        if include_scan:
            with tempfile.TemporaryDirectory(prefix="dorkhit-controlled-") as tmp:
                cfg = load_config(tmp)
                cfg.set("search.google_web", False)
                cfg.set("general.verify", True)
                cfg.set("general.verify_false_positive", True)
                cfg.set("general.verify_limit", 100)
                cfg.set("general.auto_report", False)
                cfg.set("sources.wayback_limit", 10)
                cfg.set("sources.commoncrawl_limit", 10)
                store = Storage(cfg.db_path)
                try:
                    entries_list = [
                        (path, f"{base}{path}") for path in routes
                    ]
                    entries = [
                        SearchResult(url=url, title=path, engine="controlled-fixture",
                                     metadata={"source_kind": "live", "severity": "high"})
                        for path, url in entries_list
                    ]
                    queries = [
                        QueryItem(query="site:127.0.0.1 ext:env", title="env", category="Secrets", severity="critical"),
                        QueryItem(query="site:127.0.0.1 ext:sql", title="sql", category="Backups", severity="critical"),
                        QueryItem(query="site:127.0.0.1 inurl:id_rsa", title="ssh key", category="Secrets", severity="critical"),
                        QueryItem(query='site:127.0.0.1 inurl:"/.git/config"', title="git config", category="Secrets", severity="high"),
                        QueryItem(query="site:127.0.0.1 inurl:uploads", title="uploads", category="Documents", severity="high"),
                        QueryItem(query="site:127.0.0.1 ext:json | ext:xml | ext:cfg", title="configs", category="Config", severity="high"),
                        QueryItem(query="site:127.0.0.1 inurl:login", title="login", category="Login", severity="low"),
                        QueryItem(query="site:127.0.0.1 inurl:missing", title="missing", category="General", severity="low"),
                    ]

                    scan_started = time.perf_counter()
                    last_summary = None
                    for _ in range(runs):
                        scanner = Scanner(
                            cfg, store, console=_quiet_console(), quiet=True,
                            discovery_fn=lambda target, config, timeout=15, queries=None: DiscoveryResult(
                                target=target, entries=list(entries), elapsed=0.001,
                            ),
                        )
                        last_summary = scanner.run(
                            [QueryItem(**q.to_dict()) for q in queries],
                            options={"workers": 2, "auto_report": False, "verify": True,
                                     "verify_limit": 100, "output_dir": ""},
                            kind="controlled", target="127.0.0.1",
                        )
                    scan_elapsed = max(time.perf_counter() - scan_started, 1e-9)
                    rows = store.get_results(last_summary.scan_id) if last_summary else []
                    report_data = build_report_data(store, last_summary.scan_id) if last_summary else {"results": []}
                    by_path = {urlsplit(str(r.get("url") or "")).path: r for r in report_data.get("results") or []}
                    s_tp = s_fp = s_fn = s_tn = 0
                    scan_failures: list[dict[str, Any]] = []
                    suppressed = 0
                    for path, (_status, _ctype, _body, expected_positive) in routes.items():
                        if path == "/about":
                            continue  # not matched by the controlled queries
                        row = by_path.get(path)
                        if row is None:
                            if expected_positive:
                                s_fn += 1
                                scan_failures.append({"path": path, "expected": "positive", "actual": "missing"})
                            continue
                        validation = ((row.get("metadata") or {}).get("verification") or {}).get("validation") or {}
                        verdict = str(row.get("verdict") or validation.get("verdict") or "unverified")
                        verdict = str(validation.get("verdict") or "unverified")
                        positive = verdict in ("confirmed", "probable")
                        fp_meta = ((row.get("metadata") or {}).get("verification") or {}).get("false_positive") or {}
                        if fp_meta.get("suppressed"):
                            suppressed += 1
                        if expected_positive and positive:
                            s_tp += 1
                        elif expected_positive and not positive:
                            s_fn += 1
                            scan_failures.append({"path": path, "expected": "positive", "actual": verdict, "kind": validation.get("kind")})
                        elif not expected_positive and positive:
                            s_fp += 1
                            scan_failures.append({"path": path, "expected": "negative", "actual": verdict, "kind": validation.get("kind")})
                        else:
                            s_tn += 1
                    scan_metrics = _prf(s_tp, s_fp, s_fn, s_tn)
                    output_files: list[str] = []
                    if last_summary is not None:
                        output_files = export_scan(store, last_summary.scan_id,
                                                   f"{tmp}/reports", ["html", "json", "sarif"])
                    scan_result = {
                        "queries": len(queries),
                        "inventory_entries": len(entries),
                        "results": len(rows),
                        "iterations": runs,
                        "elapsed_s": round(scan_elapsed, 4),
                        "queries_per_second": round((len(queries) * runs) / scan_elapsed, 1),
                        "metrics": scan_metrics,
                        "false_positives_suppressed": suppressed,
                        "failures": scan_failures,
                        "report_formats": ["html", "json", "sarif"],
                        "reports_generated": len(output_files),
                    }
                finally:
                    store.close()

        checks = {
            "verification_precision": verification_metrics["precision"] >= GATES["verification_precision_min"],
            "verification_recall": verification_metrics["recall"] >= GATES["verification_recall_min"],
        }
        if scan_result:
            checks["scan_precision"] = scan_result["metrics"]["precision"] >= GATES["scan_precision_min"]
            checks["scan_recall"] = scan_result["metrics"]["recall"] >= GATES["scan_recall_min"]
            checks["false_positive_guard"] = scan_result.get("false_positives_suppressed", 0) >= 1
        return {
            "tool": "DorkHit",
            "version": __version__,
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "environment": "controlled loopback HTTP fixture server (127.0.0.1)",
            "iterations": runs,
            "verification": verification_metrics,
            "scan_pipeline": scan_result,
            "gates": {"thresholds": dict(GATES), "checks": checks, "passed": all(checks.values())},
        }
    finally:
        try:
            server.shutdown()
            server.server_close()
        except Exception:
            pass
        thread.join(timeout=2)


def _quiet_console():
    from rich.console import Console
    return Console(quiet=True)


__all__ = ["GATES", "run_controlled_test"]
