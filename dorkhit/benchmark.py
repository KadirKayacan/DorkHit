"""Independent, deterministic accuracy and performance benchmarks for DorkHit.

Runs completely offline against a labelled synthetic corpus:

- Matching accuracy: dork expression evaluation against labelled URL/result cases.
- Validation accuracy: content-based classifier against labelled HTTP responses.
- Performance: matcher throughput, validation throughput and a mocked end-to-end
  scan pipeline over a temporary SQLite workspace.

The benchmark is intentionally independent from any target data or external API
and produces machine-readable JSON suitable for CI regression checks.
"""

from __future__ import annotations

import io
import tempfile
import time
import zipfile
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from . import __version__
from .config import load_config
from .discovery import DiscoveryResult
from .matching import QueryMatcher
from .models import QueryItem, SearchResult
from .scanner import Scanner
from .storage import Storage
from .validate import assess_exposure

DEFAULT_ITERATIONS = 3
GATES = {
    "matching_accuracy_min": 0.95,
    "matching_f1_min": 0.95,
    "validation_positive_f1_min": 0.95,
    "validation_exact_accuracy_min": 0.90,
}


@dataclass(frozen=True)
class MatchCase:
    name: str
    query: str
    url: str
    title: str = ""
    snippet: str = ""
    metadata: dict[str, Any] | None = None
    expected: bool = True


MATCH_CASES: list[MatchCase] = [
    MatchCase("env scope", "site:example.com ext:env", "https://example.com/.env", expected=True),
    MatchCase("env out of scope", "site:example.com ext:env", "https://other.com/.env", expected=False),
    MatchCase("sql extension", "site:example.com ext:sql", "https://example.com/backup.sql", expected=True),
    MatchCase("sql wrong extension", "site:example.com ext:sql", "https://example.com/backup.pdf", expected=False),
    MatchCase("filetype alias", "filetype:pdf", "https://example.com/report.pdf", expected=True),
    MatchCase("filetype miss", "filetype:pdf", "https://example.com/report.txt", expected=False),
    MatchCase("inurl admin", "site:example.com inurl:admin", "https://example.com/admin/login", expected=True),
    MatchCase("inurl miss", "site:example.com inurl:admin", "https://example.com/profile", expected=False),
    MatchCase("intitle phrase", 'site:example.com intitle:"Index of"', "https://example.com/backup/",
              title="Index of /backup", expected=True),
    MatchCase("intitle miss", 'site:example.com intitle:"Index of"', "https://example.com/login",
              title="Login", expected=False),
    MatchCase("intext snippet", "site:example.com intext:password", "https://example.com/config.txt",
              snippet="DB_PASSWORD=redacted", expected=True),
    MatchCase("intext miss", "site:example.com intext:password", "https://example.com/about",
              snippet="About our company", expected=False),
    MatchCase("phrase hit", 'site:example.com "parent directory"', "https://example.com/files/",
              snippet="Parent Directory listing", expected=True),
    MatchCase("phrase miss", 'site:example.com "parent directory"', "https://example.com/home",
              snippet="Welcome home", expected=False),
    MatchCase("or extension env", "site:example.com ext:env | ext:sql", "https://example.com/a.env", expected=True),
    MatchCase("or extension sql", "site:example.com ext:env | ext:sql", "https://example.com/a.sql", expected=True),
    MatchCase("or extension miss", "site:example.com ext:env | ext:sql", "https://example.com/a.pdf", expected=False),
    MatchCase("parens admin", "site:example.com (inurl:admin | inurl:login)", "https://example.com/login", expected=True),
    MatchCase("parens miss", "site:example.com (inurl:admin | inurl:login)", "https://example.com/about", expected=False),
    MatchCase("negation include", "site:example.com ext:log -inurl:old", "https://example.com/new.log", expected=True),
    MatchCase("negation exclude", "site:example.com ext:log -inurl:old", "https://example.com/old.log", expected=False),
    MatchCase("excluded site", "site:example.com ext:env -site:dev.example.com",
              "https://dev.example.com/.env", expected=False),
    MatchCase("included subdomain", "site:example.com ext:env", "https://sub.example.com/.env", expected=True),
    MatchCase("after date", "site:example.com ext:log after:2022-01-01", "https://example.com/a.log",
              metadata={"timestamp": "20230101000000"}, expected=True),
    MatchCase("before date", "site:example.com ext:log before:2022-01-01", "https://example.com/a.log",
              metadata={"timestamp": "20230101000000"}, expected=False),
    MatchCase("git config redirect", 'inurl:"/.git/config"', "https://example.com/.git/config", expected=True),
    MatchCase("git config miss", 'inurl:"/.git/config"', "https://example.com/config.json", expected=False),
    MatchCase("directory phrase miss", "ext:zip", "https://example.com/archive.tar.gz", expected=False),
]


@dataclass(frozen=True)
class ValidationCase:
    name: str
    url: str
    body: str
    content_type: str = "text/html"
    headers: dict[str, str] | None = None
    title: str = ""
    status_code: int | None = 200
    expected_verdict: tuple[str, ...] = ("confirmed",)
    expected_positive: bool = True
    raw_bytes: bytes | None = None


def _bench_pdf(text: str) -> bytes:
    content = f"BT /F1 12 Tf ({text}) Tj ET".encode("latin-1", "ignore")
    stream = zlib.compress(content)
    return (b"%PDF-1.4\n1 0 obj\n<< /Length " + str(len(stream)).encode() + b" >>\nstream\n"
            + stream + b"\nendstream\nendobj\n%%EOF")


def _bench_docx(text: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/document.xml",
                    f"<w:document><w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>")
        zf.writestr("docProps/core.xml", "<cp:coreProperties><dc:creator>Benchmark Author</dc:creator></cp:coreProperties>")
    return buf.getvalue()


def _bench_xlsx(text: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/workbook.xml", '<workbook><sheets><sheet name="Sheet1" sheetId="1"/></sheets></workbook>')
        zf.writestr("xl/sharedStrings.xml", f"<sst><si><t>{text}</t></si></sst>")
        zf.writestr("xl/worksheets/sheet1.xml", '<worksheet><sheetData><row><c t="s"><v>0</v></c></row></sheetData></worksheet>')
    return buf.getvalue()


_VALIDATION_CASES: list[ValidationCase] = [
    ValidationCase(
        "env_file", "https://example.com/.env",
        "DB_HOST=localhost\nDB_USER=admin\nDB_PASSWORD=S3cur3Pass!\nAPP_KEY=ak_live_9f8e7d6c5b4a\n", "text/plain",
        expected_verdict=("confirmed",), expected_positive=True,
    ),
    ValidationCase(
        "git_config", "https://example.com/.git/config",
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n", "text/plain",
        expected_verdict=("confirmed",), expected_positive=True,
    ),
    ValidationCase(
        "sql_dump", "https://example.com/dump.sql",
        "-- MySQL dump\nCREATE TABLE users (id int);\nINSERT INTO users VALUES (1);\n", "application/sql",
        expected_verdict=("confirmed",), expected_positive=True,
    ),
    ValidationCase(
        "private_key", "https://example.com/id_rsa",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAredacted\n-----END RSA PRIVATE KEY-----\n", "text/plain",
        expected_verdict=("confirmed",), expected_positive=True,
    ),
    ValidationCase(
        "phpinfo", "https://example.com/phpinfo.php",
        "<html><title>phpinfo()</title><body>PHP Version 8.2.1 PHP License</body></html>",
        title="phpinfo()", expected_verdict=("confirmed",), expected_positive=True,
    ),
    ValidationCase(
        "directory_listing", "https://example.com/backup/",
        '<html><head><title>Index of /backup</title></head><body><h1>Index of /backup</h1>'
        '<a href="../">Parent Directory</a></body></html>',
        title="Index of /backup", expected_verdict=("confirmed",), expected_positive=True,
    ),
    ValidationCase(
        "service_account_json", "https://example.com/service-account.json",
        '{"type": "service_account", "private_key": "-----BEGIN PRIVATE KEY-----redacted", "client_email": "x@y"}',
        "application/json", expected_verdict=("confirmed",), expected_positive=True,
    ),
    ValidationCase(
        "source_map", "https://example.com/app.js.map",
        '{"version":3,"sources":["a.js"],"mappings":"AAAA","names":[]}', "application/json",
        expected_verdict=("confirmed",), expected_positive=True,
    ),
    ValidationCase(
        "cloud_bucket_listing", "https://example.s3.amazonaws.com/",
        '<?xml version="1.0"?><ListBucketResult><Name>example</Name><Contents><Key>db.sql</Key></Contents></ListBucketResult>',
        "application/xml", expected_verdict=("confirmed",), expected_positive=True,
    ),
    ValidationCase(
        "htpasswd", "https://example.com/.htpasswd",
        "admin:$apr1$abcd$redacted\nuser:$2y$10$redacted\n", "text/plain",
        expected_verdict=("confirmed",), expected_positive=True,
    ),
    ValidationCase(
        "sensitive_config", "https://example.com/settings.cfg",
        "DB_PASSWORD=S3cur3Pass!\nAPI_TOKEN=tok_live_9f8e7d6c5b4a\nSECRET_KEY=sec_9f8e7d6c5b4a\n", "text/plain",
        expected_verdict=("confirmed",), expected_positive=True,
    ),
    ValidationCase(
        "wp_config", "https://example.com/wp-config.php.bak",
        "<?php define('DB_NAME','wp'); define('DB_HOST','localhost'); $table_prefix='wp_'; ?>",
        "text/plain", expected_verdict=("confirmed",), expected_positive=True,
    ),
    ValidationCase(
        "large_body_config_signature", "https://example.com/app.env",
        ("# filler line for large-file check\n" * 7000) + "DB_HOST=localhost\nDB_PASSWORD=S3cur3Pass!\nSECRET_KEY=sec_9f8e7d6c5b4a\n",
        "text/plain", expected_verdict=("confirmed",), expected_positive=True,
    ),
    ValidationCase(
        "camera_interface", "https://cam.example.com/view/view.shtml",
        '<html><head><title>Live View / - AXIS</title></head><body>Live View camera</body></html>',
        title="Live View / - AXIS", expected_verdict=("confirmed", "probable"), expected_positive=True,
    ),
    ValidationCase(
        "document_pdf", "https://example.com/report.pdf",
        "%PDF-1.7 ...", "application/pdf", expected_verdict=("probable",), expected_positive=True,
    ),
    ValidationCase(
        "sensitive_json", "https://example.com/app.json",
        '{"db_password": "S3cur3Pass!", "api_key": "key_live_9f8e7d6c5b4a", "name": "app"}', "application/json",
        expected_verdict=("probable", "confirmed"), expected_positive=True,
    ),
    ValidationCase(
        "soft_404_env", "https://example.com/.env",
        "<html><head><title>404 Not Found</title></head><body>Page not found</body></html>",
        title="404 Not Found", expected_verdict=("not_confirmed",), expected_positive=False,
    ),
    ValidationCase(
        "missing_sql_signature", "https://example.com/dump.sql",
        "<html><title>Welcome</title><body>Nothing to see here.</body></html>",
        title="Welcome", expected_verdict=("not_confirmed",), expected_positive=False,
    ),
    ValidationCase(
        "login_page", "https://example.com/login",
        '<html><body><form><input name="user"><input type="password" name="pass"></form></body></html>',
        title="Login", expected_verdict=("informational",), expected_positive=False,
    ),
    ValidationCase(
        "clean_generic_page", "https://example.com/about",
        "<html><title>About</title><body>Company information page.</body></html>",
        title="About", expected_verdict=("informational",), expected_positive=False,
    ),
    ValidationCase(
        "block_page", "https://example.com/.env",
        "<html><head><title>Attention Required! | Cloudflare</title></head><body>Access denied</body></html>",
        title="Attention Required! | Cloudflare", expected_verdict=("not_confirmed",), expected_positive=False,
    ),
    ValidationCase(
        "http_401", "https://example.com/admin", "<html>Login required</html>", status_code=401,
        expected_verdict=("not_confirmed",), expected_positive=False,
    ),
    ValidationCase(
        "request_failed", "https://example.com/.env", "", status_code=None,
        expected_verdict=("error",), expected_positive=False,
    ),
    ValidationCase(
        "robots_txt", "https://example.com/robots.txt", "User-agent: *\nDisallow: /admin\n", "text/plain",
        expected_verdict=("informational",), expected_positive=False,
    ),
    ValidationCase(
        "pdf_secret", "https://example.com/report.pdf",
        _bench_pdf("Confidential report api_key=sk-proj-abcdefghijklmnopqrstuvwxyz123456").decode("latin-1"),
        "application/pdf", expected_verdict=("confirmed",), expected_positive=True,
        raw_bytes=_bench_pdf("Confidential report api_key=sk-proj-abcdefghijklmnopqrstuvwxyz123456"),
    ),
    ValidationCase(
        "docx_pii", "https://example.com/customers.docx", "",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        expected_verdict=("probable",), expected_positive=True,
        raw_bytes=_bench_docx("Contact john.doe@company.com about the account"),
    ),
    ValidationCase(
        "xlsx_aws_key", "https://example.com/leads.xlsx", "",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        expected_verdict=("confirmed",), expected_positive=True,
        raw_bytes=_bench_xlsx("AKIAABCDEFGHIJKLMNOP"),
    ),
    ValidationCase(
        "xml_password", "https://example.com/config.xml",
        "<config><password>S3cur3Pass!</password><db_host>localhost</db_host></config>",
        "application/xml", expected_verdict=("confirmed",), expected_positive=True,
    ),
    ValidationCase(
        "placeholder_config", "https://example.com/settings.cfg",
        "DB_PASSWORD=changeme\nAPI_TOKEN=your_api_key\n", "text/plain",
        expected_verdict=("not_confirmed",), expected_positive=False,
    ),
]


def _prf(tp: int, fp: int, fn: int, tn: int) -> dict[str, Any]:
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    total = tp + fp + fn + tn
    accuracy = (tp + tn) / total if total else 0.0
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "accuracy": round(accuracy, 4),
    }


def _result_from_case(case: MatchCase) -> SearchResult:
    return SearchResult(
        url=case.url, title=case.title, snippet=case.snippet,
        engine="benchmark", metadata=dict(case.metadata or {}),
    )


def benchmark_matching() -> dict[str, Any]:
    tp = fp = fn = tn = 0
    failures: list[dict[str, Any]] = []
    for case in MATCH_CASES:
        actual = QueryMatcher(case.query).matches(_result_from_case(case))
        if case.expected and actual:
            tp += 1
        elif case.expected and not actual:
            fn += 1
            failures.append({"case": case.name, "expected": True, "actual": False})
        elif not case.expected and actual:
            fp += 1
            failures.append({"case": case.name, "expected": False, "actual": True})
        else:
            tn += 1
    metrics = _prf(tp, fp, fn, tn)
    metrics.update({"total": len(MATCH_CASES), "failures": failures})
    return metrics


def benchmark_validation() -> dict[str, Any]:
    tp = fp = fn = tn = 0
    exact = 0
    failures: list[dict[str, Any]] = []
    for case in _VALIDATION_CASES:
        actual = assess_exposure(
            case.url, case.headers or {}, case.body, case.content_type, case.title, case.status_code,
            raw_bytes=case.raw_bytes,
        )
        actual_verdict = str(actual.get("verdict") or "")
        actual_kind = str(actual.get("kind") or "")
        if actual_verdict in case.expected_verdict:
            exact += 1
        else:
            failures.append({
                "case": case.name, "expected": list(case.expected_verdict),
                "actual": actual_verdict, "kind": actual_kind,
            })
        actual_positive = actual_verdict in ("confirmed", "probable")
        if case.expected_positive and actual_positive:
            tp += 1
        elif case.expected_positive and not actual_positive:
            fn += 1
        elif not case.expected_positive and actual_positive:
            fp += 1
        else:
            tn += 1
    metrics = _prf(tp, fp, fn, tn)
    metrics.update({
        "total": len(_VALIDATION_CASES),
        "positive": tp + fn,
        "negative": tn + fp,
        "exact_matches": exact,
        "exact_accuracy": round(exact / len(_VALIDATION_CASES), 4) if _VALIDATION_CASES else 0.0,
        "failures": failures,
    })
    return metrics


def _performance_matching(iterations: int) -> dict[str, Any]:
    corpus: list[SearchResult] = []
    for i in range(120):
        ext = (".env", ".sql", ".log", ".pdf", ".bak", ".json")[i % 6]
        folder = ("admin", "backup", "uploads", "static", "api")[i % 5]
        corpus.append(SearchResult(
            url=f"https://site{i % 8}.example.com/{folder}/item-{i}{ext}",
            title=f"Index of /{folder}" if i % 7 == 0 else f"Page {i}",
            snippet="DB_PASSWORD=redacted" if i % 11 == 0 else "public content",
            engine="benchmark",
        ))
    queries = [
        "site:example.com ext:env", "site:example.com ext:sql | ext:log",
        'site:example.com inurl:"admin" intext:password', "site:example.com intitle:\"Index of\"",
        "site:example.com ext:pdf", "site:example.com -inurl:static ext:json",
    ]
    compiled = [QueryMatcher(query) for query in queries]
    runs = max(1, int(iterations))
    started = time.perf_counter()
    matches = 0
    for _ in range(runs):
        for matcher in compiled:
            for entry in corpus:
                if matcher.matches(entry):
                    matches += 1
    elapsed = max(time.perf_counter() - started, 1e-9)
    total_queries = len(queries) * runs
    return {
        "queries": len(queries),
        "corpus_urls": len(corpus),
        "iterations": runs,
        "total_queries": total_queries,
        "matches": matches,
        "elapsed_s": round(elapsed, 4),
        "queries_per_second": round(total_queries / elapsed, 1),
        "ms_per_query": round((elapsed / total_queries) * 1000, 3),
    }


def _performance_validation(iterations: int) -> dict[str, Any]:
    runs = max(1, int(iterations))
    started = time.perf_counter()
    total = 0
    for _ in range(runs):
        for case in _VALIDATION_CASES:
            assess_exposure(case.url, case.headers or {}, case.body, case.content_type, case.title, case.status_code)
            total += 1
    elapsed = max(time.perf_counter() - started, 1e-9)
    return {
        "cases": len(_VALIDATION_CASES),
        "iterations": runs,
        "total": total,
        "elapsed_s": round(elapsed, 4),
        "cases_per_second": round(total / elapsed, 1),
    }


def _performance_scan(iterations: int) -> dict[str, Any]:
    runs = max(1, int(iterations))
    total_elapsed = 0.0
    total_results = 0
    total_queries = 0
    with tempfile.TemporaryDirectory(prefix="dorkhit-bench-") as tmp:
        cfg = load_config(tmp)
        cfg.set("search.google_web", False)
        cfg.set("general.verify", False)
        store = Storage(cfg.db_path)
        try:
            entries = [
                SearchResult(url=f"https://example.com/dir{i % 4}/file{i}{ext}", title=f"Result {i}",
                             engine="benchmark", metadata={"source_kind": "index"})
                for i, ext in enumerate((".env", ".sql", ".log", ".bak") * 15)
            ]
            queries = [
                QueryItem(query="site:example.com ext:env", title="env", category="Secrets", severity="critical"),
                QueryItem(query="site:example.com ext:sql", title="sql", category="Backups", severity="critical"),
                QueryItem(query="site:example.com ext:log", title="log", category="Logs", severity="medium"),
                QueryItem(query="site:example.com inurl:dir ext:bak", title="bak", category="Backups", severity="high"),
            ]
            for _ in range(runs):
                scanner = Scanner(
                    cfg, store, console=_quiet_console(), quiet=True,
                    discovery_fn=lambda target, config, timeout=15, queries=None: DiscoveryResult(
                        target=target, entries=list(entries), elapsed=0.001,
                    ),
                )
                started = time.perf_counter()
                summary = scanner.run(
                    [QueryItem(**q.to_dict()) for q in queries],
                    options={"workers": 1, "auto_report": False, "verify": False},
                    kind="benchmark", target="example.com",
                )
                total_elapsed += time.perf_counter() - started
                total_results += summary.results_total
                total_queries += summary.queries_total
        finally:
            store.close()
    elapsed = max(total_elapsed, 1e-9)
    return {
        "iterations": runs,
        "queries": total_queries,
        "results": total_results,
        "elapsed_s": round(elapsed, 4),
        "queries_per_second": round(total_queries / elapsed, 1),
        "results_per_second": round(total_results / elapsed, 1),
    }


def _quiet_console():
    from rich.console import Console
    return Console(quiet=True)


def run_benchmark(*, iterations: int = DEFAULT_ITERATIONS) -> dict[str, Any]:
    runs = max(1, int(iterations))
    matching = benchmark_matching()
    validation = benchmark_validation()
    performance = {
        "matching": _performance_matching(runs),
        "validation": _performance_validation(runs),
        "scan_pipeline": _performance_scan(runs),
    }
    gates = {
        "matching_accuracy": matching["accuracy"] >= GATES["matching_accuracy_min"],
        "matching_f1": matching["f1"] >= GATES["matching_f1_min"],
        "validation_positive_f1": validation["f1"] >= GATES["validation_positive_f1_min"],
        "validation_exact_accuracy": validation["exact_accuracy"] >= GATES["validation_exact_accuracy_min"],
    }
    return {
        "tool": "DorkHit",
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "iterations": runs,
        "accuracy": {
            "matching": matching,
            "validation": validation,
        },
        "performance": performance,
        "gates": {"thresholds": dict(GATES), "checks": gates, "passed": all(gates.values())},
    }


__all__ = [
    "DEFAULT_ITERATIONS", "GATES", "MATCH_CASES", "run_benchmark",
    "benchmark_matching", "benchmark_validation",
]
