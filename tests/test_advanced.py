import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rich.console import Console

from dorkhit.config import load_config
from dorkhit.discovery import (
    DiscoveryResult, discover_commoncrawl, discover_inventory, discover_wayback,
    parse_wayback_cdx,
)
from dorkhit.dorks import DorkCatalog
from dorkhit.enrich import verify_url
from dorkhit.models import Dork, QueryItem, SearchResult
from dorkhit.monitor import diff_scans, has_important_changes
from dorkhit.plugins import load_plugins
from dorkhit.report import build_report_data, export_scan, render_html, write_single_report
from dorkhit.sarif import build_sarif, render_sarif
from dorkhit.scanner import Scanner
from dorkhit.google_web import (
    GoogleWebClient, GoogleWebError, detect_google_block, parse_google_html,
)
from dorkhit.benchmark import run_benchmark
from dorkhit.scoring import effective_severity, enrich_result, priority_label, priority_score
from dorkhit.search_engines import (
    BingSearchClient, BraveSearchClient, SearxNGClient, SearchEngineError, build_search_clients,
)
from dorkhit.storage import Storage
from dorkhit.suggest import generate_suggestions
from dorkhit.ui import render_changes, render_results
from dorkhit.validate import assess_exposure, expected_query_terms

ROOT = Path(__file__).resolve().parent.parent


class FakeResponse:
    def __init__(self, status_code=200, payload=None, text=""):
        self.status_code = status_code
        self._payload = payload
        self.text = text

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


class SearchEngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = load_config(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_bing_brave_searxng_clients_parse(self):
        self.assertFalse(BingSearchClient(self.cfg).enabled)
        self.assertFalse(BraveSearchClient(self.cfg).enabled)
        self.assertFalse(SearxNGClient(self.cfg).enabled)
        with self.assertRaises(SearchEngineError):
            BingSearchClient(self.cfg).search("x")

        self.cfg.set("keys.bing_api_key", "bing-key")
        bing_payload = {"webPages": {"value": [
            {"url": "https://example.com/.env", "name": "Env", "snippet": "DB_PASSWORD", "displayUrl": "example.com/.env"},
            {"url": "javascript:void(0)", "name": "skip"},
        ]}}
        with mock.patch("dorkhit.search_engines.requests.get", return_value=FakeResponse(200, bing_payload)) as get:
            results = BingSearchClient(self.cfg).search("site:example.com ext:env", limit=5)
        self.assertEqual([r.url for r in results], ["https://example.com/.env"])
        self.assertEqual(results[0].engine, "bing")
        self.assertEqual(get.call_args.kwargs["headers"]["Ocp-Apim-Subscription-Key"], "bing-key")

        self.cfg.set("keys.brave_api_key", "brave-key")
        brave_payload = {"web": {"results": [
            {"url": "https://example.com/backup.sql", "title": "Backup", "description": "dump"},
        ]}}
        with mock.patch("dorkhit.search_engines.requests.get", return_value=FakeResponse(200, brave_payload)) as get:
            brave_results = BraveSearchClient(self.cfg).search("site:example.com ext:sql", limit=5)
        self.assertEqual(brave_results[0].engine, "brave")
        self.assertEqual(get.call_args.kwargs["headers"]["X-Subscription-Token"], "brave-key")

        self.cfg.set("search.searx_url", "https://searx.example")
        searx_payload = {"results": [
            {"url": "https://example.com/config.json", "title": "Config", "content": "settings", "engine": "duckduckgo"},
        ]}
        with mock.patch("dorkhit.search_engines.requests.get", return_value=FakeResponse(200, searx_payload)) as get:
            searx_results = SearxNGClient(self.cfg).search("site:example.com ext:json", limit=1)
        self.assertEqual(searx_results[0].engine, "searxng")
        self.assertEqual(searx_results[0].metadata["discovery"], "searxng")
        self.assertTrue(get.call_args.args[0].endswith("/search"))

        names = [c.name for c in build_search_clients(self.cfg)]
        self.assertIn("bing", names)
        self.assertIn("brave", names)
        self.assertIn("searxng", names)

    def test_search_engine_error_messages(self):
        self.cfg.set("keys.bing_api_key", "k")
        with mock.patch("dorkhit.search_engines.requests.get",
                        return_value=FakeResponse(403, {"error": {"message": "quota exceeded"}})):
            with self.assertRaises(SearchEngineError) as ctx:
                BingSearchClient(self.cfg).search("x")
        self.assertIn("quota", str(ctx.exception).lower())

    def test_scanner_merges_multiple_engines_and_disables_on_quota(self):
        class FakeEngine:
            def __init__(self, name, results=None, error=None):
                self.name = name
                self.enabled = True
                self.results = results or []
                self.error = error
                self.calls = []

            def search(self, query, limit=10):
                self.calls.append((query, limit))
                if self.error:
                    raise SearchEngineError(self.error)
                return list(self.results)

        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(tmp)
            store = Storage(cfg.db_path)
            try:
                bing = FakeEngine("bing", results=[SearchResult(url="https://example.com/a.env", engine="bing",
                                                               metadata={"source_kind": "search"})])
                brave = FakeEngine("brave", results=[SearchResult(url="https://example.com/b.sql", engine="brave",
                                                                 metadata={"source_kind": "search"})])
                scanner = Scanner(cfg, store, console=Console(quiet=True), quiet=True,
                                  discovery_fn=lambda target, config, timeout=15, queries=None: DiscoveryResult(target=target),
                                  search_clients=[bing, brave])
                summary = scanner.run([QueryItem(query="site:example.com ext:env")],
                                      options={"workers": 1, "auto_report": False, "verify": False},
                                      kind="search", target="example.com")
                self.assertEqual(summary.results_total, 2)
                self.assertEqual(len(bing.calls), 1)
                self.assertEqual(len(brave.calls), 1)

                quota = FakeEngine("bing", error="quota exceeded (HTTP 403)")
                ok = FakeEngine("brave", results=[])
                scanner2 = Scanner(cfg, store, console=Console(quiet=True), quiet=True,
                                   discovery_fn=lambda target, config, timeout=15, queries=None: DiscoveryResult(target=target),
                                   search_clients=[quota, ok])
                scanner2.run([QueryItem(query="site:example.com ext:env"), QueryItem(query="site:example.com ext:sql")],
                             options={"workers": 1, "auto_report": False, "verify": False},
                             kind="search", target="example.com")
                self.assertEqual(len(quota.calls), 1)
                self.assertEqual(len(ok.calls), 2)
            finally:
                store.close()


class GoogleWebTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = load_config(self.tmp.name)
        self.cfg.set("search.google_browser", "off")
        self.cfg.set("search.google_delay", 0)

    def tearDown(self):
        self.tmp.cleanup()

    def test_parse_google_html_and_blocks(self):
        html = (
            '<div class="MjjYud"><a href="/url?q=https://example.com/admin&amp;sa=U"><h3>Admin Panel</h3></a>'
            '<div class="VwiC3b">Admin login page for example.</div></div>'
            '<div class="MjjYud"><a href="/goto?url=https%3A%2F%2Fexample.com%2F.env"><h3>Env File</h3></a>'
            '<div class="VwiC3b">DATABASE_URL=postgres://...</div></div>'
            '<a href="https://www.google.com/search?q=x"><h3>Internal</h3></a>'
            '<a href="/url?q=https://example.com/admin"><h3>Duplicate</h3></a>'
        )
        results = parse_google_html(html, query="site:example.com admin")
        self.assertEqual([r.url for r in results], ["https://example.com/admin", "https://example.com/.env"])
        self.assertEqual(results[0].engine, "google_web")
        self.assertIn("Admin login", results[0].snippet)
        self.assertEqual(detect_google_block("<html>enablejs</html>")[0], "js_required")
        self.assertEqual(detect_google_block("our systems have detected unusual traffic")[0], "captcha")
        self.assertEqual(detect_google_block("x", "https://www.google.com/sorry/index", 200)[0], "captcha")
        self.assertEqual(detect_google_block("", "", 429)[0], "rate_limited")

    def test_google_web_http_parse_and_errors(self):
        html = ('<div class="g"><a href="https://example.com/.env"><h3>Env</h3></a>'
                '<div class="VwiC3b">DB_PASSWORD</div></div>')
        with mock.patch("dorkhit.google_web.requests.get", return_value=FakeResponse(200, text=html)) as get:
            results = GoogleWebClient(self.cfg).search("site:example.com ext:env", limit=5)
        self.assertEqual([r.url for r in results], ["https://example.com/.env"])
        self.assertEqual(results[0].metadata["discovery"], "google_direct")
        params = get.call_args.kwargs
        self.assertEqual(params["cookies"]["CONSENT"], "YES+cb.20210328-17-p0.en+FX+123")
        self.assertIn("q=site%3Aexample.com", get.call_args.args[0])

        self.cfg.set("search.google_browser", "auto")
        with mock.patch("dorkhit.google_web.requests.get",
                        return_value=FakeResponse(200, text="<html>enablejs</html>")), \
             mock.patch.object(GoogleWebClient, "_playwright_available", return_value=False):
            with self.assertRaises(GoogleWebError) as ctx:
                GoogleWebClient(self.cfg).search("site:example.com")
        self.assertIn("JavaScript", str(ctx.exception))
        self.assertIn("dorkhit[browser]", str(ctx.exception))
        self.cfg.set("search.google_browser", "off")

        empty_html = "<html><body>Your search - xyz - did not match any documents.</body></html>"
        with mock.patch("dorkhit.google_web.requests.get", return_value=FakeResponse(200, text=empty_html)):
            self.assertEqual(GoogleWebClient(self.cfg).search("site:example.invalid xyz"), [])

        self.cfg.set("search.google_web", False)
        self.assertFalse(GoogleWebClient(self.cfg).enabled)
        with self.assertRaises(GoogleWebError):
            GoogleWebClient(self.cfg).search("x")

    def test_google_web_browser_fallback_and_scanner_disable(self):
        self.cfg.set("search.google_browser", "auto")
        client = GoogleWebClient(self.cfg)
        client._search_http = mock.Mock(side_effect=GoogleWebError("Google requires JavaScript (JS wall)", reason="js_required"))
        client._playwright_available = mock.Mock(return_value=True)
        client._search_browser = mock.Mock(return_value=[SearchResult(
            url="https://example.com/.env", engine="google_web",
            metadata={"source_kind": "search", "route": "browser"})])
        results = client.search("site:example.com ext:env", limit=3)
        self.assertEqual(results[0].url, "https://example.com/.env")
        self.assertEqual(client._search_browser.call_count, 1)
        # Once blocked, subsequent calls fail fast without a new request.
        self.cfg.set("search.google_browser", "off")
        blocked = GoogleWebClient(self.cfg)
        with mock.patch("dorkhit.google_web.requests.get",
                        return_value=FakeResponse(200, text="<html>enablejs</html>")):
            with self.assertRaises(GoogleWebError):
                blocked.search("q1")
            with self.assertRaises(GoogleWebError):
                blocked.search("q2")

        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(tmp)
            cfg.set("search.google_browser", "off")
            cfg.set("search.google_delay", 0)
            store = Storage(cfg.db_path)
            try:
                with mock.patch("dorkhit.google_web.requests.get",
                                return_value=FakeResponse(200, text="<html>enablejs</html>")) as get:
                    scanner = Scanner(cfg, store, console=Console(quiet=True), quiet=True,
                                      discovery_fn=lambda target, config, timeout=15, queries=None: DiscoveryResult(target=target))
                    summary = scanner.run([
                        QueryItem(query="site:example.com ext:env"),
                        QueryItem(query="site:example.com ext:sql"),
                    ], options={"workers": 1, "auto_report": False, "verify": False},
                        kind="search", target="example.com")
                self.assertEqual(get.call_count, 1)  # disabled after first JS wall
                self.assertEqual(summary.results_total, 0)
                events = store.get_events(summary.scan_id)
                self.assertTrue(any(e["engine"] == "google_web" and e["kind"] == "error" for e in events))
            finally:
                store.close()


class SuggestionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = load_config(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_target_specific_suggestions(self):
        suggestions = generate_suggestions("example.com.tr", self.cfg, limit=20)
        self.assertGreaterEqual(len(suggestions), 7)
        queries = [s.query for s in suggestions]
        self.assertTrue(any("document" in s.title.lower() for s in suggestions))
        self.assertTrue(any("ext:pdf" in q for q in queries))
        self.assertTrue(any(any(term in q.lower() for term in ("şifre", "yönetim paneli", "fatura")) for q in queries))
        self.assertTrue(all(s.source == "suggestion" for s in suggestions))
        self.assertEqual(len(queries), len(set(queries)))
        # Generated suggestions all pass validation (no error issues).
        from dorkhit.query import validate_query
        for s in suggestions:
            self.assertEqual([i for i in validate_query(s.query) if i.level == "error"], [], s.query)

    def test_inventory_aware_suggestions_and_catalog(self):
        inventory = [
            SearchResult(url="https://example.com/wp-content/uploads/2024/a.zip", engine="urlscan",
                         metadata={"source_kind": "index"}),
            SearchResult(url="https://example.com/graphql", engine="urlscan",
                         metadata={"source_kind": "index"}),
            SearchResult(url="https://example.com/api/swagger-ui.html", engine="urlscan",
                         metadata={"source_kind": "index"}),
            SearchResult(url="https://example.com/.git/config", engine="urlscan",
                         metadata={"source_kind": "index"}),
            SearchResult(url="https://example.com/app.js.map", engine="urlscan"),
        ]
        suggestions = generate_suggestions("example.com", self.cfg, inventory=inventory, limit=30)
        queries = " ".join(s.query.lower() for s in suggestions)
        for needle in ("graphql", "swagger", "wp-content", ".git"):
            self.assertIn(needle, queries)
        self.assertTrue(any(s.reason and "Detected technologies" in s.reason for s in suggestions))
        self.assertTrue(any(s.reason and s.reason.startswith("Catalog match") for s in suggestions))

    def test_cli_suggest_and_scan_suggest_dry_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, PYTHONPATH=str(ROOT), DORKHIT_HOME=tmp)
            res = subprocess.run([sys.executable, "-m", "dorkhit", "suggest", "example.com", "--json"],
                                 cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(res.returncode, 0, res.stderr)
            payload = json.loads(res.stdout)
            self.assertGreaterEqual(payload["count"], 5)
            self.assertTrue(payload["suggestions"][0]["query"])
            res = subprocess.run([sys.executable, "-m", "dorkhit", "scan", "example.com", "--suggest",
                                  "--dry-run", "--silent"],
                                 cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue(any("ext:docx" in line or "ext:pptx" in line for line in res.stdout.splitlines()))


class ContentVerificationTests(unittest.TestCase):
    def test_cloud_bucket_htpasswd_and_config_signatures(self):
        bucket = '<?xml version="1.0"?><ListBucketResult><Name>example</Name><Contents><Key>db.sql</Key></Contents></ListBucketResult>'
        r1 = assess_exposure("https://example.s3.amazonaws.com/", {}, bucket, "application/xml", "", 200)
        self.assertEqual(r1["verdict"], "confirmed")
        self.assertEqual(r1["kind"], "cloud_bucket")

        ht = "admin:$apr1$abcd$xyz\nuser:$2y$10$abcdef\n"
        r2 = assess_exposure("https://x.test/.htpasswd", {}, ht, "text/plain", "", 200)
        self.assertEqual(r2["verdict"], "confirmed")
        self.assertEqual(r2["kind"], "htpasswd")
        self.assertNotIn("$apr1$", " ".join(r2["evidence"]))

        cfg_body = "DB_PASSWORD=secret1234\nAPI_TOKEN=abcdef\nSECRET_KEY=zzzz\n"
        r3 = assess_exposure("https://x.test/settings.cfg", {}, cfg_body, "text/plain", "", 200)
        self.assertEqual(r3["verdict"], "confirmed")
        self.assertEqual(r3["kind"], "sensitive_config")
        self.assertNotIn("secret1234", " ".join(r3["evidence"]))

        json_body = '{"db_password": "S3cur3Pass!", "api_key": "key_live_9f8e7d6c5b4a", "name": "app"}'
        r4 = assess_exposure("https://x.test/app.json", {}, json_body, "application/json", "", 200)
        self.assertEqual(r4["verdict"], "probable")
        self.assertEqual(r4["kind"], "sensitive_config")

    def test_query_relevance_and_soft404_precedence(self):
        terms = expected_query_terms('site:example.com intext:"password" intitle:"index of"')
        self.assertIn("password", terms)
        self.assertIn("index of", terms)
        self.assertNotIn("example.com", terms)
        page = "<html><body>User password reset policy and admin notes</body></html>"
        r1 = assess_exposure("https://x.test/notes", {}, page, "text/html", "Notes", 200,
                             expected_query="site:x.test intext:password")
        self.assertEqual(r1["verdict"], "probable")
        self.assertGreaterEqual(r1["query_relevance"]["matched"], 1)
        soft404 = "<html><title>404 Not Found</title><body>password not found</body></html>"
        r2 = assess_exposure("https://x.test/notes", {}, soft404, "text/html", "404 Not Found", 200,
                             expected_query="site:x.test intext:password")
        self.assertEqual(r2["verdict"], "not_confirmed")

    def test_verify_url_hash_and_query_passed(self):
        captured = {}

        class StreamingResponse:
            status_code = 200
            url = "https://example.com/notes"
            headers = {"Content-Type": "text/html"}
            encoding = "utf-8"

            def iter_content(self, chunk_size=16384):
                yield b"<html><title>Notes</title><body>password reset guide</body></html>"

            def close(self):
                pass

        def fake_get(url, **kwargs):
            captured["url"] = url
            return StreamingResponse()

        with mock.patch("dorkhit.enrich.requests.get", side_effect=fake_get):
            info = verify_url("https://example.com/notes", timeout=2, expected_query="site:example.com intext:password")
        self.assertEqual(len(info["content_sha256"]), 64)
        self.assertEqual(info["validation"]["verdict"], "probable")
        self.assertGreaterEqual(info["validation"]["query_relevance"]["matched"], 1)


class SeverityScoringTests(unittest.TestCase):
    def _row(self, verdict="confirmed", kind="env_file", confidence=95, severity="critical", status=200):
        return {
            "url": "https://example.com/.env", "title": "Env", "status_code": status,
            "verified_at": "2026-01-01T00:00:00+00:00",
            "metadata": {
                "severity": severity,
                "verification": {"validation": {"verdict": verdict, "kind": kind, "confidence": confidence,
                                                "evidence": ["signature"]}},
            },
        }

    def test_effective_severity_and_priority(self):
        env_row = self._row()
        self.assertEqual(effective_severity(env_row), "critical")
        self.assertGreaterEqual(priority_score(env_row), 80)
        self.assertEqual(priority_label(priority_score(env_row)), "critical")

        info_row = self._row(verdict="informational", kind="login_page", confidence=55, severity="medium")
        self.assertEqual(effective_severity(info_row), "medium")
        self.assertLess(priority_score(info_row), priority_score(env_row))

        negative_row = self._row(verdict="not_confirmed", kind="env_file", confidence=30, severity="critical")
        self.assertEqual(effective_severity(negative_row), "low")
        self.assertLess(priority_score(negative_row), 40)

    def test_storage_report_and_scanner_propagate_severity(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = load_config(tmp)
            store = Storage(cfg.db_path)
            try:
                scan_id = store.create_scan("target", "example.com", "quick", {}, 1)
                qid = store.add_queries(scan_id, [QueryItem(query="site:example.com ext:env", severity="critical")])[0]
                r = SearchResult(url="https://example.com/.env", title="Env", engine="urlscan",
                                 metadata={"source_kind": "index", "severity": "medium"})
                store.upsert_result(scan_id, qid, r)
                # Higher severity merge keeps critical.
                r2 = SearchResult(url="https://example.com/.env", title="Env", engine="wayback",
                                  metadata={"source_kind": "archive", "severity": "critical"})
                store.upsert_result(scan_id, qid, r2)
                _, rid = store.upsert_result(scan_id, qid, r)
                store.update_result_verification(rid, {
                    "status_code": 200, "verified_at": "2026-01-01T00:00:00+00:00", "content_sha256": "a" * 64,
                    "validation": {"verdict": "confirmed", "kind": "env_file", "confidence": 95, "evidence": ["env"]},
                })
                store.finish_query(qid, "done", ["urlscan"], 1)
                store.update_scan(scan_id, status="done")
                data = build_report_data(store, scan_id)
                row = data["results"][0]
                self.assertEqual(row["severity"], "critical")
                self.assertEqual(row["priority_label"], "critical")
                self.assertIn("critical", data["stats"]["severity"])
                # SARIF export
                sarif = build_sarif(data)
                self.assertEqual(sarif["version"], "2.1.0")
                run = sarif["runs"][0]
                self.assertEqual(run["tool"]["driver"]["name"], "DorkHit")
                self.assertEqual(len(run["results"]), 1)
                result = run["results"][0]
                self.assertEqual(result["ruleId"], "dorkhit/env_file")
                self.assertEqual(result["level"], "error")
                self.assertEqual(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "https://example.com/.env")
                self.assertIn("dorkhitUrlHash", result["partialFingerprints"])
                self.assertTrue(run["tool"]["driver"]["rules"])
                self.assertIn('"version": "2.1.0"', render_sarif(data))
                sarif_path = write_single_report(store, scan_id, Path(tmp) / "out.sarif", "sarif")
                self.assertTrue(Path(sarif_path).exists())
                files = export_scan(store, scan_id, Path(tmp) / "all", ["sarif"])
                self.assertTrue(files[0].endswith(".sarif"))
                html = render_html(data)
                self.assertIn("data-severity=\"critical\"", html)
                self.assertIn("CRITICAL", html)
            finally:
                store.close()

    def test_ui_renders_severity(self):
        buffer = io.StringIO()
        console = Console(file=buffer, no_color=True, width=120, force_terminal=False)
        row = self._row()
        render_results(console, [row], limit=5)
        text = buffer.getvalue()
        self.assertIn("CRITICAL", text)
        self.assertIn("/100", text)


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = load_config(self.tmp.name)
        self.store = Storage(self.cfg.db_path)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def _scan(self, target="example.com"):
        scan_id = self.store.create_scan("target", target, "quick", {}, 1)
        qid = self.store.add_queries(scan_id, [QueryItem(query=f"site:{target} ext:env", severity="high")])[0]
        return scan_id, qid

    def _add(self, scan_id, qid, url, status=200, verdict="confirmed", kind="env_file", hash_="a" * 64, severity="critical"):
        row = SearchResult(url=url, title="T", engine="urlscan", metadata={"source_kind": "index", "severity": severity})
        _, rid = self.store.upsert_result(scan_id, qid, row)
        self.store.update_result_verification(rid, {
            "status_code": status, "verified_at": "2026-01-01T00:00:00+00:00", "content_sha256": hash_,
            "validation": {"verdict": verdict, "kind": kind, "confidence": 90, "evidence": ["x"]},
        })

    def test_diff_added_removed_and_changed(self):
        old_id, old_q = self._scan()
        self._add(old_id, old_q, "https://example.com/.env", hash_="a" * 64)
        self._add(old_id, old_q, "https://example.com/old.log", verdict="probable", kind="log_file", hash_="b" * 64)
        self.store.finish_query(old_q, "done", ["urlscan"], 2)
        self.store.update_scan(old_id, status="done")
        new_id, new_q = self._scan()
        self._add(new_id, new_q, "https://example.com/.env", hash_="c" * 64)
        self._add(new_id, new_q, "https://example.com/backup.sql", verdict="confirmed", kind="database_dump", hash_="d" * 64)
        self.store.finish_query(new_q, "done", ["urlscan"], 2)
        self.store.update_scan(new_id, status="done")
        diff = diff_scans(self.store, old_id, new_id)
        summary = diff["summary"]
        self.assertEqual(summary["added"], 1)
        self.assertEqual(summary["removed"], 1)
        self.assertEqual(summary["changed"], 1)
        self.assertEqual(diff["added"][0]["url"], "https://example.com/backup.sql")
        self.assertTrue(any(c["field"] == "content_sha256" for c in diff["changed"][0]["changes"]))
        self.assertTrue(has_important_changes(diff))
        # previous scan lookup
        prev = self.store.find_previous_scan("example.com", exclude_scan_id=new_id)
        self.assertEqual(prev["id"], old_id)
        # report json/markdown with changes
        self.store.update_scan(new_id, stats_json={"changes": diff})
        data = build_report_data(self.store, new_id)
        self.assertIn("changes", data["stats"])
        html = render_html(data)
        self.assertIn("Changes since scan", html)
        # UI renderer
        buf = io.StringIO()
        console = Console(file=buf, no_color=True, width=120, force_terminal=False)
        render_changes(console, diff)
        text = buf.getvalue()
        self.assertIn("Exposure changes", text)
        self.assertIn("NEW", text.upper())
        self.assertIn("CHANGED", text.upper())
        self.assertIn("REMOVED", text.upper())
        write_single_report(self.store, new_id, Path(self.tmp.name) / "r.sarif", "sarif")

    def test_monitor_cli_diff_command(self):
        old_id, old_q = self._scan()
        self._add(old_id, old_q, "https://example.com/.env", hash_="a" * 64)
        self.store.finish_query(old_q, "done", ["urlscan"], 1)
        self.store.update_scan(old_id, status="done")
        new_id, new_q = self._scan()
        self._add(new_id, new_q, "https://example.com/.env", hash_="a" * 64)
        self._add(new_id, new_q, "https://example.com/db.sql", verdict="confirmed", kind="database_dump", hash_="e" * 64)
        self.store.finish_query(new_q, "done", ["urlscan"], 2)
        self.store.update_scan(new_id, status="done")
        self.store.close()
        env = dict(os.environ, PYTHONPATH=str(ROOT), DORKHIT_HOME=self.tmp.name)
        res = subprocess.run([sys.executable, "-m", "dorkhit", "diff", str(old_id), str(new_id), "--json"],
                             cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0, res.stderr)
        payload = json.loads(res.stdout)
        self.assertEqual(payload["summary"]["added"], 1)
        res = subprocess.run([sys.executable, "-m", "dorkhit", "diff", str(old_id), str(new_id), "--fail-on-new"],
                             cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
        res = subprocess.run([sys.executable, "-m", "dorkhit", "results", str(new_id), "--severity", "critical", "--json"],
                             cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads(res.stdout)["count"], 2)
        res = subprocess.run([sys.executable, "-m", "dorkhit", "report", str(new_id), "-f", "sarif",
                              "-o", str(Path(self.tmp.name) / "cli.sarif")],
                             cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn('"version": "2.1.0"', (Path(self.tmp.name) / "cli.sarif").read_text(encoding="utf-8"))
        self.store = Storage(self.cfg.db_path)


class PluginTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self.tmp.name)
        self.cfg = load_config(self.ws)
        self.plugins_dir = self.ws / "plugins"
        self.plugins_dir.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def _write_plugin(self, name="demo_plugin.py", body=None):
        body = body or '''
from dorkhit.models import Dork, SearchResult
PLUGIN_NAME = "demo"
PLUGIN_VERSION = "1.2.3"
DESCRIPTION = "Demo plugin"
def discover_demo(target, config=None, timeout=10, queries=None):
    return [SearchResult(url=f"https://{target}/plugin-demo", title="Plugin Demo", engine="demo-source",
                         metadata={"source_kind": "plugin"})]
def register(api):
    api.add_dork(Dork(id="PLUGIN-DEMO-1", title="Demo plugin dork",
                      query="site:{domain} ext:demo-plugin", category="Plugin",
                      profiles=["full", "plugin"], severity="high"))
    api.add_source("demo", discover_demo)
'''
        path = self.plugins_dir / name
        path.write_text(body, encoding="utf-8")
        return path

    def test_plugin_loading_catalog_and_discovery(self):
        self._write_plugin()
        manager = load_plugins(self.cfg)
        self.assertEqual(len(manager.plugins), 1)
        plugin = manager.plugins[0]
        self.assertEqual(plugin.name, "demo")
        self.assertEqual(plugin.version, "1.2.3")
        self.assertEqual(len(plugin.dorks), 1)
        self.assertIn("demo", manager.sources)
        catalog = DorkCatalog(self.cfg)
        self.assertEqual(catalog.stats()["plugin"], 1)
        self.assertTrue(any(d.id == "PLUGIN-DEMO-1" for d in catalog.by_source("plugin")))
        self.assertTrue(any(d.id == "PLUGIN-DEMO-1" for d in catalog.search(profile="full", source="builtin")))
        # Plugin source participates in discover_inventory (mock keyless sources to avoid network)
        with mock.patch("dorkhit.discovery.discover_urlscan", return_value=[]), \
             mock.patch("dorkhit.discovery.discover_wayback", return_value=[]), \
             mock.patch("dorkhit.discovery.discover_live", return_value=[]), \
             mock.patch("dorkhit.discovery.discover_commoncrawl", return_value=[]):
            result = discover_inventory("example.com", self.cfg, timeout=5)
        self.assertIn("demo", result.sources)
        self.assertEqual(result.sources["demo"]["count"], 1)
        self.assertEqual([e.url for e in result.entries], ["https://example.com/plugin-demo"])
        self.assertEqual(result.entries[0].engine, "demo-source")

    def test_plugin_error_isolation_and_validation_cli(self):
        self._write_plugin("bad_plugin.py", "raise RuntimeError('boom')\n")
        self._write_plugin("good_plugin.py")
        manager = load_plugins(self.cfg)
        self.assertEqual([p.name for p in manager.plugins], ["demo"])
        self.assertTrue(any("boom" in e["error"] for e in manager.errors))
        env = dict(os.environ, PYTHONPATH=str(ROOT), DORKHIT_HOME=str(self.ws))
        res = subprocess.run([sys.executable, "-m", "dorkhit", "plugins", "list", "--json"],
                             cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0, res.stderr)
        payload = json.loads(res.stdout)
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["sources"], ["demo"])
        res = subprocess.run([sys.executable, "-m", "dorkhit", "plugins", "validate",
                              str(self.plugins_dir / "good_plugin.py"), "--json"],
                             cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads(res.stdout)["count"], 1)
        res = subprocess.run([sys.executable, "-m", "dorkhit", "scan", "example.com", "--profile", "plugin",
                              "--dry-run", "--silent"], cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("ext:demo-plugin", res.stdout)


class DiscoveryExpansionTests(unittest.TestCase):
    def test_wayback_pagination_beyond_old_limit(self):
        def cdx(rows, resume=None):
            payload = [["original", "timestamp", "mimetype", "statuscode"]]
            payload.extend(rows)
            if resume:
                payload.extend([[], [resume]])
            return FakeResponse(200, text=json.dumps(payload))

        responses = [
            cdx([["https://example.com/a.env", "20240101000000", "text/plain", "200"],
                 ["https://example.com/b.sql", "20240102000000", "application/sql", "200"]], "RESUME-1"),
            cdx([["https://example.com/c.log", "20240103000000", "text/plain", "200"],
                 ["https://example.com/d.bak", "20240104000000", "application/octet-stream", "200"]]),
        ]
        with mock.patch("dorkhit.discovery.requests.get", side_effect=responses) as get:
            entries = discover_wayback("example.com", timeout=5, limit=10, page_size=2, max_pages=5, budget=10)
        self.assertEqual(len(entries), 4)
        self.assertEqual([e.url.split("/")[-1] for e in entries], ["a.env", "b.sql", "c.log", "d.bak"])
        self.assertEqual(get.call_count, 2)
        first_params = dict(get.call_args_list[0].kwargs["params"])
        second_params = dict(get.call_args_list[1].kwargs["params"])
        self.assertEqual(first_params["url"], "example.com/*")
        self.assertEqual(first_params["limit"], "2")
        self.assertEqual(first_params["showResumeKey"], "true")
        self.assertEqual(second_params["resumeKey"], "RESUME-1")
        self.assertIn("showResumeKey", second_params)

    def test_wayback_resume_key_parser_and_limit_stops(self):
        payload = [["original", "timestamp"], ["https://example.com/a", "20240101000000"], [], ["KEY"]]
        with mock.patch("dorkhit.discovery.requests.get", return_value=FakeResponse(200, text=json.dumps(payload))):
            entries = discover_wayback("example.com", timeout=5, limit=1, page_size=1, max_pages=5, budget=5)
        self.assertEqual(len(entries), 1)

    def test_commoncrawl_discovery_scoping_and_failures(self):
        collinfo = [{"id": "CC-MAIN-TEST", "cdx-api": "https://index.commoncrawl.org/CC-MAIN-TEST-index"}]
        lines = "\n".join([
            json.dumps({"url": "https://example.com/.env", "timestamp": "20260101000000", "mime": "text/plain", "status": "200"}),
            json.dumps({"url": "https://evil.com/x", "timestamp": "20260101000000", "mime": "text/html", "status": "200"}),
            "not json",
        ])
        calls = []

        def fake_get(url, params=None, **kwargs):
            calls.append((url, params))
            if url.endswith("collinfo.json"):
                return FakeResponse(200, payload=collinfo)
            return FakeResponse(200, text=lines)

        with mock.patch("dorkhit.discovery.requests.get", side_effect=fake_get):
            entries = discover_commoncrawl("example.com", timeout=5, limit=10, indexes=1, budget=5)
        self.assertEqual([e.url for e in entries], ["https://example.com/.env"])
        self.assertEqual(entries[0].engine, "commoncrawl")
        self.assertEqual(entries[0].metadata["discovery"], "commoncrawl")
        self.assertEqual(entries[0].metadata["collection"], "CC-MAIN-TEST")
        self.assertEqual(calls[1][1]["url"], "example.com/*")

        with mock.patch("dorkhit.discovery.requests.get", side_effect=RuntimeError("down")):
            with self.assertRaises(RuntimeError):
                discover_commoncrawl("example.com", timeout=5)

        def failing_get(url, params=None, **kwargs):
            if url.endswith("collinfo.json"):
                return FakeResponse(200, payload=collinfo)
            return FakeResponse(504, text="timeout")
        with mock.patch("dorkhit.discovery.requests.get", side_effect=failing_get):
            with self.assertRaises(RuntimeError):
                discover_commoncrawl("example.com", timeout=5)


class GoogleGlobalWithoutCSETests(unittest.TestCase):
    def test_google_command_global_without_cse(self):
        import contextlib
        from dorkhit.cli import main
        html = ('<div class="g"><a href="https://example.com/.env"><h3>Env File</h3></a>'
                '<div class="VwiC3b">DB_PASSWORD</div></div>')
        with tempfile.TemporaryDirectory() as tmp:
            out = io.StringIO()
            with mock.patch("dorkhit.google_web.requests.get", return_value=FakeResponse(200, text=html)):
                with contextlib.redirect_stdout(out):
                    code = main(["--workspace", tmp, "--no-color", "google", 'intitle:"index of"',
                                 "--limit-queries", "1", "--no-report", "--no-verify", "--json"])
            self.assertEqual(code, 0)
            payload = json.loads(out.getvalue())
            self.assertEqual(len(payload["results"]), 1)
            self.assertEqual(payload["results"][0]["url"], "https://example.com/.env")
            self.assertIn("google_web", payload["results"][0]["metadata"].get("seen_in") or [payload["results"][0]["engine"]])
            cfg = load_config(tmp)
            self.assertFalse(cfg.secret("keys.google_api_key"))
            self.assertFalse(cfg.secret("keys.google_cx"))


class ContentCapTests(unittest.TestCase):
    def test_verify_reads_beyond_128kb_and_respects_configurable_cap(self):
        padding = "<!-- filler -->\n" * 12000  # ~180 KB
        body = padding + "DB_HOST=localhost\nDB_PASSWORD=S3cur3Pass!\nSECRET_KEY=sec_9f8e7d6c5b4a\n"

        class StreamingResponse:
            status_code = 200
            url = "https://example.com/app.env"
            headers = {"Content-Type": "text/plain"}
            encoding = "utf-8"

            def __init__(self, text):
                self._data = text.encode("utf-8")

            def iter_content(self, chunk_size=16384):
                for i in range(0, len(self._data), chunk_size):
                    yield self._data[i:i + chunk_size]

            def close(self):
                pass

        with mock.patch("dorkhit.enrich.requests.get", return_value=StreamingResponse(body)):
            info = verify_url("https://example.com/app.env", timeout=3)
        self.assertGreater(info["content_bytes"], 131072)
        self.assertFalse(info["content_truncated"])
        self.assertEqual(info["validation"]["verdict"], "confirmed")

        with mock.patch("dorkhit.enrich.requests.get", return_value=StreamingResponse(body)):
            small = verify_url("https://example.com/app.env", timeout=3, max_bytes=1024)
        self.assertEqual(small["content_bytes"], 1024)
        self.assertTrue(small["content_truncated"])
        self.assertNotEqual(small["validation"]["verdict"], "confirmed")

    def test_large_signature_case_in_benchmark(self):
        result = run_benchmark(iterations=1)
        self.assertTrue(result["gates"]["passed"])
        self.assertEqual(result["accuracy"]["validation"]["failures"], [])


class BenchmarkTests(unittest.TestCase):
    def test_benchmark_metrics_and_cli(self):
        result = run_benchmark(iterations=1)
        self.assertTrue(result["gates"]["passed"])
        self.assertEqual(result["accuracy"]["matching"]["accuracy"], 1.0)
        self.assertEqual(result["accuracy"]["validation"]["f1"], 1.0)
        self.assertGreater(result["performance"]["matching"]["queries_per_second"], 0)
        self.assertGreater(result["performance"]["validation"]["cases_per_second"], 0)
        self.assertGreater(result["performance"]["scan_pipeline"]["queries_per_second"], 0)
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, PYTHONPATH=str(ROOT), DORKHIT_HOME=tmp)
            out_file = Path(tmp) / "bench.json"
            res = subprocess.run([sys.executable, "-m", "dorkhit", "benchmark", "--iterations", "1",
                                  "--json", "-o", str(out_file)],
                                 cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(res.returncode, 0, res.stderr)
            payload = json.loads(res.stdout)
            self.assertTrue(payload["gates"]["passed"])
            self.assertTrue(out_file.exists())
            res2 = subprocess.run([sys.executable, str(ROOT / "benchmarks" / "run.py"), "--iterations", "1", "--json"],
                                  cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60)
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertTrue(json.loads(res2.stdout)["gates"]["passed"])


if __name__ == "__main__":
    unittest.main()
