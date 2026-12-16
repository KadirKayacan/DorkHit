import json
import tempfile
import unittest
from pathlib import Path

from dorkhit.config import load_config
from dorkhit.models import QueryItem, SearchResult
from dorkhit.report import (
    build_report_data, export_scan, render_html, write_single_report,
)
from dorkhit.storage import Storage


class StorageReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = load_config(self.tmp.name)
        self.store = Storage(self.cfg.db_path)
        self.scan_id = self.store.create_scan("search", "", "", {"engine": "duckduckgo"}, total_queries=2)
        self.qids = self.store.add_queries(self.scan_id, [
            QueryItem(query="site:example.com ext:env", title="ENV", category="Secrets", severity="critical"),
            QueryItem(query="site:example.com ext:sql", title="SQL", category="Backups"),
        ])

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_queries_lifecycle_and_resume_reset(self):
        pending = self.store.pending_queries(self.scan_id)
        self.assertEqual(len(pending), 2)
        self.store.mark_query_started(self.qids[0])
        self.assertEqual(self.store.get_queries(self.scan_id, status="running")[0]["id"], self.qids[0])
        # Cokme simulasyonu: running -> pending
        self.assertEqual(self.store.reset_incomplete(self.scan_id), 1)
        self.assertEqual(self.store.get_queries(self.scan_id, status="running"), [])
        self.store.finish_query(self.qids[0], "done", ["duckduckgo"], 1, elapsed=0.5)
        self.assertEqual(self.store.get_query_counts(self.scan_id).get("done"), 1)
        scan = self.store.get_scan(self.scan_id)
        self.assertEqual(scan["done_queries"], 1)

    def test_upsert_dedupe_and_merge(self):
        r1 = SearchResult(url="https://Example.com/a/?utm_source=x", title="A", snippet="short", engine="duckduckgo", query="q1")
        inserted, rid = self.store.upsert_result(self.scan_id, self.qids[0], r1)
        self.assertTrue(inserted)
        r2 = SearchResult(url="https://example.com/a", title="", snippet="a much longer snippet", engine="brave", query="q2")
        inserted2, rid2 = self.store.upsert_result(self.scan_id, self.qids[1], r2)
        self.assertFalse(inserted2)
        self.assertEqual(rid, rid2)
        rows = self.store.get_results(self.scan_id)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["title"], "A")
        self.assertEqual(row["snippet"], "a much longer snippet")
        self.assertEqual(row["metadata"]["seen_in"], ["duckduckgo", "brave"])
        scan = self.store.get_scan(self.scan_id)
        self.assertEqual(scan["result_count"], 1)

        # Filtreler
        self.assertEqual(len(self.store.get_results(self.scan_id, engine="brave")), 1)
        self.assertEqual(len(self.store.get_results(self.scan_id, engine="google")), 0)
        self.assertEqual(len(self.store.get_results(self.scan_id, domain="example.com")), 1)

    def test_verification_and_report_exports(self):
        self.store.finish_query(self.qids[0], "done", [], 0)
        self.store.finish_query(self.qids[1], "blocked", [], 0)
        r = SearchResult(url="https://example.com/.env", title="Env file", snippet="DB_PASSWORD=secret", engine="wayback",
                         is_archive=True, archive_url="https://web.archive.org/web/2024/https://example.com/.env",
                         metadata={"source_kind": "archive", "seen_in": ["wayback"]})
        _, rid = self.store.upsert_result(self.scan_id, self.qids[0], r)
        self.store.update_result_verification(rid, {
            "status_code": 200, "content_type": "text/plain", "server": "nginx", "page_title": "env",
            "verified_at": "2026-01-01T00:00:00+00:00", "wayback_url": "https://web.archive.org/web/2024/x", "error": "",
        })
        row = self.store.get_results(self.scan_id)[0]
        self.assertEqual(row["status_code"], 200)
        self.assertEqual(row["metadata"]["verification"]["server"], "nginx")
        self.store.add_event(self.scan_id, self.qids[0], "duckduckgo", "blocked", "anomaly_wall")

        data = build_report_data(self.store, self.scan_id)
        self.assertEqual(data["stats"]["unique_results"], 1)
        self.assertEqual(data["stats"]["queries_done"], 2)
        self.assertEqual(data["stats"]["blocked_events"], 1)
        self.assertEqual(data["stats"]["verification"].get("live"), 1)
        self.assertIn("wayback", data["stats"]["engines"])

        html = render_html(data)
        self.assertIn("DorkHit", html)
        self.assertIn("https://example.com/.env", html)
        self.assertIn("DB_PASSWORD=secret", html)
        self.assertIn("data-engine=\"wayback\"", html)
        # XSS kacisi
        r3 = SearchResult(url="https://evil.test/?q=<script>alert(1)</script>", title="<script>alert(1)</script>", engine="brave")
        self.store.upsert_result(self.scan_id, self.qids[1], r3)
        html2 = render_html(build_report_data(self.store, self.scan_id))
        self.assertNotIn("<script>alert(1)</script>", html2)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html2)

        out_dir = Path(self.tmp.name) / "reports"
        files = export_scan(self.store, self.scan_id, out_dir, ["html", "json", "jsonl", "csv", "md", "txt"])
        self.assertEqual(len(files), 6)
        for path in files:
            self.assertTrue(Path(path).exists(), path)
        payload = json.loads((out_dir / f"scan-{self.scan_id}-results.json").read_text(encoding="utf-8"))
        self.assertEqual(payload["stats"]["unique_results"], 2)
        self.assertEqual(len(payload["results"]), 2)
        csv_text = (out_dir / f"scan-{self.scan_id}-results.csv").read_text(encoding="utf-8")
        self.assertIn("https://example.com/.env", csv_text)
        md_text = (out_dir / f"scan-{self.scan_id}-summary.md").read_text(encoding="utf-8")
        self.assertIn("DorkHit Report", md_text)
        single = write_single_report(self.store, self.scan_id, Path(self.tmp.name) / "single.html", "html")
        self.assertTrue(Path(single).exists())

    def test_latest_and_list_scans(self):
        scan2 = self.store.create_scan("target", "example.com", "quick", {}, 0)
        latest = self.store.latest_scan()
        self.assertEqual(latest["id"], scan2)
        self.assertEqual(len(self.store.list_scans()), 2)
        self.assertEqual(self.store.latest_scan(statuses=["done"]), None)


if __name__ == "__main__":
    unittest.main()
