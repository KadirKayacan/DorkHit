from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from dorkhit.config import load_config
from dorkhit.models import QueryItem, SearchResult
from dorkhit.report import build_report_data, export_scan, render_html
from dorkhit.sarif import build_sarif
from dorkhit.storage import Storage


class ReportingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = load_config(self.tmp.name)
        self.store = Storage(self.cfg.db_path)
        self.scan_id = self.store.create_scan("target", "example.com", "quick", {}, 1)
        qid = self.store.add_queries(self.scan_id, [
            QueryItem(query="site:example.com ext:env", title="ENV", category="Secrets", severity="critical")
        ])[0]
        row = SearchResult(url="https://example.com/.env", title="Env file", snippet="DB_PASSWORD=secret",
                           engine="wayback", is_archive=True, metadata={"source_kind": "archive", "severity": "critical"})
        _, rid = self.store.upsert_result(self.scan_id, qid, row)
        self.store.update_result_verification(rid, {
            "status_code": 200, "content_type": "text/plain", "server": "nginx", "page_title": "env",
            "verified_at": "2026-01-01T00:00:00+00:00", "content_sha256": "a" * 64,
            "validation": {
                "verdict": "confirmed", "kind": "env_file", "confidence": 92,
                "evidence": ["4 environment variable assignments detected (values hidden)"],
                "notes": "Environment file is publicly readable; rotate exposed credentials.",
                "file_analysis": {"file_type": "config", "analyzed": True, "finding_count": 1, "verdict_hint": "confirmed"},
            },
        })
        self.store.finish_query(qid, "done", ["wayback"], 1)
        self.store.update_scan(self.scan_id, status="done")
        self.data = build_report_data(self.store, self.scan_id)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_html_includes_risk_evidence_source_and_remediation(self):
        row = self.data["results"][0]
        self.assertEqual(row["risk_level"], "critical")
        self.assertIn("Remove the exposed environment file", row["remediation"])
        self.assertIn("priority_score", row)
        html = render_html(self.data)
        self.assertIn("data-engine=\"wayback\"", html)
        self.assertIn("risk-critical", html)
        self.assertIn("CRITICAL", html)
        self.assertIn("Result · Evidence · Sources", html)
        self.assertIn("Remediation", html)
        self.assertIn("4 environment variable assignments detected", html)
        self.assertIn("Remove the exposed environment file", html)
        self.assertIn("Risk &amp; remediation highlights", html)
        self.assertIn("wayback", html)
        self.assertNotIn("DB_PASSWORD=secret", " ".join(row.get("remediation", ""))) if isinstance(row.get("remediation"), str) else None

    def test_exports_include_remediation_and_risk(self):
        out = Path(self.tmp.name) / "reports"
        files = export_scan(self.store, self.scan_id, out, ["html", "json", "csv", "md", "sarif", "txt"])
        self.assertEqual(len(files), 6)
        payload = json.loads((out / f"scan-{self.scan_id}-results.json").read_text(encoding="utf-8"))
        item = payload["results"][0]
        self.assertEqual(item["risk_level"], "critical")
        self.assertIn("Remove the exposed environment file", item["remediation"])
        self.assertEqual(item["validation"]["file_analysis"]["file_type"], "config") if isinstance(item.get("validation"), dict) else None
        csv_text = (out / f"scan-{self.scan_id}-results.csv").read_text(encoding="utf-8")
        self.assertIn("risk_level", csv_text.splitlines()[0])
        self.assertIn("remediation", csv_text.splitlines()[0])
        self.assertIn("file_type", csv_text.splitlines()[0])
        self.assertIn("Remove the exposed environment file", csv_text)
        md_text = (out / f"scan-{self.scan_id}-summary.md").read_text(encoding="utf-8")
        self.assertIn("Remediation", md_text)
        self.assertIn("Evidence", md_text)
        self.assertIn("Remove the exposed environment file", md_text)
        txt_text = (out / f"scan-{self.scan_id}-results.txt").read_text(encoding="utf-8")
        self.assertIn("risk: critical", txt_text)
        self.assertIn("remediation: Remove the exposed environment file", txt_text)
        sarif = build_sarif(self.data)
        props = sarif["runs"][0]["results"][0]["properties"]
        self.assertEqual(props["riskLevel"], "critical")
        self.assertIn("Remove the exposed environment file", props["remediation"])
        self.assertIn("remediation", json.dumps(sarif))

    def test_not_confirmed_gets_clear_no_exposure_advice(self):
        qid = self.store.add_queries(self.scan_id, [
            QueryItem(query="site:example.com ext:sql", title="SQL", category="Backups", severity="high")
        ])[0]
        row = SearchResult(url="https://example.com/backup.sql", title="Backup", engine="wayback",
                           metadata={"source_kind": "archive", "severity": "high"})
        _, rid = self.store.upsert_result(self.scan_id, qid, row)
        self.store.update_result_verification(rid, {
            "status_code": 200, "verified_at": "2026-01-01T00:00:00+00:00",
            "validation": {"verdict": "not_confirmed", "kind": "database_dump", "confidence": 30, "evidence": ["Signature missing"]},
        })
        data = build_report_data(self.store, self.scan_id)
        item = next(r for r in data["results"] if r["url"].endswith("backup.sql"))
        self.assertEqual(item["risk_level"], "low")
        self.assertIn("Not confirmed", item["remediation"])
        html = render_html(data)
        self.assertIn("risk-low", html)


if __name__ == "__main__":
    unittest.main()
