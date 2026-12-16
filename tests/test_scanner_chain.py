import tempfile
import unittest
from pathlib import Path

from rich.console import Console

from dorkhit.config import load_config
from dorkhit.discovery import DiscoveryResult
from dorkhit.google_cse import GoogleCSEError
from dorkhit.models import QueryItem, SearchResult
from dorkhit.scanner import Scanner
from dorkhit.storage import Storage


class DisabledCSE:
    enabled = False

    def search(self, query, limit=10):
        raise AssertionError("CSE should not be called")


class FakeCSE:
    enabled = True

    def __init__(self, results=None, error=None):
        self.results = results or []
        self.error = error
        self.calls = []

    def search(self, query, limit=10):
        self.calls.append((query, limit))
        if self.error:
            raise GoogleCSEError(self.error)
        return list(self.results)


def make_discovery(entries, target="example.com", failed_source=None):
    discovery = DiscoveryResult(target=target, entries=list(entries), elapsed=0.2)
    discovery.sources = {
        "live": {"ok": True, "count": 1, "error": "", "elapsed": 0.1},
        "urlscan": {"ok": failed_source != "urlscan", "count": len(entries),
                    "error": "boom" if failed_source == "urlscan" else "", "elapsed": 0.1},
        "wayback": {"ok": True, "count": 0, "error": "", "elapsed": 0.1},
    }
    return discovery


class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = load_config(self.tmp.name)
        self.store = Storage(self.cfg.db_path)
        self.console = Console(quiet=True)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def _scanner(self, entries=None, cse=None, discovery_calls=None):
        discovery_calls = discovery_calls if discovery_calls is not None else []

        def fake_discovery(target, config, timeout=15, queries=None):
            discovery_calls.append((target, list(queries or [])))
            if isinstance(entries, Exception):
                raise entries
            return make_discovery(entries or [], target=target)

        return Scanner(self.cfg, self.store, console=self.console, quiet=True,
                       discovery_fn=fake_discovery, cse=cse or DisabledCSE())

    def test_run_matches_inventory_dedupes_results_and_reports(self):
        entries = [
            SearchResult(url="https://example.com/.env", title="Env", engine="wayback", is_archive=True,
                         archive_url="https://web.archive.org/web/2024/https://example.com/.env",
                         metadata={"source_kind": "archive", "timestamp": "2024"}),
            SearchResult(url="https://example.com/backup.sql", title="Backup", engine="urlscan",
                         metadata={"source_kind": "index"}),
            SearchResult(url="https://example.com/login", title="Login", engine="urlscan",
                         metadata={"source_kind": "index"}),
        ]
        calls = []
        scanner = self._scanner(entries=entries, discovery_calls=calls)
        out_dir = Path(self.tmp.name) / "reports"
        opts = {
            "workers": 2, "output_dir": str(out_dir), "report_formats": ["html", "json", "csv", "md", "txt", "jsonl"],
            "auto_report": False, "verify": False,
        }
        items = [
            QueryItem(query="site:example.com ext:env", title="ENV", category="Secrets", severity="critical"),
            QueryItem(query="site:example.com ext:env | inurl:.env", title="ENV2", category="Secrets"),
            QueryItem(query="site:example.com ext:sql", title="SQL", category="Backups"),
            QueryItem(query="site:example.com inurl:login", title="Login", category="Login"),
        ]
        summary = scanner.run(items, options=opts, kind="target", target="example.com", profile="full")
        self.assertEqual(summary.status, "done")
        self.assertEqual(summary.queries_total, 4)
        self.assertEqual(summary.queries_done, 4)
        self.assertEqual(summary.results_total, 3)
        rows = self.store.get_results(summary.scan_id)
        env_row = next(r for r in rows if r["url"].endswith("/.env"))
        self.assertEqual(env_row["engine"], "wayback")
        self.assertEqual(env_row["metadata"]["query"], "site:example.com ext:env")
        self.assertEqual(len(summary.output_files), 6)
        for f in summary.output_files:
            self.assertTrue(Path(f).exists())
        html = (out_dir / f"scan-{summary.scan_id}-report.html").read_text(encoding="utf-8")
        self.assertIn("https://example.com/.env", html)
        self.assertEqual(calls[0][0], "example.com")
        self.assertEqual(len(calls[0][1]), 4)
        stats = summary.stats
        self.assertEqual(stats["inventory"]["size"], 3)
        self.assertEqual(stats["matched_queries"], 4)
        events = self.store.get_events(summary.scan_id)
        self.assertTrue(any(e["engine"] == "inventory" for e in events))

    def test_limit_per_query_and_exclusions(self):
        entries = [SearchResult(url=f"https://example.com/{i}.env", engine="urlscan",
                                metadata={"source_kind": "index"}) for i in range(5)]
        scanner = self._scanner(entries=entries)
        items = [QueryItem(query="site:example.com ext:env")]
        summary = scanner.run(items, options={"workers": 1, "limit_per_query": 2, "auto_report": False,
                                              "verify": False}, kind="target", target="example.com")
        self.assertEqual(summary.results_total, 2)
        rows = self.store.get_results(summary.scan_id)
        self.assertEqual(len(rows), 2)

    def test_discovery_failure_does_not_crash_scan(self):
        scanner = self._scanner(entries=RuntimeError("network down"))
        summary = scanner.run([QueryItem(query="site:example.com ext:env")],
                              options={"workers": 1, "auto_report": False, "verify": False},
                              kind="target", target="example.com")
        self.assertEqual(summary.status, "done")
        self.assertEqual(summary.results_total, 0)
        events = self.store.get_events(summary.scan_id)
        self.assertTrue(any(e["kind"] == "warning" for e in events))

    def test_global_search_requires_cse(self):
        scanner = self._scanner()
        with self.assertRaises(ValueError):
            scanner.run([QueryItem(query='intitle:"index of"')],
                        options={"workers": 1, "auto_report": False, "verify": False},
                        kind="search", target="")

    def test_cse_results_are_merged_when_configured(self):
        cse = FakeCSE(results=[SearchResult(url="https://example.org/.env", title="Env", engine="google",
                                            metadata={"source_kind": "search"})])
        scanner = self._scanner(cse=cse)
        summary = scanner.run([QueryItem(query='intitle:"index of"')],
                              options={"workers": 1, "auto_report": False, "verify": False},
                              kind="search", target="")
        self.assertEqual(summary.results_total, 1)
        rows = self.store.get_results(summary.scan_id)
        self.assertEqual(rows[0]["engine"], "google")
        self.assertEqual(len(cse.calls), 1)

    def test_cse_quota_error_is_recorded_once(self):
        cse = FakeCSE(error="quota exceeded (HTTP 403)")
        scanner = self._scanner(cse=cse)
        summary = scanner.run([QueryItem(query="site:example.com ext:env"), QueryItem(query="site:example.com ext:sql")],
                              options={"workers": 1, "auto_report": False, "verify": False},
                              kind="search", target="example.com")
        self.assertEqual(summary.results_total, 0)
        events = self.store.get_events(summary.scan_id)
        self.assertTrue(any(e["engine"] == "google" and e["kind"] == "error" for e in events))
        # Once quota/forbidden is seen, later queries skip the CSE call.
        self.assertEqual(len(cse.calls), 1)

    def test_resume_only_processes_pending_queries(self):
        scan_id = self.store.create_scan("target", "example.com", "quick", {}, total_queries=2)
        ids = self.store.add_queries(scan_id, [
            QueryItem(query="site:example.com ext:env"),
            QueryItem(query="site:example.com ext:sql"),
        ])
        self.store.finish_query(ids[0], "done", ["urlscan"], 1)
        existing = SearchResult(url="https://example.com/already", title="done", engine="urlscan")
        self.store.upsert_result(scan_id, ids[0], existing)

        entries = [SearchResult(url="https://example.com/backup.sql", engine="urlscan",
                                metadata={"source_kind": "index"})]
        scanner = self._scanner(entries=entries)
        summary = scanner.run(options={"workers": 1, "auto_report": False, "verify": False}, resume_scan_id=scan_id)
        self.assertEqual(summary.status, "done")
        self.assertEqual({r["url"] for r in self.store.get_results(scan_id)},
                         {"https://example.com/already", "https://example.com/backup.sql"})
        self.assertEqual(summary.queries_done, 2)
        self.assertEqual(self.store.get_scan(scan_id)["status"], "done")

    def test_validation_skips_invalid_generated_queries(self):
        scanner = self._scanner(entries=[])
        items, info = scanner.build_target_queries("example.com", "quick", {"source": "builtin"})
        self.assertGreater(len(items), 5)
        scoped = [i for i in items if i.query.startswith(("site:example.com", "inurl:example.com"))]
        self.assertGreaterEqual(len(scoped), 10)
        self.assertTrue(all("example" in item.query for item in items))
        self.assertEqual(info["total"], len(items))

        dork_file = Path(self.tmp.name) / "custom.txt"
        dork_file.write_text('# Category: Custom\nsite:{domain} "unclosed\nintitle:"index of" {name}\n', encoding="utf-8")
        items2, info2 = scanner.build_target_queries("example.com", "custom", {"source": "builtin", "dork_files": [str(dork_file)]})
        self.assertGreaterEqual(info2["skipped_invalid"], 1)
        self.assertTrue(any('intitle:"index of" example' in i.query for i in items2))

    def test_empty_query_building_returns_zero(self):
        scanner = self._scanner(entries=[])
        items, info = scanner.build_target_queries("example.com", "nonexistent-profile", {"source": "builtin"})
        self.assertEqual(items, [])
        self.assertEqual(info["total"], 0)

    def test_exclude_domains_applied_to_queries(self):
        scanner = self._scanner(entries=[])
        items, info = scanner.build_target_queries(
            "example.com", "quick", {"source": "builtin", "exclude_domains": ["github.com", "wikipedia.org"]}
        )
        self.assertGreater(len(items), 5)
        self.assertTrue(all("-site:github.com" in item.query and "-site:wikipedia.org" in item.query for item in items))
        search_items = scanner.build_search_queries(["site:example.com admin", "-site:x.com foo"],
                                                    {"exclude_domains": ["spam.org"]})
        self.assertEqual(search_items[0].query, "site:example.com admin -site:spam.org")
        self.assertEqual(search_items[1].query, "-site:x.com foo -site:spam.org")


if __name__ == "__main__":
    unittest.main()
