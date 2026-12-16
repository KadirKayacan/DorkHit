import tempfile
import unittest
from pathlib import Path

from rich.console import Console

from dorkhit.config import load_config
from dorkhit.engines import ENGINE_CLASSES, ChainEvent, ChainResult, EngineManager
from dorkhit.engines.base import BaseEngine
from dorkhit.models import QueryItem, SearchResult
from dorkhit.scanner import Scanner
from dorkhit.storage import Storage


class FakeEngine(BaseEngine):
    def __init__(self, config, name, script):
        super().__init__(config)
        self.name = name
        self.script = script  # page -> dict or callable
        self.calls = []

    def search(self, query, page=0, limit=10, **kwargs):
        self.calls.append((query, page))
        if isinstance(self.script, dict):
            if page in self.script:
                action = self.script[page]
            elif any(k in self.script for k in ("blocked", "error", "results")):
                action = self.script
            else:
                action = {"results": []}
        else:
            action = self.script
        if callable(action):
            action = action(self, query, page)
        if action.get("error"):
            return self.make_response(query, page, error=action["error"])
        if action.get("blocked"):
            return self.make_response(query, page, blocked=True, block_reason=action["blocked"])
        results = [SearchResult(url=u, title=t, snippet=s, engine=self.name)
                   for (u, t, s) in action.get("results", [])]
        return self.make_response(query, page, results=results)


class EngineChainTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = load_config(self.tmp.name)
        self.cfg.set("general.engine_cooldown", 300)
        self.manager = EngineManager(self.cfg)

    def tearDown(self):
        self.tmp.cleanup()

    def _install(self, name, script):
        eng = FakeEngine(self.cfg, name, script)
        self.manager._engines[name] = eng
        return eng

    def test_fallback_on_blocked_engine(self):
        ddg = self._install("duckduckgo", {"blocked": "anomaly_wall"})
        bing = self._install("bing", {0: {"results": [("https://example.com/admin", "Admin Panel", "Admin login page")]}})
        result = self.manager.search_chain("site:example.com admin", engine="duckduckgo", pages=1)
        self.assertEqual([r.url for r in result.results], ["https://example.com/admin"])
        self.assertEqual(result.engines_used, ["bing"])
        self.assertIn("duckduckgo", result.blocked_engines)
        kinds = [(e.engine, e.kind) for e in result.events]
        self.assertIn(("duckduckgo", "blocked"), kinds)
        self.assertIn(("duckduckgo", "fallback"), kinds)
        self.assertEqual(len(ddg.calls), 1)
        # On the second query DDG must be skipped because of the cooldown
        result2 = self.manager.search_chain("site:example.com login", engine="duckduckgo", pages=1)
        self.assertEqual(len(ddg.calls), 1)
        self.assertTrue(any("cooldown" in e.message for e in result2.events))
        self.assertEqual([r.url for r in result2.results], ["https://example.com/admin"])
        self.assertGreaterEqual(len(bing.calls), 2)

    def test_no_fallback_mode_returns_blocked(self):
        self._install("duckduckgo", {"blocked": "captcha"})
        self._install("bing", {0: {"results": [("https://example.com/admin", "Admin", "Admin")]}})
        result = self.manager.search_chain("site:example.com admin", engine="duckduckgo", pages=1, allow_fallback=False)
        self.assertEqual(result.results, [])
        self.assertIn("duckduckgo", result.blocked_engines)

    def test_poisoned_results_trigger_fallback(self):
        self._install("bing", {0: {"results": [
            ("https://apps.apple.com/us/app/instagram/id1", "Instagram App", "Social app"),
            ("https://reddit.com/r/Instagram", "Instagram - Reddit", ""),
        ]}})
        self._install("duckduckgo", {"blocked": "anomaly_wall"})
        self._install("searx", {0: {"results": [
            ("https://example.org/ftp/", "Index of /ftp", "Parent Directory listing"),
        ]}})
        result = self.manager.search_chain('intitle:"index of" "parent directory"', engine="bing", pages=1)
        self.assertEqual([r.url for r in result.results], ["https://example.org/ftp/"])
        self.assertEqual(result.engines_used, ["searx"])
        self.assertIn("bing", result.blocked_engines)
        self.assertTrue(any("irrelevant" in e.message for e in result.events))

    def test_partial_relevance_filter(self):
        self._install("bing", {0: {"results": [
            ("https://apps.apple.com/x", "Instagram", ""),
            ("https://example.com/admin", "Admin Panel", "Admin login page"),
        ]}})
        result = self.manager.search_chain("site:example.com admin", engine="bing", pages=1, allow_fallback=False)
        self.assertEqual([r.url for r in result.results], ["https://example.com/admin"])
        self.assertTrue(any("relevance filter" in e.message for e in result.events))

    def test_pagination_and_merge_across_pages(self):
        self._install("duckduckgo", {
            0: {"results": [(f"https://example.com/p{i}", f"Page {i}", "admin") for i in range(5)]},
            1: {"results": [("https://example.com/p5", "Page 5", "admin"),
                            ("https://EXAMPLE.com/p0/?utm_source=x", "dup admin", "admin")]},
            2: {"results": []},
        })
        result = self.manager.search_chain("site:example.com admin", engine="duckduckgo", pages=3, allow_fallback=False)
        self.assertEqual(len(result.results), 6)
        self.assertTrue(any("seen_in" in r.metadata for r in result.results))

    def test_deep_cooldown_skips_source(self):
        import time
        self.manager._deep_cooldowns["wayback"] = time.monotonic() + 100
        results, events = self.manager.deep_search("site:example.com ext:env", target="example.com", sources=["wayback"])
        self.assertEqual(results, [])
        self.assertTrue(any("cooldown" in e.message for e in events))

    def test_resolve_chain(self):
        self.assertEqual(self.manager.resolve_chain("ddg", fallback=False), ["duckduckgo"])
        chain = self.manager.resolve_chain("google", fallback=True)
        self.assertEqual(chain[0], "google")
        self.assertEqual(len(chain), len(ENGINE_CLASSES))
        for name in ("duckduckgo", "bing", "brave", "searx", "mojeek", "yahoo"):
            self.assertIn(name, chain)
        auto = self.manager.resolve_chain("auto", fallback=True)
        self.assertEqual(auto[0], "duckduckgo")  # without Google keys, Google is skipped in auto mode
        self.assertNotIn("google", auto)
        self.assertEqual(len(auto), len(ENGINE_CLASSES) - 1)
        forced = self.manager.resolve_chain("duckduckgo", fallback=True)
        self.assertEqual(forced[0], "duckduckgo")
        self.assertNotIn("google", forced)  # not ready: skip unless explicitly requested
        self.assertEqual(self.manager.resolve_chain("google", fallback=True)[0], "google")
        self.assertEqual(self.manager.resolve_chain("quality", fallback=False), ["duckduckgo"])
        self.cfg.set("general.multi_engines", ["brave", "yahoo", "mojeek", "unknown"])
        self.assertEqual(self.manager.resolve_chain("multi", fallback=True), ["brave", "yahoo", "mojeek"])
        self.assertEqual(self.manager.resolve_chain("all", fallback=False), ["brave", "yahoo", "mojeek"])
        self.cfg.set("general.multi_engines", [])
        self.assertEqual(len(self.manager.resolve_chain("multi")), len(ENGINE_CLASSES))

    def test_multi_mode_combines_results(self):
        self.cfg.set("general.multi_engines", ["duckduckgo", "bing", "brave"])
        ddg = self._install("duckduckgo", {0: {"results": [
            ("https://example.com/a", "A", "admin page"),
            ("https://example.com/shared?utm_source=ddg", "Shared", "admin"),
        ]}})
        bing = self._install("bing", {0: {"results": [
            ("https://example.com/b", "B", "admin page"),
            ("https://example.com/shared", "Shared", "admin shared"),
        ]}})
        self._install("brave", {"blocked": "rate_limited"})
        result = self.manager.search_chain("site:example.com admin", engine="multi", pages=1)
        urls = sorted(r.url for r in result.results)
        self.assertEqual(urls, ["https://example.com/a", "https://example.com/b", "https://example.com/shared?utm_source=ddg"])
        shared = next(r for r in result.results if "shared" in r.url)
        self.assertEqual(shared.metadata["seen_in"], ["duckduckgo", "bing"])
        self.assertEqual(shared.snippet, "admin shared")
        self.assertEqual(result.engines_used, ["duckduckgo", "bing"])
        self.assertIn("brave", result.blocked_engines)
        self.assertTrue(any(e.engine == "multi" and "merged results" in e.message for e in result.events))
        self.assertEqual(len(ddg.calls), 1)
        self.assertEqual(len(bing.calls), 1)

    def test_multi_mode_respects_limit_and_cooldown(self):
        self.cfg.set("general.multi_engines", ["duckduckgo", "bing"])
        self._install("duckduckgo", {0: {"results": [("https://example.com/1", "1", "admin")]}})
        self._install("bing", {0: {"results": [("https://example.com/2", "2", "admin"), ("https://example.com/3", "3", "admin")]}})
        result = self.manager.search_chain("site:example.com admin", engine="multi", pages=1, limit=2)
        self.assertEqual(len(result.results), 2)
        # After blocks, cooldown applies to multi mode too
        self._install("brave", {"blocked": "captcha"})
        self.cfg.set("general.multi_engines", ["brave"])
        first = self.manager.search_chain("site:example.com admin", engine="multi", pages=1)
        self.assertEqual(first.results, [])
        second = self.manager.search_chain("site:example.com admin", engine="multi", pages=1)
        self.assertEqual(second.results, [])
        self.assertTrue(any("cooldown" in e.message for e in second.events))


class FakeManager:
    """Network-free fake engine manager for scanner tests."""

    def __init__(self, responses, deep_results=None):
        self.responses = responses  # query -> list[SearchResult] | ("blocked", reason)
        self.deep_results = deep_results or {}
        self.chain_calls = []
        self.deep_calls = []

    def search_chain(self, query, *, engine="auto", pages=1, limit=0, allow_fallback=True, on_event=None):
        self.chain_calls.append(query)
        out = ChainResult(query=query)
        key = query if query in self.responses else None
        if key is None:
            for candidate in self.responses:
                if candidate in query or query in candidate:
                    key = candidate
                    break
        value = self.responses.get(key) if key is not None else []
        if isinstance(value, tuple) and value[0] == "blocked":
            out.blocked_engines.append("duckduckgo")
            out.events.append(ChainEvent("duckduckgo", "blocked", value[1]))
            return out
        results = list(value or [])
        out.results = results
        if results:
            out.engines_used = ["fake"]
            out.events.append(ChainEvent("fake", "info", f"{len(results)} results"))
        else:
            out.events.append(ChainEvent("fake", "info", "no results"))
        return out

    def deep_search(self, query, *, target=None, sources=None, limit=100):
        self.deep_calls.append((query, target))
        results = list(self.deep_results.get(query, []))
        events = [ChainEvent("wayback", "deep", f"{len(results)} results")] if results else []
        return results, events


class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = load_config(self.tmp.name)
        self.store = Storage(self.cfg.db_path)
        self.console = Console(quiet=True)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def _scanner(self, manager, **kwargs):
        return Scanner(self.cfg, self.store, manager=manager, console=self.console, quiet=True, **kwargs)

    def test_run_dedupes_results_reports_and_events(self):
        r_env = SearchResult(url="https://example.com/.env", title="Env", snippet="secret", engine="duckduckgo")
        r_sql = SearchResult(url="https://example.com/backup.sql", title="Backup", snippet="sql", engine="duckduckgo")
        r_dup = SearchResult(url="https://example.com/.env?utm_source=abc", title="", snippet="longer snippet here", engine="brave")
        manager = FakeManager({
            "site:example.com ext:env": [r_env],
            "site:example.com ext:sql": [r_sql, r_dup],
        })
        scanner = self._scanner(manager)
        out_dir = Path(self.tmp.name) / "reports"
        opts = {
            "workers": 2, "output_dir": str(out_dir), "report_formats": ["html", "json", "csv", "md", "txt", "jsonl"],
            "auto_report": False,
        }
        items = [
            QueryItem(query="site:example.com ext:env", category="Secrets", severity="critical"),
            QueryItem(query="site:example.com ext:sql", category="Backups"),
        ]
        summary = scanner.run(items, options=opts, kind="target", target="example.com", profile="full")
        self.assertEqual(summary.status, "done")
        self.assertEqual(summary.queries_total, 2)
        self.assertEqual(summary.queries_done, 2)
        self.assertEqual(summary.results_total, 2)
        rows = self.store.get_results(summary.scan_id)
        env_row = next(r for r in rows if r["canonical_url"].endswith("/.env"))
        self.assertEqual(env_row["snippet"], "longer snippet here")
        self.assertEqual(env_row["metadata"]["seen_in"], ["duckduckgo", "brave"])
        self.assertEqual(len(summary.output_files), 6)
        for f in summary.output_files:
            self.assertTrue(Path(f).exists())
        html = (out_dir / f"scan-{summary.scan_id}-report.html").read_text(encoding="utf-8")
        self.assertIn("https://example.com/.env", html)
        events = self.store.get_events(summary.scan_id)
        self.assertTrue(any(e["engine"] == "fake" for e in events))

    def test_smart_relaxation_and_deep_sources(self):
        secret_result = SearchResult(url="https://example.com/config/.env", title=".env", snippet="DB_PASSWORD=1", engine="duckduckgo")
        deep_result = SearchResult(url="https://example.com/old/backup.zip", title="", snippet="Wayback archive", engine="wayback",
                                   is_archive=True, archive_url="https://web.archive.org/web/2020/https://example.com/old/backup.zip",
                                   metadata={"source_kind": "archive"})
        manager = FakeManager({"site:example.com secret": [secret_result]}, {"site:example.com backup": [deep_result]})
        scanner = self._scanner(manager)
        opts = {"workers": 1, "smart": True, "deep": True, "auto_report": False, "max_relaxed": 2, "min_results": 1}
        items = [
            QueryItem(query='site:example.com "secret"', title="secret"),
            QueryItem(query="site:example.com backup", title="backup"),
            QueryItem(query='site:github.com "example.com" password', title="third-party"),
        ]
        summary = scanner.run(items, options=opts, kind="target", target="example.com", profile="full")
        rows = self.store.get_results(summary.scan_id)
        urls = {r["url"] for r in rows}
        self.assertIn("https://example.com/config/.env", urls)
        self.assertIn("https://example.com/old/backup.zip", urls)
        secret_row = next(r for r in rows if r["url"].endswith("/config/.env"))
        self.assertEqual(secret_row["metadata"].get("relaxed_from"), 'site:example.com "secret"')
        # Deep sources run only for queries in scope of the target; third-party sites are skipped
        deep_queries = [q for q, _ in manager.deep_calls]
        self.assertEqual(deep_queries, ['site:example.com "secret"', "site:example.com backup"])
        self.assertTrue(all(target == "example.com" for _, target in manager.deep_calls))
        events = self.store.get_events(summary.scan_id)
        self.assertTrue(any("relaxed query" in e["message"] for e in events))
        self.assertTrue(any("deep sources skipped" in e["message"] for e in events))

    def test_resume_only_processes_pending_queries(self):
        # Create a scan, finish query 1, leave query 2 pending
        scan_id = self.store.create_scan("target", "example.com", "quick", {}, total_queries=2)
        ids = self.store.add_queries(scan_id, [
            QueryItem(query="site:example.com ext:env"),
            QueryItem(query="site:example.com ext:sql"),
        ])
        self.store.finish_query(ids[0], "done", ["duckduckgo"], 1)
        existing = SearchResult(url="https://example.com/already", title="done", engine="duckduckgo")
        self.store.upsert_result(scan_id, ids[0], existing)

        sql_result = SearchResult(url="https://example.com/backup.sql", title="SQL", engine="duckduckgo")
        manager = FakeManager({"site:example.com ext:sql": [sql_result]})
        scanner = self._scanner(manager)
        summary = scanner.run(options={"workers": 1, "auto_report": False}, resume_scan_id=scan_id)
        self.assertEqual(summary.status, "done")
        self.assertEqual(manager.chain_calls, ["site:example.com ext:sql"])
        self.assertEqual({r["url"] for r in self.store.get_results(scan_id)},
                         {"https://example.com/already", "https://example.com/backup.sql"})
        self.assertEqual(summary.queries_done, 2)
        scan = self.store.get_scan(scan_id)
        self.assertEqual(scan["status"], "done")

    def test_validation_skips_invalid_generated_queries(self):
        scanner = self._scanner(FakeManager({}))
        items, info = scanner.build_target_queries("example.com", "quick", {"source": "builtin"})
        self.assertGreater(len(items), 5)
        # Site-scoped dorks start with site:/inurl:; some global dorks may contain another site:
        scoped = [i for i in items if i.query.startswith(("site:example.com", "inurl:example.com"))]
        self.assertGreaterEqual(len(scoped), 10)
        self.assertTrue(all("example" in item.query for item in items))
        self.assertEqual(info["total"], len(items))

        # Custom file and invalid query
        dork_file = Path(self.tmp.name) / "custom.txt"
        dork_file.write_text('# Category: Custom\nsite:{domain} "unclosed\nintitle:"index of" {name}\n', encoding="utf-8")
        items2, info2 = scanner.build_target_queries("example.com", "custom", {"source": "builtin", "dork_files": [str(dork_file)]})
        self.assertGreaterEqual(info2["skipped_invalid"], 1)
        self.assertTrue(any('intitle:"index of" example' in i.query for i in items2))

    def test_empty_query_building_returns_zero(self):
        scanner = self._scanner(FakeManager({}))
        items, info = scanner.build_target_queries("example.com", "nonexistent-profile", {"source": "builtin"})
        self.assertEqual(items, [])
        self.assertEqual(info["total"], 0)

    def test_exclude_domains_applied_to_queries(self):
        scanner = self._scanner(FakeManager({}))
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
