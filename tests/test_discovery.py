import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from dorkhit.config import load_config
from dorkhit.discovery import (
    DiscoveryResult, discover_inventory, discover_live, discover_urlscan, discover_wayback,
    extract_urlscan_terms, parse_wayback_cdx,
)


class FakeResponse:
    def __init__(self, status_code=200, text="", payload=None, url="https://example.com/", content=None, headers=None):
        self.status_code = status_code
        self.text = text
        self._payload = payload
        self.url = url
        self.content = content if content is not None else text.encode("utf-8")
        self.headers = headers or {"Content-Type": "text/html"}

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = load_config(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_parse_wayback_cdx_json_and_lines(self):
        payload = json.dumps([
            ["original", "timestamp", "mimetype", "statuscode"],
            ["https://example.com/.env", "20240101000000", "text/plain", "200"],
        ])
        rows = parse_wayback_cdx(payload)
        self.assertEqual(rows[0]["original"], "https://example.com/.env")
        rows2 = parse_wayback_cdx('{"original": "https://example.com/a", "timestamp": "2020"}')
        self.assertEqual(rows2[0]["original"], "https://example.com/a")

    def test_extract_urlscan_terms_from_dork_operators(self):
        terms = extract_urlscan_terms(
            ["site:example.com inurl:admin | inurl:login", "site:example.com ext:env | ext:sql.gz", "site:example.com inurl:example.com"],
            target="example.com",
        )
        self.assertIn("admin", terms)
        self.assertIn("login", terms)
        self.assertIn(".env", terms)
        self.assertIn(".sql.gz", terms)
        self.assertNotIn("example.com", terms)

    def test_urlscan_parses_and_scopes_results(self):
        base = {"results": [
            {"_id": "scan1", "page": {"url": "https://example.com/login", "domain": "example.com",
                                       "title": "Login", "server": "nginx", "mimeType": "text/html", "status": "200"},
             "task": {"time": "2024-01-01T00:00:00Z"}},
            {"_id": "scan2", "page": {"url": "https://evil.com/x", "domain": "evil.com"}, "task": {}},
        ]}
        calls = []

        def fake_get(url, params=None, **kwargs):
            calls.append(params["q"])
            if "filename:" in params["q"]:
                return FakeResponse(200, payload={"results": []})
            return FakeResponse(200, payload=base)

        with mock.patch("dorkhit.discovery.requests.get", side_effect=fake_get):
            entries = discover_urlscan("example.com", timeout=5, queries=["site:example.com inurl:login"])
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].url, "https://example.com/login")
        self.assertEqual(entries[0].engine, "urlscan")
        self.assertEqual(entries[0].metadata["source_kind"], "index")
        self.assertTrue(any("filename:\"login\"" in q for q in calls))

    def test_urlscan_rate_limit_raises(self):
        with mock.patch("dorkhit.discovery.requests.get", return_value=FakeResponse(429, text="blocked")):
            with self.assertRaises(RuntimeError):
                discover_urlscan("example.com", timeout=5)

    def test_wayback_parses_entries_and_scope(self):
        cdx = json.dumps([
            ["original", "timestamp", "mimetype", "statuscode"],
            ["https://example.com/.env", "20240101000000", "text/plain", "200"],
            ["https://evil.com/.env", "20240101000000", "text/plain", "200"],
        ])
        with mock.patch("dorkhit.discovery.requests.get", return_value=FakeResponse(200, text=cdx)) as mocked:
            entries = discover_wayback("example.com", timeout=5)
        self.assertEqual([e.url for e in entries], ["https://example.com/.env"])
        self.assertTrue(entries[0].is_archive)
        self.assertIn("web.archive.org", entries[0].archive_url)
        self.assertEqual(mocked.call_args.kwargs["params"][0], ("url", "example.com/*"))

    def test_wayback_handles_503(self):
        with mock.patch("dorkhit.discovery.requests.get", return_value=FakeResponse(503, text="busy")):
            with self.assertRaises(RuntimeError):
                discover_wayback("example.com", timeout=5)

    def test_live_discovers_robots_sitemap_and_homepage_links(self):
        robots = FakeResponse(200, text="User-agent: *\nSitemap: https://example.com/sitemap.xml\n",
                              url="https://example.com/robots.txt", headers={"Content-Type": "text/plain"})
        sitemap = FakeResponse(200, text='<?xml version="1.0"?><urlset>'
                                          '<url><loc>https://example.com/api-docs</loc></url>'
                                          '<url><loc>https://other.com/nope</loc></url></urlset>',
                               url="https://example.com/sitemap.xml", headers={"Content-Type": "application/xml"})
        homepage = FakeResponse(200, text='<html><head><title>Example</title></head><body>'
                                           '<a href="/login">Login</a><a href="https://evil.com/x">x</a></body></html>',
                                url="https://example.com/")

        def fake_get(url, *args, **kwargs):
            if url.endswith("robots.txt"):
                return robots
            if url.endswith("sitemap.xml") or url.endswith("sitemap_index.xml"):
                return sitemap
            if url.rstrip("/") in ("https://example.com", "https://www.example.com"):
                return homepage if "www" not in url else FakeResponse(404, text="not found")
            return FakeResponse(404, text="not found")

        with mock.patch("dorkhit.discovery._fetch", side_effect=fake_get):
            entries = discover_live("example.com", timeout=5)
        urls = {e.url for e in entries}
        self.assertIn("https://example.com/robots.txt", urls)
        self.assertIn("https://example.com/api-docs", urls)
        self.assertIn("https://example.com/login", urls)
        self.assertIn("https://example.com/", urls)
        self.assertNotIn("https://evil.com/x", urls)
        api = next(e for e in entries if e.url.endswith("/api-docs"))
        self.assertEqual(api.engine, "sitemap")
        self.assertEqual(api.metadata["source_kind"], "live")
        home = next(e for e in entries if e.url == "https://example.com/")
        self.assertEqual(home.title, "Example")

    def test_discover_inventory_merges_and_reports_sources(self):
        def fake_urlscan(target, timeout=12.0, queries=None):
            from dorkhit.models import SearchResult
            return [SearchResult(url="https://example.com/login", title="Login", engine="urlscan",
                                 metadata={"source_kind": "index"})]
        def fake_wayback(target, timeout=15.0):
            from dorkhit.models import SearchResult
            return [SearchResult(url="https://example.com/login", snippet="Wayback archive", engine="wayback",
                                 is_archive=True, metadata={"source_kind": "archive", "timestamp": "2024"})]
        def fake_live(target, timeout=12.0):
            return []
        def fake_commoncrawl(target, timeout=12.0):
            return []
        with mock.patch("dorkhit.discovery.discover_urlscan", side_effect=fake_urlscan), \
             mock.patch("dorkhit.discovery.discover_wayback", side_effect=fake_wayback), \
             mock.patch("dorkhit.discovery.discover_live", side_effect=fake_live), \
             mock.patch("dorkhit.discovery.discover_commoncrawl", side_effect=fake_commoncrawl):
            result = discover_inventory("example.com", self.cfg, timeout=5, queries=["site:example.com inurl:login"])
        self.assertEqual(len(result.entries), 1)
        entry = result.entries[0]
        self.assertEqual(sorted(entry.metadata.get("seen_in") or []), ["urlscan", "wayback"])
        self.assertEqual(result.sources["urlscan"]["ok"], True)
        self.assertEqual(result.sources["wayback"]["count"], 1)
        self.assertEqual(result.sources["live"]["count"], 0)

    def test_discover_inventory_records_source_failure(self):
        with mock.patch("dorkhit.discovery.discover_urlscan", side_effect=RuntimeError("boom")), \
             mock.patch("dorkhit.discovery.discover_wayback", return_value=[]), \
             mock.patch("dorkhit.discovery.discover_live", return_value=[]), \
             mock.patch("dorkhit.discovery.discover_commoncrawl", return_value=[]):
            result = discover_inventory("example.com", self.cfg, timeout=5)
        self.assertFalse(result.sources["urlscan"]["ok"])
        self.assertIn("boom", result.sources["urlscan"]["error"])


if __name__ == "__main__":
    unittest.main()
