import json
import unittest
from pathlib import Path

from dorkhit.engines.bing import parse_bing_html, parse_bing_rss
from dorkhit.engines.brave import parse_brave_html
from dorkhit.engines.duckduckgo import parse_ddg_lite, parse_ddg_next_form
from dorkhit.engines.google import parse_google_cse, parse_google_html
from dorkhit.engines.indexes import build_urlscan_query, parse_urlscan, parse_wayback_cdx
from dorkhit.engines.mojeek import parse_mojeek_html
from dorkhit.engines.searx import parse_searx_html, parse_searx_json as parse_searx_json_engine
from dorkhit.engines.yahoo import parse_yahoo_html
from dorkhit.utils import canonicalize_url, root_domain, unwrap_url

FIXTURES = Path(__file__).parent / "fixtures"


class UrlUtilTests(unittest.TestCase):
    def test_unwrap_redirects(self):
        self.assertEqual(unwrap_url("/url?q=https://example.com/a%3Fb%3D1&sa=U"), "https://example.com/a?b=1")
        self.assertEqual(unwrap_url("/goto?url=https%3A%2F%2Fexample.org%2Fx"), "https://example.org/x")
        self.assertEqual(unwrap_url("https://duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.net%2Fz"), "https://example.net/z")
        self.assertEqual(unwrap_url("https://r.search.yahoo.com/_ylt=a/RV=2/RE=1/RO=10/RU=https%3a%2f%2fexample.com%2fy/RK=2"), "https://example.com/y")
        self.assertEqual(unwrap_url("https://www.bing.com/ck/a?u=a1aHR0cHM6Ly9leGFtcGxlLmNvbS9maWxlLnBkZg&ntb=1"), "https://example.com/file.pdf")

    def test_canonicalize(self):
        a = canonicalize_url("https://Example.com/path/?utm_source=x&b=2&a=1#frag")
        b = canonicalize_url("https://example.com/path?a=1&b=2&fbclid=zzz")
        self.assertEqual(a, b)
        self.assertEqual(a, "https://example.com/path?a=1&b=2")

    def test_root_domain(self):
        self.assertEqual(root_domain("www.sub.example.co.uk"), "example.co.uk")
        self.assertEqual(root_domain("a.b.example.com"), "example.com")
        self.assertEqual(root_domain("https://example.com.tr/x"), "example.com.tr")


class ParserTests(unittest.TestCase):
    def test_google_html(self):
        html = (FIXTURES / "google_results.html").read_text(encoding="utf-8")
        parsed = parse_google_html(html)
        urls = [p["url"] for p in parsed]
        self.assertEqual(urls, ["https://example.com/admin/config.php", "https://example.org/backup.zip", "https://example.net/secret.txt"])
        self.assertEqual(parsed[0]["title"], "Admin Config - Example")
        self.assertIn("Configuration file", parsed[0]["snippet"])
        self.assertEqual(parsed[2]["snippet"], "Some snippet text here.")

    def test_google_cse(self):
        results = parse_google_cse({"items": [{"link": "https://example.com/a.pdf", "title": "A", "snippet": "S", "mime": "application/pdf"}]})
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].url, "https://example.com/a.pdf")
        self.assertEqual(results[0].metadata["route"], "cse")

    def test_ddg_lite_and_next_form(self):
        html = (FIXTURES / "ddg_lite.html").read_text(encoding="utf-8")
        parsed = parse_ddg_lite(html)
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[0]["url"], "https://example.com/one")
        self.assertEqual(parsed[0]["snippet"], "First snippet about admin pages.")
        self.assertEqual(parsed[1]["url"], "https://example.org/two")
        form = parse_ddg_next_form(html)
        self.assertEqual(form.get("s"), "30")
        self.assertEqual(form.get("vqd"), "4-123456")
        self.assertNotIn("submit", form)

    def test_ddg_lite_real_fixture(self):
        html = (FIXTURES / "ddg_lite_real.html").read_text(encoding="utf-8")
        parsed = parse_ddg_lite(html)
        self.assertGreaterEqual(len(parsed), 1)
        self.assertTrue(parsed[0]["url"].startswith("http"))
        self.assertTrue(parsed[0]["title"])

    def test_bing_rss_and_html(self):
        rss = (FIXTURES / "bing_rss.xml").read_text(encoding="utf-8")
        parsed = parse_bing_rss(rss)
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[0]["url"], "https://example.com/admin")
        self.assertEqual(parsed[0]["snippet"], "Admin panel login page")
        html = (FIXTURES / "bing_html.html").read_text(encoding="utf-8")
        parsed = parse_bing_html(html)
        self.assertEqual([p["url"] for p in parsed], ["https://example.com/login", "https://example.org/file.pdf"])
        self.assertEqual(parsed[0]["title"], "Example Login")
        self.assertIn("Login page", parsed[0]["snippet"])

    def test_searx(self):
        data = json.loads((FIXTURES / "searx.json").read_text(encoding="utf-8"))
        parsed = parse_searx_json_engine(data)
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[0]["upstream"], "google,bing")
        html = (FIXTURES / "searx.html").read_text(encoding="utf-8")
        parsed_html = parse_searx_html(html)
        self.assertEqual([p["url"] for p in parsed_html], ["https://example.com/sx1", "https://example.org/sx2"])
        self.assertEqual(parsed_html[0]["snippet"], "First searx html snippet.")

    def test_brave_mojeek_yahoo(self):
        brave = parse_brave_html((FIXTURES / "brave.html").read_text(encoding="utf-8"))
        self.assertEqual([b["url"] for b in brave], ["https://example.com/brave1", "https://example.org/brave2"])
        self.assertEqual(brave[0]["snippet"], "Brave snippet one.")
        mojeek = parse_mojeek_html((FIXTURES / "mojeek.html").read_text(encoding="utf-8"))
        self.assertEqual([m["url"] for m in mojeek], ["https://example.com/m1", "https://example.org/m2"])
        self.assertEqual(mojeek[0]["snippet"], "Mojeek snippet one.")
        yahoo = parse_yahoo_html((FIXTURES / "yahoo.html").read_text(encoding="utf-8"))
        self.assertEqual([y["url"] for y in yahoo], ["https://example.com/y1", "https://example.org/y2"])
        self.assertEqual(yahoo[0]["snippet"], "Yahoo snippet one.")

    def test_wayback_cdx(self):
        text = (FIXTURES / "wayback.json").read_text(encoding="utf-8")
        rows = parse_wayback_cdx(text)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["original"], "http://example.com/admin")
        self.assertEqual(rows[1]["timestamp"], "20230505090000")
        self.assertEqual(parse_wayback_cdx("https://a.test/x 20240101000000 text/html\n"), [{"original": "https://a.test/x", "timestamp": "20240101000000"}])

    def test_urlscan(self):
        q, domain = build_urlscan_query('site:example.com filetype:env', "example.com")
        self.assertEqual(domain, "example.com")
        self.assertIn("page.domain:example.com", q)
        self.assertIn("filename:.env", q)
        data = json.loads((FIXTURES / "urlscan.json").read_text(encoding="utf-8"))
        results = parse_urlscan(data, "q")
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0].url, "https://example.com/.env")
        self.assertIn("urlscan.io/result/scan-1", results[0].archive_url)
        self.assertEqual(results[0].source_kind, "index")


if __name__ == "__main__":
    unittest.main()
