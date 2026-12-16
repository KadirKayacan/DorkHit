import json
import tempfile
import unittest

from dorkhit.config import load_config
from dorkhit.engines.google import GoogleEngine


class FakeResponse:
    def __init__(self, status_code=200, text="", payload=None, url="https://www.google.com/search"):
        self.status_code = status_code
        self.text = text
        self._payload = payload
        self.url = url
        self.headers = {"Content-Type": "application/json" if payload is not None else "text/html"}

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


class FakeHttp:
    def __init__(self, response):
        self.response = response
        self.timeout = 5
        self.calls = []
        self.cookies = []

    def get(self, url, **kwargs):
        self.calls.append(url)
        return self.response

    def set_cookie(self, name, value, domain):
        self.cookies.append((name, value, domain))


class GoogleMockTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = load_config(self.tmp.name)
        self.cfg.set("keys.google_api_key", "test-key")
        self.cfg.set("keys.google_cx", "test-cx")

    def tearDown(self):
        self.tmp.cleanup()

    def test_cse_happy_path(self):
        payload = {
            "items": [
                {"link": "https://example.com/.env", "title": "Env", "snippet": "DB_PASSWORD", "mime": "text/plain", "displayLink": "example.com"},
                {"link": "https://example.com/backup.zip", "title": "Backup", "snippet": "zip"},
            ]
        }
        engine = GoogleEngine(self.cfg)
        fake = FakeHttp(FakeResponse(200, payload=payload))
        engine.http = fake
        resp = engine.search("site:example.com ext:env", page=0)
        self.assertFalse(resp.blocked)
        self.assertEqual(resp.route, "cse")
        self.assertEqual([r.url for r in resp.results], ["https://example.com/.env", "https://example.com/backup.zip"])
        self.assertEqual(resp.results[0].title, "Env")
        self.assertEqual(resp.results[0].metadata["route"], "cse")
        self.assertTrue(fake.calls[0].startswith("https://www.googleapis.com/customsearch/v1"))

    def test_http_js_wall_detected(self):
        self.cfg.set("general.google_use_cse", False)
        engine = GoogleEngine(self.cfg)
        fake = FakeHttp(FakeResponse(200, text='<html><body><a href="/httpservice/retry/enablejs?sei=x">enablejs</a></body></html>'))
        engine.http = fake
        resp = engine.search("site:example.com", page=0)
        self.assertTrue(resp.blocked)
        self.assertEqual(resp.block_reason, "js_required")
        self.assertEqual(resp.results, [])
        self.assertEqual(resp.route, "http")

    def test_http_parses_modern_html(self):
        self.cfg.set("general.google_use_cse", False)
        html = ('<div class="MjjYud"><a href="/url?q=https://example.com/admin&amp;sa=U"><h3>Admin Panel</h3></a>'
                '<div class="VwiC3b">Admin login page for example.</div></div>'
                '<div class="MjjYud"><a href="/goto?url=https%3A%2F%2Fexample.com%2F.env"><h3>Env File</h3></a>'
                '<div class="VwiC3b">DATABASE_URL=postgres://...</div></div>')
        engine = GoogleEngine(self.cfg)
        fake = FakeHttp(FakeResponse(200, text=html))
        engine.http = fake
        resp = engine.search("site:example.com admin", page=0)
        self.assertFalse(resp.blocked)
        self.assertEqual(resp.route, "http")
        self.assertEqual([r.url for r in resp.results], ["https://example.com/admin", "https://example.com/.env"])
        self.assertIn("Admin login", resp.results[0].snippet)

    def test_cse_quota_falls_back(self):
        self.cfg.set("general.google_use_cse", True)
        engine = GoogleEngine(self.cfg)
        error_payload = {"error": {"message": "Quota exceeded", "errors": [{"reason": "dailyLimitExceeded"}]}}

        class RoutingHttp(FakeHttp):
            def get(self, url, **kwargs):
                self.calls.append(url)
                if "googleapis.com" in url:
                    return FakeResponse(403, payload=error_payload)
                return FakeResponse(200, text='<html>enablejs</html>')

        engine.http = RoutingHttp(None)
        resp = engine.search("site:example.com", page=0)
        self.assertTrue(resp.blocked)
        self.assertIn(resp.block_reason, ("cse_quota", "js_required"))
        self.assertTrue(any("googleapis.com" in c for c in engine.http.calls))


if __name__ == "__main__":
    unittest.main()
