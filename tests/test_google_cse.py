import tempfile
import unittest
from unittest import mock

from dorkhit.config import load_config
from dorkhit.google_cse import GoogleCSEClient, GoogleCSEError


class FakeResponse:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


class GoogleCSETests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = load_config(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_disabled_without_keys(self):
        client = GoogleCSEClient(self.cfg)
        self.assertFalse(client.enabled)
        with self.assertRaises(GoogleCSEError):
            client.search("example.com")

    def test_search_parses_items(self):
        self.cfg.set("keys.google_api_key", "k")
        self.cfg.set("keys.google_cx", "cx")
        payload = {"items": [
            {"link": "https://example.com/.env", "title": "Env", "snippet": "DB_PASSWORD",
             "displayLink": "example.com", "mime": "text/plain"},
            {"link": "javascript:void(0)", "title": "skip"},
        ]}
        with mock.patch("dorkhit.google_cse.requests.get", return_value=FakeResponse(200, payload)) as get:
            results = GoogleCSEClient(self.cfg).search("site:example.com ext:env", limit=5)
        self.assertEqual([r.url for r in results], ["https://example.com/.env"])
        self.assertEqual(results[0].engine, "google")
        self.assertEqual(results[0].metadata["source_kind"], "search")
        self.assertEqual(get.call_args.kwargs["params"]["num"], 5)
        self.assertEqual(get.call_args.kwargs["params"]["cx"], "cx")

    def test_quota_error_message(self):
        self.cfg.set("keys.google_api_key", "k")
        self.cfg.set("keys.google_cx", "cx")
        payload = {"error": {"message": "Quota exceeded", "errors": [{"reason": "dailyLimitExceeded"}]}}
        with mock.patch("dorkhit.google_cse.requests.get", return_value=FakeResponse(403, payload)):
            with self.assertRaises(GoogleCSEError) as ctx:
                GoogleCSEClient(self.cfg).search("x")
        self.assertIn("quota", str(ctx.exception).lower())


if __name__ == "__main__":
    unittest.main()
