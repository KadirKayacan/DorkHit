import json
import unittest
from pathlib import Path

from dorkhit.engines.ecosia import parse_ecosia_html
from dorkhit.engines.qwant import parse_qwant_json
from dorkhit.engines.startpage import parse_startpage_html
from dorkhit.engines.wiby import parse_wiby_html
from dorkhit.engines.yandex import parse_yandex_html

FIXTURES = Path(__file__).parent / "fixtures"


class NewEngineParserTests(unittest.TestCase):
    def test_qwant(self):
        data = json.loads((FIXTURES / "qwant.json").read_text(encoding="utf-8"))
        parsed = parse_qwant_json(data)
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[0]["url"], "https://example.com/q1")
        self.assertEqual(parsed[0]["title"], "Qwant Result One")
        self.assertEqual(parsed[0]["snippet"], "Qwant snippet one")
        error = json.loads((FIXTURES / "qwant_error.json").read_text(encoding="utf-8"))
        self.assertEqual(parse_qwant_json(error), [])
        self.assertEqual(parse_qwant_json({}), [])
        # Alternatif yapi: data.items
        alt = {"status": "success", "data": {"items": [{"url": "https://a.test/x", "title": "A", "desc": "D"}]}}
        self.assertEqual(parse_qwant_json(alt)[0]["url"], "https://a.test/x")

    def test_yandex(self):
        html = (FIXTURES / "yandex.html").read_text(encoding="utf-8")
        parsed = parse_yandex_html(html)
        self.assertEqual([p["url"] for p in parsed], ["https://example.com/y1", "https://example.org/y2"])
        self.assertEqual(parsed[0]["title"], "Yandex Result One")
        self.assertIn("Yandex snippet one", parsed[0]["snippet"])
        self.assertEqual(parsed[1]["snippet"], "Second yandex snippet.")

    def test_ecosia(self):
        html = (FIXTURES / "ecosia.html").read_text(encoding="utf-8")
        parsed = parse_ecosia_html(html)
        self.assertEqual([p["url"] for p in parsed], ["https://example.com/e1", "https://example.org/e2"])
        self.assertEqual(parsed[0]["title"], "Ecosia Result One")
        self.assertEqual(parsed[0]["snippet"], "Ecosia snippet one.")
        self.assertEqual(parsed[1]["snippet"], "Ecosia snippet two.")

    def test_startpage(self):
        html = (FIXTURES / "startpage.html").read_text(encoding="utf-8")
        parsed = parse_startpage_html(html)
        self.assertEqual([p["url"] for p in parsed], ["https://example.com/s1", "https://example.org/s2"])
        self.assertEqual(parsed[0]["title"], "Startpage Result One")
        self.assertEqual(parsed[1]["snippet"], "Startpage snippet two.")

    def test_wiby(self):
        html = (FIXTURES / "wiby.html").read_text(encoding="utf-8")
        parsed = parse_wiby_html(html)
        self.assertEqual([p["url"] for p in parsed], ["https://example.com/w1", "https://example.org/w2"])
        self.assertEqual(parsed[0]["title"], "Wiby Result One")
        self.assertEqual(parsed[0]["snippet"], "Wiby snippet one about linux.")

    def test_block_detection_for_new_engines(self):
        from dorkhit.engines.http import detect_block_reason
        anubis = '<script id="anubis_challenge" type="application/json">{"rules":{}}</script>'
        self.assertEqual(detect_block_reason(anubis, "https://www.startpage.com/sp/search", 200), "challenge")
        self.assertEqual(detect_block_reason("Ecosia Firewall", "https://www.ecosia.org/search", 403), "challenge")
        self.assertEqual(detect_block_reason("<html>Verification</html>", "https://yandex.com/showcaptchafast?x=1", 200), "captcha")


if __name__ == "__main__":
    unittest.main()
