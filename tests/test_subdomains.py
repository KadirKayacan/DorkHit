import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from dorkhit import subdomains as subs
from dorkhit.enrich import detect_tech
from dorkhit.models import SearchResult
from dorkhit.recon import run_recon

FIXTURES = Path(__file__).parent / "fixtures"


class FakeDohResponse:
    def __init__(self, payload, status=200):
        self._payload = payload
        self.status_code = status
        self.text = json.dumps(payload)

    def json(self):
        return self._payload


class FakeResolver:
    def __init__(self, mapping=None, apex=None, wildcard_ips=None):
        self.mapping = mapping or {}
        self.apex = apex or {}
        self.wildcard_ips = wildcard_ips or []
        self.calls = []

    def resolve_host(self, host):
        self.calls.append(host)
        if host.startswith("dorkhit-"):
            return {"ips": list(self.wildcard_ips), "cnames": []}
        return self.mapping.get(host, {"ips": [], "cnames": []})

    def records(self, domain):
        return dict(self.apex)


class DohResolverTests(unittest.TestCase):
    def test_resolve_host_and_records(self):
        calls = []

        def fake_get(url, params=None, **kwargs):
            calls.append((url, params["name"], params["type"]))
            name, rtype = params["name"], params["type"]
            if name == "www.example.com" and rtype == "A":
                return FakeDohResponse({"Answer": [
                    {"name": "www.example.com.", "type": 5, "data": "edge.example.net."},
                    {"name": "edge.example.net.", "type": 1, "data": "1.2.3.4"},
                ]})
            if name == "example.com" and rtype == "MX":
                return FakeDohResponse({"Answer": [{"type": 15, "data": "10 mail.example.com."}]})
            if name == "example.com" and rtype == "NS":
                return FakeDohResponse({"Answer": [{"type": 2, "data": "ns1.example.com."}, {"type": 2, "data": "ns2.example.com."}]})
            if name == "example.com" and rtype == "TXT":
                return FakeDohResponse({"Answer": [{"type": 16, "data": "v=spf1 -all"}]})
            return FakeDohResponse({"Answer": []})

        resolver = subs.DohResolver(timeout=2)
        with mock.patch.object(subs, "_get", side_effect=fake_get):
            info = resolver.resolve_host("www.example.com")
            self.assertEqual(info["ips"], ["1.2.3.4"])
            self.assertEqual(info["cnames"], ["edge.example.net"])
            records = resolver.records("example.com")
            self.assertEqual(records["MX"], ["10 mail.example.com."])
            self.assertEqual(records["NS"], ["ns1.example.com", "ns2.example.com"])
            self.assertEqual(records["TXT"], ["v=spf1 -all"])
            # Onbellek: ayni sorgu tekrar aga cikmamali
            before = len(calls)
            resolver.resolve_host("www.example.com")
            self.assertEqual(len(calls), before)

    def test_endpoint_fallback(self):
        def fake_get(url, params=None, **kwargs):
            if "dns.google" in url:
                return None
            return FakeDohResponse({"Answer": [{"type": 1, "data": "9.9.9.9"}]})

        resolver = subs.DohResolver(timeout=2)
        with mock.patch.object(subs, "_get", side_effect=fake_get):
            self.assertEqual(resolver.resolve_host("a.test")["ips"], ["9.9.9.9"])


class SubdomainHelpersTests(unittest.TestCase):
    def test_wordlist(self):
        words = subs.load_wordlist()
        self.assertGreater(len(words), 200)
        self.assertIn("www", words)
        self.assertIn("api", words)
        self.assertEqual(len(words), len(set(words)))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "words.txt"
            path.write_text("# yorum\nwww\nAPI\napi\ncdn.example.com\n\n", encoding="utf-8")
            self.assertEqual(subs.load_wordlist(path), ["www", "api", "cdn.example.com"])

    def test_takeover_hint(self):
        flag, service = subs.takeover_hint(["foo.github.io"])
        self.assertTrue(flag)
        self.assertEqual(service, "GitHub Pages")
        flag, service = subs.takeover_hint(["d123.cloudfront.net"])
        self.assertTrue(flag)
        self.assertEqual(service, "AWS CloudFront")
        self.assertEqual(subs.takeover_hint(["www.example.com"]), (False, ""))
        self.assertEqual(subs.takeover_hint([]), (False, ""))

    def test_rapiddns_parser(self):
        html = (FIXTURES / "rapiddns.html").read_text(encoding="utf-8")

        class Resp:
            status_code = 200
            text = html

        with mock.patch.object(subs, "_get", return_value=Resp()):
            hits, note = subs.src_rapiddns("example.com", 5)
        by_host = {h: (ips, cnames) for h, ips, cnames in hits}
        self.assertIn("www.example.com", by_host)
        self.assertEqual(sorted(by_host["www.example.com"][0]), ["104.18.26.120", "2606:4700::1"])
        self.assertEqual(by_host["api.example.com"][1], ["api.edge.test"])
        self.assertNotIn("other.org", by_host)
        self.assertEqual(note, "")

    def test_enumerate_subdomains_with_fake_sources(self):
        def fake_certspotter(domain, timeout):
            return ([("www.example.com", [], []),
                     ("api.example.com", [], []),
                     ("cdn.example.com", [], ["cdn.example.com.cdn.cloudfront.net"]),
                     ("*.wild.example.com", [], [])], "")

        def fake_hackertarget(domain, timeout):
            return ([("www.example.com", ["1.1.1.1"], []), ("new.example.com", ["2.2.2.2"], [])], "ok")

        mapping = {
            "www.example.com": {"ips": ["9.9.9.1"], "cnames": []},
            "new.example.com": {"ips": ["9.9.9.2"], "cnames": []},
            "wild.example.com": {"ips": ["6.6.6.6"], "cnames": []},
        }
        resolver = FakeResolver(mapping=mapping, apex={"A": ["9.9.9.9"], "MX": ["0 ."], "NS": ["ns1.example.com"]}, wildcard_ips=["6.6.6.6"])
        with tempfile.TemporaryDirectory() as tmp:
            wl = Path(tmp) / "wl.txt"
            wl.write_text("new\nwild\nmissing\n", encoding="utf-8")
            with mock.patch.dict(subs._SOURCE_FUNCS, {"certspotter": fake_certspotter, "hackertarget": fake_hackertarget}, clear=True):
                result = subs.enumerate_subdomains(
                    "example.com", sources=["certspotter", "hackertarget"], resolver=resolver,
                    resolve_dns=True, brute=True, wordlist=wl,
                )
        hosts = result["subdomains"]
        self.assertEqual(hosts, ["api.example.com", "cdn.example.com", "new.example.com", "wild.example.com", "www.example.com"])
        self.assertNotIn("example.com", hosts)
        details = {d["host"]: d for d in result["subdomain_details"]}
        self.assertIn("certspotter", details["www.example.com"]["sources"])
        self.assertIn("hackertarget", details["www.example.com"]["sources"])
        self.assertIn("bruteforce", details["new.example.com"]["sources"])
        self.assertIn("9.9.9.1", details["www.example.com"]["ips"])
        self.assertTrue(details["cdn.example.com"]["takeover_candidate"])
        self.assertEqual(details["cdn.example.com"]["takeover_service"], "AWS CloudFront")
        self.assertEqual(result["wildcard"]["detected"], True)
        self.assertEqual(result["wildcard"]["ips"], ["6.6.6.6"])
        self.assertEqual(result["bruteforce"]["found"], 1)  # wild (wildcard IP) elendi, new bulundu
        self.assertEqual(result["dns"]["A"], ["9.9.9.9"])
        self.assertEqual(result["sources"]["certspotter"]["count"], 4)
        self.assertEqual(result["sources"]["hackertarget"]["status"], "ok")
        self.assertIn("certspotter", result["subdomain_source"])
        self.assertIn("bruteforce", result["subdomain_source"])
        self.assertIn("hackertarget", result["subdomain_source"])

    def test_enumerate_handles_source_errors(self):
        def broken(domain, timeout):
            raise RuntimeError("boom")

        resolver = FakeResolver(apex={"A": ["1.1.1.1"]})
        with mock.patch.dict(subs._SOURCE_FUNCS, {"certspotter": broken}, clear=True):
            result = subs.enumerate_subdomains("example.com", sources=["certspotter"], resolver=resolver, resolve_dns=True)
        self.assertEqual(result["subdomains"], [])
        self.assertEqual(result["sources"]["certspotter"]["status"], "error")
        self.assertIn("boom", result["subdomain_notes"])

    def test_wildcard_bruteforce_filters_fake(self):
        resolver = FakeResolver(mapping={"real.example.com": {"ips": ["5.5.5.5"], "cnames": []},
                                         "fake.example.com": {"ips": ["6.6.6.6"], "cnames": []}},
                                wildcard_ips=["6.6.6.6"])
        wildcard = subs.detect_wildcard("example.com", resolver)
        self.assertEqual(wildcard["ips"], ["6.6.6.6"])
        hits, checked = subs.brute_force_subdomains("example.com", ["real", "fake", "none"], resolver, workers=3, wildcard=wildcard)
        self.assertEqual(checked, 3)
        self.assertEqual([h[0] for h in hits], ["real.example.com"])


class ReconTests(unittest.TestCase):
    def test_run_recon_no_live_merges_enumeration(self):
        enum = {
            "domain": "example.com", "subdomains": ["www.example.com"], "subdomain_count": 1,
            "subdomain_details": [{"host": "www.example.com", "sources": ["certspotter"], "ips": ["1.2.3.4"],
                                   "cnames": [], "takeover_candidate": False, "takeover_service": ""}],
            "subdomain_source": "certspotter", "subdomain_notes": "", "sources": {}, "dns": {"A": ["1.2.3.4"]},
            "wildcard": {"detected": False, "ips": [], "cnames": []},
            "bruteforce": {"enabled": False, "wordlist_size": 0, "checked": 0, "found": 0},
        }
        class Cfg:
            def get(self, key, default=None):
                return default
        with mock.patch("dorkhit.recon.enumerate_subdomains", return_value=enum):
            data = run_recon(Cfg(), "example.com", live=False, check_shodan=False)
        self.assertEqual(data["subdomains"], ["www.example.com"])
        self.assertEqual(data["hosts"], [])
        self.assertEqual(data["dns"]["A"], ["1.2.3.4"])
        self.assertEqual(data["subdomain_count"], 1)

    def test_run_recon_live_probes_hosts_and_tech(self):
        enum = {
            "domain": "example.com", "subdomains": ["www.example.com"], "subdomain_count": 1,
            "subdomain_details": [{"host": "www.example.com", "sources": ["certspotter"], "ips": ["1.2.3.4"],
                                   "cnames": [], "takeover_candidate": False, "takeover_service": ""}],
            "subdomain_source": "certspotter", "subdomain_notes": "", "sources": {}, "dns": {"A": ["1.2.3.4"]},
            "wildcard": {"detected": False, "ips": [], "cnames": []},
            "bruteforce": {"enabled": False, "wordlist_size": 0, "checked": 0, "found": 0},
        }

        def fake_verify(url, timeout=10.0, insecure=False, check_wayback=False):
            return {"status_code": 200, "final_url": url, "page_title": "Example", "server": "nginx",
                    "tech": ["Nginx", "WordPress"], "content_type": "text/html", "error": "", "elapsed": 0.1,
                    "wayback_url": "", "verified_at": "x"}

        class Cfg:
            def get(self, key, default=None):
                return default

        with mock.patch("dorkhit.recon.enumerate_subdomains", return_value=enum), \
             mock.patch("dorkhit.recon.verify_url", side_effect=fake_verify), \
             mock.patch("dorkhit.recon.resolve_ip", return_value="1.2.3.4"), \
             mock.patch("dorkhit.recon.shodan_internetdb", return_value={"ports": [80, 443], "hostnames": [], "tags": ["cdn"], "vulns": [], "cpes": []}):
            data = run_recon(Cfg(), "example.com", live=True, check_shodan=True, timeout=3)
        self.assertEqual(len(data["hosts"]), 2)  # apex + www
        self.assertEqual(data["hosts"][0]["host"], "example.com")
        self.assertEqual(data["live_count"], 2)
        www = next(h for h in data["hosts"] if h["host"] == "www.example.com")
        self.assertIn("WordPress", www["tech"])
        self.assertIn("1.2.3.4", data["shodan"])

    def test_detect_tech(self):
        tech = detect_tech({"server": "nginx", "x-powered-by": "PHP/8.2", "cf-ray": "abc", "set-cookie": "PHPSESSID=1; wordpress_test_cookie=1"},
                           "<html><link href='/wp-content/x.css'><title>Blog</title></html>", "Blog")
        for expected in ("Cloudflare", "Nginx", "PHP", "WordPress"):
            self.assertIn(expected, tech)
        tech2 = detect_tech({"x-vercel-id": "x", "x-nextjs-cache": "HIT"}, "<div id='__next'></div>", "App")
        self.assertIn("Vercel", tech2)
        self.assertIn("Next.js", tech2)


if __name__ == "__main__":
    unittest.main()
