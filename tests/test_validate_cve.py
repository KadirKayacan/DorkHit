import tempfile
import unittest
from pathlib import Path
from unittest import mock

from dorkhit import cve
from dorkhit.config import load_config
from dorkhit.models import SearchResult
from dorkhit.validate import assess_exposure, detect_kind


class ValidateTests(unittest.TestCase):
    def test_detect_kind(self):
        self.assertEqual(detect_kind("https://x.test/.env"), "env_file")
        self.assertEqual(detect_kind("https://x.test/.git/config"), "git_exposure")
        self.assertEqual(detect_kind("https://x.test/backup.sql"), "database_dump")
        self.assertEqual(detect_kind("https://x.test/view/view.shtml"), "camera")
        self.assertEqual(detect_kind("https://x.test/wp-login.php"), "login_page")
        self.assertEqual(detect_kind("https://x.test/info.php?phpinfo=1"), "phpinfo")
        self.assertEqual(detect_kind("https://x.test/index.html"), "generic")

    def test_env_file_confirmed_without_leaking_values(self):
        body = "DB_HOST=localhost\nDB_USER=admin\nDB_PASSWORD=SuperSecretValue123\nAPP_KEY=abcdef\n"
        result = assess_exposure("https://x.test/.env", {"content-type": "text/plain"}, body, "text/plain", "", 200)
        self.assertEqual(result["verdict"], "confirmed")
        self.assertEqual(result["kind"], "env_file")
        self.assertGreaterEqual(result["confidence"], 90)
        joined = " ".join(result["evidence"])
        self.assertIn("environment variable assignments", joined)
        self.assertNotIn("SuperSecretValue123", joined)

    def test_soft_404_not_confirmed(self):
        body = "<html><head><title>404 Not Found</title></head><body>Page not found</body></html>"
        result = assess_exposure("https://x.test/.env", {"content-type": "text/html"}, body, "text/html", "404 Not Found", 200)
        self.assertEqual(result["verdict"], "not_confirmed")
        self.assertLess(result["confidence"], 30)

    def test_git_config_and_private_key(self):
        git = "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"
        r1 = assess_exposure("https://x.test/.git/config", {}, git, "text/plain", "", 200)
        self.assertEqual(r1["verdict"], "confirmed")
        self.assertEqual(r1["kind"], "git_exposure")
        key = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecretkeymaterial\n-----END RSA PRIVATE KEY-----\n"
        r2 = assess_exposure("https://x.test/id_rsa", {}, key, "text/plain", "", 200)
        self.assertEqual(r2["verdict"], "confirmed")
        self.assertEqual(r2["kind"], "private_key")
        self.assertNotIn("secretkeymaterial", " ".join(r2["evidence"]))

    def test_directory_listing_phpinfo_and_sql(self):
        listing = '<html><head><title>Index of /backup</title></head><body><h1>Index of /backup</h1><a href="../">Parent Directory</a></body></html>'
        r1 = assess_exposure("https://x.test/backup/", {}, listing, "text/html", "Index of /backup", 200)
        self.assertEqual(r1["verdict"], "confirmed")
        self.assertEqual(r1["kind"], "directory_listing")
        php = '<html><title>phpinfo()</title><body>PHP Version 8.2.1 PHP License</body></html>'
        r2 = assess_exposure("https://x.test/phpinfo.php", {}, php, "text/html", "phpinfo()", 200)
        self.assertEqual(r2["verdict"], "confirmed")
        self.assertEqual(r2["kind"], "phpinfo")
        sql = "-- MySQL dump\nCREATE TABLE users (id int);\nINSERT INTO users VALUES (1);\n"
        r3 = assess_exposure("https://x.test/dump.sql", {}, sql, "application/sql", "", 200)
        self.assertEqual(r3["verdict"], "confirmed")
        self.assertEqual(r3["kind"], "database_dump")

    def test_camera_and_login(self):
        cam_html = '<html><head><title>Live View / - AXIS</title></head><body>Live View camera</body></html>'
        r1 = assess_exposure("https://cam.test/view/view.shtml", {}, cam_html, "text/html", "Live View / - AXIS", 200)
        self.assertEqual(r1["kind"], "camera")
        self.assertIn(r1["verdict"], ("confirmed", "probable"))
        r2 = assess_exposure("https://cam.test/axis-cgi/mjpg/video.cgi", {"content-type": "multipart/x-mixed-replace"}, "", "multipart/x-mixed-replace", "", 200)
        self.assertEqual(r2["verdict"], "confirmed")
        login = '<html><body><form><input name="user"><input type="password" name="pass"><button>Login</button></form></body></html>'
        r3 = assess_exposure("https://x.test/login", {}, login, "text/html", "Login", 200)
        self.assertEqual(r3["verdict"], "informational")
        self.assertEqual(r3["kind"], "login_page")

    def test_failed_request_and_pdf(self):
        r1 = assess_exposure("https://x.test/.env", {}, "", "text/html", "", None)
        self.assertEqual(r1["verdict"], "error")
        r2 = assess_exposure("https://x.test/report.pdf", {"content-type": "application/pdf"}, "%PDF-1.7 ...", "application/pdf", "", 200)
        self.assertEqual(r2["verdict"], "probable")
        self.assertEqual(r2["kind"], "document")


class CveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = load_config(self.tmp.name)
        self.cfg.set("keys.nvd_api_key", "test-key")
        cve.clear_cache(self.cfg)
        cve._kev_memory.clear()

    def tearDown(self):
        self.tmp.cleanup()

    def test_extract_and_context(self):
        text = "Affected: CVE-2024-3400 and cve-2021-44228, duplicate CVE-2024-3400, invalid CVE-20"
        self.assertEqual(cve.extract_cves(text), ["CVE-2024-3400", "CVE-2021-44228"])
        self.assertEqual(cve.normalize_cve("cve-2024-3400"), "CVE-2024-3400")
        self.assertEqual(cve.normalize_cve("CVE-20"), "")
        self.assertEqual(cve.classify_context("nvd.nist.gov", "https://nvd.nist.gov/vuln/detail/CVE-2024-3400"), "reference")
        self.assertEqual(cve.classify_context("example.com", "https://example.com/advisory"), "mention")

    def _mock_http(self, nvd_payload, kev_payload, epss_payload, calls=None):
        def fake(url, params=None, headers=None, timeout=15.0):
            if calls is not None:
                calls.append((url, params))
            if url == cve.NVD_URL:
                return nvd_payload, ""
            if url == cve.KEV_URL:
                return kev_payload, ""
            if url == cve.EPSS_URL:
                return epss_payload, ""
            return None, "unexpected"
        return fake

    def test_verify_cve_full_lookup_and_cache(self):
        nvd_payload = {"vulnerabilities": [{"cve": {
            "id": "CVE-2024-3400", "vulnStatus": "Analyzed", "published": "2024-04-12T00:00:00",
            "descriptions": [{"lang": "en", "value": "Command injection in PAN-OS GlobalProtect."}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 10.0, "baseSeverity": "CRITICAL"}}]},
        }}]}
        kev_payload = {"vulnerabilities": [{"cveID": "CVE-2024-3400", "vendorProject": "Palo Alto Networks",
                                            "product": "PAN-OS", "vulnerabilityName": "PAN-OS Command Injection",
                                            "dateAdded": "2024-04-12", "knownRansomwareCampaignUse": "Known"}]}
        epss_payload = {"data": [{"cve": "CVE-2024-3400", "epss": "0.99999", "percentile": "1.0"}]}
        calls = []
        with mock.patch.object(cve, "_http_json", side_effect=self._mock_http(nvd_payload, kev_payload, epss_payload, calls)):
            result = cve.verify_cve("cve-2024-3400", self.cfg, polite=False, refresh=False)
        self.assertEqual(result["id"], "CVE-2024-3400")
        self.assertTrue(result["exists"])
        self.assertEqual(result["verification"], "verified_known_exploited")
        self.assertEqual(result["cvss_score"], 10.0)
        self.assertEqual(result["severity"], "critical")
        self.assertTrue(result["kev"])
        self.assertEqual(result["kev_vendor"], "Palo Alto Networks")
        self.assertAlmostEqual(result["epss"], 0.99999, places=5)
        self.assertFalse(result["cached"])
        # Second call comes from cache (no HTTP calls)
        calls.clear()
        with mock.patch.object(cve, "_http_json", side_effect=AssertionError("should not be called")):
            cached = cve.verify_cve("CVE-2024-3400", self.cfg, polite=False)
        self.assertTrue(cached["cached"])
        self.assertEqual(cached["verification"], "verified_known_exploited")
        # Cache file written
        self.assertTrue((Path(self.cfg.cache_dir) / "cve_cache.json").exists())

    def test_verify_cve_not_found_error_and_invalid(self):
        empty_nvd = {"vulnerabilities": []}
        kev_payload = {"vulnerabilities": []}
        epss_payload = {"data": []}
        with mock.patch.object(cve, "_http_json", side_effect=self._mock_http(empty_nvd, kev_payload, epss_payload)):
            result = cve.verify_cve("CVE-2099-99999", self.cfg, polite=False, refresh=True)
        self.assertFalse(result["exists"])
        self.assertEqual(result["verification"], "not_found")
        self.assertFalse(result["kev"])

        def failing(url, params=None, headers=None, timeout=15.0):
            return None, "HTTP 503"
        cve.clear_cache(self.cfg)
        cve._kev_memory.clear()
        with mock.patch.object(cve, "_http_json", side_effect=failing):
            result2 = cve.verify_cve("CVE-2020-0001", self.cfg, polite=False, refresh=True)
        self.assertIsNone(result2["exists"])
        self.assertEqual(result2["verification"], "unverified")
        invalid = cve.verify_cve("not-a-cve", self.cfg, polite=False)
        self.assertEqual(invalid["verification"], "invalid")
        self.assertFalse(invalid["valid_format"])

    def test_build_cve_report_contexts(self):
        rows = [
            {"id": 1, "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-3400", "domain": "nvd.nist.gov",
             "title": "CVE-2024-3400 detail", "snippet": "", "page_title": "", "metadata": {}},
            {"id": 2, "url": "https://example.com/news", "domain": "example.com",
             "title": "Server affected by CVE-2024-3400", "snippet": "", "page_title": "", "metadata": {}},
        ]
        fake_verification = {
            "id": "CVE-2024-3400", "valid_format": True, "exists": True, "verification": "verified",
            "description": "desc", "cvss_score": 10.0, "severity": "critical", "kev": True,
            "epss": 0.9, "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2024-3400",
        }
        with mock.patch.object(cve, "verify_cve", return_value=fake_verification):
            report = cve.build_cve_report(rows, self.cfg)
        self.assertEqual(report["summary"]["unique_cves"], 1)
        self.assertEqual(report["summary"]["verified_in_nvd"], 1)
        self.assertEqual(report["summary"]["known_exploited"], 1)
        entry = report["cves"][0]
        self.assertEqual(entry["id"], "CVE-2024-3400")
        self.assertEqual(entry["mention_count"], 2)
        self.assertEqual(entry["contexts"], ["mention", "reference"])
        self.assertEqual(report["summary"]["mentioned_on_other_pages"], 1)
        self.assertEqual(report["summary"]["reference_only"], 0)
        self.assertIn("not proof", report["summary"]["note"])


if __name__ == "__main__":
    unittest.main()
