import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run_cli(args, workspace, extra_env=None, timeout=90):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    env["DORKHIT_HOME"] = str(workspace)
    env.pop("GOOGLE_API_KEY", None)
    env.pop("GOOGLE_CX", None)
    env["PYTHONWARNINGS"] = "ignore"
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, "-m", "dorkhit", *args],
        cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=timeout,
    )


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self.tmp.name) / "home"

    def tearDown(self):
        self.tmp.cleanup()

    def test_help_is_clean_and_commands_work(self):
        res = run_cli(["--help"], self.ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        for name in ("scan", "search", "recon", "cve", "results", "report", "dorks", "config", "doctor"):
            self.assertIn(name, res.stdout)
        self.assertNotIn("find", res.stdout)
        self.assertNotIn("recipes", res.stdout)
        self.assertNotIn("engines", res.stdout)
        res = run_cli(["find"], self.ws)
        self.assertNotEqual(res.returncode, 0)   # removed
        res = run_cli(["search", "--help"], self.ws)
        self.assertEqual(res.returncode, 0)
        self.assertIn("--no-verify", res.stdout)
        res = run_cli(["scan", "--help"], self.ws)
        self.assertEqual(res.returncode, 0)
        for old in ("--deep", "--engine", "--smart", "--no-archive-fallback", "--stream-jsonl"):
            self.assertNotIn(old, res.stdout)

    def test_scan_dry_run_and_footer(self):
        res = run_cli(["scan", "-t", "https://www.Example.com/path", "--profile", "quick", "--dry-run", "--show", "5"],
                      self.ws)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("site:example.com", res.stdout)
        self.assertIn("@kadirkayacan", res.stdout)
        res = run_cli(["scan", "-t", "example.com", "--profile", "quick", "--dry-run", "--silent"], self.ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        lines = [l for l in res.stdout.splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 10)
        self.assertTrue(all("site:example.com" in l or "inurl:example.com" in l or "example" in l for l in lines))
        self.assertNotIn("@kadirkayacan", res.stdout)

    def test_dorks_stats_list_show_and_export(self):
        res = run_cli(["dorks", "stats", "--json"], self.ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertGreaterEqual(data["stats"]["builtin"], 250)
        self.assertIn("quick", data["profiles"])
        res = run_cli(["dorks", "list", "--profile", "quick", "--limit", "5", "--json"], self.ws)
        data = json.loads(res.stdout)
        self.assertEqual(data["count"], 5)
        self.assertTrue(all("quick" in d["profiles"] for d in data["dorks"]))
        dork_id = data["dorks"][0]["id"]
        res = run_cli(["dorks", "show", dork_id, "--json"], self.ws)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(json.loads(res.stdout)["dork"]["id"], dork_id)
        out_file = Path(self.tmp.name) / "export.txt"
        res = run_cli(["dorks", "export", "--profile", "quick", "-o", str(out_file)], self.ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        exported = out_file.read_text(encoding="utf-8")
        self.assertIn("ext:", exported)
        self.assertIn("inurl:", exported)

    def test_config_set_get_path(self):
        res = run_cli(["config", "set", "general.timeout=25"], self.ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        res = run_cli(["config", "get", "general.timeout"], self.ws)
        self.assertEqual(res.stdout.strip(), "25")
        res = run_cli(["config", "set", "general.engine=duckduckgo"], self.ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        res = run_cli(["config", "show", "--json"], self.ws)
        self.assertNotIn("engine", json.loads(res.stdout)["general"])
        res = run_cli(["config", "path", "--json"], self.ws)
        payload = json.loads(res.stdout)
        self.assertTrue(payload["config"].startswith(str(self.ws)))
        res = run_cli(["config", "set", "keys.google_api_key=secretvalue123"], self.ws)
        self.assertEqual(res.returncode, 0)
        res = run_cli(["config", "show", "--json"], self.ws)
        self.assertNotIn("secretvalue123", res.stdout)
        self.assertIn("…", json.loads(res.stdout)["keys"]["google_api_key"])
        res = run_cli(["config", "set", "badkey=1"], self.ws)
        self.assertNotEqual(res.returncode, 0)

    def test_doctor_offline_json(self):
        res = run_cli(["doctor", "--offline", "--json"], self.ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        payload = json.loads(res.stdout)
        self.assertIn("info", payload)
        self.assertEqual(payload["info"]["workspace"], str(self.ws.resolve()))
        self.assertEqual(payload["info"]["developer"], "@kadirkayacan")
        self.assertFalse(payload["internet"]["ok"])
        self.assertFalse(payload["keys"]["google_cse"])
        self.assertIn("urlscan", payload["discovery"])

    def test_results_history_and_report_from_saved_scan(self):
        code = f"""
from dorkhit.config import load_config
from dorkhit.storage import Storage
from dorkhit.models import QueryItem, SearchResult
cfg = load_config({str(self.ws)!r})
store = Storage(cfg.db_path)
sid = store.create_scan('search', '', '', {{}}, 1)
qid = store.add_queries(sid, [QueryItem(query='site:example.com ext:env')])[0]
r = SearchResult(url='https://example.com/.env', title='Env', snippet='secret content', engine='wayback', is_archive=True,
                 archive_url='https://web.archive.org/web/2024/https://example.com/.env', metadata={{'source_kind':'archive'}})
store.upsert_result(sid, qid, r)
store.finish_query(qid, 'done', ['wayback'], 1)
store.update_scan(sid, status='done')
store.close()
print(sid)
"""
        env = dict(os.environ, PYTHONPATH=str(ROOT), DORKHIT_HOME=str(self.ws))
        created = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(created.returncode, 0, created.stderr)
        sid = created.stdout.strip()
        res = run_cli(["results", "--json"], self.ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads(res.stdout)[0]["id"], int(sid))
        res = run_cli(["results", "last", "--urls-only"], self.ws)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout.strip(), "https://example.com/.env")
        res = run_cli(["results", "last", "--source", "wayback", "--json"], self.ws)
        self.assertEqual(json.loads(res.stdout)["count"], 1)
        res = run_cli(["results", "last", "--snippets"], self.ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("https://example.com/.env", res.stdout)
        self.assertIn("@kadirkayacan", res.stdout)
        out = Path(self.tmp.name) / "custom.html"
        res = run_cli(["report", "last", "-f", "html", "-o", str(out)], self.ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(out.exists())
        html = out.read_text(encoding="utf-8")
        self.assertIn("https://example.com/.env", html)
        self.assertIn("@kadirkayacan", html)
        res = run_cli(["report", "last", "--formats", "json,csv,md", "-o", str(Path(self.tmp.name) / "multi")], self.ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(len(list((Path(self.tmp.name) / "multi").glob("scan-*"))), 3)

    def test_search_without_query_shows_error(self):
        res = run_cli(["search"], self.ws)
        self.assertNotEqual(res.returncode, 0)

    def test_version_and_developer_credit(self):
        res = run_cli(["--version"], self.ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("DorkHit", res.stdout)
        self.assertIn("@kadirkayacan", res.stdout)

    def test_scan_multiple_targets_and_exclusions_dry_run(self):
        res = run_cli(["scan", "-t", "example.com", "-t", "example.org", "--profile", "quick",
                       "--exclude-domain", "github.com", "--dry-run", "--json", "--limit-queries", "1"], self.ws)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        payload = json.loads(res.stdout)
        self.assertEqual(len(payload), 2)
        self.assertEqual([p["target"] for p in payload], ["example.com", "example.org"])
        query = payload[0]["queries"][0]["query"]
        self.assertIn("site:example.com", query)
        self.assertIn("-site:github.com", query)

    def test_scan_target_file_from_recon_json(self):
        recon_file = Path(self.tmp.name) / "recon.json"
        recon_file.write_text(json.dumps({
            "domain": "example.com", "subdomains": ["www.example.com", "api.example.com"],
        }), encoding="utf-8")
        res = run_cli(["scan", "--target-file", str(recon_file), "--profile", "quick", "--dry-run",
                       "--silent", "--limit-queries", "2", "--json"], self.ws)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        payload = json.loads(res.stdout)
        self.assertEqual(len(payload), 3)
        self.assertEqual([p["target"] for p in payload], ["example.com", "www.example.com", "api.example.com"])

    def test_global_search_without_keys_explains_requirement(self):
        # Direct Google is enabled by default; when disabled and no API keys exist,
        # the command explains how to enable search.
        self.ws.mkdir(parents=True, exist_ok=True)
        (self.ws / "config.toml").write_text("[search]\ngoogle_web = false\n", encoding="utf-8")
        res = run_cli(["search", 'intitle:"index of" "parent directory"'], self.ws)
        self.assertEqual(res.returncode, 2)
        self.assertIn("Direct Google search is disabled", res.stdout)
        self.assertIn("keys.google_api_key", res.stdout)
        self.assertIn("search.google_web", res.stdout)
        res = run_cli(["google", "--help"], self.ws)
        self.assertEqual(res.returncode, 0)
        self.assertIn("directly on Google", res.stdout)

    def test_recon_help(self):
        res = run_cli(["recon", "--help"], self.ws)
        self.assertEqual(res.returncode, 0)
        self.assertIn("--brute", res.stdout)
        self.assertIn("--wordlist", res.stdout)
        self.assertIn("subdomaincenter", res.stdout)
        self.assertNotIn("shodan", res.stdout.lower())

    def test_legacy_config_is_migrated(self):
        self.ws.mkdir(parents=True, exist_ok=True)
        (self.ws / "config.toml").write_text(
            '[general]\nengine = "quality"\nquality_top_n = 4\nverify = false\ndelay = 1.5\n'
            'multi_engines = ["startpage", "wiby", "duckduckgo"]\n[keys]\nshodan_api_key = "old"\n',
            encoding="utf-8",
        )
        res = run_cli(["config", "show", "--json"], self.ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        payload = json.loads(res.stdout)
        for removed in ("engine", "quality_top_n", "multi_engines", "delay"):
            self.assertNotIn(removed, payload["general"])
        self.assertFalse(payload["general"]["verify"])
        self.assertNotIn("shodan_api_key", payload["keys"])
        res = run_cli(["scan", "example.com", "--dry-run", "--limit-queries", "2", "--silent"], self.ws)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("site:example.com", res.stdout)

    def test_scan_resume_cli(self):
        code = f"""
from dorkhit.config import load_config
from dorkhit.storage import Storage
cfg = load_config({str(self.ws)!r})
store = Storage(cfg.db_path)
sid = store.create_scan('search', '', '', {{}}, total_queries=0)
store.update_scan(sid, status='interrupted')
store.close()
"""
        env = dict(os.environ, PYTHONPATH=str(ROOT), DORKHIT_HOME=str(self.ws))
        created = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(created.returncode, 0, created.stderr)
        res = run_cli(["scan", "--resume", "last", "--json", "--no-report"], self.ws)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        payload = json.loads(res.stdout)
        self.assertEqual(payload["summary"]["status"], "done")

    def test_cve_invalid_id_offline_mocked_cache(self):
        # Invalid CVE format is rejected locally without network calls.
        res = run_cli(["cve", "not-a-cve", "--json"], self.ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        payload = json.loads(res.stdout)
        self.assertEqual(payload["cves"][0]["verification"], "invalid")


if __name__ == "__main__":
    unittest.main()
