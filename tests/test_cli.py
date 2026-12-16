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

    def test_help_and_version(self):
        res = run_cli(["--help"], self.ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("search", res.stdout)
        self.assertIn("scan", res.stdout)
        res = run_cli(["search", "--help"], self.ws)
        self.assertEqual(res.returncode, 0)
        self.assertIn("--deep", res.stdout)

    def test_scan_dry_run_and_silent(self):
        res = run_cli(["scan", "-t", "https://www.Example.com/path", "--profile", "quick", "--dry-run", "--show", "5",
                       "--workspace", str(self.ws)], self.ws)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("site:example.com", res.stdout)
        res = run_cli(["scan", "-t", "example.com", "--profile", "quick", "--dry-run", "--silent"], self.ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        lines = [l for l in res.stdout.splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 10)
        self.assertTrue(all("example" in l for l in lines))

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
        self.assertIn("site:", out_file.read_text(encoding="utf-8"))

    def test_generate_txt(self):
        res = run_cli(["generate", "-t", "example.com", "-k", "password", "--ext", "pdf,env", "--format", "txt"], self.ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("site:example.com", res.stdout)
        self.assertIn("filetype:pdf", res.stdout)

    def test_config_set_get_path(self):
        res = run_cli(["config", "set", "general.engine=duckduckgo"], self.ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        res = run_cli(["config", "get", "general.engine"], self.ws)
        self.assertEqual(res.stdout.strip(), "duckduckgo")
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
        self.assertFalse(payload["internet"]["ok"])

    def test_sites_list_and_show(self):
        res = run_cli(["sites", "list", "--json"], self.ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        cats = json.loads(res.stdout)
        self.assertIn("paste", cats)
        self.assertGreater(cats["dev"], 5)
        res = run_cli(["sites", "show", "paste"], self.ws)
        self.assertIn("pastebin.com", res.stdout)

    def test_results_and_report_from_saved_scan(self):
        # Create a scan through the API and read it through the CLI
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
        res = run_cli(["scans", "--json"], self.ws)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(json.loads(res.stdout)[0]["id"], int(sid))
        res = run_cli(["results", "last", "--urls-only"], self.ws)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout.strip(), "https://example.com/.env")
        res = run_cli(["results", "last", "--engine", "wayback", "--json"], self.ws)
        self.assertEqual(json.loads(res.stdout)["count"], 1)
        out = Path(self.tmp.name) / "custom.html"
        res = run_cli(["report", "last", "-f", "html", "-o", str(out)], self.ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(out.exists())
        self.assertIn("https://example.com/.env", out.read_text(encoding="utf-8"))
        res = run_cli(["report", "last", "--formats", "json,csv,md", "-o", str(Path(self.tmp.name) / "multi")], self.ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(len(list((Path(self.tmp.name) / "multi").glob("scan-*"))), 3)

    def test_search_without_query_shows_error(self):
        res = run_cli(["search"], self.ws)
        self.assertNotEqual(res.returncode, 0)

    def test_build_command_and_variants(self):
        res = run_cli(["build", "-t", "example.com", "--inurl", "admin", "--filetype", "env,ini",
                       "--variants", "3", "--json"], self.ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        payload = json.loads(res.stdout)
        self.assertEqual(payload["query"], "site:example.com inurl:admin (filetype:env | filetype:ini)")
        self.assertEqual(len(payload["variants"]), 3)
        self.assertTrue(any("filetype:env OR filetype:ini" in v for v in payload["variants"]))
        res = run_cli(["build", "--list-operators", "--json"], self.ws)
        self.assertEqual(res.returncode, 0)
        operators = [row["operator"] for row in json.loads(res.stdout)]
        self.assertIn("site:", operators)
        self.assertIn("intitle:", operators)
        res = run_cli(["build", "--term", "secret", "--phrase", "index of", "--format", "txt"], self.ws)
        self.assertEqual(res.stdout.strip(), 'secret "index of"')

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
        self.assertIn("site:example.org", payload[1]["queries"][0]["query"])

    def test_scan_target_file_from_recon_json(self):
        recon_file = Path(self.tmp.name) / "recon.json"
        recon_file.write_text(json.dumps({
            "domain": "example.com", "subdomains": ["www.example.com", "api.example.com"],
            "subdomain_details": [],
        }), encoding="utf-8")
        res = run_cli(["scan", "--target-file", str(recon_file), "--profile", "quick", "--dry-run",
                       "--silent"], self.ws)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        lines = [l for l in res.stdout.splitlines() if l.strip()]
        self.assertTrue(any("site:example.com" in l for l in lines))
        self.assertTrue(any("site:www.example.com" in l for l in lines))
        self.assertTrue(any("site:api.example.com" in l for l in lines))
        self.assertEqual(res.stderr, "")

    def test_subdomains_help(self):
        res = run_cli(["subdomains", "--help"], self.ws)
        self.assertEqual(res.returncode, 0)
        self.assertIn("--brute", res.stdout)
        self.assertIn("--wordlist", res.stdout)
        self.assertIn("--search-subs", res.stdout)
        self.assertIn("subdomaincenter", res.stdout)

    def test_version_and_developer_credit(self):
        res = run_cli(["--version"], self.ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("DorkHit", res.stdout)
        self.assertIn("@kadirkayacan", res.stdout)
        res = run_cli(["doctor", "--offline", "--json"], self.ws)
        payload = json.loads(res.stdout)
        self.assertEqual(payload["info"]["developer"], "@kadirkayacan")

    def test_recipes_and_find_commands(self):
        res = run_cli(["recipes", "--json"], self.ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        recipes = json.loads(res.stdout)
        names = {r["name"] for r in recipes}
        self.assertIn("webcams", names)
        self.assertIn("city-cameras", names)
        self.assertIn("leaked-documents", names)
        res = run_cli(["recipes", "webcams", "--json"], self.ws)
        payload = json.loads(res.stdout)
        self.assertGreaterEqual(len(payload["queries"]), 4)
        joined = " ".join(q["query"].lower() for q in payload["queries"])
        for token in ("live view", "axis", "mjpg", "hikvision"):
            self.assertIn(token, joined)

        # find preset, dry run, global
        res = run_cli(["find", "webcams", "--dry-run", "--json"], self.ws)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        payload = json.loads(res.stdout)
        self.assertEqual(payload["presets"], ["webcams"])
        self.assertGreaterEqual(len(payload["queries"]), 4)
        self.assertTrue(any("mjpg" in q["query"] for q in payload["queries"]))
        # find preset scoped to a site: auto queries get site:, global-only ones are skipped
        res = run_cli(["find", "city-cameras", "--site", "example.com", "--dry-run", "--json"], self.ws)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        payload = json.loads(res.stdout)
        self.assertEqual(payload["presets"], ["city-cameras"])
        queries = [q["query"] for q in payload["queries"]]
        self.assertGreaterEqual(len(queries), 2)
        self.assertTrue(all(q.startswith("site:example.com") for q in queries))
        self.assertTrue(any("traffic" in q.lower() for q in queries))
        self.assertFalse(any("site:earthcam.com" in q for q in queries))

        # plain-language builder through find
        res = run_cli(["find", "--site", "example.com", "--keyword", "password", "--filetype", "pdf",
                       "--title", "report", "--dry-run", "--json"], self.ws)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        query = json.loads(res.stdout)["queries"][0]["query"]
        self.assertEqual(query, "site:example.com intitle:report filetype:pdf password")
        # positional keywords without preset
        res = run_cli(["find", "budget", "--site", "example.com", "--dry-run", "--silent"], self.ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("site:example.com budget", res.stdout)
        # a preset alias as a positional word is recognized even together with --site
        res = run_cli(["find", "confidential", "--site", "example.com", "--dry-run", "--json"], self.ws)
        self.assertEqual(json.loads(res.stdout)["presets"], ["leaked-documents"])

    def test_engines_command(self):
        res = run_cli(["engines", "--json"], self.ws)
        self.assertEqual(res.returncode, 0, res.stderr)
        payload = json.loads(res.stdout)
        self.assertEqual(payload["engine_mode"], "quality")
        self.assertEqual(len(payload["engines"]), 12)
        self.assertEqual(payload["ranking"][0], "duckduckgo")
        row = payload["engines"][0]
        for key in ("engine", "rank", "score", "runs", "success", "blocked", "cooldown"):
            self.assertIn(key, row)
        res = run_cli(["engines", "--reset", "--json"], self.ws)
        self.assertEqual(res.returncode, 0)
        self.assertTrue(json.loads(res.stdout)["reset"])


if __name__ == "__main__":
    unittest.main()
