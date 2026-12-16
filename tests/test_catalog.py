import json
import tempfile
import unittest
from pathlib import Path

from dorkhit.config import load_config
from dorkhit.dorks import DorkCatalog, load_dork_file
from dorkhit.query import validate_query


class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = load_config(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_builtin_catalog_quality(self):
        catalog = DorkCatalog(self.cfg)
        self.assertGreaterEqual(len(catalog.builtin), 270)
        for dork in catalog.builtin:
            errors = [i for i in validate_query(dork.query) if i.level == "error"]
            self.assertEqual(errors, [], f"{dork.id} invalid: {dork.query} {errors}")
        profiles = catalog.profiles()
        self.assertIn("quick", profiles)
        self.assertIn("bugbounty", profiles)
        self.assertGreaterEqual(profiles["quick"], 10)
        quick = catalog.search(profile="quick", source="builtin")
        self.assertTrue(all("quick" in d.profiles for d in quick))
        creds = catalog.search(profile="creds", source="builtin")
        self.assertTrue(all("creds" in d.profiles for d in creds))
        self.assertTrue(catalog.search(text="phpinfo", source="builtin"))
        self.assertTrue(catalog.search(category="cloud", source="builtin"))
        self.assertTrue(catalog.search(tags=["secret"], source="builtin"))
        self.assertEqual(catalog.by_source("ghdb"), [])

    def test_pipe_operator_is_not_treated_as_title_separator(self):
        path = Path(self.tmp.name) / "custom.txt"
        path.write_text(
            "# Category: Custom\n"
            '"confidential" | "internal use" filetype:pdf\n'
            "Title\tintitle:\"index of\" {name}\n"
            "Other Title :: site:{domain} ext:env\n",
            encoding="utf-8",
        )
        dorks = load_dork_file(path)
        self.assertEqual(len(dorks), 3)
        self.assertEqual(dorks[0].query, '"confidential" | "internal use" filetype:pdf')
        self.assertEqual(dorks[0].title, '"confidential" | "internal use" filetype:pdf')
        self.assertEqual(dorks[1].title, "Title")
        self.assertEqual(dorks[1].query, 'intitle:"index of" {name}')
        self.assertEqual(dorks[2].title, "Other Title")
        self.assertEqual(dorks[2].query, "site:{domain} ext:env")
        self.assertEqual(dorks[2].mode, "site")

    def test_json_and_jsonl_dork_files(self):
        path = Path(self.tmp.name) / "custom.json"
        path.write_text(json.dumps([
            {"title": "One", "query": "site:{domain} ext:sql", "category": "DB", "severity": "high", "mode": "site"},
            {"title": "Two", "query": "intitle:admin", "profiles": ["admin"]},
        ]), encoding="utf-8")
        dorks = load_dork_file(path)
        self.assertEqual([d.id for d in dorks], ["FILE-001", "FILE-002"])
        self.assertEqual(dorks[0].severity, "high")
        self.assertEqual(dorks[1].mode, "site")

        jsonl = Path(self.tmp.name) / "custom.jsonl"
        jsonl.write_text('{"query": "site:{domain} ext:log"}\n{"dork": "intitle:index.of"}\n', encoding="utf-8")
        dorks2 = load_dork_file(jsonl)
        self.assertEqual([d.query for d in dorks2], ["site:{domain} ext:log", "intitle:index.of"])

    def test_ghdb_cache_loading_and_update_conversion(self):
        catalog = DorkCatalog(self.cfg)
        item = {"id": "123", "query": "intitle:phpMyAdmin", "category": "Pages Containing Login Portals", "date": "2020-01-01"}
        dork = catalog._ghdb_to_dork(item)
        self.assertEqual(dork.id, "GHDB-123")
        self.assertEqual(dork.source, "ghdb")
        self.assertEqual(dork.profiles, ["ghdb"])
        self.assertEqual(dork.mode, "global")
        # Load from the cache file
        self.cfg.ghdb_path.write_text(json.dumps({"updated_at": 1.0, "total": 1, "dorks": [item]}), encoding="utf-8")
        catalog2 = DorkCatalog(self.cfg)
        self.assertEqual(len(catalog2.ghdb), 1)
        self.assertEqual(catalog2.ghdb[0].query, "intitle:phpMyAdmin")
        self.assertEqual(catalog2.stats()["ghdb"], 1)
        # The full profile must not include GHDB dorks
        self.assertNotIn("ghdb", [d.source for d in catalog2.search(profile="full", source="all")])


if __name__ == "__main__":
    unittest.main()
