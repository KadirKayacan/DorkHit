import json
import tempfile
import unittest
from pathlib import Path

from dorkhit.config import load_config
from dorkhit.dorks import DorkCatalog, get_sites, load_dork_file, load_sites_file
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
            self.assertEqual(errors, [], f"{dork.id} gecersiz: {dork.query} {errors}")
        profiles = catalog.profiles()
        self.assertIn("quick", profiles)
        self.assertIn("bugbounty", profiles)
        self.assertGreaterEqual(profiles["quick"], 15)
        quick = catalog.search(profile="quick", source="builtin")
        self.assertTrue(all("quick" in d.profiles for d in quick))
        creds = catalog.search(profile="creds", source="builtin")
        self.assertTrue(all("creds" in d.profiles for d in creds))
        self.assertTrue(catalog.search(text="phpinfo", source="builtin"))
        self.assertTrue(catalog.search(category="bulut", source="builtin"))
        self.assertTrue(catalog.search(tags=["secret"], source="builtin"))
        self.assertEqual(catalog.by_source("ghdb"), [])

    def test_pipe_operator_is_not_treated_as_title_separator(self):
        path = Path(self.tmp.name) / "custom.txt"
        path.write_text(
            "# Kategori: Ozel\n"
            '"gizli" | "ozeldir" filetype:pdf\n'
            "Baslik\tintitle:\"index of\" {name}\n"
            "Diger Baslik :: site:{domain} ext:env\n",
            encoding="utf-8",
        )
        dorks = load_dork_file(path)
        self.assertEqual(len(dorks), 3)
        self.assertEqual(dorks[0].query, '"gizli" | "ozeldir" filetype:pdf')
        self.assertEqual(dorks[0].title, '"gizli" | "ozeldir" filetype:pdf')
        self.assertEqual(dorks[1].title, "Baslik")
        self.assertEqual(dorks[1].query, 'intitle:"index of" {name}')
        self.assertEqual(dorks[2].title, "Diger Baslik")
        self.assertEqual(dorks[2].query, "site:{domain} ext:env")
        self.assertEqual(dorks[2].mode, "site")

    def test_json_and_jsonl_dork_files(self):
        path = Path(self.tmp.name) / "custom.json"
        path.write_text(json.dumps([
            {"title": "Bir", "query": "site:{domain} ext:sql", "category": "DB", "severity": "high", "mode": "site"},
            {"title": "Iki", "query": "intitle:admin", "profiles": ["admin"]},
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
        # Onbellek dosyasindan yukleme
        self.cfg.ghdb_path.write_text(json.dumps({"updated_at": 1.0, "total": 1, "dorks": [item]}), encoding="utf-8")
        catalog2 = DorkCatalog(self.cfg)
        self.assertEqual(len(catalog2.ghdb), 1)
        self.assertEqual(catalog2.ghdb[0].query, "intitle:phpMyAdmin")
        self.assertEqual(catalog2.stats()["ghdb"], 1)
        # full profili GHDB'yi icermemeli
        self.assertNotIn("ghdb", [d.source for d in catalog2.search(profile="full", source="all")])

    def test_sites(self):
        self.assertIn("pastebin.com", get_sites(["paste"]))
        self.assertGreater(len(get_sites()), 100)
        self.assertEqual(get_sites(["bilinmeyen"]), [])
        path = Path(self.tmp.name) / "sites.csv"
        path.write_text("example.com,test\nfoo.org,other\n# yorum\nbar.net\n", encoding="utf-8")
        rows = load_sites_file(path)
        self.assertEqual(rows, [("example.com", "test"), ("foo.org", "other"), ("bar.net", "custom")])


if __name__ == "__main__":
    unittest.main()
