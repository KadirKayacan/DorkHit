import unittest

from dorkhit.query import validate_query
from dorkhit.recipes import (
    RECIPES, build_recipe_queries, recipe_names, recipe_summary, resolve_recipe_name,
)


class RecipeTests(unittest.TestCase):
    def test_all_recipes_build_valid_queries(self):
        self.assertGreaterEqual(len(RECIPES), 12)
        for name in recipe_names():
            global_items = build_recipe_queries([name])
            self.assertGreater(len(global_items), 0, name)
            for item in global_items:
                self.assertEqual([i for i in validate_query(item.query) if i.level == "error"], [], item.query)
                self.assertNotIn("{", item.query)
                self.assertEqual(item.source, "recipe")
            scoped = build_recipe_queries([name], target="example.com")
            self.assertGreater(len(scoped), 0, name)
            for item in scoped:
                self.assertEqual([i for i in validate_query(item.query) if i.level == "error"], [], item.query)
                self.assertNotIn("{domain}", item.query)
                self.assertNotIn("{name}", item.query)

    def test_webcam_and_city_camera_presets(self):
        self.assertIn("webcams", RECIPES)
        self.assertIn("city-cameras", RECIPES)
        webcams = build_recipe_queries(["webcams"])
        joined = " ".join(i.query for i in webcams).lower()
        self.assertIn("live view", joined)
        self.assertIn("hikvision", joined)
        self.assertIn("mjpg", joined)
        scoped = build_recipe_queries(["webcams"], target="example.com")
        self.assertTrue(all("site:example.com" in i.query for i in scoped))
        cameras = build_recipe_queries(["city-cameras"])
        joined_city = " ".join(i.query for i in cameras).lower()
        self.assertIn("traffic camera", joined_city)
        self.assertIn("weather", joined_city)
        # Global-only queries (explicit sites) are skipped when a target is given
        scoped_city = " ".join(i.query for i in build_recipe_queries(["city-cameras"], target="example.com")).lower()
        self.assertNotIn("site:earthcam.com", scoped_city)
        self.assertIn("site:example.com", scoped_city)

    def test_target_only_recipes(self):
        # cloud-buckets target-only items use {name}/{domain} and are skipped without a target;
        # only the two global bucket-listing items remain.
        global_only = build_recipe_queries(["cloud-buckets"])
        self.assertEqual(len(global_only), 2)
        self.assertTrue(all("{" not in i.query for i in global_only))
        scoped = build_recipe_queries(["cloud-buckets"], target="example.com")
        self.assertGreater(len(scoped), 5)
        self.assertTrue(any('s3.amazonaws.com "example"' in i.query for i in scoped))

    def test_aliases_and_unknown(self):
        self.assertEqual(resolve_recipe_name("webcam"), "webcams")
        self.assertEqual(resolve_recipe_name("cameras"), "webcams")
        self.assertEqual(resolve_recipe_name("traffic-cameras"), "city-cameras")
        self.assertEqual(resolve_recipe_name("secrets"), "exposed-secrets")
        self.assertEqual(resolve_recipe_name("documents"), "leaked-documents")
        self.assertIsNone(resolve_recipe_name("does-not-exist"))
        with self.assertRaises(ValueError):
            build_recipe_queries(["does-not-exist"])
        summary = recipe_summary("webcams")
        self.assertIn("queries", summary)
        self.assertGreaterEqual(summary["queries"], 4)


if __name__ == "__main__":
    unittest.main()
