import tempfile
import time
import unittest

from dorkhit.config import load_config
from dorkhit.engines import ENGINE_CLASSES, EngineManager
from dorkhit.engines.base import BaseEngine
from dorkhit.models import SearchResult


class FakeEngine(BaseEngine):
    def __init__(self, config, name, action):
        super().__init__(config)
        self.name = name
        self.action = action
        self.calls = []

    def search(self, query, page=0, limit=10, **kwargs):
        self.calls.append((query, page))
        if self.action == "blocked":
            return self.make_response(query, page, blocked=True, block_reason="captcha")
        if self.action == "empty":
            return self.make_response(query, page, results=[])
        return self.make_response(query, page, results=[
            SearchResult(url=f"https://example.com/{self.name}", title=self.name, snippet="admin", engine=self.name)
        ])


class QualityEngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = load_config(self.tmp.name)
        self.manager = EngineManager(self.cfg)

    def tearDown(self):
        self.tmp.cleanup()

    def _install(self, name, action):
        eng = FakeEngine(self.cfg, name, action)
        self.manager._engines[name] = eng
        return eng

    def test_default_engine_is_quality(self):
        self.assertEqual(self.cfg.get("general.engine"), "quality")
        self.assertEqual(len(self.manager.resolve_chain("quality")), len(ENGINE_CLASSES))
        self.assertTrue(self.manager.is_quality("quality"))
        self.assertTrue(self.manager.is_quality("kalite"))

    def test_priors_without_history(self):
        ranking = self.manager.quality_ranking()
        self.assertEqual(ranking[:2], ["duckduckgo", "bing"])
        scores = self.manager.quality_scores()
        self.assertEqual(scores["duckduckgo"], 90.0)
        self.assertEqual(scores["google"], 40.0)  # anahtar/playwright yok
        self.assertEqual(ranking[-1], "google")
        # Google hazirsa (CSE anahtari) prior yukselir
        self.cfg.set("keys.google_api_key", "k")
        self.cfg.set("keys.google_cx", "cx")
        manager2 = EngineManager(self.cfg)
        self.assertGreater(manager2.quality_scores()["google"], 80.0)

    def test_stats_change_ranking(self):
        for _ in range(3):
            self.manager.update_engine_stats("bing", results_count=4, elapsed=0.2)
            self.manager.update_engine_stats("duckduckgo", blocked=True, elapsed=1.0)
        ranking = self.manager.quality_ranking()
        scores = self.manager.quality_scores()
        self.assertEqual(ranking[0], "bing")
        self.assertGreater(scores["bing"], scores["duckduckgo"])
        self.assertLess(scores["duckduckgo"], 90.0)
        self.assertLess(scores["wiby"], scores["bing"])  # an unused engine stays at its prior

    def test_quality_mode_uses_top_engine(self):
        self.cfg.set("general.quality_top_n", 1)
        for _ in range(2):
            self.manager.update_engine_stats("bing", results_count=3, elapsed=0.1)
            self.manager.update_engine_stats("duckduckgo", blocked=True, elapsed=1.0)
        self.manager.update_engine_stats("escia", blocked=True, elapsed=1.0)
        bing = self._install("bing", "ok")
        ddg = self._install("duckduckgo", "ok")
        result = self.manager.search_chain("site:example.com admin", engine="quality", pages=1)
        self.assertEqual([r.url for r in result.results], ["https://example.com/bing"])
        self.assertEqual(result.engines_used, ["bing"])
        self.assertEqual(len(bing.calls), 1)
        self.assertEqual(len(ddg.calls), 0)
        self.assertTrue(any(e.engine == "quality" and "selected engines: bing" in e.message for e in result.events))
        self.assertTrue(any(e.engine == "multi" and "bing" in e.message for e in result.events))

    def test_quality_falls_back_to_next_tier(self):
        self.cfg.set("general.quality_top_n", 1)
        ranking = self.manager.quality_ranking()
        top, second = ranking[0], ranking[1]
        top_engine = self._install(top, "blocked")
        second_engine = self._install(second, "ok")
        result = self.manager.search_chain("site:example.com admin", engine="quality", pages=1)
        self.assertEqual([r.url for r in result.results], [f"https://example.com/{second}"])
        self.assertEqual(result.engines_used, [second])
        self.assertEqual(len(top_engine.calls), 1)
        self.assertEqual(len(second_engine.calls), 1)
        self.assertIn(top, result.blocked_engines)
        self.assertTrue(any(e.engine == "quality" and e.kind == "fallback" for e in result.events))

    def test_stats_recorded_and_persisted(self):
        self.cfg.set("general.quality_top_n", 1)
        ranking = self.manager.quality_ranking()
        top = ranking[0]
        self._install(top, "ok")
        self.manager.search_chain("site:example.com admin", engine="quality", pages=1)
        info = self.manager.engine_info()
        row = next(r for r in info["engines"] if r["engine"] == top)
        self.assertEqual(row["runs"], 1)
        self.assertEqual(row["success"], 1)
        self.assertEqual(row["results"], 1)
        self.assertGreaterEqual(row["avg_elapsed"], 0.0)
        self.manager.save_stats()
        self.assertTrue(self.manager._stats_path.exists())

        reloaded = EngineManager(self.cfg)
        self.assertEqual(reloaded._stats[top]["runs"], 1.0)
        self.assertGreaterEqual(reloaded.quality_scores()[top], 40.0)
        reloaded.reset_stats()
        self.assertFalse(reloaded._stats_path.exists())
        self.assertEqual(EngineManager(self.cfg)._stats.get(top), None)

    def test_blocked_stats_and_cooldown_penalty(self):
        self.manager.update_engine_stats("brave", blocked=True, elapsed=0.5)
        blocked_score = self.manager.quality_scores()["brave"]
        self.assertEqual(blocked_score, 0.0)  # a fully blocked engine drops to the floor
        for _ in range(2):
            self.manager.update_engine_stats("brave", results_count=2, elapsed=0.2)
        base = self.manager.quality_scores()["brave"]
        self.assertGreater(base, 30.0)
        self.manager._cooldowns["brave"] = time.monotonic() + 100
        cooled = self.manager.quality_scores()["brave"]
        self.assertLess(cooled, base)
        self.assertAlmostEqual(cooled, max(0.0, base - 40.0), places=1)

    def test_engine_info_structure(self):
        info = self.manager.engine_info()
        self.assertEqual(info["engine_mode"], "quality")
        self.assertEqual(info["quality_top_n"], 4)
        self.assertEqual(len(info["engines"]), len(ENGINE_CLASSES))
        names = {row["engine"] for row in info["engines"]}
        self.assertEqual(names, set(ENGINE_CLASSES))
        self.assertEqual(info["ranking"][0], "duckduckgo")


if __name__ == "__main__":
    unittest.main()
