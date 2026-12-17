from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from dorkhit.controlled import GATES, run_controlled_test

ROOT = Path(__file__).resolve().parent.parent


class ControlledTests(unittest.TestCase):
    def test_controlled_loopback_end_to_end(self):
        result = run_controlled_test(iterations=1)
        self.assertTrue(result["gates"]["passed"], result)
        self.assertTrue(result["gates"]["checks"]["false_positive_guard"])
        verification = result["verification"]
        self.assertGreaterEqual(verification["precision"], GATES["verification_precision_min"])
        self.assertGreaterEqual(verification["recall"], GATES["verification_recall_min"])
        self.assertEqual(verification["failures"], [])
        self.assertGreaterEqual(verification["total"], 12)
        scan = result["scan_pipeline"]
        self.assertEqual(scan["failures"], [])
        self.assertGreaterEqual(scan["metrics"]["precision"], GATES["scan_precision_min"])
        self.assertGreaterEqual(scan["metrics"]["recall"], GATES["scan_recall_min"])
        self.assertGreaterEqual(scan["false_positives_suppressed"], 1)
        self.assertEqual(scan["reports_generated"], 3)

    def test_selftest_cli_and_standalone(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ, PYTHONPATH=str(ROOT), DORKHIT_HOME=tmp)
            out_file = Path(tmp) / "controlled.json"
            res = subprocess.run([sys.executable, "-m", "dorkhit", "selftest", "--iterations", "1",
                                  "--strict", "--json", "-o", str(out_file)],
                                 cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=90)
            self.assertEqual(res.returncode, 0, res.stderr)
            payload = json.loads(res.stdout)
            self.assertTrue(payload["gates"]["passed"])
            self.assertTrue(out_file.exists())
            res2 = subprocess.run([sys.executable, str(ROOT / "benchmarks" / "controlled_test.py"),
                                   "--iterations", "1", "--strict", "--json"],
                                  cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=90)
            self.assertEqual(res2.returncode, 0, res2.stderr)
            self.assertTrue(json.loads(res2.stdout)["gates"]["passed"])


if __name__ == "__main__":
    unittest.main()
