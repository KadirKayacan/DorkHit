from __future__ import annotations

import tomllib
import unittest
from pathlib import Path

import dorkhit

ROOT = Path(__file__).resolve().parent.parent


class PackagingTests(unittest.TestCase):
    def test_version_and_dependency_sources_are_consistent(self):
        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        project = pyproject["project"]
        self.assertEqual(project["name"], "dorkhit")
        self.assertEqual(project.get("dynamic"), ["version"])
        self.assertNotIn("version", project)
        self.assertEqual(pyproject["tool"]["setuptools"]["dynamic"]["version"]["attr"], "dorkhit.__version__")
        self.assertRegex(dorkhit.__version__, r"^\d+\.\d+\.\d+$")
        requirements = (ROOT / "requirements.txt").read_text(encoding="utf-8")
        active = [line.strip() for line in requirements.splitlines() if line.strip() and not line.strip().startswith("#")]
        self.assertEqual(sorted(active), sorted(project["dependencies"]))
        extras = project["optional-dependencies"]
        self.assertIn("playwright>=1.40", extras["browser"])
        self.assertIn("curl_cffi>=0.7", extras["tls"])
        self.assertIn("PySocks>=1.7", extras["socks"])
        self.assertTrue(any("pytest" in dep for dep in extras["dev"]))
        for dep in ("playwright>=1.40", "curl_cffi>=0.7", "PySocks>=1.7"):
            self.assertIn(dep, requirements)
        self.assertIn(f"Version `{dorkhit.__version__}`", (ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertIn(f"Version {dorkhit.__version__}", (ROOT / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
