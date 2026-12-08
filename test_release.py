import json
import tempfile
import unittest
from pathlib import Path

from build_vercel import stage


class ReleaseTests(unittest.TestCase):
    def test_vercel_stage_contains_only_synthetic_demo_data(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            names = stage(output)
            self.assertIn("attribution.py", names)
            self.assertIn("environment.py", names)
            self.assertFalse(any("/data/" in name or ".sqlite" in name or ".env" in name for name in names))
            first_paint = (output / "public" / "index.html").read_text(encoding="utf-8")
            self.assertIn('class="snapshot-skeleton"', first_paint)
            self.assertIn('src="/hosted.js"', first_paint)
            views = json.loads((output / "public" / "demo.json").read_text(encoding="utf-8"))
        self.assertEqual({"initial", "followup"}, set(views))
        for view in views.values():
            self.assertEqual("demo", view["origin"])
            self.assertTrue(view["snapshot"]["demo"])
            self.assertTrue(view["previous"]["demo"])
            self.assertTrue(view["snapshot"]["attack_paths"])
            self.assertEqual(sorted((row["impact"] for row in view["changes"]), reverse=True),
                             [row["impact"] for row in view["changes"]])
