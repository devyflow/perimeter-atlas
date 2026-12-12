import json
import tempfile
import unittest
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

from atlas import Snapshots, fixture, handler_class
from build_vercel import stage


class ReleaseTests(unittest.TestCase):
    def test_demo_views_can_be_replayed_without_changing_imported_history(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            store = Snapshots(output / "atlas.sqlite3")
            imported = store.add(fixture("current"))
            handler = handler_class(store)

            def request(path):
                client = handler.__new__(handler)
                client.server = SimpleNamespace(server_port=8741)
                client.headers = {"Host": "127.0.0.1:8741"}
                client.request_version = "HTTP/1.1"
                client.requestline = f"GET {path} HTTP/1.1"
                client.path = path
                client.wfile = BytesIO()
                client.do_GET()
                headers, body = client.wfile.getvalue().split(b"\r\n\r\n", 1)
                self.assertIn(b"200 OK", headers)
                return json.loads(body)

            hosted = output / "release"
            stage(hosted)
            views = json.loads((hosted / "public" / "demo.json").read_text(encoding="utf-8"))
            for view in ("initial", "followup", "initial"):
                self.assertEqual(views[view], request(f"/api/state?workspace=demo&view={view}"))
            self.assertEqual(imported["id"], request("/api/state?workspace=import")["snapshot"]["id"])
            self.assertEqual([], store.state("demo")["timeline"])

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
            self.assertIn('id="initial-demo-summary"', first_paint)
            self.assertIn('id="evidence" class="initial-intake panel info"', first_paint)
            self.assertIn("Assign an approved API contract", first_paint)
            self.assertIn('rel="preload" href="/demo.json" as="fetch"', first_paint)
            self.assertIn("public/favicon.svg", names)
            self.assertIn('href="/case-study.html"', first_paint)
            case_study = (output / "public" / "case-study.html").read_text(encoding="utf-8")
            self.assertIn('href="/case-study.pdf"', case_study)
            self.assertTrue((output / "public" / "case-study.pdf").read_bytes().startswith(b"%PDF-"))
            self.assertIn("public/discovery-proof.json", names)
            self.assertNotIn("collector.py", names)
            self.assertIn("<style>\n", first_paint)
            self.assertNotIn('href="/style.css"', first_paint)
            self.assertNotIn("public/style.css", names)
            views = json.loads((output / "public" / "demo.json").read_text(encoding="utf-8"))
            proof = json.loads((output / "public" / "discovery-proof.json").read_text(encoding="utf-8"))
            self.assertEqual("public-dns-and-ct", proof["source"])
            self.assertEqual("perimeter-atlas-round2.vercel.app", proof["hostname"])
            self.assertEqual(0, proof["target_requests"])
            self.assertNotIn("observations", proof)
            self.assertNotIn("batch", proof)
            self.assertEqual(sum(proof["records"].values()), proof["validation"]["observations"])
            self.assertEqual((0, 0, 1), tuple(proof["validation"][key] for key in ("excluded", "quarantined", "snapshots")))
        self.assertEqual({"initial", "followup"}, set(views))
        for view in views.values():
            self.assertEqual("demo", view["origin"])
            self.assertTrue(view["snapshot"]["demo"])
            self.assertTrue(view["previous"]["demo"])
            self.assertTrue(view["snapshot"]["attack_paths"])
            self.assertEqual(sorted((row["impact"] for row in view["changes"]), reverse=True),
                             [row["impact"] for row in view["changes"]])
