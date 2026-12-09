import tempfile
import unittest
from pathlib import Path

from atlas import ROOT, Snapshots, fixture, read_evidence
from engine import analyze


class CollectorContractTests(unittest.TestCase):
    def test_mocked_collector_export_imports_with_provenance(self):
        export = read_evidence(ROOT / "fixtures" / "collector-mocked.json")
        self.assertTrue(export["synthetic"])
        raw = export["batch"]
        result = analyze(raw)
        self.assertEqual(12, len(raw["observations"]))
        self.assertEqual(12, sum(ref.startswith("OBS-") for ref in result["evidence"]))
        self.assertEqual([], result["quarantined"])
        self.assertEqual(0, result["excluded"])
        self.assertEqual("partial", result["completeness"])
        assets = {row["name"]: row for row in result["assets"]}
        self.assertEqual({"legacy.example.test", "private.example.test", "service.example.test"}, set(assets))
        self.assertTrue(assets["legacy.example.test"]["historical_only"])
        self.assertTrue(assets["private.example.test"]["historical_only"])
        self.assertEqual("Unclassified", assets["service.example.test"]["environment"]["label"])
        self.assertEqual({"Stripe", "Vercel"}, {party["name"] for party in result["third_parties"]})
        endpoint, = result["endpoints"]
        self.assertEqual(("/inventory", "Documented only", "Unknown"), (endpoint["path"], endpoint["basis"], endpoint["exposure"]))
        advisory = next(row for row in result["findings"] if row["advisory"] == "DEMO-APACHE")
        self.assertEqual(("Needs review", "distro may backport fixes"), (advisory["verdict"], advisory["reason"]))
        with tempfile.TemporaryDirectory() as directory:
            store = Snapshots(Path(directory) / "mocked-collector.sqlite")
            store.add(fixture("current"), demo=True)
            receipt = store.add(raw)
            self.assertTrue(receipt["created"])
            self.assertEqual(receipt["id"], store.state("import")["snapshot"]["id"])
            self.assertTrue(store.state("demo")["snapshot"]["demo"])

    def test_synthetic_collector_output_imports_as_a_separate_snapshot(self):
        asset = "service.example.test"
        at = "2026-12-08T10:00:00+00:00"
        records = [
            ("dns", "dns", {"type": "A", "value": "203.0.113.10"}, "Static DNS fixture."),
            ("http_metadata", "infrastructure", {"ip": "203.0.113.10", "ports": "443", "tls": "TLSv1.3"}, "Static TLS fixture."),
            ("certificate", "certificate", {"issuer": "Demo CA", "expires": "2027-02-01", "fingerprint": "synthetic"}, "Static certificate fixture."),
            ("http_metadata", "profile", {"exposure": "Public"}, "Responded with HTTP 200 to the public internet. Page title: 'Developer Console'."),
            ("http_metadata", "component", {"product": "apache-http-server", "version": "2.4.41"},
             "Response advertises 'Apache/2.4.41 (Ubuntu)'. Banner names ubuntu; vendor backports may fix issues without changing the version."),
            ("http_metadata", "dependency", {"vendor": "Example Vendor", "relation": "Third-party script", "category": "SaaS", "criticality": 3},
             "Static script metadata fixture."),
        ]
        raw = {
            "schema": "atlas/v1", "organization": "Synthetic Collector QA", "captured": at,
            "label": "Synthetic collector export", "scope": {"roots": ["example.test"], "addresses": []},
            "completeness": "partial", "registry": [], "boms": [],
            "observations": [
                {"source": source, "kind": kind, "subject": asset, "at": at, "data": data, "evidence": summary}
                for source, kind, data, summary in records
            ],
            "advisories": [{"id": "DEMO-APACHE", "product": "apache-http-server", "upper": "3"}],
        }
        with tempfile.TemporaryDirectory() as directory:
            store = Snapshots(Path(directory) / "import.sqlite")
            store.add(fixture("current"), demo=True)
            imported = store.add(raw)
            snapshot = store.state("import")["snapshot"]
            self.assertEqual(0, imported["quarantined"])
            self.assertEqual(imported["id"], snapshot["id"])
            self.assertTrue(store.state("demo")["snapshot"]["demo"])
        observed, = snapshot["assets"]
        self.assertEqual("Unclassified", observed["environment"]["label"])
        self.assertIn("OBS-004", observed["environment"]["evidence"])
        self.assertEqual("ubuntu", observed["components"][0]["qualifier"])
        finding = next(row for row in snapshot["findings"] if row["advisory"] == "DEMO-APACHE")
        self.assertEqual(("Needs review", "distro may backport fixes"), (finding["verdict"], finding["reason"]))
        self.assertEqual(["OBS-005", "ADV-001"], finding["decisive_evidence"])
