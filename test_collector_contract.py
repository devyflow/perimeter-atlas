import tempfile
import unittest
from pathlib import Path

from atlas import Snapshots, fixture


class CollectorContractTests(unittest.TestCase):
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
        self.assertEqual("Development", observed["environment"]["label"])
        self.assertIn("OBS-004", observed["environment"]["evidence"])
        self.assertEqual("ubuntu", observed["components"][0]["qualifier"])
        finding = next(row for row in snapshot["findings"] if row["advisory"] == "DEMO-APACHE")
        self.assertEqual(("Needs review", "distro may backport fixes"), (finding["verdict"], finding["reason"]))
        self.assertEqual(["OBS-005"], finding["decisive_evidence"])
