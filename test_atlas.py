import copy
import tempfile
import unittest
from pathlib import Path

from atlas import Snapshots, decode_batch, fixture
from engine import EvidenceError, analyze, changes_between, classify_environment


class AtlasTests(unittest.TestCase):
    def setUp(self):
        self.raw = fixture("current")
        self.current = analyze(self.raw)

    def finding(self, result, identifier):
        return next(row for row in result["findings"] if row["advisory"] == identifier)

    def test_patch_changes_verdict_and_prioritization(self):
        before = self.finding(self.current, "DEMO-2026-001")
        after = self.finding(analyze(fixture("next")), "DEMO-2026-001")
        self.assertEqual("Applicable", before["verdict"])
        self.assertGreaterEqual(before["risk"], 85)
        self.assertEqual("Not applicable", after["verdict"])
        self.assertEqual(0, after["risk"])

    def test_precondition_prevents_false_positive(self):
        self.assertEqual("Not applicable", self.finding(self.current, "DEMO-2026-003")["verdict"])
        self.raw["observations"] = [
            row for row in self.raw["observations"] if not (row["subject"] == "identity-prod.northstar.test" and row["kind"] == "profile")
        ]
        self.assertEqual("Needs review", self.finding(analyze(self.raw), "DEMO-2026-003")["verdict"])

    def test_conflicting_versions_never_confirm_a_finding(self):
        original = next(row for row in self.raw["observations"] if row["data"].get("product") == "northstar/payments-gateway")
        conflict = copy.deepcopy(original)
        conflict["data"]["version"] = "3.2.8"
        self.raw["observations"].append(conflict)
        self.assertEqual("Needs review", self.finding(analyze(self.raw), "DEMO-2026-001")["verdict"])

    def test_scope_blocks_similar_suffix_names(self):
        row = copy.deepcopy(self.raw["observations"][0])
        row["subject"] = "northstar.test.example.org"
        self.raw["observations"].append(row)
        result = analyze(self.raw)
        self.assertEqual(1, result["excluded"])
        self.assertNotIn(row["subject"], {asset["name"] for asset in result["assets"]})

    def test_partial_batches_do_not_infer_disappearances(self):
        previous = self.current
        self.raw["completeness"] = "partial"
        self.raw["observations"] = []
        output = changes_between(previous, analyze(self.raw))
        self.assertFalse(any(row["status"] == "No longer seen" for row in output))

    def test_compares_certificate_api_and_new_asset(self):
        changes = changes_between(analyze(fixture("baseline")), self.current)
        self.assertTrue(any(row["kind"] == "Asset" and row["subject"] == "dev-admin.northstar.test" for row in changes))
        self.assertTrue(any(row["kind"] == "Infrastructure" and "fingerprint" in row["detail"] for row in changes))
        self.assertTrue(any(row["kind"] == "API" and row["status"] == "New" for row in changes))

    def test_cyclonedx_and_provenance(self):
        score = self.finding(self.current, "DEMO-2026-007")
        self.assertEqual("npm/atlas-parser-kit", score["product"])
        self.assertTrue(any(ref.startswith("BOM-") for ref in score["evidence"]))
        self.assertTrue(all(ref in self.current["evidence"] for ref in score["evidence"]))

    def test_authoritative_environment_and_abstention(self):
        self.assertEqual("Production", classify_environment("dev-gateway", "Production")["label"])
        self.assertEqual("Unclassified", classify_environment("equinoctial-umbrella")["label"])

    def test_idempotent_import_separates_demo_from_actual_evidence(self):
        with tempfile.TemporaryDirectory() as folder:
            store = Snapshots(Path(folder) / "test.sqlite3")
            store.add(fixture("baseline"), demo=True)
            first = store.add(self.raw)
            duplicate = store.add(self.raw)
            self.assertTrue(first["created"])
            self.assertFalse(duplicate["created"])
            self.assertEqual(first["id"], duplicate["id"])
            self.assertEqual(1, len(store.state("import")["timeline"]))
            self.assertEqual(1, len(store.state("demo")["timeline"]))

    def test_untrusted_ingestion_failures_do_not_become_recorded_evidence(self):
        with self.assertRaises(EvidenceError):
            decode_batch(b'{"value":1e309}')
        self.raw["observations"][0]["source"] = []
        self.raw["observations"].append(None)
        output = analyze(self.raw)
        self.assertEqual([1, len(self.raw["observations"])], [row["row"] for row in output["quarantined"]])
        self.assertNotIn("OBS-001", output["evidence"])
        self.assertIn("OBS-002", output["evidence"])
        self.assertEqual("partial", output["completeness"])
        self.assertFalse(any(row["status"] == "No longer seen" for row in changes_between(self.current, output)))


if __name__ == "__main__":
    unittest.main()
