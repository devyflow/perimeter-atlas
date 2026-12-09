import copy
import unittest
from unittest.mock import patch

from atlas import fixture
from collector import archive_batch
from engine import EvidenceError, analyze
from tools.verify_release import CHECKS, discovery_proof, verify_snapshot


class ReleaseVerifierTests(unittest.TestCase):
    def test_dated_capture_replays_vercel_hosting_and_unverified_ownership(self):
        proof = discovery_proof()
        self.assertEqual({"observations": 5, "excluded": 0, "quarantined": 0, "snapshots": 1, "exposure": "Unknown",
                          "hosting_provider": "Vercel", "ownership": "Review ownership", "owner": "Unassigned"},
                         proof["validation"])
        self.assertEqual(3, proof["wildcard_certificates"])

    def test_invariants_and_archive_validation_are_offline(self):
        with patch("socket.socket", side_effect=AssertionError("Network access is forbidden")):
            for label, check in CHECKS.items():
                with self.subTest(check=label):
                    check()

    def test_missing_evidence_and_invalid_confidence_fail_verification(self):
        result = analyze(fixture("current"))
        broken = copy.deepcopy(result)
        broken["findings"][0]["evidence"] = ["missing"]
        with self.assertRaisesRegex(ValueError, "unresolved or missing evidence"):
            verify_snapshot(broken)
        broken = copy.deepcopy(result)
        broken["assets"][0]["attribution"]["confidence"] = 1.1
        with self.assertRaisesRegex(ValueError, "invalid confidence"):
            verify_snapshot(broken)

    def test_archive_requires_permission_and_rejects_out_of_scope_evidence(self):
        batch = fixture("current")
        with self.assertRaisesRegex(EvidenceError, "authorized"):
            archive_batch(batch)
        batch["observations"].append({**batch["observations"][0], "subject": "outside.example"})
        with self.assertRaisesRegex(EvidenceError, "out-of-scope"):
            archive_batch(batch, authorized=True)
