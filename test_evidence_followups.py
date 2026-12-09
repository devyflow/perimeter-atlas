import unittest

from engine import _auth_state, analyze, changes_between, classify_environment
from intake import intake_preview
from test_correctness import ASSET, advisory, batch, component, observation


def route(path, **fields):
    return observation("endpoint", {"path": path, "method": "GET", "protocol": "REST", **fields}, "gateway")


class EvidenceFollowups(unittest.TestCase):
    def test_intake_auth_labels(self):
        for label, expected in (("No authentication declared", "none"), ("Unspecified in contract", "unknown"),
                                ("Optional OAuth2", "unknown"), ("HTTP Basic", "declared")):
            with self.subTest(label=label):
                self.assertEqual(expected, _auth_state(label))

    def test_contract_no_auth_becomes_reviewable_once_observed(self):
        contract = {"openapi": "3.0.0", "info": {"version": "1"}, "paths": {"/sample": {"get": {"security": []}}}}
        raw = intake_preview(batch(sources=[{"kind": "openapi", "asset": ASSET, "document": contract}]))["batch"]
        self.assertFalse(any(row["advisory"] == "POSTURE-API-AUTH" for row in analyze(raw)["findings"]))
        raw["observations"].append(route("/sample", exposure="Public"))
        finding = next(row for row in analyze(raw)["findings"] if row["advisory"] == "POSTURE-API-AUTH")
        self.assertEqual("Needs review", finding["verdict"])
        self.assertIn("contract declares no authentication", finding["reason"])
        self.assertEqual({"OBS-001", "OBS-002"}, set(finding["decisive_evidence"]))
        raw["observations"][-1]["data"]["auth"] = "OAuth2"
        self.assertFalse(any(row["advisory"] == "POSTURE-API-AUTH" for row in analyze(raw)["findings"]))
        raw["observations"][-1]["data"]["auth"] = "None"
        raw["observations"].reverse()
        finding = next(row for row in analyze(raw)["findings"] if row["advisory"] == "POSTURE-API-AUTH")
        self.assertEqual("Applicable", finding["verdict"])
        self.assertEqual("Observed unauthenticated endpoint", finding["title"])

    def test_large_shared_ip_retains_downweighted_ownership_paths(self):
        def result(count):
            names = [ASSET] + [f"node{i}.example.test" for i in range(count)]
            evidence = [observation("dns", {"type": "A", "value": "203.0.113.10"}, "dns", name) for name in names]
            return analyze(batch(*evidence))
        small = result(1)["assets"][1]["attribution"]["path"]
        large = [a["attribution"]["path"] for a in result(30)["assets"] if a["id"] != ASSET]
        self.assertEqual(30, len(large))
        for path in large:
            self.assertLess(path["confidence"], small["confidence"])
            self.assertEqual("shared IP", path["steps"][0]["feature"])
            self.assertIn("OBS-001", path["evidence"])

    def test_exact_environment_cues_and_ambiguous_beta(self):
        self.assertEqual("Unclassified", classify_environment("beta-billing")["label"])
        self.assertEqual("hostname rules", classify_environment("stg12-edge")["model"])
        self.assertGreater(classify_environment("stg12-edge")["confidence"], .5)
        self.assertEqual("UAT", classify_environment("pre-prod")["label"])
        self.assertEqual("Naive Bayes", classify_environment("prod-stg")["model"])
        public = batch(registry=[{"name": "beta-billing.example.test", "exposure": "Public"}])
        self.assertFalse(any(row["advisory"] == "POSTURE-NONPROD" for row in analyze(public)["findings"]))

    def test_collector_prose_is_display_only(self):
        summary = "Responded with HTTP 200 to the public internet. Page title: 'Developer Console'."
        banner = "Response advertises 'Apache/2.4.41 (Ubuntu)'. Banner names ubuntu; vendor backports may fix issues without changing the version."
        profile = {**observation("profile", {}, "http_metadata"), "evidence": summary}
        technology = {**component("2.4.41", "http_metadata"), "evidence": banner}
        asset = analyze(batch(profile, technology))["assets"][0]
        self.assertEqual("", asset["components"][0]["qualifier"])
        self.assertNotIn("developer", asset["environment"]["signals"])

    def test_bad_registry_advisory_and_sbom_rows_are_quarantined(self):
        output = analyze(batch(component("2"), completeness="full",
            registry=[None, {"name": ASSET}], advisories=[{}, advisory(), advisory(ranges=[])],
            boms=[{"asset": ASSET, "document": "bad"}]))
        self.assertEqual({("registry", 1), ("advisories", 1), ("advisories", 3), ("boms", 1)},
                         {(item["collection"], item["row"]) for item in output["quarantined"]})
        self.assertEqual("partial", output["completeness"])
        self.assertEqual(1, len(output["findings"]))
        self.assertNotIn("ADV-001", output["evidence"])

    def test_bad_sbom_component_leaves_valid_components(self):
        document = {"bomFormat": "CycloneDX", "components": [None, {"name": "package", "version": "2.4.1"}]}
        result = analyze(batch(completeness="full", boms=[{"asset": ASSET, "document": document}]))
        self.assertEqual([("boms[1].components", 1)], [(r["collection"], r["row"]) for r in result["quarantined"]])
        self.assertEqual("partial", result["completeness"])
        self.assertEqual(["sbom/package"], [row["product"] for row in result["assets"][0]["components"]])

    def test_admin_aliases_and_explicit_flag_respect_exposure(self):
        records = (route("/v2/Admin-Console/login", exposure="Public"), route("/manage", exposure="Private", admin=True),
                   route("/help/admin-guide", exposure="Public"), route("/internal/dashboard", exposure="Public", admin=True))
        findings = analyze(batch(*records))["findings"]
        paths = {row["id"].rsplit(" ", 1)[1] for row in findings if row["advisory"] == "POSTURE-ADMIN"}
        self.assertEqual({"/v2/Admin-Console/login", "/internal/dashboard"}, paths)

    def test_change_labels_and_priority_reflect_actual_changes(self):
        old = analyze(batch(component("2.4"), advisories=[advisory(kev=True)],
                            registry=[{"name": ASSET, "exposure": "Public", "criticality": 5}]))
        new = analyze(batch(component("3.1"), component("1", product="acme/new"), route("/private", auth="None", exposure="Private"),
                            advisories=[advisory(kev=True)], registry=[{"name": ASSET, "exposure": "Public", "criticality": 5}]))
        changes = changes_between(old, new)
        self.assertEqual("Applicable finding moved out of the affected range", changes[0]["impact_reason"])
        private = next(row for row in changes if row["kind"] == "API")
        self.assertIn("private", private["impact_reason"])
        first_seen = next(row for row in changes if row["kind"] == "Technology" and row["status"] == "New")
        self.assertEqual("Software version first recorded", first_seen["impact_reason"])
