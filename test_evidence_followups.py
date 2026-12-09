import unittest

from engine import _auth_state, analyze, changes_between, classify_environment
from intake import _declared_auth, intake_preview
from test_correctness import ASSET, advisory, batch, component, observation


def route(path, **fields):
    return observation("endpoint", {"path": path, "method": "GET", "protocol": "REST", **fields}, "gateway")


class EvidenceFollowups(unittest.TestCase):
    def test_all_intake_auth_labels(self):
        cases = [(None, {}, "Unspecified in contract", "unknown"),
                 ([], {}, "No authentication declared", "none"),
                 ([{}], {}, "No authentication declared", "none")]
        for scheme, label in (
            ({}, "Declared authentication"), ({"type": "oauth2"}, "OAuth2"),
            ({"type": "apikey"}, "API key"), ({"type": "basic"}, "HTTP Basic"),
            ({"type": "mutualTLS"}, "mTLS"), ({"type": "openIdConnect"}, "OpenID Connect"),
            ({"type": "http", "scheme": "basic"}, "HTTP Basic"),
            ({"type": "http", "scheme": "bearer"}, "HTTP Bearer"),
            ({"type": "http", "scheme": "digest"}, "HTTP authentication"),
        ):
            optional = "Optional " + (label if scheme else "authentication declared")
            cases.extend([([{"s": []}], {"s": scheme}, label, "declared"),
                          ([{}, {"s": []}], {"s": scheme}, optional, "unknown")])
        schemes = {"a": {"type": "apiKey"}, "b": {"type": "oauth2"}}
        cases.extend([([{"a": [], "b": []}], schemes, "API key / OAuth2", "declared"),
                      ([{}, {"a": [], "b": []}], schemes, "Optional API key / OAuth2", "unknown")])
        for rules, schemes, expected_label, state in cases:
            with self.subTest(rules=rules, schemes=schemes):
                label = _declared_auth(rules, schemes)
                self.assertEqual(expected_label, label)
                self.assertEqual(state, _auth_state("  " + label.upper() + "  "))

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

    def test_observed_route_with_inherited_no_auth_contract_triggers_posture(self):
        document = {"openapi": "3.0.3", "security": [], "paths": {"/status": {"get": {}}}}
        raw = intake_preview(batch(sources=[{"kind": "openapi", "asset": ASSET, "document": document}]))["batch"]
        raw["observations"].insert(0, route("/status", exposure="Public"))
        result = analyze(raw)
        self.assertEqual("Contract", result["endpoints"][0]["auth_basis"])
        self.assertTrue(result["endpoints"][0]["observed"])
        findings = [f for f in result["findings"] if f["advisory"] == "POSTURE-API-AUTH"]
        self.assertEqual(["Needs review"], [f["verdict"] for f in findings])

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

    def test_stg_and_beta_with_neutral_page_titles(self):
        for title in ("", "Billing Portal"):
            with self.subTest(title=title):
                stg = classify_environment("stg-billing", context={"page_title": title})
                self.assertEqual(("hostname rules", "UAT", .75), (stg["model"], stg["label"], stg["confidence"]))
                self.assertEqual("Unclassified", classify_environment("beta-billing", context={"page_title": title})["label"])
        mixed = classify_environment("stg-billing", context={"page_title": "Production Billing"})
        self.assertEqual("Naive Bayes", mixed["model"])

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
        self.assertEqual("Inventory or evidence updated", first_seen["impact_reason"])

    def test_new_api_impact_uses_exposure_and_observation(self):
        doc = {"openapi": "3.0.3", "info": {"version": "2"}, "paths": {"/docs": {"get": {}}}}
        raw = intake_preview(batch(sources=[{"kind": "openapi", "asset": ASSET, "document": doc}]))["batch"]
        for exposure in ("Public", "Partner", "Private"):
            raw["observations"].append(route("/" + exposure, version="2", exposure=exposure, auth="HTTP Bearer"))
        new = [row for row in changes_between(analyze(batch()), analyze(raw)) if row["kind"] == "API"]
        self.assertEqual(["/Public", "/Partner", "/Private", "/docs"], [row["subject"].split()[-1] for row in new])
        self.assertTrue(all(row["status"] == "New" and "version" not in row["impact_reason"] for row in new))

    def test_new_finding_impact_uses_snapshot_risk(self):
        current = analyze(batch(component("4"), route("/private", exposure="Private", auth="None"),
                                advisories=[advisory()]))
        changes = [c for c in changes_between(analyze(batch()), current) if c["kind"] == "Finding"]
        risks = {f["id"]: f["risk"] for f in current["findings"]}
        self.assertEqual(2, len(changes))
        self.assertTrue(all(c["status"] == "New" and c["impact"] == risks[c["subject"]] for c in changes))
        self.assertGreater(changes[0]["impact"], changes[1]["impact"])
