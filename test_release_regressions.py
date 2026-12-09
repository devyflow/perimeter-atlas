import unittest

from engine import EvidenceError, analyze, classify_environment, valid_scope
from intake import intake_preview
from test_correctness import ASSET, advisory, batch, component, observation


def verdict(version, **bounds):
    return analyze(batch(component(version), advisories=[advisory(**bounds)]))["findings"][0]


class ReleaseRegressions(unittest.TestCase):
    def test_distro_qualifier_only_reviews_versions_that_could_match(self):
        for version, within, outside in (("2.4.41 (Ubuntu)", "2.4.50", "2.4.40"), ("7.4.3-1ubuntu2", "7.4.4", "7.4.2")):
            with self.subTest(version=version):
                self.assertEqual("distro may backport fixes", verdict(version, upper=within)["reason"])
                self.assertEqual("Not applicable", verdict(version, upper=outside)["verdict"])

    def test_patch_qualifier_at_exclusive_bound_requires_review(self):
        self.assertEqual("Needs review", verdict("8.9p1", upper="8.9")["verdict"])
        self.assertEqual("Not applicable", verdict("9.5p1", upper="8.9")["verdict"])

    def test_prerelease_at_fix_boundary_requires_review(self):
        self.assertEqual("Needs review", verdict("2.0.0-beta", upper="2.0.0")["verdict"])

    def test_clean_version_at_exclusive_upper_bound_is_excluded(self):
        self.assertEqual("Not applicable", verdict("2.4.50", upper="2.4.50")["verdict"])

    def test_legacy_lower_upper_and_exact_fields(self):
        self.assertEqual("Applicable", verdict("1.4", lower="1.4", upper="1.5")["verdict"])
        self.assertEqual("Not applicable", verdict("1.3", lower="1.4", upper="1.5")["verdict"])
        self.assertEqual("Applicable", verdict("1.4", upper="", exact="1.4")["verdict"])
        self.assertEqual("Not applicable", verdict("1.5", upper="", exact="1.4")["verdict"])

    def test_unusable_range_reviews_and_empty_range_is_quarantined(self):
        self.assertEqual("Needs review", verdict("2.4.49", ranges=[{"upper": "unknown"}])["verdict"])
        output = analyze(batch(component("2.4.49"), advisories=[advisory(ranges=[])]))
        self.assertFalse(output["findings"])
        self.assertNotIn("ADV-001", output["evidence"])
        self.assertIn("at least one affected range", output["quarantined"][0]["reason"])

    def test_weak_applicability_fact_leaves_missing_context(self):
        for state in ("Enabled", "Disabled"):
            with self.subTest(state=state):
                profile = observation("profile", {"facts": {"feature": state}}, "http_metadata")
                finding, = analyze(batch(component("2.4"), profile, advisories=[advisory(requires={"feature": True})]))["findings"]
                self.assertEqual("Needs review", finding["verdict"])
                self.assertIn("Missing reliable context", finding["reason"])

    def test_public_kev_floor_is_itemized_and_findings_remain_score_sorted(self):
        registry = [{"name": ASSET, "exposure": "Public", "criticality": 5}]
        records = (component("2.4"), component("2.4", product="another/product"))
        advisories = [advisory(kev=True, cvss=1),
                      advisory(id="DEMO-OTHER", product="another/product", cvss=10, epss=1, kev=False)]
        findings = analyze(batch(*records, advisories=advisories, registry=registry))["findings"]
        higher, kev = findings
        self.assertEqual("DEMO-OTHER", higher["advisory"])
        self.assertGreater(higher["risk"], kev["risk"])
        self.assertGreaterEqual(kev["risk"], 85)
        self.assertGreater(kev["factors"]["Public KEV floor"], 0)
        for finding in findings:
            self.assertAlmostEqual(finding["risk"], sum(finding["factors"].values()))

    def test_private_kev_and_public_non_kev_have_no_floor(self):
        for exposure, kev in (("Private", True), ("Public", False)):
            registry = [{"name": ASSET, "exposure": exposure, "criticality": 1}]
            item, = analyze(batch(component("1"), advisories=[advisory(cvss=1, kev=kev)], registry=registry))["findings"]
            self.assertLess(item["risk"], 85)
            self.assertNotIn("Public KEV floor", item["factors"])

    def test_scope_blocks_unspecified_addresses(self):
        for address in ("0.0.0.0", "::"):
            with self.subTest(address=address), self.assertRaisesRegex(EvidenceError, "Non-global"):
                valid_scope({"scope": {"addresses": [address]}})

    def test_environment_hostname_cues_and_generic_names(self):
        expected = {"prod": "Production", "www": "Unclassified", "stg": "UAT", "staging": "UAT",
                    "preprod": "UAT", "uat": "UAT", "qa": "QA", "dev": "Development", "test": "Testing",
                    "sandbox": "Sandbox", "build": "Unclassified", "local": "Unclassified", "billing": "Unclassified"}
        for hostname, label in expected.items():
            with self.subTest(hostname=hostname):
                self.assertEqual(label, classify_environment(hostname)["label"])

    def test_lone_title_header_or_issuer_never_classifies_an_asset(self):
        for context in ({"page_title": "Developer Console"}, {"x_robots_tag": "noindex"}, {"basic_auth": True},
                        {"issuer": "(STAGING) Let's Encrypt"}):
            with self.subTest(context=context):
                self.assertEqual("Unclassified", classify_environment("endpoint", context=context)["label"])
        self.assertEqual("Development", classify_environment("dev-console", context={"page_title": "Developer Console"})["label"])

    def test_certificate_only_asset_is_historical_and_exposure_unknown(self):
        raw = batch(sources=[{"kind": "certificates", "document": [{"id": 1, "name_value": ASSET}]}])
        preview = intake_preview(raw)["batch"]
        asset, = analyze(preview)["assets"]
        self.assertTrue(asset["historical_only"])
        self.assertEqual("Unknown", asset["exposure"])
        preview["observations"].append(observation("profile", {"exposure": "Public"}, "gateway"))
        asset, = analyze(preview)["assets"]
        self.assertFalse(asset["historical_only"])

    def test_api_posture_independently_checks_documentation_and_authentication(self):
        for documented, auth, expected in ((True, "None", True), (False, "OAuth2", True), (True, "OAuth2", False)):
            with self.subTest(documented=documented, auth=auth):
                endpoint = observation("endpoint", {"path": "/sample", "protocol": "REST", "method": "GET",
                                                    "exposure": "Public", "documented": documented, "auth": auth}, "gateway")
                findings = analyze(batch(endpoint))["findings"]
                self.assertEqual(expected, any(item["advisory"] == "POSTURE-API-AUTH" for item in findings))

    def test_script_integrity_flag_uses_imported_evidence(self):
        missing = observation("dependency", {"vendor": "Example CDN", "relation": "Third-party script", "subresource_integrity": False})
        other = observation("dependency", {"vendor": "Example CDN", "relation": "Hosts static media"})
        snapshot = analyze(batch(missing, other))
        supplier, = snapshot["third_parties"]
        self.assertEqual(1, supplier["missing_integrity_count"])
        edge = next(row for row in snapshot["dependencies"] if row["relation"] == "Third-party script")
        self.assertIs(False, edge["subresource_integrity"])
        self.assertIn("OBS-001", edge["evidence"])

    def test_corroborated_unregistered_asset_remains_a_shadow_posture_finding(self):
        unregistered = "shadow.example.test"
        endpoint = {"path": "/sample", "protocol": "REST", "method": "GET", "exposure": "Public", "auth": "OAuth2"}
        observations = (observation("endpoint", endpoint, "gateway", unregistered),
                        observation("profile", {"exposure": "Public"}, "cloud", unregistered),
                        observation("dns", {"type": "A", "value": "203.0.113.10"}, "dns", unregistered))
        snapshot = analyze(batch(*observations))
        asset = next(row for row in snapshot["assets"] if row["id"] == unregistered)
        self.assertEqual("Corroborated shadow", asset["attribution"]["status"])
        findings = [row for row in snapshot["findings"] if row["asset"] == unregistered and row["advisory"] == "POSTURE-SHADOW"]
        self.assertEqual(1, len(findings))
        self.assertTrue(findings[0]["evidence"])
