import unittest

from engine import EvidenceError, analyze, changes_between, classify_environment, normalized_version, valid_scope


ASSET = "app.example.test"


def observation(kind, data, source="cloud", subject=ASSET):
    return {"subject": subject, "kind": kind, "source": source, "data": data}


def batch(*observations, **overrides):
    return {
        "schema": "atlas/v1", "organization": "Synthetic QA",
        "scope": {"roots": ["example.test"]}, "captured": "2026-12-07T12:00:00Z",
        "registry": [{"name": ASSET, "exposure": "Public", "criticality": 2}],
        "observations": list(observations), **overrides,
    }


def component(version, source="cloud", product="acme/widget"):
    return observation("component", {"product": product, "version": version}, source)


def advisory(**overrides):
    return {"id": "DEMO-WIDGET", "product": "acme/widget", "upper": "3.0", **overrides}


class CorrectnessTests(unittest.TestCase):
    def test_monitor_orders_changes_by_exposure_and_business_impact(self):
        old = analyze(batch(component("2.0")))
        endpoint = observation("endpoint", {"protocol": "REST", "path": "/orders", "method": "GET", "auth": "None", "exposure": "Public"}, "gateway")
        certificate = observation("certificate", {"issuer": "Demo", "expires": "2028-12-07", "fingerprint": "mock"}, "certificate")
        new = analyze(batch(component("2.4"), endpoint, certificate, advisories=[advisory(kev=True)],
                            registry=[{"name": ASSET, "exposure": "Public", "environment": "QA"}]))
        changes = changes_between(old, new)
        self.assertEqual([100, 94, 92, 68], [row["impact"] for row in changes[:4]])
        self.assertTrue(any(row["kind"] == "Technology" and row["impact"] == 54 for row in changes))
        self.assertTrue(all(row["evidence"] and row["impact_reason"] for row in changes))

    def test_environment_metadata_abstention_and_cross_validation(self):
        self.assertEqual("UAT", classify_environment("stg12-edge")["label"])
        self.assertEqual("UAT", classify_environment("endpoint", context={"issuer": "(STAGING) Let's Encrypt", "page_title": "Staging console"})["label"])
        self.assertEqual("Development", classify_environment("dev-echo-97", context={"page_title": "Developer Console"})["label"])
        self.assertEqual("Unclassified", classify_environment("local-build")["label"])
        signals = classify_environment("test99", context={"x_robots_tag": "noindex", "basic_auth": True})["signals"]
        self.assertIn("X-Robots-Tag noindex", signals)
        self.assertIn("HTTP Basic authentication", signals)
        model = analyze(batch())["model"]
        self.assertEqual(5, len(model["folds"]))
        self.assertGreater(model["training_rows"], 300)
        self.assertEqual(model["training_rows"], sum(row["rows"] for row in model["folds"]))
        self.assertEqual(model["training_rows"], sum(sum(row.values()) for row in model["confusion"].values()))
        self.assertEqual(model["training_rows"], sum(row["rows"] for row in model["calibration"]))
        ownership = model["attribution"]
        self.assertEqual(5, len(ownership["folds"]))
        self.assertEqual(220, sum(row["rows"] for row in ownership["calibration"]))
        self.assertEqual(220, sum(sum(row.values()) for row in ownership["confusion"].values()))

    def test_ownership_path_cites_registry_and_shared_observations(self):
        first, second = "retry.example.test", "external.example.test"
        result = analyze(batch(
            observation("certificate", {"sans": [ASSET, first, "outside.invalid"]}, "certificate", ASSET),
            observation("dns", {"type": "CNAME", "value": "gateway.example.invalid"}, "dns", first),
            observation("dns", {"type": "CNAME", "value": "gateway.example.invalid"}, "dns", second),
            observation("dns", {"type": "A", "value": "203.0.113.10"}, "dns", "orphan.example.test"),
        ))
        by_name = {record["id"]: record for record in result["assets"]}
        direct = by_name[first]["attribution"]["path"]
        indirect = by_name[second]["attribution"]["path"]
        self.assertEqual(["REG-001", "OBS-001"], direct["evidence"])
        self.assertEqual(("shared certificate SAN", "shared CNAME"), tuple(step["feature"] for step in indirect["steps"]))
        self.assertGreater(direct["confidence"], indirect["confidence"])
        self.assertNotIn("path", by_name["orphan.example.test"]["attribution"])
        self.assertNotIn("outside.invalid", str(result))

    def test_supplier_paths_and_component_risk_require_an_explicit_relationship(self):
        linked = observation("dependency", {"vendor": "Hosting SaaS", "relation": "Runs service", "products": ["acme/widget"], "criticality": 1})
        unrelated = observation("dependency", {"vendor": "Analytics SaaS", "relation": "Measures usage", "criticality": 1})
        sbom = {"asset": ASSET, "document": {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:npm/example@1", "version": "1"}]}}
        result = analyze(batch(component("2.4.1"), linked, unrelated, boms=[sbom], advisories=[advisory(kev=True)]))
        vendors = {row["name"]: row for row in result["third_parties"]}
        risk = next(row["risk"] for row in result["findings"] if row["urgent"])
        self.assertEqual(risk, vendors["Hosting SaaS"]["risk"])
        self.assertEqual(0, vendors["Analytics SaaS"]["component_risk"])
        self.assertEqual("Open-source components", vendors["npm/example"]["group"])
        path = next(row for row in result["attack_paths"] if row["vendor"] == "Hosting SaaS")
        self.assertEqual((ASSET, risk), (path["asset"], path["risk"]))
        self.assertIn("OBS-002", path["decisive_evidence"])
        self.assertIn("ADV-001", path["decisive_evidence"])

    def test_posture_findings_use_observations_and_snapshot_date(self):
        published = {"protocol": "REST", "method": "GET", "path": "/admin", "auth": "None", "exposure": "Public"}
        result = analyze(batch(
            observation("certificate", {"expires": "2026-12-08", "fingerprint": "demo", "tls": "TLSv1.1"}, "certificate"),
            observation("endpoint", published, "gateway"),
            observation("endpoint", {**published, "path": "/admin/contract", "documented": True}, "openapi"),
            observation("dns", {"type": "A", "value": "203.0.113.10"}, "dns", "unknown.example.test"),
            registry=[{"name": ASSET, "exposure": "Public", "environment": "QA"}],
        ))
        findings = result["findings"]
        self.assertEqual({"POSTURE-NONPROD", "POSTURE-ADMIN", "POSTURE-CERTIFICATE", "POSTURE-TLS", "POSTURE-API-AUTH", "POSTURE-SHADOW"},
                         {finding["advisory"] for finding in findings})
        self.assertFalse(any("/admin/contract" in finding["reason"] for finding in findings))
        self.assertTrue(all(finding["confidence"] > 0 and finding["decisive_evidence"] and finding["factors"] for finding in findings))

    def test_public_applicable_kev_is_top_tier_even_with_low_criticality(self):
        result = analyze(batch(component("2.4"), advisories=[advisory(kev=True, cvss=2)],
                               registry=[{"name": ASSET, "exposure": "Public", "criticality": 1}]))
        finding = result["findings"][0]
        self.assertTrue(finding["urgent"])
        self.assertGreaterEqual(finding["risk"], 90)

    def test_only_distinct_source_families_increase_confidence(self):
        banner = component("2.4.1", "http_metadata")
        for records, confidence, verdict in (
            ((banner, banner), .70, "Needs review"),
            ((banner, component("2.4.1", "dns")), .92, "Applicable"),
        ):
            with self.subTest(confidence=confidence):
                output = analyze(batch(*records, advisories=[advisory()]))
                self.assertEqual(confidence, output["assets"][0]["components"][0]["confidence"])
                self.assertEqual(verdict, output["findings"][0]["verdict"])

    def test_package_urls_and_cpes_resolve_to_the_same_product(self):
        output = analyze(batch(component("2.4.1", product="pkg:generic/apache/http_server@2.4.1"),
                               advisories=[advisory(product="cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*")]))
        finding, = output["findings"]
        self.assertEqual("apache-http-server", finding["product"])
        self.assertEqual("Applicable", finding["verdict"])

    def test_disjoint_ranges_and_duplicate_advisory_rows(self):
        advisories = [
            advisory(ranges=[{"lower": "1", "upper": "2", "upper_inclusive": True}, {"exact": "4.1"}], requires={"legacy": True}),
            advisory(ranges=[{"lower": "6", "lower_inclusive": False, "upper": "7"}]),
        ]
        for version, expected in (("2", "Needs review"), ("3", "Not applicable"), ("4.1", "Needs review"),
                                  ("6", "Not applicable"), ("6.1", "Applicable"), ("7", "Not applicable")):
            with self.subTest(version=version):
                result = analyze(batch(component(version), advisories=advisories))
                finding, = result["findings"]
                self.assertEqual(expected, finding["verdict"])
                self.assertEqual(3, len(finding["ranges"]))
        finding, = analyze(batch(component("2"), observation("profile", {"facts": {"legacy": True}}), advisories=advisories))["findings"]
        self.assertEqual("Applicable", finding["verdict"])
        self.assertIn("ADV-001", finding["decisive_evidence"])
        self.assertNotIn("ADV-002", finding["decisive_evidence"])

    def test_non_global_scope_requires_an_explicit_opt_in(self):
        for address in ("10.1.2.3", "127.0.0.1", "fe80::1", "::1", "224.0.0.1", "203.0.113.10"):
            with self.subTest(address=address):
                requested = {"addresses": [address]}
                with self.assertRaisesRegex(EvidenceError, "Non-global"):
                    valid_scope({"scope": requested})
                scope = valid_scope({"scope": {**requested, "allow_private": True}})
                self.assertEqual([address], scope["addresses"])
                self.assertTrue(scope["allow_private"])
        self.assertEqual(["1.1.1.1"], valid_scope({"scope": {"addresses": ["1.1.1.1"]}})["addresses"])

    def test_facts_normalize_and_only_reliable_mismatches_exclude(self):
        known = advisory(requires={"feature": "ENABLED", "edition": "ENTERPRISE"})
        for source, state, expected in (("cloud", True, "Applicable"), ("http_metadata", "disabled", "Needs review"), ("cloud", "false", "Not applicable")):
            with self.subTest(source=source, state=state):
                facts = observation("profile", {"facts": {"FEATURE": state, "edition": "enterprise"}}, source)
                result = analyze(batch(component("2.4.1"), facts, advisories=[known]))
                finding = result["findings"][0]
                self.assertEqual(expected, finding["verdict"])
                self.assertIn("OBS-002", finding["decisive_evidence"])
                if expected == "Not applicable":
                    self.assertEqual(["OBS-002", "ADV-001"], finding["decisive_evidence"])

    def test_banner_version_core_and_qualifiers(self):
        for banner, core, qualifier in (
            ("2.4.41 (Ubuntu)", (2, 4, 41, 0, 0), "Ubuntu"),
            ("8.9p1", (8, 9, 0, 0, 0), "p1"),
            ("1.1.1k", (1, 1, 1, 0, 0), "k"),
            ("7.4.3-1ubuntu", (7, 4, 3, 0, 0), "-1ubuntu"),
        ):
            with self.subTest(banner=banner):
                result = analyze(batch(component(banner), advisories=[advisory(upper="10")]))
                self.assertEqual(core, normalized_version(banner))
                self.assertEqual(qualifier, result["assets"][0]["components"][0]["qualifier"])
                finding = result["findings"][0]
                if "ubuntu" in banner.lower():
                    self.assertEqual(("Needs review", "distro may backport fixes"), (finding["verdict"], finding["reason"]))
                else:
                    self.assertEqual("Applicable", finding["verdict"])
        for suffix in ("-alpha1", "-beta", "rc2"):
            result = analyze(batch(component("2.4.41" + suffix), advisories=[advisory()]))
            self.assertEqual("Needs review", result["findings"][0]["verdict"])

    def test_prefers_versioned_evidence_at_equal_strength(self):
        result = analyze(batch(component(""), component("2.4.1")))
        row = result["assets"][0]["components"][0]
        self.assertEqual("2.4.1", row["version"])
        self.assertFalse(row["conflict"])
