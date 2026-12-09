import json
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from collector import fetch_public_json, passive_discovery
from engine import EvidenceError, analyze
from test_correctness import batch, observation


NAME = "portal.example.test"
STAMP = "2026-12-09T08:00:00Z"


def fake_feed(url):
    address = urlsplit(url)
    query = parse_qs(address.query)
    if address.hostname == "api.certspotter.com":
        assert query["domain"] == [NAME] and query["match_wildcards"] == ["true"]
        assert "include_subdomains" not in query
        return [
            {"id": "20", "dns_names": [NAME, "*.example.test", "other.example.test"], "issuer": {"friendly_name": "Synthetic CA"},
             "not_after": "2027-02-01T00:00:00Z"},
            {"id": "21", "dns_names": ["*.example.test"], "issuer": {"friendly_name": "Synthetic wildcard CA"},
             "not_after": "2027-03-01T00:00:00Z"},
            {"id": "22", "dns_names": ["*.test"], "issuer": {"friendly_name": "Unrelated wildcard"}, "not_after": "2027-03-01"},
        ]
    assert address.hostname == "dns.google" and query["name"] == [NAME]
    kind = query["type"][0]
    answers = {
        "A": [{"name": NAME + ".", "type": 1, "data": "8.8.8.8", "TTL": 60},
              {"name": NAME + ".", "type": 1, "data": "127.0.0.1"},
              {"name": "other.example.test.", "type": 1, "data": "8.8.4.4"}],
        "AAAA": [],
        "CNAME": [{"name": NAME + ".", "type": 5, "data": "edge.provider.example."}],
    }
    return {"Status": 0, "Answer": answers[kind]}


class PassiveDiscoveryTests(unittest.TestCase):
    def test_vercel_namespace_and_wildcard_do_not_assign_project_ownership(self):
        project = "perimeter-atlas-round2.vercel.app"
        registered = "registered.example.test"
        lookalike = "other.vercel.app.example.test"
        raw = batch(
            observation("certificate", {"coverage": "wildcard", "sans": ["*.vercel.app", registered]}, "certificate", project),
            observation("dns", {"type": "A", "value": "8.8.8.8"}, "dns", project),
            observation("certificate", {"coverage": "wildcard", "issuer": "Synthetic CA"}, "certificate", lookalike),
            scope={"roots": [project, "example.test"]}, registry=[{"name": registered, "owner": "Project team"}])
        assets = {row["name"]: row for row in analyze(raw)["assets"]}
        asset = assets[project]
        self.assertEqual(("Vercel", "Unassigned", "Review ownership", False),
                         (asset["hosting_provider"], asset["owner"], asset["attribution"]["status"], asset["registered"]))
        self.assertNotIn("path", asset["attribution"])
        self.assertEqual("Unknown", assets[lookalike]["hosting_provider"])

    def test_transport_disallows_destination_and_redirect_overrides(self):
        with patch("collector.build_opener") as build:
            for url in ("https://portal.example.test/", "https://dns.google/not-the-feed", "http://dns.google/resolve",
                        "https://user@dns.google/resolve", "https://dns.google/resolve#unexpected"):
                with self.subTest(url=url), self.assertRaisesRegex(ValueError, "fixed public record feeds"):
                    fetch_public_json(url)
            build.assert_not_called()
            opener = build.return_value
            opener.open.return_value.__enter__.return_value.read.return_value = b'{"Status":0}'
            self.assertEqual({"Status": 0}, fetch_public_json("https://dns.google/resolve?name=portal.example.test&type=A"))
            redirect_handler = build.call_args.args[0]
            self.assertIsNone(redirect_handler.redirect_request(None, None, 302, "", {}, "https://portal.example.test/"))
            request = opener.open.call_args.args[0]
            self.assertEqual("dns.google", request.host)

    def test_exact_name_evidence_imports_without_inferring_reachability(self):
        with patch("collector.fetch_public_json", side_effect=fake_feed) as fetch:
            batch, receipt = passive_discovery(NAME, "Synthetic portal", authorized=True, captured=STAMP)
        self.assertEqual(4, fetch.call_count)
        self.assertEqual([NAME], batch["scope"]["roots"])
        self.assertEqual("partial", batch["completeness"])
        self.assertEqual({"A": 1, "AAAA": 0, "CNAME": 1, "CT": 2}, receipt["records"])
        self.assertEqual(1, receipt["wildcard_certificates"])
        self.assertEqual([], receipt["unavailable"])
        self.assertNotIn("127.0.0.1", json.dumps(batch))
        self.assertNotIn("other.example.test", json.dumps(batch))
        self.assertNotIn("Unrelated wildcard", json.dumps(batch))
        self.assertNotIn("*.example.test", json.dumps(batch))
        result = analyze(batch)
        self.assertEqual([], result["quarantined"])
        self.assertEqual(0, result["excluded"])
        self.assertEqual("Unknown", result["assets"][0]["exposure"])
        self.assertEqual([], result["endpoints"])
        self.assertEqual({NAME}, {row["subject"] for row in batch["observations"]})

    def test_requires_authorization_and_rejects_non_hostname_inputs(self):
        with patch("collector.fetch_public_json") as fetch:
            with self.assertRaisesRegex(EvidenceError, "authorized"):
                passive_discovery(NAME, "Synthetic portal", captured=STAMP)
            for target in ("https://portal.example.test", "*.example.test", "8.8.8.8", "name..example.test"):
                with self.subTest(target=target), self.assertRaises(EvidenceError):
                    passive_discovery(target, "Synthetic portal", authorized=True, captured=STAMP)
            fetch.assert_not_called()

    def test_malformed_dns_and_ct_rows_preserve_valid_siblings(self):
        def mixed_rows(url):
            result = fake_feed(url)
            if isinstance(result, list):
                result[:0] = [{"id": "90", "dns_names": [NAME], "not_after": "yesterday"},
                              {"id": "2" * 33, "dns_names": [NAME], "not_after": STAMP}]
            else:
                result["Answer"].insert(0, {"name": NAME, "type": True, "data": "1.1.1.1"})
            return result

        with patch("collector.fetch_public_json", side_effect=mixed_rows):
            batch, receipt = passive_discovery(NAME, "Synthetic portal", authorized=True, captured=STAMP)
        self.assertEqual({"A": 1, "AAAA": 0, "CNAME": 1, "CT": 2}, receipt["records"])
        self.assertEqual([], receipt["unavailable"])
        self.assertEqual([], analyze(batch)["quarantined"])

    def test_provider_evidence_error_keeps_other_feeds(self):
        def failed_ct(url):
            if urlsplit(url).hostname == "api.certspotter.com":
                raise EvidenceError("Invalid CT response")
            return fake_feed(url)
        with patch("collector.fetch_public_json", side_effect=failed_ct):
            batch, receipt = passive_discovery(NAME, "Synthetic portal", authorized=True, captured=STAMP)
        self.assertEqual(["CT"], receipt["unavailable"])
        self.assertEqual(["dns", "dns"], [row["source"] for row in batch["observations"]])

    def test_partial_provider_failure_is_reported_and_empty_collection_rejected(self):
        def only_dns(url):
            if urlsplit(url).hostname == "api.certspotter.com":
                raise TimeoutError
            return fake_feed(url)
        with patch("collector.fetch_public_json", side_effect=only_dns):
            batch, receipt = passive_discovery(NAME, "Synthetic portal", authorized=True, captured=STAMP)
        self.assertEqual(["CT"], receipt["unavailable"])
        self.assertEqual(2, len(batch["observations"]))
        with patch("collector.fetch_public_json", side_effect=TimeoutError), self.assertRaisesRegex(EvidenceError, "no exact-name records"):
            passive_discovery(NAME, "Synthetic portal", authorized=True, captured=STAMP)
