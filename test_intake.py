import json
import sqlite3
from contextlib import closing
import tempfile
import unittest
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

from atlas import Snapshots, handler_class
from engine import analyze


class EvidenceIntakeTests(unittest.TestCase):
    def test_swagger_base_path_and_authentication_scheme_types(self):
        definitions = {"key": {"type": "apiKey"}, "legacy": {"type": "basic"}, "permissions": {"type": "oauth2"}}
        swagger = {"swagger": "2.0", "basePath": "/v2", "securityDefinitions": definitions,
                   "security": [{"key": []}, {"legacy": []}, {"permissions": []}], "paths": {"/orders": {"get": {}}}}
        openapi = {"openapi": "3.1.0", "components": {"securitySchemes": {
            "http": {"type": "http", "scheme": "bearer"}, "client": {"type": "mutualTLS"}, "basic": {"type": "http", "scheme": "basic"},
        }}, "paths": {"/health": {"get": {"security": [{"http": [], "client": [], "basic": []}]}}}}
        status, preview = self.post("/api/intake/preview", {**self.bundle, "sources": [
            {"kind": "swagger", "asset": "api.northstar.test", "document": swagger},
            {"kind": "openapi", "asset": "api.northstar.test", "document": openapi},
        ]})
        self.assertEqual(200, status)
        routes = {row["path"]: row for row in analyze(preview["batch"])["endpoints"]}
        self.assertEqual("API key / HTTP Basic / OAuth2", routes["/v2/orders"]["auth"])
        self.assertEqual("HTTP Basic / HTTP Bearer / mTLS", routes["/health"]["auth"])

    def test_graphql_and_wsdl_are_scoped_documentation_only(self):
        wsdl = '<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"><service><port><soap:address location="https://api.northstar.test/orders"/></port><port><soap:address location="https://external.test/ignored"/></port></service></definitions>'
        graphql = {"data": {"__schema": {"queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"}}}}
        sources = [{"kind": "wsdl", "asset": "api.northstar.test", "document": wsdl},
                   {"kind": "graphql", "asset": "api.northstar.test", "document": graphql}]
        status, preview = self.post("/api/intake/preview", {**self.bundle, "sources": sources})
        self.assertEqual(200, status)
        self.assertEqual(1, preview["counts"]["out_of_scope"])
        output = analyze(preview["batch"])
        self.assertEqual({("SOAP", "/orders"), ("GraphQL", "/graphql")},
                         {(route["protocol"], route["path"]) for route in output["endpoints"]})
        self.assertTrue(all(route["basis"] == "Documented only" for route in output["endpoints"]))
        for invalid, reason in (('<!DOCTYPE definitions [<!ENTITY remote "abc">]>' + wsdl, "entities"),
                                (wsdl + " " * 1_000_000, "1 MB")):
            status, result = self.post("/api/intake/preview", {**self.bundle, "sources": [{**sources[0], "document": invalid}]})
            self.assertEqual(422, status)
            self.assertIn(reason, result["error"])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Snapshots(Path(self.temp.name) / "intake.sqlite3")
        self.handler = handler_class(self.store)
        self.bundle = {
            "organization": "Demo intake", "label": "Imported evidence",
            "captured": "2026-12-07T04:30:00Z",
            "scope": {"roots": ["northstar.test"], "addresses": []},
        }

    def post(self, path, data):
        payload = json.dumps(data).encode("utf-8")
        request = self.handler.__new__(self.handler)
        request.server = SimpleNamespace(server_port=8741)
        request.path = path
        request.headers = {"Host": "127.0.0.1:8741", "Content-Type": "application/json", "Content-Length": str(len(payload))}
        request.rfile, request.wfile = BytesIO(payload), BytesIO()
        request.request_version = "HTTP/1.1"
        request.requestline = "POST " + path + " HTTP/1.1"
        request.do_POST()
        headers, body = request.wfile.getvalue().split(b"\r\n\r\n", 1)
        return int(headers.split()[1]), json.loads(body)

    def test_openapi_preview_preserves_documented_auth_without_claiming_observed_exposure(self):
        source = {
            "kind": "openapi", "asset": "api.northstar.test", "filename": "contract.json",
            "document": {
                "openapi": "3.1.1", "info": {"title": "Orders", "version": "2.1"},
                "servers": [{"url": "https://outside.test/secret?token=SHOULD_NOT_RETAIN"}],
                "security": [{"oauth": ["orders:read"]}],
                "paths": {"/orders/{orderId}": {"get": {}}, "/health": {"get": {"security": []}}},
            },
        }
        status, result = self.post("/api/intake/preview", {**self.bundle, "sources": [source]})
        self.assertEqual(200, status)
        output = analyze(result["batch"])
        routes = {row["path"]: row for row in output["endpoints"]}
        self.assertEqual("Declared authentication", routes["/orders/{orderId}"]["auth"])
        self.assertEqual("No authentication declared", routes["/health"]["auth"])
        self.assertEqual("Unknown", routes["/health"]["exposure"])
        self.assertTrue(all(row["basis"] == "Documented only" for row in routes.values()))
        self.assertNotIn("SHOULD_NOT_RETAIN", json.dumps(result))
        self.assertIsNone(self.store.state("import")["snapshot"])

    def test_certificate_preview_excludes_external_names_and_wildcard_pseudo_hosts(self):
        source = {
            "kind": "certificates", "filename": "certificates.json",
            "document": [{"name_value": "*.northstar.test\npreview.northstar.test\nnorthstar.test.outside.test",
                          "issuer_name": "Demo CA", "not_after": "2027-01-20T00:00:00", "id": 42}],
        }
        status, result = self.post("/api/intake/preview", {**self.bundle, "sources": [source]})
        self.assertEqual(200, status)
        self.assertEqual(1, result["counts"]["out_of_scope"])
        self.assertEqual(1, result["counts"]["wildcards"])
        self.assertEqual(["preview.northstar.test"], [row["id"] for row in analyze(result["batch"])["assets"]])

    def test_cyclonedx_projection_keeps_package_facts_and_discards_other_metadata(self):
        source = {
            "kind": "cyclonedx", "asset": "api.northstar.test", "filename": "bom.json",
            "document": {"bomFormat": "CycloneDX", "specVersion": "1.6",
                         "metadata": {"other": "SHOULD_NOT_RETAIN"},
                         "components": [{"name": "demo-library", "version": "2.1.0", "purl": "pkg:npm/demo-library@2.1.0",
                                         "properties": [{"name": "private-note", "value": "SHOULD_NOT_RETAIN"}]}]},
        }
        status, result = self.post("/api/intake/preview", {**self.bundle, "sources": [source]})
        self.assertEqual(200, status)
        self.assertNotIn("SHOULD_NOT_RETAIN", json.dumps(result))
        code, _ = self.post("/api/snapshots", result["batch"])
        self.assertEqual(201, code)
        asset = self.store.state("import")["snapshot"]["assets"][0]
        self.assertEqual("npm/demo-library", asset["components"][0]["product"])
        self.assertEqual("2.1.0", asset["components"][0]["version"])

    def test_scope_errors_precede_normalization(self):
        status, result = self.post("/api/intake/preview", {
            **self.bundle, "sources": [{"kind": "openapi", "asset": "northstar.test.outside.test", "document": {}}],
        })
        self.assertEqual(422, status)
        self.assertIn("authorized scope", result["error"])
        self.assertIsNone(self.store.state("import")["snapshot"])

    def test_contract_and_gateway_evidence_remain_distinguishable(self):
        source = {
            "kind": "openapi", "asset": "northstar.test", "document": {
                "openapi": "3.0.4", "info": {"version": "1.0"}, "paths": {"/catalog": {"get": {}}},
            },
        }
        status, result = self.post("/api/intake/preview", {**self.bundle, "sources": [source]})
        self.assertEqual(200, status)
        batch = result["batch"]
        batch["observations"].append({
            "source": "gateway", "kind": "endpoint", "subject": "northstar.test",
            "data": {"protocol": "REST", "path": "/catalog", "method": "GET", "documented": False,
                     "auth": "Service identity", "exposure": "Partner"},
        })
        endpoint = analyze(batch)["endpoints"][0]
        self.assertEqual("Documented and observed", endpoint["basis"])
        self.assertEqual("Partner", endpoint["exposure"])
        self.assertEqual("Service identity", endpoint["auth"])
        self.assertEqual(["OBS-002"], endpoint["decisive_evidence"])

    def test_all_sources_validate_before_any_projected_batch_can_be_accepted(self):
        status, result = self.post("/api/intake/preview", {
            **self.bundle, "sources": [
                {"kind": "certificates", "document": [{"name_value": "www.northstar.test"}]},
                {"kind": "cyclonedx", "asset": "www.northstar.test", "document": {"bomFormat": "CycloneDX", "components": "bad"}},
            ],
        })
        self.assertEqual(422, status)
        self.assertNotIn("batch", result)
        self.assertIsNone(self.store.state("import")["snapshot"])

    def test_older_gateway_snapshots_are_read_with_their_observed_basis(self):
        batch = {
            **self.bundle, "schema": "atlas/v1",
            "observations": [{"kind": "endpoint", "source": "gateway", "subject": "www.northstar.test",
                              "data": {"protocol": "REST", "path": "/catalog", "method": "GET", "documented": True}}],
        }
        saved = analyze(batch)
        for route in saved["endpoints"]:
            route.pop("basis")
            route.pop("observed")
        with closing(sqlite3.connect(self.store.path)) as connection, connection:
            connection.execute("INSERT INTO snapshots VALUES (?, ?, ?, ?)", ("legacy", "import", batch["captured"], json.dumps(saved)))
        current = self.store.state("import")["snapshot"]["endpoints"][0]
        self.assertEqual("Documented and observed", current.get("basis"))


if __name__ == "__main__":
    unittest.main()
