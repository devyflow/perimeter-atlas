import unittest

from engine import analyze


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
    def test_prefers_versioned_evidence_at_equal_strength(self):
        result = analyze(batch(component(""), component("2.4.1")))
        row = result["assets"][0]["components"][0]
        self.assertEqual("2.4.1", row["version"])
        self.assertFalse(row["conflict"])
