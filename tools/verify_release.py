"""Verify the published demo and offline collector fixture without network access."""

import hashlib
import ipaddress
import json
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __package__ in ("", None):
    sys.path.insert(0, str(ROOT))

from atlas import Snapshots, demo_views, read_evidence, unwrap_batch
from engine import analyze, in_scope
from tools.regen_collector_fixture import regenerate


DEMO_FIXTURES = {"baseline.json", "current.json", "next.json"}
COLLECTIONS = ("findings", "assets", "endpoints", "infrastructure", "dependencies", "third_parties", "attack_paths")
DOCUMENTATION_NETWORKS = tuple(ipaddress.ip_network(value) for value in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32",
))
SECRET = re.compile(r"AKIA[A-Z0-9]{16}|gh[pousr]_[a-zA-Z0-9]{20,}|-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----"
                    r"|(?:api[_-]key|access[_-]token|password|secret)\s*[:=]\s*[\"']?[a-zA-Z0-9_./+-]{12,}", re.I)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load_fixtures():
    paths = sorted((ROOT / "fixtures").glob("*.json"))
    require(DEMO_FIXTURES | {"collector-mocked.json"} <= {p.name for p in paths}, "A required fixture is missing.")
    return {p.name: read_evidence(p) for p in paths}


def labeled_batch(name, payload):
    batch = unwrap_batch(payload)
    if name in DEMO_FIXTURES:
        batch = {**batch, "demo": True}
    return batch


def verify_snapshot(snapshot):
    evidence = snapshot["evidence"]
    asset_ids = {row["id"] for row in snapshot["assets"]}
    vendor_ids = {row["id"] for row in snapshot["third_parties"]}
    for collection in COLLECTIONS:
        records = snapshot[collection]
        require(len({r["id"] for r in records}) == len(records), f"{collection}: duplicate id")
        for item in records:
            identity = item["id"]
            refs = item["evidence"]
            require(refs and set(refs) <= evidence.keys(), f"{identity}: unresolved or missing evidence")
            if "decisive_evidence" in item:
                require(item["decisive_evidence"] and set(item["decisive_evidence"]) <= evidence.keys(),
                        f"{identity}: unresolved or missing decisive evidence")
            confidence = item["attribution"]["confidence"] if collection == "assets" else item["confidence"]
            require(type(confidence) in (float, int) and 0 <= confidence <= 1, f"{identity}: invalid confidence")
            if collection == "assets" or "asset" in item:
                asset = identity if collection == "assets" else item["asset"]
                require(asset in asset_ids and in_scope(asset, snapshot["scope"]), f"{identity}: asset outside scope")
            if "risk" in item:
                require(type(item["risk"]) is int and 0 <= item["risk"] <= 100, f"{identity}: invalid risk")
            if item.get("verdict") == "Not applicable":
                require(item["risk"] == 0 and item["reason"].strip(), f"{identity}: invalid exclusion")
            if collection == "findings":
                require(abs(sum(item["factors"].values()) - item["risk"]) < .000001,
                        f"{identity}: displayed factors do not add up")
            if collection == "attack_paths":
                impact = item["impact"]
                require(item["vendor_id"] in vendor_ids and item["vendor"] and item["business"], f"{identity}: incomplete path")
                require(impact.endswith(".") and not re.search(r"[.!?]\s+[A-Z]", impact), f"{identity}: expected one impact sentence")
    scores = [item["risk"] for item in snapshot["findings"]]
    require(scores == sorted(scores, reverse=True), "Findings are not descending by score.")


def synthetic_names(batch):
    scope = batch["scope"]
    yield from scope.get("roots", [])
    yield from scope.get("addresses", [])
    yield from (row["name"] for row in batch.get("registry", []))
    yield from (row["asset"] for row in batch.get("boms", []))
    for row in batch["observations"]:
        yield row["subject"]
        data = row["data"]
        if row["kind"] == "dns" and data.get("type", "").upper() in {"A", "AAAA", "CNAME", "MX", "NS", "PTR"}:
            yield data["value"]
        if "ip" in data:
            yield data["ip"]
        if isinstance(data.get("sans"), list):
            yield from data["sans"]


def verify_fixture_content(name, batch):
    for value in synthetic_names(batch):
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            require(value.casefold().rstrip(".").endswith((".test", ".example")), f"{name}: non-synthetic hostname {value}")
        else:
            require(any(address in network for network in DOCUMENTATION_NETWORKS), f"{name}: non-documentation IP {value}")
    text = (ROOT / "fixtures" / name).read_text(encoding="utf-8")
    require(not SECRET.search(text), f"{name}: secret-like value in fixture")


def verify_fixtures():
    for name, payload in load_fixtures().items():
        batch = labeled_batch(name, payload)
        try:
            result = analyze(batch)
            require(not result["excluded"] and not result["quarantined"], "Unexpected excluded or quarantined row")
            verify_snapshot(result)
            verify_fixture_content(name, batch)
            require(result == analyze(batch), "Non-deterministic analysis")
            with tempfile.TemporaryDirectory() as directory:
                store = Snapshots(Path(directory) / "verify.sqlite")
                first = store.add(batch, demo=batch.get("demo") is True)
                second = store.add(batch, demo=batch.get("demo") is True)
                require(first["created"] and not second["created"] and first["id"] == second["id"], "Non-idempotent import")
        except (ValueError, KeyError, TypeError) as error:
            raise ValueError(f"{name}: {error}") from error


def verify_demo():
    for tag, view in demo_views().items():
        require(view["snapshot"]["demo"] is True and view["previous"]["demo"] is True, f"{tag}: missing synthetic flag")
        impacts = [item["impact"] for item in view["changes"]]
        require(impacts == sorted(impacts, reverse=True), f"{tag}: changes are not descending by impact")


def verify_quarantine():
    batch = load_fixtures()["current.json"]
    damaged = {**batch, "observations": [None, *batch["observations"]]}
    result = analyze(damaged)
    quarantine = result["quarantined"]
    require(len(quarantine) == 1 and quarantine[0]["row"] == 1 and quarantine[0]["reason"], "Malformed observation was not quarantined")
    require(result["completeness"] == "partial" and len(result["assets"]) == len(analyze(batch)["assets"]),
            "A bad row disrupted the remaining observations")


def verify_collector():
    payload = load_fixtures()["collector-mocked.json"]
    require(payload["synthetic"] is True, "Collector fixture lacks synthetic flag")
    expected = hashlib.sha256((ROOT / "collector.py").read_bytes()).hexdigest()
    require(payload.get("collector_sha256") == expected, "Collector SHA changed. Run python -B tools/regen_collector_fixture.py.")
    require(payload == regenerate(), "Collector fixture differs from its archive. Run python -B tools/regen_collector_fixture.py.")


def discovery_proof():
    path = ROOT / "docs/evidence/2026-12-09-discovery.json"
    bundle = read_evidence(path)
    receipt = bundle["discovery"]
    with tempfile.TemporaryDirectory() as directory:
        store = Snapshots(Path(directory) / "discovery.sqlite3")
        require(store.add(bundle)["created"] and not store.add(bundle)["created"], "Discovery import must be idempotent")
        view = store.state("import")
    snapshot = view["snapshot"]
    asset, = snapshot["assets"]
    require(asset["id"] == receipt["hostname"] and snapshot["captured"] == receipt["captured"], "Discovery subject or date mismatch")
    counts = dict.fromkeys(("A", "AAAA", "CNAME", "CT"), 0)
    wildcards = 0
    for row in snapshot["infrastructure"]:
        if row["kind"] == "dns":
            counts[row["type"]] += 1
        elif row["kind"] == "certificate":
            counts["CT"] += 1
            wildcards += row.get("coverage") == "wildcard"
    require(counts == receipt["records"] and wildcards == receipt["wildcard_certificates"], "Provider record count mismatch")
    validation = {
        "observations": sum(ref.startswith("OBS-") for ref in snapshot["evidence"]),
        "excluded": snapshot["excluded"], "quarantined": len(snapshot["quarantined"]), "snapshots": len(view["timeline"]),
        "exposure": asset["exposure"], "hosting_provider": asset["hosting_provider"], "ownership": asset["attribution"]["status"],
        "owner": asset["owner"],
    }
    return {"source": "public-dns-and-ct", **receipt, "validation": validation,
            "bundle_sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def verify_discovery_proof():
    require(discovery_proof() == read_evidence(ROOT / "web/discovery-proof.json"), "Published discovery receipt differs from capture replay")


CHECKS = {
    "Fixture provenance, scope, IDs, paths, score math, determinism and idempotence": verify_fixtures,
    "Synthetic demo flags and impact ordering": verify_demo,
    "Malformed row quarantine": verify_quarantine,
    "Offline collector SHA and fixture regeneration": verify_collector,
    "Dated discovery bundle, attribution and import receipt": verify_discovery_proof,
}


def main():
    failures = 0
    print("| Check | Result |")
    print("| --- | --- |")
    for label, check in CHECKS.items():
        try:
            check()
        except (OSError, ValueError, KeyError, TypeError) as error:
            failures += 1
            print(f"| {label} | FAIL: {str(error).replace('|', '/')} |")
        else:
            print(f"| {label} | PASS |")
    return int(failures > 0)


if __name__ == "__main__":
    if sys.argv[1:] == ["--discovery-proof"]:
        print(json.dumps(discovery_proof(), indent=2))
        sys.exit(0)
    sys.exit(main())
