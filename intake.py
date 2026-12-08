"""Project supported offline evidence exports into a minimal Atlas batch."""

import re

from engine import EvidenceError, HTTP_METHODS, host, in_scope, package_url_key, rows, text, timestamp, valid_scope


ROUTE = re.compile(r"/[a-zA-Z0-9_./~:{}%-]{0,199}")
SOURCES = {"openapi", "cyclonedx", "certificates"}


def intake_preview(payload):
    if not isinstance(payload, dict):
        raise EvidenceError("An intake request must contain a scope and file list.")
    scope = valid_scope(payload)
    organization = text(payload.get("organization"), 100)
    captured = text(payload.get("captured"), 45)
    if not organization:
        raise EvidenceError("Enter the organization name.")
    timestamp(captured)
    sources = rows(payload, "sources", 12)
    if not sources:
        raise EvidenceError("Add at least one supported export file.")
    batch = {
        "schema": "atlas/v1", "organization": organization, "scope": scope, "captured": captured,
        "label": text(payload.get("label"), 80) or "Evidence intake", "completeness": "partial",
        "observations": [], "boms": [],
    }
    counts = {"routes": 0, "packages": 0, "certificates": 0, "out_of_scope": 0, "wildcards": 0, "skipped": 0}
    seen_routes = set()
    seen_certs = set()
    for number, source in enumerate(sources, 1):
        kind = source.get("kind")
        if not isinstance(kind, str) or kind not in SOURCES:
            raise EvidenceError(f"Source {number} needs a supported format.")
        try:
            document = source.get("document")
            if kind == "certificates":
                _append_certificates(document, scope, batch["observations"], counts, seen_certs)
                continue
            asset = host(source.get("asset"))
            if not asset or not in_scope(asset, scope):
                raise EvidenceError("Assign this export to an asset in the authorized scope.")
            if kind == "openapi":
                _append_openapi(document, asset, batch["observations"], counts, seen_routes)
            else:
                _append_bom(document, asset, batch["boms"], counts)
        except EvidenceError as error:
            raise EvidenceError(f"Source {number} — {error}") from error
    if len(batch["observations"]) > 4000:
        raise EvidenceError("The preview exceeds 4,000 normalized observations. Split the files into smaller batches.")
    return {"batch": batch, "counts": counts}


def _append_openapi(document, asset, output, counts, seen):
    if not isinstance(document, dict) or not re.fullmatch(r"3\.[0-2]\.\d+", text(document.get("openapi"), 16)):
        raise EvidenceError("Upload an OpenAPI 3 JSON document.")
    paths = document.get("paths", {})
    if not isinstance(paths, dict) or len(paths) > 300:
        raise EvidenceError("OpenAPI paths must be an object with up to 300 entries.")
    info = document.get("info")
    version = text(info.get("version"), 40) if isinstance(info, dict) else ""
    for route, item in paths.items():
        if not isinstance(route, str) or route.startswith("//") or not ROUTE.fullmatch(route) or not isinstance(item, dict):
            counts["skipped"] += 1
            continue
        if "$ref" in item:
            counts["skipped"] += 1
        for name, operation in item.items():
            method = name.upper()
            if method not in HTTP_METHODS or not isinstance(operation, dict):
                continue
            if "$ref" in operation:
                counts["skipped"] += 1
                continue
            key = (asset, method, route)
            if key in seen:
                counts["skipped"] += 1
                continue
            seen.add(key)
            security = operation.get("security", document.get("security"))
            output.append({
                "source": "openapi", "kind": "endpoint", "subject": asset,
                "evidence": f"OpenAPI contract declares {method} {route}",
                "data": {"protocol": "REST", "method": method, "path": route, "version": version,
                         "auth": _declared_auth(security), "exposure": "Unknown",
                         "documented": True, "documentation": "Imported OpenAPI contract"},
            })
            counts["routes"] += 1


def _declared_auth(requirements):
    if not isinstance(requirements, list) or any(not isinstance(item, dict) for item in requirements):
        return "Unspecified in contract"
    if not requirements or not any(requirements):
        return "No authentication declared"
    return "Optional authentication declared" if {} in requirements else "Declared authentication"


def _append_bom(document, asset, output, counts):
    if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
        raise EvidenceError("Upload a CycloneDX JSON document.")
    cleaned = []
    for component in rows(document, "components", 300):
        name = text(component.get("name"), 49)
        package = package_url_key(component.get("purl"))
        if not name and not package:
            counts["skipped"] += 1
            continue
        item = {
            "name": name, "version": text(component.get("version"), 64),
            "group": text(component.get("group"), 40),
        }
        if package:
            item["purl"] = "pkg:" + package
        cleaned.append(item)
    output.append({"asset": asset, "document": {
        "bomFormat": "CycloneDX", "specVersion": text(document.get("specVersion"), 12), "components": cleaned,
    }})
    counts["packages"] += len(cleaned)


def _append_certificates(document, scope, output, counts, seen):
    if not isinstance(document, list) or len(document) > 500 or any(not isinstance(row, dict) for row in document):
        raise EvidenceError("Upload a JSON array with up to 500 certificate records.")
    for row in document:
        names = row.get("name_value", "")
        if not isinstance(names, str) or len(names) > 32000:
            raise EvidenceError("Certificate name_value must contain names separated by newlines.")
        values = sorted(set(names.split()))
        sans = [name for value in values if not value.startswith("*.") and (name := host(value)) and in_scope(name, scope)][:200]
        for value in values:
            if value.startswith("*."):
                counts["wildcards"] += 1
                continue
            name = host(value)
            if not name:
                counts["skipped"] += 1
                continue
            if not in_scope(name, scope):
                counts["out_of_scope"] += 1
                continue
            issuer = text(row.get("issuer_name"), 80)
            expiry = text(row.get("not_after"), 45)
            record = str(row["id"]) if type(row.get("id")) is int and 0 <= row["id"] <= 10**16 else ""
            identity = (name, record or (issuer, expiry))
            if identity in seen:
                counts["skipped"] += 1
                continue
            seen.add(identity)
            output.append({"source": "certificate", "kind": "certificate", "subject": name,
                           "evidence": f"Imported certificate record names {name}. Service reachability is unverified.",
                           "data": {"issuer": issuer, "expires": expiry, "sans": sans, **({"record_id": record} if record else {})}})
            counts["certificates"] += 1
