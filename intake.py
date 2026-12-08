"""Project supported offline evidence exports into a minimal Atlas batch."""

import json
import re
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

from engine import EvidenceError, HTTP_METHODS, host, in_scope, package_url_key, rows, text, timestamp, valid_scope


ROUTE = re.compile(r"/[a-zA-Z0-9_./~:{}%-]{0,199}")
SOURCES = {"openapi", "swagger", "graphql", "wsdl", "cyclonedx", "certificates"}
MAX_DOCUMENT = 1_000_000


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
            serialized = document if isinstance(document, str) else json.dumps(document, ensure_ascii=False)
            if len(serialized.encode("utf-8")) > MAX_DOCUMENT:
                raise EvidenceError("Each export is limited to 1 MB.")
            if kind == "certificates":
                _append_certificates(document, scope, batch["observations"], counts, seen_certs)
                continue
            asset = host(source.get("asset"))
            if not asset or not in_scope(asset, scope):
                raise EvidenceError("Assign this export to an asset in the authorized scope.")
            if kind in {"openapi", "swagger"}:
                _append_openapi(document, asset, batch["observations"], counts, seen_routes)
            elif kind == "graphql":
                _append_graphql(document, asset, batch["observations"], counts, seen_routes, source.get("path", "/graphql"))
            elif kind == "wsdl":
                _append_wsdl(document, asset, batch["observations"], counts, seen_routes)
            else:
                _append_bom(document, asset, batch["boms"], counts)
        except EvidenceError as error:
            raise EvidenceError(f"Source {number} — {error}") from error
    if len(batch["observations"]) > 4000:
        raise EvidenceError("The preview exceeds 4,000 normalized observations. Split the files into smaller batches.")
    return {"batch": batch, "counts": counts}


def _append_openapi(document, asset, output, counts, seen):
    swagger = isinstance(document, dict) and document.get("swagger") == "2.0"
    if not isinstance(document, dict) or not (swagger or re.fullmatch(r"3\.[0-2]\.\d+", text(document.get("openapi"), 16))):
        raise EvidenceError("Upload an OpenAPI 3 or Swagger 2.0 JSON document.")
    paths = document.get("paths", {})
    if not isinstance(paths, dict) or len(paths) > 300:
        raise EvidenceError("OpenAPI paths must be an object with up to 300 entries.")
    info = document.get("info")
    version = text(info.get("version"), 40) if isinstance(info, dict) else ""
    components = document.get("components")
    schemes = document.get("securityDefinitions") if swagger else components.get("securitySchemes") if isinstance(components, dict) else {}
    base_path = (document.get("basePath") or "/") if swagger else "/"
    if not _route(base_path):
        raise EvidenceError("Swagger basePath must be a relative API path.")
    label = "Swagger 2.0" if swagger else "OpenAPI"
    for route, item in paths.items():
        if not _route(route) or not isinstance(item, dict):
            counts["skipped"] += 1
            continue
        route = base_path.rstrip("/") + route
        if not _route(route):
            counts["skipped"] += 1
            continue
        if "$ref" in item:
            counts["skipped"] += 1
        for name, operation in item.items():
            method = name.upper() if isinstance(name, str) else ""
            if method not in HTTP_METHODS or not isinstance(operation, dict):
                continue
            if "$ref" in operation:
                counts["skipped"] += 1
                continue
            security = operation.get("security", document.get("security"))
            _contract_route(asset, "REST", method, route, "openapi", label, version, _declared_auth(security, schemes),
                            f"{label} contract declares {method} {route}", output, counts, seen)


def _declared_auth(requirements, schemes):
    if not isinstance(requirements, list) or any(not isinstance(item, dict) for item in requirements):
        return "Unspecified in contract"
    if not requirements or not any(requirements):
        return "No authentication declared"
    types = set()
    if isinstance(schemes, dict):
        for name in {key for rule in requirements for key in rule}:
            scheme = schemes.get(name)
            if not isinstance(scheme, dict):
                continue
            kind = text(scheme.get("type"), 24).casefold()
            known = {"oauth2": "OAuth2", "apikey": "API key", "basic": "HTTP Basic",
                     "mutualtls": "mTLS", "openidconnect": "OpenID Connect"}
            resolved = known.get(kind)
            if kind == "http":
                resolved = {"basic": "HTTP Basic", "bearer": "HTTP Bearer"}.get(text(scheme.get("scheme"), 24).casefold(), "HTTP authentication")
            if resolved:
                types.add(resolved)
    if not types:
        return "Optional authentication declared" if {} in requirements else "Declared authentication"
    return ("Optional " if {} in requirements else "") + " / ".join(sorted(types))


def _route(value):
    return isinstance(value, str) and not value.startswith("//") and ROUTE.fullmatch(value)


def _contract_route(asset, protocol, method, route, source, label, version, auth, evidence, output, counts, seen):
    key = (asset, protocol, method, route)
    if key in seen:
        counts["skipped"] += 1
        return
    seen.add(key)
    output.append({
        "source": source, "kind": "endpoint", "subject": asset, "evidence": evidence,
        "data": {"protocol": protocol, "method": method, "path": route, "version": version, "auth": auth,
                 "exposure": "Unknown", "documented": True, "documentation": f"Imported {label} contract"},
    })
    counts["routes"] += 1


def _append_graphql(document, asset, output, counts, seen, route):
    if not isinstance(document, dict) or not _route(route):
        raise EvidenceError("Provide GraphQL introspection JSON and a relative endpoint path.")
    envelope = document.get("data", document)
    schema = envelope.get("__schema") if isinstance(envelope, dict) else None
    if not isinstance(schema, dict):
        raise EvidenceError("GraphQL introspection must contain __schema.")
    operations = []
    for key in ("queryType", "mutationType", "subscriptionType"):
        item = schema.get(key)
        name = text(item.get("name"), 80) if isinstance(item, dict) else ""
        if re.fullmatch(r"[_A-Za-z][_0-9A-Za-z]*", name):
            operations.append(name)
    if not operations:
        raise EvidenceError("GraphQL introspection has no named root operation types.")
    _contract_route(asset, "GraphQL", "POST", route, "graphql", "GraphQL introspection", "", "Unspecified in contract",
                    "GraphQL introspection declares root types " + ", ".join(operations), output, counts, seen)


def _append_wsdl(document, asset, output, counts, seen):
    if not isinstance(document, str) or not document.strip() or "\0" in document:
        raise EvidenceError("Upload a UTF-8 WSDL XML document.")
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", document, re.I):
        raise EvidenceError("WSDL document types and entities are prohibited.")
    try:
        root = ET.fromstring(document)
    except (ET.ParseError, ValueError) as error:
        raise EvidenceError("WSDL XML could not be parsed.") from error
    wsdl1, wsdl2 = "{http://schemas.xmlsoap.org/wsdl/}", "{http://www.w3.org/ns/wsdl}"
    if root.tag not in {wsdl1 + "definitions", wsdl2 + "description"}:
        raise EvidenceError("Upload a WSDL 1.1 or 2.0 service description.")
    endpoint_tags = {"{http://schemas.xmlsoap.org/wsdl/soap/}address", "{http://schemas.xmlsoap.org/wsdl/soap12/}address", wsdl2 + "endpoint"}
    addresses = [node.get("location") or node.get("address") or "" for node in root.iter() if node.tag in endpoint_tags]
    if len(addresses) > 300:
        raise EvidenceError("WSDL may declare up to 300 service addresses.")
    for address in addresses:
        try:
            location = urlsplit(address)
            hostname = host(location.hostname)
        except ValueError:
            hostname = ""
        if hostname != asset:
            counts["out_of_scope"] += 1
            continue
        route = location.path or "/"
        if location.scheme not in {"http", "https"} or location.username or location.password or location.query or location.fragment or not _route(route):
            counts["skipped"] += 1
            continue
        _contract_route(asset, "SOAP", "POST", route, "wsdl", "WSDL", "", "Unspecified in contract",
                        f"WSDL declares the SOAP service address {route}", output, counts, seen)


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
