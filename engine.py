"""Evidence normalization, local ML, and defender-facing risk analysis."""

import ipaddress
import math
import random
import re
from collections import defaultdict
from datetime import date, datetime
from functools import lru_cache
from urllib.parse import unquote

from attribution import ownership_paths
from environment import ENVIRONMENTS, FOLDS, SEED, classify_environment, environment_report, evaluation_summary


SIGNAL_TYPES = {
    "registry": 1.00, "cloud": .91, "gateway": .88, "sbom": .90,
    "dns": .73, "certificate": .68, "http_metadata": .70,
    "service_inventory": .82, "historical_dns": .48, "openapi": .65, "graphql": .65, "wsdl": .65,
}
DOCUMENT_SOURCES = {"openapi", "graphql", "wsdl"}
HTTP_METHODS = frozenset(("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"))
ADMIN_TYPES = re.compile(r"\b(?:admin(?:istration|istrative)?|management console|control panel)\b", re.I)
ADMIN_SEGMENTS = {"admin", "administrator", "administration", "admin-console", "admin-panel", "admin-ui",
                  "management-console", "control-panel", "wp-admin"}
OWNERSHIP_THRESHOLD = .76
KINDS = {"dns", "certificate", "infrastructure", "component", "endpoint", "dependency", "profile"}
NAME = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,62}$")
VERSION = re.compile(r"^v?(\d{1,9}(?:\.\d{1,9}){0,4})([a-z(+~_\s-].*)?$", re.I)
PRERELEASE = re.compile(r"(?:^|[^a-z])(?:alpha|beta|rc)(?:\d|[^a-z]|$)", re.I)
DISTRO = re.compile(r"ubuntu|debian|centos|red[ -]?hat|rhel|fedora|alpine|suse|amzn", re.I)
COMPONENT = re.compile(r"[a-z0-9][a-z0-9._/@-]{0,100}", re.I)
PRODUCT_ALIASES = {
    "apache": "apache-http-server", "httpd": "apache-http-server",
    "apache/http_server": "apache-http-server", "generic/apache/http_server": "apache-http-server",
    "f5/nginx": "nginx", "nginx/nginx": "nginx", "generic/nginx/nginx": "nginx",
    "openbsd/openssh": "openssh", "generic/openbsd/openssh": "openssh",
    "openssl/openssl": "openssl", "generic/openssl/openssl": "openssl",
    "expressjs/express": "npm/express", "express": "npm/express",
    "palletsprojects/flask": "pypi/flask",
}


class EvidenceError(ValueError):
    """Invalid or incompatible batch input."""


def text(value, limit=160):
    return " ".join(value.split())[:limit] if isinstance(value, str) else ""


def host(value):
    value = text(value, 255).lower().rstrip(".")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return value if NAME.fullmatch(value) else ""


def timestamp(value):
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError
        return parsed
    except (AttributeError, TypeError, ValueError) as error:
        raise EvidenceError("Timestamp must be ISO 8601 with a timezone.") from error


def valid_date(value):
    try:
        return date.fromisoformat(value).isoformat()
    except (TypeError, ValueError):
        return ""


def score(value, low=0, high=1, default=None):
    if type(value) in (int, float) and low <= value <= high and math.isfinite(value):
        return float(value)
    return default


def rows(obj, key, limit):
    values = obj.get(key, [])
    if not isinstance(values, list) or len(values) > limit or any(not isinstance(x, dict) for x in values):
        raise EvidenceError(f"{key} must contain up to {limit} objects.")
    return values


def _version_parts(value):
    match = VERSION.fullmatch(text(value, 64))
    if not match:
        return None, ""
    parts = tuple(int(part) for part in match[1].split("."))
    return parts + (0,) * (5 - len(parts)), (match[2] or "").strip(" ()")


def normalized_version(value):
    return _version_parts(value)[0]


def product_key(value):
    value = text(value, 101).lower()
    return value if COMPONENT.fullmatch(value) else ""


def _fact_value(value):
    if type(value) is bool:
        return value
    value = text(value, 50).casefold()
    if value in {"true", "enabled"}:
        return True
    if value in {"false", "disabled"}:
        return False
    return value


def package_url_key(value):
    purl = text(value, 220).split("#", 1)[0].split("?", 1)[0]
    if not purl.startswith("pkg:") or "/" not in purl:
        return ""
    package = unquote(purl[4:])
    if package.rfind("@") > package.rfind("/"):
        package = package.rsplit("@", 1)[0]
    return product_key(package)


def canonical_product(value):
    value = text(value, 220).casefold()
    if value.startswith("pkg:"):
        value = package_url_key(value)
    elif value.startswith("cpe:"):
        fields = value.split(":")
        if fields[:2] == ["cpe", "2.3"] and len(fields) >= 5:
            value = "/".join(fields[3:5])
        elif fields[:1] == ["cpe"] and len(fields) >= 4 and fields[1] in {"/a", "/o", "/h"}:
            value = "/".join(fields[2:4])
    return product_key(PRODUCT_ALIASES.get(value, value))


def _attribution_features(sources):
    known_sources = set(sources)
    verified_fraction = len(known_sources & {"cloud", "gateway", "sbom", "service_inventory"})
    contextual_fraction = len(known_sources & {"dns", "certificate"})
    return (1, min(verified_fraction, 2), contextual_fraction, float("historical_dns" in known_sources), float("http_metadata" in known_sources))


def _logistic(features, weights):
    return 1 / (1 + math.exp(-sum(feature * weight for feature, weight in zip(features, weights))))


def _ownership_examples():
    rng = random.Random(SEED + 1)
    odds = {
        "cloud": (.52, .04), "gateway": (.48, .05), "service_inventory": (.63, .04), "sbom": (.29, .05),
        "dns": (.72, .65), "certificate": (.60, .50), "http_metadata": (.48, .52), "historical_dns": (.18, .47),
    }
    return tuple(
        (index % FOLDS, label, _attribution_features(family for family, rates in odds.items() if rng.random() < rates[1 - label]))
        for label in (1, 0)
        for index in range(110)
    )


def _train_attribution(rows):
    examples = [(features, label) for _, label, features in rows]
    weights = [0.0] * len(examples[0][0])
    for _ in range(350):
        gradient = [0.0] * len(weights)
        for features, label in examples:
            residual = label - _logistic(features, weights)
            gradient = [old + residual * x for old, x in zip(gradient, features)]
        weights = [w + .38 * (g / len(examples) - .025 * w) for w, g in zip(weights, gradient)]
    return tuple(weights)


OWNERSHIP_EXAMPLES = _ownership_examples()
ATTRIBUTION_WEIGHTS = _train_attribution(OWNERSHIP_EXAMPLES)


@lru_cache(maxsize=1)
def _ownership_report():
    labels = ("Ownership uncertain", "Ownership corroborated")
    predictions = []
    for fold in range(FOLDS):
        weights = _train_attribution(row for row in OWNERSHIP_EXAMPLES if row[0] != fold)
        for row_fold, label, features in OWNERSHIP_EXAMPLES:
            if row_fold != fold:
                continue
            probability = _logistic(features, weights)
            corroborated = probability >= OWNERSHIP_THRESHOLD
            confidence = probability if corroborated else 1 - probability
            predictions.append((fold, labels[label], labels[corroborated], confidence))
    return {
        "algorithm": "Logistic regression", "training_rows": len(OWNERSHIP_EXAMPLES),
        "seed": SEED + 1, "threshold": OWNERSHIP_THRESHOLD,
        **evaluation_summary(predictions, labels),
    }


def _observation_evidence(item, ref, captured):
    return {
        "id": ref,
        "source": text(item.get("source"), 32),
        "time": text(item.get("at"), 45) or captured,
        "summary": text(item.get("evidence"), 230) or f"Imported {item.get('kind', 'registry')} record",
    }


def valid_scope(batch):
    scope = batch.get("scope")
    if not isinstance(scope, dict):
        raise EvidenceError("A scope object with authorized roots or public addresses is required.")
    roots = scope.get("roots", [])
    addresses = scope.get("addresses", [])
    if not isinstance(roots, list) or not isinstance(addresses, list) or len(roots) + len(addresses) > 300:
        raise EvidenceError("Scope lists must contain at most 300 entries.")
    roots = [host(value) for value in roots]
    if any(not value or ":" in value or re.fullmatch(r"[\d.]+", value) for value in roots):
        raise EvidenceError("Every scope root must be an exact domain name.")
    allow_private = scope.get("allow_private", False)
    if type(allow_private) is not bool:
        raise EvidenceError("allow_private must be a boolean.")
    allowed_addresses = []
    for address in addresses:
        try:
            if not isinstance(address, str):
                raise ValueError
            parsed = ipaddress.ip_address(address)
        except (TypeError, ValueError) as error:
            raise EvidenceError("Scope addresses must be exact IP addresses.") from error
        non_global = not parsed.is_global or parsed.is_multicast or parsed.is_reserved or getattr(parsed, "is_site_local", False)
        if not allow_private and non_global:
            raise EvidenceError("Non-global scope addresses require allow_private: true.")
        allowed_addresses.append(str(parsed))
    if not roots and not allowed_addresses:
        raise EvidenceError("At least one authorized domain root or IP address is required.")
    return {"roots": sorted(set(roots)), "addresses": sorted(set(allowed_addresses)), **({"allow_private": True} if allow_private else {})}


def in_scope(name, scope):
    return name in scope["addresses"] or any(name == root or name.endswith("." + root) for root in scope["roots"])


def _keep_observation(records, key, data, reference, reliability):
    if key not in records:
        records[key] = {"data": data, "strength": reliability, "evidence": [reference], "primary_ref": reference}
    else:
        entry = records[key]
        entry["evidence"].append(reference)
        if reliability > entry["strength"]:
            entry["data"] = {**entry["data"], **data}
            entry["strength"] = reliability
            entry["primary_ref"] = reference


def _add_component(asset, row, ref, weight):
    product = canonical_product(row.get("product"))
    if not product:
        return
    version = text(row.get("version"), 64)
    qualifier = _version_parts(version)[1] or text(row.get("qualifier"), 36)
    component = {"product": product, "version": version, "qualifier": qualifier, "category": text(row.get("category"), 36) or "component"}
    asset["component_records"].setdefault(product, {})
    _keep_observation(asset["component_records"][product], version, component, ref, weight)


def _store_observation(asset, item, ref, scope):
    kind = item["kind"]
    data = item["data"]
    weight = SIGNAL_TYPES[item["source"]]
    if kind == "component":
        _add_component(asset, data, ref, weight)
    elif kind == "endpoint":
        route = text(data.get("path"), 200)
        if not route.startswith("/") or route.startswith("//") or "?" in route or "#" in route:
            return
        protocol = text(data.get("protocol"), 12).upper()
        method = text(data.get("method"), 10).upper()
        if protocol not in ("REST", "SOAP", "GRAPHQL") or method not in HTTP_METHODS:
            return
        key = f"{protocol} {method} {route}"
        endpoint = {
            "protocol": "GraphQL" if protocol == "GRAPHQL" else protocol,
            "method": method, "path": route, "version": text(data.get("version"), 40) or "Unknown",
            "auth": text(data.get("auth"), 65) or "Unknown",
            "documented": data.get("documented") is True,
            "observed": item["source"] not in DOCUMENT_SOURCES,
            "exposure": text(data.get("exposure"), 30) or "Unknown",
            "documentation": text(data.get("documentation"), 120),
        }
        records = asset["endpoint_records"]
        previous = records.get(key, {}).get("data", {})
        _keep_observation(records, key, endpoint, ref, weight)
        record = records[key]
        merged = record["data"]
        family = "observed_auth" if endpoint["observed"] else "documented_auth"
        candidates = record.setdefault("auth_candidates", {})
        strength = (_auth_state(endpoint["auth"]) != "unknown", weight)
        if family not in candidates or strength > candidates[family][0]:
            candidates[family] = (strength, endpoint["auth"], ref)
        observed_auth = candidates.get("observed_auth")
        documented_auth = candidates.get("documented_auth")
        selected = observed_auth if observed_auth and observed_auth[0][0] else documented_auth or observed_auth
        merged["auth"] = selected[1]
        merged["auth_basis"] = "Observed" if selected is observed_auth else "Contract"
        merged["auth_evidence"] = [selected[2]]
        merged["admin"] = bool(previous.get("admin") or (endpoint["observed"] and data.get("admin") is True))
        merged["documented"] = bool(previous.get("documented") or endpoint["documented"])
        merged["observed"] = bool(previous.get("observed") or endpoint["observed"])
        merged["documentation"] = merged["documentation"] or previous.get("documentation") or endpoint["documentation"]
    elif kind == "dependency":
        vendor = text(data.get("vendor"), 80)
        relation = text(data.get("relation"), 55)
        if vendor and relation:
            products = data.get("products", [])
            product_keys = {canonical_product(value) for value in products[:100]} if isinstance(products, list) else set()
            product_keys.add(canonical_product(data.get("product")))
            integrity = data.get("subresource_integrity")
            if type(integrity) is not bool:
                integrity = False if relation.casefold() == "third-party script (no integrity check)" else None
            _keep_observation(asset["dependency_records"], f"{vendor}|{relation}", {
                "vendor": vendor, "relation": relation, "category": text(data.get("category"), 60) or "Service",
                "criticality": score(data.get("criticality"), 1, 5, 3),
                "products": sorted(product_keys - {""}),
                "subresource_integrity": integrity,
            }, ref, weight)
    elif kind in ("dns", "certificate", "infrastructure"):
        fields = {
            "dns": ("type", "value", "provider"),
            "certificate": ("issuer", "expires", "fingerprint", "tls", "record_id"),
            "infrastructure": ("ip", "asn", "cloud", "ports", "tls", "cdn", "waf", "provider"),
        }[kind]
        display = {field: text(str(data[field]), 95) for field in fields if field in data}
        if kind == "certificate":
            if data.get("coverage") in ("wildcard", "exact"):
                display["coverage"] = data["coverage"]
            names = data.get("sans", [])
            if isinstance(names, list):
                display["sans"] = sorted({value for name in names[:200] if (value := host(name)) and in_scope(value, scope)})
                if not display["sans"]:
                    del display["sans"]
            issuer = display.get("issuer", "")
            if issuer:
                _environment_context(asset, "issuer", issuer, ref, weight)
        if display:
            identity = "|".join(display.get(field, "") for field in ("type", "value")) if kind == "dns" else display.get("record_id") or display.get("ip") or display.get("issuer") or "current"
            key = kind + "|" + identity
            _keep_observation(asset["infrastructure_records"], key, {"kind": kind, **display}, ref, weight)
    elif kind == "profile":
        title = text(data.get("page_title"), 160)
        for key, value in (("page_title", title), ("x_robots_tag", text(data.get("x_robots_tag"), 160))):
            if value:
                _environment_context(asset, key, value, ref, weight)
        if type(data.get("basic_auth")) is bool:
            _environment_context(asset, "basic_auth", data["basic_auth"], ref, weight)
        value = data.get("exposure")
        if value in ("Public", "Partner", "Private") and weight >= asset["profile_strength"] and asset["registry_exposure"] is None:
            asset["exposure"] = value
            asset["profile_strength"] = weight
            asset["exposure_evidence"] = [ref]
        if isinstance(data.get("facts"), dict):
            for key, value in data["facts"].items():
                key = product_key(key)
                if key and type(value) in (str, bool) and weight >= asset["fact_strength"].get(key, 0):
                    asset["facts"][key] = _fact_value(value)
                    asset["fact_strength"][key] = weight
                    asset["fact_evidence"][key] = ref


def _environment_context(asset, key, value, ref, weight):
    current = asset["environment_context"].get(key)
    if current is None or weight >= current["strength"]:
        asset["environment_context"][key] = {"value": value, "evidence": ref, "strength": weight}


def hosting_provider(name):
    """Recognize Vercel's assigned project hostname namespace."""
    label, _, suffix = name.partition(".")
    return "Vercel" if label and suffix == "vercel.app" else "Unknown"


def _new_asset(name, registry=None, reference=None):
    record = registry or {}
    visibility = record.get("exposure")
    return {
        "id": name, "name": name, "registered": registry is not None,
        "hosting_provider": hosting_provider(name),
        "owner": text(record.get("owner"), 90) or "Unassigned",
        "business": text(record.get("business"), 85) or "Ownership review",
        "type": text(record.get("type"), 42) or "Discovered asset",
        "criticality": score(record.get("criticality"), 1, 5, 2),
        "exposure": visibility if visibility in ("Public", "Partner", "Private") else "Unknown",
        "registry_exposure": visibility if visibility in ("Public", "Partner", "Private") else None,
        "exposure_evidence": [reference] if reference and visibility in ("Public", "Partner", "Private") else [],
        "profile_strength": 0, "environment_tag": record.get("environment"),
        "environment_context": {},
        "fact_strength": {}, "fact_evidence": {}, "facts": {},
        "component_records": {}, "endpoint_records": {}, "dependency_records": {}, "infrastructure_records": {},
        "sources": {"registry"} if registry is not None else set(),
        "evidence": [reference] if reference else [], "historical_only": registry is None,
    }


def _attribution(asset, path=None):
    if asset["registered"]:
        return {"confidence": 1, "status": "Registered", "signals": ["Named in owner registry"], "evidence": asset["evidence"][:1]}
    families = sorted(asset["sources"])
    source_confidence = _logistic(_attribution_features(families), ATTRIBUTION_WEIGHTS)
    confidence = round(min(.98, max(source_confidence, path["confidence"] if path else 0)), 3)
    if asset["historical_only"]:
        confidence = min(.55, confidence)
    status = "Corroborated shadow" if confidence >= OWNERSHIP_THRESHOLD else "Review ownership"
    attribution = {"confidence": confidence, "status": status, "signals": families, "evidence": asset["evidence"][:]}
    if path:
        attribution["path"] = {**path, "confidence": round(path["confidence"], 3)}
        if path["confidence"] >= source_confidence:
            attribution["evidence"] = path["evidence"]
    return attribution


def _source_confidence(refs, evidence):
    families = {evidence[ref]["source"] for ref in refs}
    return 1 - math.prod(1 - SIGNAL_TYPES[family] for family in sorted(families))


def _finish_asset(asset, evidence, ownership_path=None):
    hostname = asset["name"].rpartition(".")[0] or asset["name"]
    context = asset.pop("environment_context")
    asset["environment"] = classify_environment(hostname, asset.pop("environment_tag"), {key: row["value"] for key, row in context.items()})
    env_refs = asset["evidence"][:1]
    if asset["environment"]["model"] != "registry":
        env_refs += [row["evidence"] for row in context.values()]
    asset["environment"]["evidence"] = list(dict.fromkeys(env_refs))
    asset["attribution"] = _attribution(asset, ownership_path)
    asset["decisive_evidence"] = list(dict.fromkeys(
        asset["exposure_evidence"] + asset["attribution"]["evidence"] + asset["environment"]["evidence"]
    ))[:12]
    asset["sources"] = sorted(asset["sources"])
    for field in ("registry_exposure", "profile_strength"):
        asset.pop(field)
    asset["components"] = []
    for product, versions in sorted(asset.pop("component_records").items()):
        best = sorted(versions.values(), key=lambda row: (-row["strength"], not row["data"]["version"], row["data"]["version"]))
        head = best[0]
        conflict = any(row["strength"] >= head["strength"] - .15 and row["data"]["version"] for row in best[1:])
        confidence = _source_confidence(head["evidence"], evidence)
        asset["components"].append({
            **head["data"], "conflict": conflict, "alternatives": [row["data"]["version"] for row in best[1:]],
            "confidence": round(min(.52, confidence) if conflict else confidence, 2),
            "evidence": [ref for row in best for ref in row["evidence"]],
            "decisive_evidence": head["evidence"],
        })
    for key, output in (("endpoint", "endpoints"), ("dependency", "dependencies"), ("infrastructure", "infrastructure")):
        asset[output] = [
            {"id": identity, **record["data"], "confidence": round(_source_confidence(record["evidence"], evidence), 3),
             "evidence": record["evidence"], "decisive_evidence": [record["primary_ref"]]}
            for identity, record in sorted(asset.pop(key + "_records").items())
        ]
    for endpoint in asset["endpoints"]:
        endpoint["decisive_evidence"] = list(dict.fromkeys(endpoint.pop("auth_evidence") + endpoint["decisive_evidence"]))
        if endpoint["documented"]:
            endpoint["basis"] = "Documented and observed" if endpoint["observed"] else "Documented only"
        else:
            endpoint["basis"] = "Observed only"
    asset["evidence"] = sorted(set(asset["evidence"]))
    return asset


def _model_card():
    return {
        **environment_report(),
        "attribution": _ownership_report(),
        "rules": ["Registry fields override inferred labels. Unambiguous hostname cues use a fixed confidence of 75%.",
                  "Ownership links weaken with group size and traversal distance.", "Scope, applicability and risk use deterministic rules."],
        "learned": ["Environment classification learns token likelihoods.", "Ownership corroboration learns source-family weights."],
    }


def _observation_error(row):
    if not isinstance(row, dict):
        return "Expected an observation object."
    if not host(row.get("subject")):
        return "Invalid subject hostname or address."
    kind, source, data = row.get("kind"), row.get("source"), row.get("data")
    if not isinstance(kind, str) or kind not in KINDS:
        return "Unrecognized observation kind."
    if not isinstance(source, str) or source not in SIGNAL_TYPES:
        return "Unrecognized source family."
    if not isinstance(data, dict):
        return "Observation data must be an object."
    if row.get("at") is not None:
        try:
            timestamp(row["at"])
        except EvidenceError:
            return "Invalid observation timestamp."
    if kind == "endpoint":
        route = text(data.get("path"), 200)
        if (not route.startswith("/") or route.startswith("//") or "?" in route or "#" in route
                or text(data.get("protocol"), 12).upper() not in {"REST", "SOAP", "GRAPHQL"}
                or text(data.get("method"), 10).upper() not in HTTP_METHODS):
            return "Invalid endpoint path, protocol, or method."
    if kind == "component" and not canonical_product(data.get("product")):
        return "Invalid component product."
    if kind == "dependency" and (not text(data.get("vendor")) or not text(data.get("relation"))):
        return "Dependency must name a supplier and a relationship."
    return ""


def _quarantine(quarantined, collection, index, reason):
    quarantined.append({"collection": collection, "row": index, "reason": reason})


def _batch_records(batch, collection, limit):
    values = batch.get(collection, [])
    if not isinstance(values, list) or len(values) > limit:
        raise EvidenceError(f"{collection} must be a list containing at most {limit} rows.")
    return enumerate(values, 1)


def analyze(batch):
    if not isinstance(batch, dict) or batch.get("schema") != "atlas/v1":
        raise EvidenceError("Expected an atlas/v1 evidence batch.")
    org = text(batch.get("organization"), 100)
    captured = text(batch.get("captured"), 45)
    if not org:
        raise EvidenceError("An organization name is required.")
    timestamp(captured)
    scope = valid_scope(batch)
    evidence = {}
    assets = {}
    rejected = 0
    quarantined = []
    for index, row in _batch_records(batch, "registry", 1000):
        name = host(row.get("name")) if isinstance(row, dict) else ""
        if not name:
            _quarantine(quarantined, "registry", index, "Expected a registry row with a valid hostname or address.")
            continue
        if not in_scope(name, scope):
            rejected += 1
            continue
        if name in assets:
            _quarantine(quarantined, "registry", index, "Duplicate registry asset name.")
            continue
        if row.get("at") is not None:
            try:
                timestamp(row["at"])
            except EvidenceError:
                _quarantine(quarantined, "registry", index, "Invalid registry timestamp.")
                continue
        ref = f"REG-{index:03d}"
        evidence[ref] = _observation_evidence({**row, "source": "registry"}, ref, captured)
        assets[name] = _new_asset(name, row, ref)
    for index, row in _batch_records(batch, "observations", 4000):
        subject = host(row.get("subject")) if isinstance(row, dict) else ""
        if subject and not in_scope(subject, scope):
            rejected += 1
            continue
        error = _observation_error(row)
        if error:
            _quarantine(quarantined, "observations", index, error)
            continue
        ref = f"OBS-{index:03d}"
        evidence[ref] = _observation_evidence(row, ref, captured)
        asset = assets.setdefault(subject, _new_asset(subject))
        asset["sources"].add(row["source"])
        certificate_only = row["kind"] == "certificate" and not row["data"].get("tls")
        asset["historical_only"] &= row["source"] == "historical_dns" or certificate_only
        asset["evidence"].append(ref)
        _store_observation(asset, row, ref, scope)
    rejected += _import_boms(batch, assets, scope, evidence, captured, quarantined)
    return _analyze_finished(batch, org, captured, scope, rejected, quarantined, assets, evidence)


def _import_boms(batch, assets, scope, evidence, captured, quarantined):
    excluded = 0
    for index, entry in _batch_records(batch, "boms", 15):
        name = host(entry.get("asset")) if isinstance(entry, dict) else ""
        if not name:
            _quarantine(quarantined, "boms", index, "An SBOM needs an asset hostname or address.")
            continue
        if not in_scope(name, scope):
            excluded += 1
            continue
        bom = entry.get("document")
        if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX":
            _quarantine(quarantined, "boms", index, "Expected a CycloneDX JSON SBOM.")
            continue
        try:
            components = list(_batch_records(bom, "components", 300))
        except EvidenceError as error:
            _quarantine(quarantined, "boms", index, str(error))
            continue
        valid_components = []
        for component_index, component in components:
            if isinstance(component, dict):
                package = package_url_key(component.get("purl"))
                if not package:
                    name_field = text(component.get("name"), 49)
                    group = text(component.get("group"), 40) or "sbom"
                    package = product_key(f"{group}/{name_field}") if name_field else ""
                if package:
                    valid_components.append((package, component))
                    continue
            _quarantine(quarantined, f"boms[{index}].components", component_index, "Component needs a valid package identity.")
        if components and not valid_components:
            continue
        asset = assets.setdefault(name, _new_asset(name))
        asset["sources"].add("sbom")
        asset["historical_only"] = False
        ref = f"BOM-{index:03d}"
        asset["evidence"].append(ref)
        evidence[ref] = _observation_evidence({
            "source": "sbom", "kind": "component",
            "evidence": f"CycloneDX {text(bom.get('specVersion'), 12) or 'JSON'} inventory, {len(valid_components)} valid components",
        }, ref, captured)
        for package, component in valid_components:
            _add_component(asset, {"product": package, "version": component.get("version"), "category": "Open source"}, ref, .9)
            if product_key(package):
                _keep_observation(asset["dependency_records"], package + "|Open-source package", {
                    "vendor": package, "category": "Open-source component", "relation": "Open-source package",
                    "criticality": 3, "products": [canonical_product(package)],
                }, ref, .90)
    return excluded


def _advisories(batch, evidence, captured, quarantined):
    result = {}
    for index, row in _batch_records(batch, "advisories", 650):
        if not isinstance(row, dict):
            _quarantine(quarantined, "advisories", index, "Expected an advisory object.")
            continue
        identifier = text(row.get("id"), 40).upper()
        product = canonical_product(row.get("product"))
        if not re.fullmatch(r"(?:CVE-\d{4}-\d{4,9}|DEMO-[A-Z0-9-]{3,26})", identifier) or not product:
            _quarantine(quarantined, "advisories", index, "Advisory needs a recognized identifier and product key.")
            continue
        conditions = row.get("requires", {})
        if not isinstance(conditions, dict) or len(conditions) > 20 or any(not product_key(key) or type(value) not in (str, bool) for key, value in conditions.items()):
            _quarantine(quarantined, "advisories", index, "Invalid applicability conditions.")
            continue
        legacy_range = {key: row.get(key, "") for key in ("lower", "upper", "exact")}
        try:
            ranges = rows(row, "ranges", 32) if "ranges" in row else [legacy_range]
        except EvidenceError as error:
            _quarantine(quarantined, "advisories", index, str(error))
            continue
        if not ranges:
            _quarantine(quarantined, "advisories", index, "Advisory must declare at least one affected range.")
            continue
        ref = f"ADV-{index:03d}"
        evidence[ref] = _observation_evidence({
            "source": text(row.get("source"), 32) or "advisory",
            "evidence": text(row.get("evidence"), 230) or f"Imported advisory for {product}",
            "kind": "advisory",
        }, ref, captured)
        clause = {
            "ranges": [{
                **{key: text(interval.get(key), 64) for key in ("lower", "upper", "exact")},
                "lower_inclusive": interval.get("lower_inclusive", True),
                "upper_inclusive": interval.get("upper_inclusive", False),
            } for interval in ranges],
            "requires": {product_key(k): _fact_value(v) for k, v in conditions.items()},
            "evidence": [ref],
        }
        advisory = result.setdefault((identifier, product), {
            "id": identifier, "product": product, "title": text(row.get("title"), 120) or identifier,
            **{key: text(value, 64) for key, value in legacy_range.items()}, "requires": clause["requires"],
            "clauses": [], "evidence": [], "cvss": None, "epss": None, "kev": None, "score_date": "",
            "action": text(row.get("action"), 185) or "Check the vendor advisory and validate the recommended update.",
        })
        advisory["clauses"].append(clause)
        advisory["evidence"].append(ref)
        for key, maximum in (("cvss", 10), ("epss", 1)):
            value = score(row.get(key), 0, maximum)
            if value is not None:
                advisory[key] = value if advisory[key] is None else max(advisory[key], value)
        if type(row.get("kev")) is bool:
            advisory["kev"] = bool(advisory["kev"] or row["kev"])
        advisory["score_date"] = max(advisory["score_date"], valid_date(row.get("score_date")))
    return result.values()


def _range_match(seen, version, qualifier, interval):
    exact, lower, upper = (normalized_version(interval[key]) for key in ("exact", "lower", "upper"))
    inclusive_lower, inclusive_upper = (interval[key] for key in ("lower_inclusive", "upper_inclusive"))
    invalid = any(interval[key] and part is None for key, part in (("exact", exact), ("lower", lower), ("upper", upper)))
    if invalid or not any((exact, lower, upper)) or type(inclusive_lower) is not bool or type(inclusive_upper) is not bool:
        return None
    if lower and upper and (lower > upper or (lower == upper and not (inclusive_lower and inclusive_upper))):
        return None
    if exact and seen != exact or lower and seen < lower or upper and seen > upper:
        return False
    if any(seen == part and version.casefold() != interval[key].casefold()
           and (qualifier or _version_parts(interval[key])[1])
           for key, part in (("exact", exact), ("lower", lower), ("upper", upper))):
        return None
    return not (lower == seen and not inclusive_lower or upper == seen and not inclusive_upper)


def _applicability(asset, component, advisory):
    outcomes = [_clause_applicability(asset, component, clause) for clause in advisory["clauses"]]
    verdict, reason, refs, basis = min(outcomes, key=lambda outcome: ("Applicable", "Needs review", "Not applicable").index(outcome[0]))
    if verdict == "Not applicable":
        refs = [ref for _, _, evidence, _ in outcomes for ref in evidence]
        if any(outcome[3] != basis for outcome in outcomes):
            reason = "Recorded versions or prerequisites rule out every affected clause."
            basis = "multiple_exclusions"
    return verdict, reason, refs, basis


def _clause_applicability(asset, component, advisory):
    version_refs = component["decisive_evidence"] + advisory["evidence"]
    seen = normalized_version(component["version"])
    if component["conflict"]:
        return "Needs review", "Inventory sources report conflicting versions.", component["evidence"], "conflicting_versions"
    qualifier = component["qualifier"]
    matches = [_range_match(seen, component["version"], qualifier, interval) for interval in advisory["ranges"]] if seen is not None else []
    if matches and all(match is False for match in matches):
        return "Not applicable", "Observed version falls outside the recorded affected ranges.", version_refs, "outside_range"
    if PRERELEASE.search(qualifier):
        return "Needs review", "Pre-release version requires vendor-specific interpretation.", version_refs, "prerelease"
    if DISTRO.search(qualifier):
        return "Needs review", "distro may backport fixes", version_refs, "distro"
    if True not in matches:
        return "Needs review", "Version or advisory range requires vendor-specific interpretation.", version_refs, "uncertain_range"
    missing, weak, fact_refs = [], [], []
    for fact, expected in advisory["requires"].items():
        if fact not in asset["facts"]:
            missing.append(fact)
            continue
        fact_ref = asset["fact_evidence"][fact]
        fact_refs.append(fact_ref)
        if asset["fact_strength"][fact] < .80:
            weak.append(fact)
        elif asset["facts"][fact] != expected:
            return "Not applicable", f"Required applicability condition {fact} is explicitly absent.", [fact_ref, *advisory["evidence"]], "absent_prerequisite"
    if weak:
        return "Needs review", "Missing reliable context for " + ", ".join(weak + missing) + ".", fact_refs + version_refs, "missing_context"
    if missing:
        return "Needs review", "Missing context for " + ", ".join(missing) + ".", version_refs + fact_refs, "missing_context"
    if component["confidence"] < .72:
        return "Needs review", "Version evidence is below the corroboration threshold.", version_refs, "weak_version"
    return "Applicable", "Product, version bounds, and recorded preconditions agree.", version_refs + fact_refs, "affected"


def _priority(asset, component, advisory, verdict):
    if verdict == "Not applicable":
        return 0, {}
    parts = {
        "Severity": 28 * (advisory["cvss"] if advisory["cvss"] is not None else 5) / 10,
        "EPSS / KEV": 20 * max(advisory["epss"] if advisory["epss"] is not None else .15, float(advisory["kev"] is True)),
        "Exposure": {"Public": 18, "Partner": 11, "Private": 4}.get(asset["exposure"], 7),
        "Business criticality": 24 * asset["criticality"] / 5,
        "Evidence confidence": 10 * min(asset["attribution"]["confidence"], component["confidence"]),
    }
    total = sum(parts.values())
    if verdict == "Needs review":
        parts["Review adjustment"] = -.29 * total
        total += parts["Review adjustment"]
    if verdict == "Applicable" and advisory["kev"] is True and asset["exposure"] == "Public":
        if total < 90:
            parts["Public KEV floor"] = 90 - total
            total = 90
    displayed = {label: round(points, 1) for label, points in parts.items()}
    rounded = round(total)
    if adjustment := round(rounded - sum(displayed.values()), 1):
        displayed["Score rounding"] = adjustment
    return rounded, displayed


def _auth_state(value):
    """Interpret intake's contract labels and observed auth labels by prefix."""
    value = text(value, 65).casefold()
    if value.startswith(("none", "no auth", "unauthenticated", "anonymous", "public / none")):
        return "none"
    if not value or value.startswith(("unknown", "unspecified", "unverified", "not recorded", "optional")):
        return "unknown"
    return "declared"


def _posture_findings(asset, captured):
    name = asset["id"]
    attribution = asset["attribution"]["confidence"]
    public = asset["exposure"] == "Public"
    environment = asset["environment"]
    exposure_refs = asset["exposure_evidence"]
    results = []

    def add(code, title, reason, action, severity, confidence, refs, key="", verdict="Applicable", exposure=None):
        refs = list(dict.fromkeys(refs))
        if not refs:
            return
        advisory = {"cvss": None, "epss": 0, "kev": None}
        details = {**advisory, "cvss": severity}
        target = asset if exposure is None else {**asset, "exposure": exposure}
        risk, factors = _priority(target, {"confidence": confidence}, details, verdict)
        results.append({
            **advisory, "id": f"{name}|{code}|{key}", "advisory": code, "kind": "posture",
            "title": title, "asset": name, "product": "", "version": "",
            "verdict": verdict, "reason": reason, "action": action,
            "risk": risk, "factors": factors, "confidence": round(confidence, 3),
            "decisive_evidence": refs, "evidence": refs,
        })

    if public and environment["label"] in ENVIRONMENTS[1:]:
        add("POSTURE-NONPROD", "Public non-production asset",
            f"Public exposure is recorded and the asset is classified as {environment['label']}.",
            "Verify the business need and restrict access to the intended audience.",
            7, environment["confidence"], exposure_refs + environment.get("evidence", asset["evidence"][:1]),
            verdict="Applicable" if environment["model"] == "registry" else "Needs review")
    if not asset["registered"]:
        weak_ownership = attribution < OWNERSHIP_THRESHOLD
        reason = "Observed evidence has insufficient corroboration for registry ownership." if weak_ownership else "Corroborated observations identify an asset outside the registry."
        add("POSTURE-SHADOW", "Asset missing from registry", reason,
            "Assign an owner and reconcile the asset with the inventory.", 4 if weak_ownership else 3, attribution, asset["evidence"])
    if public and ADMIN_TYPES.search(asset["type"]):
        add("POSTURE-ADMIN", "Public administrative interface", "The asset is recorded as an administrative interface with public exposure.",
            "Restrict administrative access to an approved identity-aware entry point.", 8, attribution, exposure_refs)
    certificates = [row for row in asset["infrastructure"] if row["kind"] == "certificate" and row.get("expires")]
    for row in certificates:
        expiry = valid_date(row["expires"][:10])
        if not expiry:
            continue
        remaining = (date.fromisoformat(expiry) - timestamp(captured).date()).days
        if remaining <= 30:
            expired = remaining < 0
            add("POSTURE-CERTIFICATE", "Recorded certificate expired" if expired else "Certificate expires within 30 days",
                f"The recorded certificate expires on {expiry}.", "Check the served certificate and confirm renewal.",
                6 if expired else 4, row["confidence"], row["evidence"], row["id"],
                verdict="Applicable" if row.get("fingerprint") else "Needs review")
    for row in asset["infrastructure"]:
        match = re.fullmatch(r"(?:TLS\s*v?)?1(?:\.(\d+))?", row.get("tls", ""), re.I)
        if match and int(match[1] or 0) < 2:
            add("POSTURE-TLS", "Observed TLS below 1.2", f"An imported observation records {row['tls']}.",
                "Require TLS 1.2 or newer and confirm the service configuration.", 6, row["confidence"], row["evidence"], row["id"])
    for route in asset["endpoints"]:
        auth = _auth_state(route["auth"])
        if route["observed"] and (not route["documented"] or auth != "declared"):
            status = "has documented evidence" if route["documented"] else "is observed without a contract"
            contract_only = auth == "none" and route.get("auth_basis") == "Contract"
            title = "Endpoint with no authentication in its contract" if contract_only else (
                "Observed unauthenticated endpoint" if auth == "none" else
                "Authentication needs verification" if route["documented"] else "Undocumented observed endpoint")
            explanation = "The contract declares no authentication. Runtime authentication is unverified." if contract_only else (
                f"Authentication is {route['auth'].lower()}.")
            add("POSTURE-API-AUTH", title,
                f"{route['method']} {route['path']} {status}. {explanation}",
                "Document the route and verify its intended authentication policy.", 7, route["confidence"], route["evidence"], route["id"],
                verdict="Needs review" if auth == "unknown" or contract_only else "Applicable", exposure=route["exposure"])
        admin_route = route.get("admin") or ADMIN_SEGMENTS.intersection(unquote(route["path"]).casefold().split("/"))
        if route["observed"] and route["exposure"] == "Public" and admin_route:
            add("POSTURE-ADMIN", "Public administrative interface", f"An observation marks {route['path']} as public.",
                "Restrict administrative access to an approved identity-aware entry point.", 8, route["confidence"],
                route["evidence"], route["id"], exposure="Public")
    return results


def _analyze_finished(batch, org, captured, scope, rejected, quarantined, assets, evidence):
    strengths = {ref: SIGNAL_TYPES.get(record["source"], 0) for ref, record in evidence.items()}
    paths = ownership_paths(assets, strengths, scope)
    asset_list = [_finish_asset(asset, evidence, paths.get(asset["id"])) for asset in assets.values()]
    asset_list.sort(key=lambda asset: (-asset["criticality"], asset["id"]))
    advisories = defaultdict(list)
    for item in _advisories(batch, evidence, captured, quarantined):
        advisories[item["product"]].append(item)
    findings, endpoints, dependency_edges, infrastructure, impact_paths = [], [], [], [], []
    vendors = {}
    for asset in asset_list:
        name = asset["id"]
        applicable_components = {}
        findings.extend(_posture_findings(asset, captured))
        for component in asset["components"]:
            for advisory in advisories[component["product"]]:
                verdict, rationale, decisive, basis = _applicability(asset, component, advisory)
                priority, breakdown = _priority(asset, component, advisory, verdict)
                confidence = min(component["confidence"], asset["attribution"]["confidence"]) if verdict != "Needs review" else min(.55, component["confidence"], asset["attribution"]["confidence"])
                finding = {
                    **advisory, "id": f"{name}|{advisory['id']}|{component['product']}", "advisory": advisory["id"],
                    "ranges": [interval for clause in advisory["clauses"] for interval in clause["ranges"]],
                    "asset": name, "version": component["version"], "verdict": verdict, "reason": rationale, "applicability_basis": basis,
                    "risk": priority, "factors": breakdown, "confidence": round(confidence, 2),
                    "kind": "advisory", "urgent": advisory["kev"] is True and verdict == "Applicable" and asset["exposure"] == "Public",
                    "decisive_evidence": list(dict.fromkeys(decisive)),
                    "evidence": sorted(set(advisory["evidence"] + component["evidence"] + asset["evidence"])),
                }
                findings.append(finding)
                if verdict == "Applicable" and priority > applicable_components.get(component["product"], {}).get("risk", -1):
                    applicable_components[component["product"]] = finding
        asset.pop("fact_strength")
        for item in asset["endpoints"]:
            endpoints.append({**item, "id": f"{name}|{item['id']}", "asset": name, "environment": asset["environment"]["label"]})
        for item in asset["infrastructure"]:
            infrastructure.append({**item, "id": f"{name}|{item['id']}", "asset": name})
        for dependency in asset["dependencies"]:
            key = dependency["vendor"].casefold()
            group = "Open-source components" if dependency["category"] == "Open-source component" else "Vendors / SaaS"
            component_findings = [applicable_components[product] for product in dependency["products"] if product in applicable_components]
            component_risk = max((finding["risk"] for finding in component_findings), default=0)
            edge = {**dependency, "id": f"{name}|{dependency['id']}", "vendor_id": key, "asset": name,
                    "business": asset["business"], "component_risk": component_risk}
            dependency_edges.append(edge)
            vendor = vendors.setdefault(key, {
                "name": dependency["vendor"], "id": key, "category": dependency["category"], "group": group,
                "assets": set(), "impacts": set(), "evidence": set(), "decisive_evidence": set(),
                "confidence": 0, "risk": 0, "component_risk": 0, "missing_integrity_count": 0,
            })
            base_risk = int(9 * dependency["criticality"] + 6 * asset["criticality"])
            refs = list(dict.fromkeys(
                dependency["evidence"] + [ref for ref in asset["evidence"] if ref.startswith("REG-")]
                + [ref for finding in component_findings for ref in finding["decisive_evidence"]]
            ))
            impact = (
                f"A disruption at {dependency['vendor']} could affect {asset['business']} through {name}."
                if asset["registered"] else
                f"A disruption at {dependency['vendor']} could affect {name}; its business service is awaiting ownership review."
            )
            impact_paths.append({
                "id": edge["id"], "vendor_id": key, "vendor": dependency["vendor"], "asset": name,
                "business": asset["business"], "relation": dependency["relation"], "impact": impact,
                "component_risk": component_risk, "risk": max(base_risk, component_risk),
                "confidence": min(dependency["confidence"], asset["attribution"]["confidence"]),
                "evidence": refs, "decisive_evidence": refs,
            })
            vendor["assets"].add(name)
            vendor["impacts"].add(asset["business"])
            vendor["evidence"].update(refs)
            vendor["decisive_evidence"].update(dependency["evidence"])
            vendor["confidence"] = max(vendor["confidence"], dependency["confidence"])
            vendor["risk"] = max(vendor["risk"], base_risk)
            vendor["component_risk"] = max(vendor["component_risk"], component_risk)
            vendor["missing_integrity_count"] += int(dependency.get("subresource_integrity") is False)
    findings.sort(key=lambda item: (-item["risk"], not item.get("urgent", False), item["id"]))
    third_parties = []
    for vendor in vendors.values():
        for key in ("assets", "impacts", "evidence", "decisive_evidence"):
            vendor[key] = sorted(vendor[key])
        vendor["risk"] = max(vendor["component_risk"], min(100, vendor["risk"] + 7 * (len(vendor["assets"]) - 1)))
        third_parties.append(vendor)
    third_parties.sort(key=lambda item: (-item["risk"], item["name"]))
    impact_paths.sort(key=lambda item: (-item["risk"], item["id"]))
    return {
        "label": text(batch.get("label"), 80) or "Evidence snapshot",
        "organization": org, "captured": captured, "scope": scope, "demo": batch.get("demo") is True,
        "completeness": "full" if batch.get("completeness") == "full" and not quarantined else "partial",
        "excluded": rejected, "quarantined": quarantined,
        "assets": asset_list, "endpoints": endpoints, "infrastructure": infrastructure, "findings": findings,
        "third_parties": third_parties, "dependencies": dependency_edges, "evidence": evidence, "model": _model_card(),
        "attack_paths": impact_paths,
    }


def _change_impact(kind, previous, current, status):
    if status == "No longer seen":
        return 24, "Absent from the newer complete snapshot"
    if kind == "Finding" and current.get("kind") != "posture":
        before, after = previous.get("verdict"), current["verdict"]
        if before == "Applicable" and after == "Not applicable":
            reason = ("Applicable finding moved out of the affected range" if current.get("applicability_basis") == "outside_range"
                      else "Applicable finding is no longer applicable")
            return max(68, min(99, previous.get("risk", 0))), reason
        if after == "Applicable":
            if current.get("kev") is True and (previous.get("kev") is not True or before != after):
                return 100, "New applicable KEV finding"
            if before != after:
                return max(55, min(99, current["risk"])), "New applicable advisory finding"
            if current["risk"] > previous.get("risk", 0):
                return max(55, min(99, current["risk"])), "Applicable advisory priority increased"
        if current.get("kev") is True and previous.get("kev") is not True and after == "Needs review":
            return 73, "New KEV listing requires verification"
    if kind == "Finding" and status == "New":
        return current["risk"], f"New finding: {current['verdict']}"
    if kind == "Asset":
        def public_nonprod(asset):
            return asset.get("exposure") == "Public" and asset.get("environment", {}).get("label") in ENVIRONMENTS[1:]
        if public_nonprod(current) and not public_nonprod(previous):
            return 94, "New public non-production exposure"
        if current.get("exposure") == "Public" and previous.get("exposure") != "Public":
            return 78, "New public asset exposure"
    if kind == "API":
        def observed_no_auth(item):
            return bool(item) and item.get("observed", True) and _auth_state(item.get("auth")) == "none"
        public = current["exposure"] == "Public"
        contract = current.get("auth_basis") == "Contract"
        new_auth_evidence = (not observed_no_auth(previous) or (public and previous.get("exposure") != "Public")
                             or previous.get("auth_basis") == "Contract" and not contract)
        if observed_no_auth(current) and new_auth_evidence:
            if contract:
                return (82 if public else 63), "Observed API has no authentication in its contract"
            impact, description = {
                "Public": (92, "New public unauthenticated API exposure"),
                "Partner": (76, "New unauthenticated partner API"),
                "Private": (52, "New private unauthenticated API"),
            }.get(current["exposure"], (62, "Unauthenticated API observed with unverified exposure"))
            return impact, description
        if public and current.get("observed", True) and (previous.get("exposure") != "Public" or not previous.get("observed", True)):
            return 82, "New observed public API exposure"
        if status == "New":
            if not current.get("observed", True):
                return 30, "New API in documentation only"
            return {"Partner": 58, "Private": 40}.get(current["exposure"], 46), "New observed API"
    if kind == "Infrastructure" and current.get("kind") == "certificate":
        return 68, "Certificate observation added" if status == "New" else "Certificate observation changed"
    if status == "Changed" and kind in {"Technology", "API"}:
        label = "Software" if kind == "Technology" else "API"
        version = current.get("version")
        if version != previous.get("version") and version not in {"", None, "Unknown"}:
            return (54, f"{label} version changed") if previous.get("version") not in {"", None, "Unknown"} else (48, f"{label} version first recorded")
        if kind == "Technology" and previous and bool(current.get("conflict")) != bool(previous.get("conflict")):
            return 56, "Software version conflict detected" if current.get("conflict") else "Software version conflict cleared"
    return 35, "Inventory or evidence updated"


def changes_between(previous, current):
    if not previous:
        return []
    domains = (
        ("Asset", "assets", ("exposure", "owner", "business", "historical_only", "environment")),
        ("API", "endpoints", ("auth", "auth_basis", "basis", "exposure", "version", "observed")),
        ("Infrastructure", "infrastructure", ("value", "ip", "ports", "tls", "expires", "fingerprint")),
        ("Finding", "findings", ("verdict", "version", "risk", "kev")),
        ("Dependency", "dependencies", ("criticality", "relation", "business", "subresource_integrity")),
    )
    changes = []

    def value(record, field):
        return record.get(field, {}).get("label") if field == "environment" else record.get(field)

    def record_change(kind, status, identity, detail, earlier, latest):
        impact, reason = _change_impact(kind, earlier, latest, status)
        change = {"kind": kind, "status": status, "subject": identity, "detail": detail,
                  "evidence": latest.get("evidence", []), "impact": impact, "impact_reason": reason}
        if status == "No longer seen":
            change["previous_evidence"] = earlier.get("evidence", [])
        changes.append(change)

    for kind, key, tracked in domains:
        old = {row["id"]: row for row in previous[key]}
        new = {row["id"]: row for row in current[key]}
        for identity in sorted(new.keys() - old.keys()):
            record_change(kind, "New", identity, "First observed in this snapshot", {}, new[identity])
        for identity in sorted(new.keys() & old.keys()):
            updated = [field for field in tracked if value(new[identity], field) != value(old[identity], field)]
            if updated:
                record_change(kind, "Changed", identity, ", ".join(updated), old[identity], new[identity])
        if current["completeness"] == "full":
            for identity in sorted(old.keys() - new.keys()):
                record_change(kind, "No longer seen", identity, "Absent from the newer complete batch", old[identity], {})
    by_asset = [{(row["id"], component["product"]): component for row in snapshot["assets"] for component in row["components"]} for snapshot in (previous, current)]
    old, new = by_asset
    for asset, product in sorted(new.keys()):
        identity = (asset, product)
        before, after = old.get(identity), new[identity]
        if not before or before["version"] != after["version"] or before["conflict"] != after["conflict"]:
            if before and before["version"] == after["version"]:
                detail = "Conflicting version evidence detected" if after["conflict"] else "Conflicting version evidence cleared"
            elif before:
                detail = f"{before['version'] or 'Unknown'} → {after['version'] or 'Unknown'}"
            else:
                detail = f"Observed version {after['version'] or 'Unknown'}"
            record_change("Technology", "Changed" if before else "New", f"{asset}|{product}", detail, before or {}, after)
    return sorted(changes, key=lambda change: (-change["impact"], change["kind"], change["subject"]))
