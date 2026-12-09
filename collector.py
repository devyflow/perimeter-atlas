"""Validate retained exports or collect public DNS and CT evidence for one hostname."""

import argparse
import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from atlas import read_evidence, unwrap_batch
from engine import EvidenceError, analyze, host, text, timestamp, valid_scope


DNS_FEED = "https://dns.google/resolve"
CT_FEED = "https://api.certspotter.com/v1/issuances"
DNS_TYPES = {"A": 1, "AAAA": 28, "CNAME": 5}
MAX_FEED_BYTES = 1_000_000
MAX_PER_TYPE = 16
MAX_CERTIFICATES = 5


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch_public_json(url):
    address = urlsplit(url)
    if address._replace(query="").geturl() not in {DNS_FEED, CT_FEED}:
        raise ValueError("Discovery transport permits only the fixed public record feeds.")
    request = Request(url, headers={"Accept": "application/json", "User-Agent": "PerimeterAtlas-PublicEvidence/1.1"})
    with build_opener(NoRedirects).open(request, timeout=8) as response:
        data = response.read(MAX_FEED_BYTES + 1)
    if len(data) > MAX_FEED_BYTES:
        raise ValueError("Public evidence response exceeds its size limit.")
    return json.loads(data)


def _dns_records(name, kind, payload):
    if not isinstance(payload, dict) or type(payload.get("Status")) is not int or payload["Status"] not in (0, 3):
        raise ValueError("DNS provider returned no usable response.")
    if payload["Status"] == 3:
        return []
    answers = payload.get("Answer", [])
    if not isinstance(answers, list):
        raise ValueError("Expected DNS answer records.")
    values = set()
    for row in answers:
        if not isinstance(row, dict) or type(row.get("type")) is not int or row["type"] != DNS_TYPES[kind]:
            continue
        if host(row.get("name")) != name:
            continue
        value = host(row.get("data"))
        if not value or value == name:
            continue
        if kind != "CNAME":
            ip = ipaddress.ip_address(value) if _is_address(value) else None
            if not ip or ip.version != (4 if kind == "A" else 6) or not ip.is_global or ip.is_multicast or ip.is_reserved:
                continue
        elif _is_address(value):
            continue
        values.add(value)
    return [{"type": kind, "value": value, "provider": "Google Public DNS"} for value in sorted(values)[:MAX_PER_TYPE]]


def _is_address(value):
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _certificate_records(name, payload):
    if not isinstance(payload, list):
        raise ValueError("Expected public CT issuance records.")
    matched = {}
    for row in payload:
        if not isinstance(row, dict) or not isinstance(row.get("dns_names"), list):
            continue
        names = {value.rstrip(".").casefold() for value in row["dns_names"] if isinstance(value, str)}
        wildcard = name not in names
        if wildcard and "*." + name.partition(".")[2] not in names:
            continue
        record_id = row.get("id")
        expiry = row.get("not_after")
        if not isinstance(record_id, str) or not (record_id.isascii() and record_id.isdigit() and len(record_id) <= 32):
            continue
        if not isinstance(expiry, str) or len(expiry) > 45:
            continue
        try:
            timestamp(expiry)
        except EvidenceError:
            continue
        issuer = row.get("issuer")
        issuer = text(issuer.get("friendly_name"), 90) if isinstance(issuer, dict) else ""
        data = {"record_id": "certspotter:" + record_id, "expires": expiry, "coverage": "wildcard" if wildcard else "exact"}
        if issuer:
            data["issuer"] = issuer
        matched[record_id] = data
    return sorted(matched.values(), key=lambda row: (row["coverage"] != "wildcard", timestamp(row["expires"]), row["record_id"]),
                  reverse=True)[:MAX_CERTIFICATES]


def passive_discovery(hostname, organization, *, authorized=False, captured=None):
    if authorized is not True:
        raise EvidenceError("Pass --authorized to confirm permission to assess the exact hostname.")
    name = host(hostname)
    if not name or _is_address(name):
        raise EvidenceError("Discovery requires one exact DNS hostname.")
    organization = text(organization, 100)
    if not organization:
        raise EvidenceError("An organization name is required.")
    scope = valid_scope({"scope": {"roots": [name]}})
    captured = captured or datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    timestamp(captured)
    observations, unavailable, counts = [], [], dict.fromkeys((*DNS_TYPES, "CT"), 0)

    def collect(kind, url, normalize):
        try:
            return normalize(name, fetch_public_json(url))
        except (OSError, ValueError, RecursionError):  # Includes engine.EvidenceError from provider validation.
            unavailable.append(kind)
            return []

    for kind in DNS_TYPES:
        url = DNS_FEED + "?" + urlencode({"name": name, "type": kind, "edns_client_subnet": "0.0.0.0/0"})
        records = collect(kind, url, lambda host_name, payload: _dns_records(host_name, kind, payload))
        counts[kind] = len(records)
        for record in records:
            observations.append({"source": "dns", "kind": "dns", "subject": name, "at": captured,
                                 "evidence": f"Google Public DNS returned a {kind} record for {name}.", "data": record})

    ct_query = urlencode({"domain": name, "match_wildcards": "true", "expand": ["dns_names", "issuer"]}, doseq=True)
    certificates = collect("CT", CT_FEED + "?" + ct_query, _certificate_records)
    counts["CT"] = len(certificates)
    for record in certificates:
        coverage = "a wildcard covering the hostname" if record["coverage"] == "wildcard" else "the exact hostname"
        observations.append({"source": "certificate", "kind": "certificate", "subject": name, "at": captured,
                             "evidence": f"Cert Spotter public CT metadata lists {coverage}. Service reachability is unverified.",
                             "data": record})
    if not observations:
        raise EvidenceError("Public feeds returned no exact-name records for the authorized hostname.")
    batch = {"schema": "atlas/v1", "organization": organization, "label": "Live public DNS and CT evidence",
             "captured": captured, "scope": scope, "completeness": "partial", "observations": observations}
    receipt = {"hostname": name, "captured": captured, "records": counts, "unavailable": unavailable,
               "wildcard_certificates": sum(row["coverage"] == "wildcard" for row in certificates),
               "target_requests": 0}
    return archive_batch(batch, authorized=True), receipt


def archive_batch(payload, *, authorized=False):
    if authorized is not True:
        raise EvidenceError("Pass --authorized to confirm permission to use the retained evidence.")
    raw = unwrap_batch(payload)
    batch = {**raw, "completeness": "partial"}
    result = analyze(batch)
    if result["excluded"] or result["quarantined"]:
        raise EvidenceError("The archive contains out-of-scope or malformed evidence.")
    return {**batch, "scope": result["scope"]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", nargs="?", type=Path)
    parser.add_argument("--hostname", help="One authorized hostname for public DNS and CT lookup")
    parser.add_argument("--organization")
    parser.add_argument("--authorized", action="store_true")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    if bool(args.archive) == bool(args.hostname):
        parser.error("Provide either an archive file or --hostname.")
    try:
        if not args.authorized:
            raise EvidenceError("Pass --authorized to confirm permission to assess or use the evidence.")
        if args.hostname:
            batch, receipt = passive_discovery(args.hostname, args.organization, authorized=True)
            batch = {"batch": batch, "discovery": receipt}
        else:
            batch = archive_batch(read_evidence(args.archive), authorized=True)
        args.out.write_text(json.dumps(batch, indent=2) + "\n", encoding="utf-8", newline="\n")
    except (OSError, EvidenceError) as error:
        parser.exit(2, f"{error}\n")


if __name__ == "__main__":
    main()
