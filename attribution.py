"""Trace ownership clues in imported observations without contacting assets."""

from collections import defaultdict
from heapq import heappop, heappush
from ipaddress import ip_address, ip_network
from math import sqrt
import re


RELIABILITY = {"shared certificate SAN": .95, "shared IP": .80, "shared netblock": .48,
               "shared CNAME": .75, "similar hostname": .52}
FULL_WEIGHT_GROUP_SIZE = 24
HOP_DECAY = .83
MAX_HOPS = 3
GENERIC = {"admin", "api", "app", "beta", "dev", "gateway", "int", "pre", "prod",
           "qa", "sandbox", "stage", "staging", "test", "uat", "www"}


def _address_groups(address):
    try:
        value = ip_address(address)
    except ValueError:
        return ()
    prefix = 24 if value.version == 4 else 64
    return ("shared IP", str(value)), ("shared netblock", str(ip_network(f"{value}/{prefix}", strict=False)))


def ownership_paths(assets, sources, scope):
    groups = defaultdict(dict)

    def add(feature, value, name, refs):
        if value:
            existing = groups[feature, value].setdefault(name, set())
            existing.update(refs)

    for name, asset in sorted(assets.items()):
        root = max((root for root in scope["roots"] if name.endswith("." + root)), key=len, default="")
        if root:
            label = name[:-(len(root) + 1)]
            for token in set(re.findall(r"[a-z]+", label)) - GENERIC:
                if len(token) >= 4:
                    add("similar hostname", (root, token), name, asset["evidence"][:1])
        for record in asset["infrastructure_records"].values():
            data, refs = record["data"], record["evidence"]
            if data.get("type", "").upper() == "CNAME":
                add("shared CNAME", data.get("value", "").lower().rstrip("."), name, refs)
            address = data.get("ip") or (data.get("value") if data.get("type", "").upper() in {"A", "AAAA"} else None)
            if address:
                for feature, value in _address_groups(address):
                    add(feature, value, name, refs)
            sans = data.get("sans") or []
            if sans and data.get("coverage") != "wildcard":
                identity = tuple(sorted({name, *sans}))
                for member in identity:
                    if member in assets:
                        add("shared certificate SAN", identity, member, refs)
    memberships = defaultdict(list)
    for group_id, ((feature, _), members) in enumerate(sorted(groups.items())):
        if len(members) < 2:
            continue
        weight = RELIABILITY[feature] * min(1, sqrt(FULL_WEIGHT_GROUP_SIZE / len(members)))
        members = {name: (refs, min((sources.get(ref, 0) for ref in refs), default=0))
                   for name, refs in sorted(members.items())}
        group = (group_id, feature, weight, members)
        for name in members:
            memberships[name].append(group)

    best, states, pending, expanded = {}, {}, [], set()
    for name, asset in sorted(assets.items()):
        if asset["registered"]:
            heappush(pending, (-1.0, 0, name, (name,), ()))
            states[name, 0] = 1.0
    while pending:
        negative, hops, name, nodes, steps = heappop(pending)
        confidence = -negative
        if confidence < states.get((name, hops), 0):
            continue
        if hops and confidence > best.get(name, {}).get("confidence", 0):
            seed_refs = assets[nodes[0]]["evidence"][:1]
            best[name] = {
                "confidence": confidence, "seed": nodes[0], "nodes": nodes, "steps": steps,
                "evidence": list(dict.fromkeys(seed_refs + [ref for step in steps for ref in step["evidence"]])),
            }
        if hops == MAX_HOPS:
            continue
        for group_id, feature, weight, members in memberships[name]:
            refs, strength = members[name]
            # At a given hop and reliability, the heap visits the strongest sender first.
            # Expand each shared group once for that sender class without materializing pairs.
            expansion = (group_id, hops, strength)
            if expansion in expanded:
                continue
            expanded.add(expansion)
            for neighbour, (other_refs, other_strength) in members.items():
                if neighbour in nodes or assets[neighbour]["registered"]:
                    continue
                link = weight * (.65 + .35 * min(strength, other_strength))
                next_confidence = confidence * link * (HOP_DECAY if hops else 1)
                if next_confidence <= states.get((neighbour, hops + 1), 0):
                    continue
                states[neighbour, hops + 1] = next_confidence
                step = {"from": name, "to": neighbour, "feature": feature, "evidence": sorted(refs | other_refs)}
                heappush(pending, (-next_confidence, hops + 1, neighbour, (*nodes, neighbour), (*steps, step)))
    return best
