"use strict";

// Vercel analyzes submitted evidence in a stateless function. History belongs to this tab.
window.atlasHosting = (() => {
  const storageKey = "perimeter-atlas-hosted-snapshots-v1";
  const demoKey = "perimeter-atlas-hosted-followup-v1";
  const tracks = [
    ["Asset", "assets", ["exposure", "owner", "business", "historical_only", "environment"]],
    ["API", "endpoints", ["auth", "auth_basis", "basis", "exposure", "version", "observed"]],
    ["Infrastructure", "infrastructure", ["value", "ip", "ports", "tls", "expires", "fingerprint"]],
    ["Finding", "findings", ["verdict", "version", "risk", "kev"]],
    ["Dependency", "dependencies", ["criticality", "relation", "business", "subresource_integrity"]],
  ];
  let history = [];
  let historyRevision = 0;
  let advanced = false;
  let demoData;
  try {
    const stored = JSON.parse(sessionStorage.getItem(storageKey) || "[]");
    if (Array.isArray(stored)) history = stored;
    advanced = sessionStorage.getItem(demoKey) === "yes";
  } catch {}

  function reply(value, status = 200) {
    return new Response(JSON.stringify(value), {
      status, headers: {"Content-Type": "application/json", "Cache-Control": "no-store"},
    });
  }

  function changeImpact(kind, status, previous, current) {
    if (status === "No longer seen") return [24, "Absent from the newer complete snapshot"];
    if (kind === "Finding" && current.kind !== "posture") {
      const before = previous.verdict, after = current.verdict;
      if (before === "Applicable" && after === "Not applicable") {
        const reason = current.applicability_basis === "outside_range" ?
          "Applicable finding moved out of the affected range" : "Applicable finding is no longer applicable";
        return [Math.max(68, Math.min(99, previous.risk ?? 0)), reason];
      }
      if (after === "Applicable") {
        if (current.kev === true && (previous.kev !== true || before !== after)) return [100, "New applicable KEV finding"];
        const score = Math.max(55, Math.min(99, current.risk));
        if (before !== after) return [score, "New applicable advisory finding"];
        if (current.risk > (previous.risk ?? 0)) return [score, "Applicable advisory priority increased"];
      }
      if (current.kev === true && previous.kev !== true && after === "Needs review") return [73, "New KEV listing requires verification"];
    }
    if (kind === "Finding" && status === "New") return [current.risk, "New finding: " + current.verdict];
    const nonprod = item => item.exposure === "Public" && ["UAT", "QA", "Development", "Testing", "Sandbox"].includes(item.environment?.label);
    if (kind === "Asset" && nonprod(current) && !nonprod(previous)) return [94, "New public non-production exposure"];
    if (kind === "Asset" && current.exposure === "Public" && previous.exposure !== "Public") return [78, "New public asset exposure"];
    if (kind === "API") {
      const noAuth = item => item.observed !== false && /^(none|no auth|unauthenticated|anonymous|public \/ none)/i.test(item.auth?.trim() || "");
      const isPublic = current.exposure === "Public", contract = current.auth_basis === "Contract";
      const newAuthEvidence = !noAuth(previous) || isPublic && previous.exposure !== "Public" ||
        previous.auth_basis === "Contract" && !contract;
      if (noAuth(current) && newAuthEvidence) {
        if (contract) return [isPublic ? 82 : 63, "Observed API has no authentication in its contract"];
        return {
          Public: [92, "New public unauthenticated API exposure"],
          Partner: [76, "New unauthenticated partner API"],
          Private: [52, "New private unauthenticated API"],
        }[current.exposure] || [62, "Unauthenticated API observed with unverified exposure"];
      }
      if (isPublic && current.observed !== false && (previous.exposure !== "Public" || previous.observed === false)) {
        return [82, "New observed public API exposure"];
      }
      if (status === "New") {
        if (current.observed === false) return [30, "New API in documentation only"];
        return [({Partner: 58, Private: 40})[current.exposure] ?? 46, "New observed API"];
      }
    }
    if (kind === "Infrastructure" && current.kind === "certificate") {
      return [68, status === "New" ? "Certificate observation added" : "Certificate observation changed"];
    }
    if (status === "Changed" && (kind === "Technology" || kind === "API")) {
      const label = kind === "Technology" ? "Software" : "API";
      const known = version => version != null && version !== "" && version !== "Unknown";
      if (current.version !== previous.version && known(current.version)) {
        return known(previous.version) ? [54, label + " version changed"] : [48, label + " version first recorded"];
      }
      if (kind === "Technology" && status === "Changed" && Boolean(current.conflict) !== Boolean(previous.conflict)) {
        return [56, current.conflict ? "Software version conflict detected" : "Software version conflict cleared"];
      }
    }
    return [35, "Inventory or evidence updated"];
  }

  function makeChange(kind, status, subject, detail, previous = {}, current = {}) {
    const [impact, impact_reason] = changeImpact(kind, status, previous, current);
    return {kind, status, subject, detail, evidence: current.evidence || [], impact, impact_reason,
      previous_evidence: status === "No longer seen" ? previous.evidence || [] : undefined};
  }

  function changes(prior, current) {
    if (!prior) return [];
    const results = [];
    for (const [kind, key, tracked] of tracks) {
      const old = new Map(prior[key].map(row => [row.id, row]));
      const newer = new Map(current[key].map(row => [row.id, row]));
      for (const id of [...newer.keys()].sort()) {
        if (!old.has(id)) results.push(makeChange(kind, "New", id, "First observed in this snapshot", {}, newer.get(id)));
      }
      for (const id of [...newer.keys()].sort()) {
        const earlier = old.get(id);
        if (!earlier) continue;
        const current = newer.get(id);
        const value = (record, field) => field === "environment" ? record.environment?.label : record[field];
        const updated = tracked.filter(field => value(current, field) !== value(earlier, field));
        if (updated.length) results.push(makeChange(kind, "Changed", id, updated.join(", "), earlier, current));
      }
      if (current.completeness === "full") {
        for (const id of [...old.keys()].sort()) {
          if (!newer.has(id)) results.push(makeChange(kind, "No longer seen", id, "Absent from the newer complete batch", old.get(id)));
        }
      }
    }
    const components = input => new Map(input.assets.flatMap(asset => asset.components.map(component => [asset.id + "|" + component.product, component])));
    const oldComponents = components(prior);
    const newComponents = components(current);
    for (const id of [...newComponents.keys()].sort()) {
      const earlier = oldComponents.get(id);
      const current = newComponents.get(id);
      if (!earlier || earlier.version !== current.version || earlier.conflict !== current.conflict) {
        const detail = earlier && earlier.version === current.version ?
          (current.conflict ? "Conflicting version evidence detected" : "Conflicting version evidence cleared") :
          earlier ? (earlier.version || "Unknown") + " → " + (current.version || "Unknown") : "Observed version " + (current.version || "Unknown");
        results.push(makeChange("Technology", earlier ? "Changed" : "New", id, detail, earlier || {}, current));
      }
    }
    const cmp = (left, right) => left < right ? -1 : left > right ? 1 : 0;
    return results.sort((a, b) => b.impact - a.impact || cmp(a.kind, b.kind) || cmp(a.subject, b.subject));
  }

  function importedView() {
    const [snapshot = null, previous = null] = history;
    const timeline = [...history].reverse().map(row => ({
      id: row.id, label: row.label, captured: row.captured, assets: row.assets.length,
      applicable: row.findings.filter(item => item.verdict === "Applicable").length,
    }));
    return {origin: "import", snapshot, previous, changes: snapshot ? changes(previous, snapshot) : [], timeline};
  }

  async function demonstration(view = advanced ? "followup" : "initial") {
    if (!demoData) {
      const response = await fetch("/demo.json");
      if (!response.ok) throw new Error("The public demo snapshots could not be loaded.");
      demoData = await response.json();
    }
    return reply(demoData[view]);
  }

  async function addBatch(init) {
    const revision = historyRevision;
    const response = await fetch("/api/evidence?mode=analyze", init);
    if (!response.ok) return response;
    const {snapshot} = await response.json();
    if (revision !== historyRevision) return reply({error: "This import was cancelled when the tab’s history was cleared."}, 409);
    const prior = history[0];
    if (prior && (prior.organization !== snapshot.organization ||
      ["roots", "addresses"].some(key => JSON.stringify(prior.scope[key]) !== JSON.stringify(snapshot.scope[key])))) {
      return reply({error: "This browser tab already has evidence for another scope. Use My imported records to clear this tab’s saved history before importing a different scope."}, 422);
    }
    if (history.some(item => item.id === snapshot.id)) return reply({id: snapshot.id, created: false});
    history.unshift(snapshot);
    history.sort((left, right) => Date.parse(right.captured) - Date.parse(left.captured));
    history = history.slice(0, 12);
    // Keep an in-memory workspace usable even when the browser's storage quota is exceeded.
    try { sessionStorage.setItem(storageKey, JSON.stringify(history)); } catch {
      try { sessionStorage.removeItem(storageKey); } catch {}
    }
    return reply({id: snapshot.id, created: true}, 201);
  }

  async function request(path, init) {
    if (path === "/api/state?workspace=demo") return demonstration();
    if (path === "/api/state?workspace=demo&view=initial") return demonstration("initial");
    if (path === "/api/state?workspace=demo&view=followup") return demonstration("followup");
    if (path === "/api/state?workspace=import") return reply(importedView());
    if (path === "/api/intake/preview") return fetch("/api/evidence?mode=preview", init);
    if (path === "/api/snapshots") return addBatch(init);
    if (path === "/api/demo/advance") {
      const created = !advanced;
      advanced = true;
      try { sessionStorage.setItem(demoKey, "yes"); } catch {}
      return reply({id: "followup", created});
    }
    return fetch(path, init);
  }

  function clearImports() {
    sessionStorage.removeItem(storageKey);
    historyRevision++;
    history = [];
  }

  return {request, clearImports};
})();
