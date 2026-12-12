"use strict";

const sections = {
  overview: ["Overview", "External exposure", "M3 3h7v7H3zM14 3h7v4h-7zM14 11h7v10h-7zM3 14h7v7H3z"],
  assets: ["Assets", "Asset inventory", "m12 3 9 5-9 5-9-5 9-5zm-9 9 9 5 9-5m-18 4 9 5 9-5"],
  shadow: ["Shadow assets", "Shadow asset inventory"],
  apis: ["APIs", "API inventory", "m8 6-6 6 6 6m8-12 6 6-6 6m-3-15-2 18"],
  "api-risk": ["API risk", "API risk inventory"],
  infrastructure: ["Infrastructure", "Infrastructure", "M4 4h16v7H4zM4 13h16v7H4zM7 7h.1M7 16h.1"],
  technology: ["Technologies", "Technology inventory", "M7 2v4m10-4v4m-10 12v4m10-4v4M2 7h4m-4 10h4m12-10h4m-4 10h4M6 6h12v12H6z"],
  findings: ["Findings", "Vulnerability and posture findings", "M12 3 2 20h20L12 3zm0 7v4m0 3h.01"],
  suppliers: ["Suppliers", "Third-party dependencies", "M3 7h7v7H3zM14 3h7v7h-7zM14 14h7v7h-7zM10 10l4-4m-4 6 4 5"],
  changes: ["Changes", "Snapshot changes", "M3 12a9 9 0 1 1 3 6.7M3 5v7h7m2-5v5l3 2"],
  evidence: ["Evidence intake", "Evidence intake", "M4 4h11l5 5v11H4zM15 4v6h5m-8 7v-6m-3 3 3-3 3 3"],
  guide: ["How it works", "How Paridhi works", "M12 7h.01m-1 4h1v6m-1 0h3m7-5a9 9 0 1 1-18 0 9 9 0 0 1 18 0Z"],
  method: ["Methodology", "Evidence and scoring", "M4 4h14a2 2 0 0 1 2 2v14H6a2 2 0 0 1-2-2V4zm4 4h8m-8 4h8m-8 4h5"],
  coverage: ["Coverage", "Implementation map", "M3 5h4v4H3zm0 10h4v4H3zm7-8h11m-11 10h11"],
};
const $ = id => document.getElementById(id);
const content = $("content");
const snapshotSkeleton = content.querySelector(".snapshot-skeleton").outerHTML;
const initialSummary = $("initial-demo-summary");
const details = $("detail");
const hosting = window.atlasHosting;
const apiRequest = hosting ? hosting.request : (...args) => fetch(...args);
const formatter = new Intl.DateTimeFormat("en-GB", { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" });
const esc = value => String(value ?? "").replace(/[&<>"']/g, char => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;"})[char]);
const pct = number => Number.isFinite(number) ? String(Math.round(number * 100)) + "%" : "Unknown";
const fmt = date => formatter.format(new Date(date)) + " UTC";
const numeric = number => Number.isFinite(number) ? String(number) : "Unavailable";
const pill = (value, tone = "gray") => '<span class="pill tone-' + tone + '">' + esc(value) + "</span>";
const mono = value => '<span class="mono">' + esc(value) + "</span>";
const sub = value => '<span class="sub">' + esc(value) + "</span>";
const nodeButton = (kind, id, name) => '<button class="link-button" type="button" data-kind="' + esc(kind) + '" data-id="' + esc(id) + '">' + esc(name) + "</button>";
const riskGrade = value => '<span class="risk-grade ' + (value >= 85 ? "high" : value >= 60 ? "medium" : "low") + '">' + esc(numeric(value)) + "</span>";
const verdictTone = value => value === "Applicable" ? "red" : value === "Needs review" ? "amber" : "green";
const changeTone = value => value === "New" ? "blue" : value === "Changed" ? "amber" : "gray";
const intakePage = createIntakePage({root: content, esc, post: postEvidence, onSaved: showImportedEvidence});

let workspace = "demo";
let demoView = "initial";
let state = null;
let focusReturn = null;
let currentSection = "overview";
let graphChoice = "";
let pathChoice = "";
let archiveSearch = "";
let detailIndex = new Map();
let epoch = 0;
let mutating = false;
let lastFocusChange = null;
let lastFailed = false;

function current() {
  return state?.snapshot;
}

function intro(snapshot) {
  if (!snapshot) return ["A snapshot is a dated copy of the records you import.", "No records loaded"];
  const coverage = snapshot.completeness === "partial" ? " · Partial batch" : "";
  const quarantine = snapshot.quarantined?.length ? " · " + snapshot.quarantined.length + " quarantined rows" : "";
  return [snapshot.label + " · " + fmt(snapshot.captured) + coverage + quarantine, snapshot.demo ? "Synthetic demo" : "Imported records"];
}

function updateNavigation() {
  const nav = $("navigation");
  const active = {shadow: "assets", "api-risk": "apis"}[currentSection] || currentSection;
  const primary = ["overview", "findings", "changes", "guide"];
  const expanded = nav.querySelector("details")?.open || !primary.includes(active);
  const link = ([id, [label, , graphic]]) =>
    '<a class="nav-link" href="#' + id + '"' + (id === active ? ' aria-current="page"' : "") +
    '><svg viewBox="0 0 24 24" aria-hidden="true"><path d="' + graphic + '"></path></svg>' + label + "</a>";
  const more = Object.entries(sections).filter(([id, [, , icon]]) => icon && !primary.includes(id));
  nav.innerHTML = primary.map(id => link([id, sections[id]])).join("") +
    "<details" + (expanded ? " open" : "") + '><summary>More tools</summary><div class="more-links">' +
    more.map(link).join("") + "</div></details>";
  if (matchMedia("(max-width: 720px)").matches) {
    const selected = nav.querySelector('[aria-current="page"]');
    if (selected) nav.scrollLeft = Math.max(0, selected.offsetLeft - nav.offsetLeft - 6);
  }
}

function showNotice(message, isError = false) {
  const el = $("notice");
  el.textContent = message;
  el.hidden = !message;
  el.classList.toggle("error", isError);
}

async function refresh(force = false, requestedView = demoView) {
  const run = ++epoch;
  const expected = workspace;
  try {
    const query = "workspace=" + expected + (expected === "demo" ? "&view=" + requestedView : "");
    const response = await apiRequest("/api/state?" + query, { cache: "no-store" });
    if (!response.ok) throw new Error("Could not read the workspace.");
    const updated = await response.json();
    if (run !== epoch || expected !== workspace) return false;
    const changed = updated.snapshot?.id !== state?.snapshot?.id;
    const passedAfterFailure = lastFailed;
    lastFailed = false;
    if (passedAfterFailure) showNotice("The workspace is available again.");
    if (expected === "demo") demoView = requestedView;
    state = updated;
    if (!changed && !force) return true;
    if (changed && !force && state.snapshot) showNotice("Evidence monitor received a newer snapshot.");
    draw();
    return true;
  } catch (error) {
    if (run !== epoch) return false;
    lastFailed = true;
    showNotice(error.message + (hosting ? "" : " Confirm the local server is running."), true);
    if (!state) draw();
    return false;
  }
}

function addDetail(kind, item) {
  detailIndex.set(kind + ":" + item.id, item);
}

function indexDetails(snapshot) {
  detailIndex = new Map();
  const organizationEvidence = [...new Set(snapshot.assets.flatMap(item => item.decisive_evidence || item.evidence))].slice(0, 16);
  addDetail("organization", {id: "workspace", name: snapshot.organization, evidence: organizationEvidence, decisive_evidence: organizationEvidence});
  for (const record of snapshot.assets) {
    addDetail("asset", record);
    for (const component of record.components) addDetail("tech", {...component, asset: record.id, id: record.id + "|" + component.product});
  }
  for (const [kind, collection] of [["api", snapshot.endpoints], ["infra", snapshot.infrastructure], ["finding", snapshot.findings], ["vendor", snapshot.third_parties]]) {
    for (const item of collection) addDetail(kind, item);
  }
  for (const path of snapshot.attack_paths || []) addDetail("path", path);
  for (const [i, item] of state.changes.entries()) addDetail("change", {...item, id: i});
}

function table(headers, records, render, name = "Results") {
  if (!records.length) return '<div class="empty">No records match this view.</div>';
  return '<div class="table-scroll"><table aria-label="' + esc(name) + '"><thead><tr>' +
    headers.map(title => '<th scope="col">' + esc(title) + "</th>").join("") +
    "</tr></thead><tbody>" + records.map(item => "<tr>" + render(item).map(cell => "<td>" + cell + "</td>").join("") + "</tr>").join("") +
    "</tbody></table></div>";
}

function metrics(snapshot) {
  const shadow = snapshot.assets.filter(asset => !asset.registered);
  const applicable = snapshot.findings.filter(item => item.verdict === "Applicable");
  const rows = [
    ["Sites and systems", snapshot.assets.length, shadow.length + " missing from the owner’s list", ""],
    ["API routes", snapshot.endpoints.length, snapshot.endpoints.filter(item => !item.documented).length + " missing from the API docs", ""],
    ["Issues that apply", applicable.length, applicable.filter(item => item.risk >= 85).length + " urgent", "risk-number"],
    ["External suppliers", snapshot.third_parties.length, snapshot.dependencies.length + " links to assets", ""],
  ];
  return '<dl class="metrics">' + rows.map(([label, value, extra, className]) =>
    "<div><dt>" + label + '</dt><dd class="' + className + '">' + value + '</dd><span>' + extra + "</span></div>"
  ).join("") + "</dl>";
}

function svgNode(x, y, label, short, tone, kind, id, width = 160) {
  const color = { vendor: "#c3bcff", asset: "#ffd18a", ops: "#b8dcff" }[tone];
  const title = label.length > 23 ? label.slice(0, 21) + "…" : label;
  const subtitle = short.length > 24 ? short.slice(0, 22) + "…" : short;
  return '<g class="graph-node" tabindex="0" role="button" aria-label="' + esc(label + ", " + short) +
    '" data-kind="' + esc(kind) + '" data-id="' + esc(id) + '"><title>' + esc(label + " — " + short) + '</title>' +
    '<rect x="' + x + '" y="' + y + '" rx="7" width="' + width + '" height="48" fill="#2c294b" stroke="#56527e"/>' +
    '<circle cx="' + (x + 11) + '" cy="' + (y + 16) + '" r="3.3" fill="' + color + '"/>' +
    '<text x="' + (x + 20) + '" y="' + (y + 19) + '" fill="#f5f4fc" font-size="11.4" font-weight="620">' + esc(title) + '</text>' +
    '<text x="' + (x + 20) + '" y="' + (y + 34) + '" fill="#c8c6dd" font-size="9.8">' + esc(subtitle) + "</text></g>";
}

function graph(snapshot) {
  if (!snapshot.third_parties.length && !snapshot.assets.length) return '<div class="empty">No relationships are present in this snapshot.</div>';
  const vendors = snapshot.third_parties.filter(x => x.group !== "Open-source components" && x.category !== "Open-source component");
  const suppliers = vendors.length ? vendors : snapshot.third_parties;
  const vendorChoices = suppliers.map(x => ({...x, kind: "vendor", choice: "vendor:" + x.id}));
  const assetChoices = snapshot.assets.map(x => ({...x, kind: "asset", choice: "asset:" + x.id}));
  const types = [...vendorChoices, ...assetChoices];
  const chosen = types.find(x => x.choice === graphChoice) ||
    (snapshot.demo && vendorChoices.find(x => x.name === "PillarPay")) || types[0];
  const supplier = chosen.kind === "vendor";
  graphChoice = chosen.choice;
  const linked = chosen.kind === "vendor" ? snapshot.assets.filter(row => chosen.assets.includes(row.id)).slice(0, 3) : [chosen];
  const paths = new Map();
  for (const item of snapshot.attack_paths || []) {
    if (item.vendor_id === chosen.id && !paths.has(item.asset)) paths.set(item.asset, item);
  }
  const x1 = 22, x2 = 221, x3 = 421, width = 152;
  const gap = 68;
  const height = Math.max(137, 51 + linked.length * gap);
  const middle = (height - 48) / 2;
  const rootName = supplier ? chosen.name : snapshot.organization;
  const rootSubtitle = supplier ? chosen.category : "Workspace scope";
  const rootKind = supplier ? "vendor" : "organization";
  const rootId = supplier ? chosen.id : "workspace";
  const root = svgNode(x1, middle, rootName, rootSubtitle, "vendor", rootKind, rootId, width);
  const columns = linked.map((asset, index) => {
    const y = 36 + index * gap;
    const path = paths.get(asset.id);
    const linkedFinding = snapshot.findings.find(item => item.asset === asset.id && item.verdict === "Applicable");
    const component = linkedFinding ? asset.components.find(v => v.product === linkedFinding.product) : asset.components[0];
    const target = linkedFinding || component;
    const targetId = linkedFinding ? linkedFinding.id : component ? asset.id + "|" + component.product : asset.id;
    const targetType = linkedFinding ? "finding" : component ? "tech" : "asset";
    const title = component ? component.product.split("/").at(-1) : linkedFinding?.title || asset.business;
    const label = linkedFinding ? linkedFinding.advisory + " · " + linkedFinding.risk : component ? component.version || "Version unverified" : "Business service";
    return '<path class="impact-edge' + (path?.id === pathChoice ? " selected" : "") + '" data-path="' + esc(path?.id) +
      '" d="M' + (x1 + width) + " " + (middle + 24) + " C198 " + (middle + 24) + " 195 " +
      (y + 24) + " " + x2 + " " + (y + 24) + ' M' + (x2 + width) + " " + (y + 24) + " H" + x3 +
      '" stroke="#7a74af" stroke-width="1.2" fill="none"/>' +
      svgNode(x2, y, asset.name.replace(".northstar.test", ""), asset.business, "asset", "asset", asset.id, width) +
      (path ? svgNode(x3, y, path.business, "Impact " + path.risk + " / 100", "ops", "path", path.id, width) :
        svgNode(x3, y, title, target ? label : asset.type, "ops", targetType, targetId, width));
  }).join("");
  const group = (items, title) => items.length ? '<optgroup label="' + esc(title) + '">' + items.map(item =>
    '<option value="' + esc(item.choice) + '"' + (item.choice === chosen.choice ? " selected" : "") + ">" + esc(item.name) + "</option>").join("") + "</optgroup>" : "";
  const options = group(vendorChoices, "Suppliers") + group(assetChoices, "Assets");
  const label = supplier ? "Supplier" : "Organization";
  const mobile = '<div class="graph-mobile">' +
    '<button class="graph-mobile-root" type="button" data-kind="' + esc(rootKind) + '" data-id="' + esc(rootId) + '">' +
    esc(rootName) + sub(rootSubtitle) + "</button><ol>" + linked.map(item => {
      const finding = snapshot.findings.find(row => row.asset === item.id && row.verdict === "Applicable");
      const path = paths.get(item.id);
      return '<li><button type="button" data-kind="asset" data-id="' + esc(item.id) + '">' + esc(item.name) + sub(item.business) + "</button>" +
        (path ? '<button class="graph-mobile-finding" type="button" data-kind="path" data-id="' + esc(path.id) + '">' + esc(path.business + " · impact " + path.risk) + "</button>" :
          finding ? '<button class="graph-mobile-finding" type="button" data-kind="finding" data-id="' + esc(finding.id) + '">' + esc(finding.advisory + " · priority " + finding.risk) + "</button>" : "") +
        "</li>";
    }).join("") + "</ol></div>";
  return '<div class="panel-top"><div><h2>Dependency impact</h2><p>Follow a supplier path or inspect an asset and its findings.</p></div>' +
    '<div class="node-controls"><label class="sr-only" for="graph-filter">Choose a supplier or asset</label><select id="graph-filter">' + options + "</select></div></div>" +
    '<div class="graph"><svg viewBox="0 0 595 ' + height + '" aria-label="' + esc(chosen.name + " dependency graph") +
    '"><defs><pattern id="grid" width="15" height="15" patternUnits="userSpaceOnUse"><circle cx="1" cy="1" r=".6" fill="#3b3854"/></pattern></defs>' +
    '<rect width="595" height="' + height + '" fill="url(#grid)"/>' +
    '<text x="22" y="22" fill="#c7c4de" font-size="10">' + label + '</text><text x="221" y="22" fill="#c7c4de" font-size="10">Affected assets</text>' +
    '<text x="421" y="22" fill="#c7c4de" font-size="10">' + (paths.size ? "Business service" : "Technology or finding") + "</text>" + columns + root + "</svg></div>" + mobile +
    '<div class="graph-legend"><span><i class="key-dot key-vendor"></i>' + esc(label) + '</span><span><i class="key-dot key-asset"></i>Asset</span>' +
    '<span><i class="key-dot key-ops"></i>' + (paths.size ? "Service impact" : "Component or risk") + "</span>" +
    (chosen.assets?.length > 3 ? "<span>Showing 3 of " + chosen.assets.length + " assets</span>" : "") + "</div>";
}

function overview(snapshot) {
  const queue = snapshot.findings.filter(item => item.verdict === "Applicable").slice(0, 5);
  const queueHtml = '<section class="panel"><div class="panel-top"><div><h2>What needs fixing?</h2><p>Issues that apply, ordered by priority</p></div><a class="jump" href="#findings">View findings</a></div>' +
    (queue.length ? '<ol class="queue">' + queue.map(item => '<li><button type="button" data-kind="finding" data-id="' + esc(item.id) +
      '"><span><strong>' + esc(item.title) + "</strong>" + sub(item.asset + " · " + pct(item.confidence) + " confidence") +
      "</span>" + riskGrade(item.risk) + "</button></li>").join("") + "</ol>" : '<p class="empty">No applicable findings in this snapshot.</p>') + "</section>";
  const summaries = state.timeline.slice(-4).map(record => '<div class="snapshot' + (snapshot.id === record.id ? " current" : "") +
    '"><strong>' + esc(record.label) + "</strong>" + sub(record.assets + " assets · " + record.applicable + " applicable") + "</div>").join("");
  const payment = snapshot.demo && snapshot.findings.find(row => row.title === "Payment gateway update required");
  const afterPatch = demoView === "followup";
  const firstCase = payment ? '<section class="first-case" aria-labelledby="first-case-title"><div><span class="case-label">Practice case · fictional company</span>' +
    '<h2 id="first-case-title">' + (afterPatch ? 'Did the patch fix Checkout?' : 'Does Checkout need a patch?') + '</h2><p>' +
    (afterPatch ? 'Compare the new version with the supplier’s warning. You can restart the demo to revisit the earlier record.' :
      'A supplier warned about its payment software. Check which version the Checkout team was running.') +
    '</p></div><button class="button primary" type="button" data-kind="finding" data-id="' + esc(payment.id) + '">' +
    (afterPatch ? 'Inspect the patched version' : 'Check the gateway version') + '</button></section>' : "";
  const glossary = '<details class="metric-help"><summary>What do these numbers count?</summary><dl>' +
    '<dt>Sites and systems</dt><dd>Distinct assets identified in this set of records.</dd>' +
    '<dt>API routes</dt><dd>Ways software can ask a service to do something. Some come from documentation alone.</dd>' +
    '<dt>Issues that apply</dt><dd>Findings supported by the available records. The queue lists the highest priority first.</dd>' +
    '<dt>External suppliers</dt><dd>Outside providers and software packages linked to these assets.</dd>' +
    '<dt>Priority and confidence</dt><dd>Priority ranks what to review first, out of 100. Confidence summarizes the supporting evidence. It is not a measured chance of an incident.</dd></dl></details>';
  return firstCase + metrics(snapshot) + glossary + '<div class="overview-grid"><section class="panel topology" id="topology">' + graph(snapshot) + "</section>" + queueHtml +
    '</div><div class="stack"><section class="panel"><div class="panel-top"><div><h2>What changed since the last snapshot?</h2><p>' +
    state.changes.length + ' evidence-backed changes</p></div><a class="jump" href="#changes">View timeline</a></div>' +
    changesTable(state.changes.slice(0, 5)) + '<div class="time-rail">' + summaries + "</div></section></div>";
}

function changesTable(inputs) {
  return table(["Change", "Observed object", "Impact"], inputs, item => {
    const id = state.changes.indexOf(item);
    return [pill(item.status, changeTone(item.status)), nodeButton("change", id, item.kind + " · " + item.subject.replaceAll("|", " / ")),
      (Number.isFinite(item.impact) ? riskGrade(item.impact) : "") + sub(item.impact_reason || item.detail)];
  }, "Snapshot changes");
}

function inventory(section, snapshot, search) {
  const q = search.toLowerCase().trim();
  const matches = row => JSON.stringify(row).toLowerCase().includes(q);
  const asset = item => nodeButton("asset", item.asset, item.asset);
  const definitions = {
    assets: [snapshot.assets, ["Asset / service", "Environment", "Exposure", "Attribution", "Owner"], item => [
      nodeButton("asset", item.id, item.name) + sub(item.type + " · " + item.business),
      esc(item.environment.label) + sub(pct(item.environment.confidence) + " · " + item.environment.model),
      pill(item.exposure, item.exposure === "Public" ? "amber" : "gray"),
      pill(item.attribution.status, item.registered ? "green" : "amber") + sub(pct(item.attribution.confidence) + " confidence"), esc(item.owner)]],
    apis: [snapshot.endpoints, ["Route", "Asset", "Authentication", "Documentation", "Exposure"], item => [
      nodeButton("api", item.id, item.method + " " + item.path) + sub(item.protocol + " · " + item.version),
      asset(item) + sub(item.environment), esc(item.auth),
      pill(item.basis || (item.documented ? "Documented" : "Observed only"), item.documented ? "green" : "amber"),
      pill(item.exposure) + sub(pct(item.confidence) + " evidence confidence")]],
    infrastructure: [snapshot.infrastructure, ["Type", "Associated asset", "Observation", "Source confidence"], item => [
      pill(item.kind), asset(item),
      nodeButton("infra", item.id, item.kind === "certificate" ? item.issuer : item.kind === "dns" ? item.type + " " + item.value : item.ip || "Infrastructure evidence") +
      sub(item.expires ? "Expires " + item.expires : [item.asn, item.cloud, item.tls, item.provider].filter(Boolean).join(" · ")),
      pct(item.confidence)]],
    technology: [[...detailIndex.entries()].filter(([key]) => key.startsWith("tech:")).map(([, item]) => item),
      ["Product", "Observed version", "Asset", "Confidence"], item => [
        nodeButton("tech", item.id, item.product) + sub(item.category), mono(item.version || "Unknown") +
        (item.conflict ? sub("Conflicting evidence") : ""), asset(item), pct(item.confidence)]],
    findings: [snapshot.findings, ["Finding", "Asset", "Applicability", "Priority", "Evidence"], item => [
      nodeButton("finding", item.id, item.title) + sub(item.advisory),
      asset(item) + sub(item.version || "Version unverified"), pill(item.verdict, verdictTone(item.verdict)),
      item.verdict === "Not applicable" ? "—" : riskGrade(item.risk),
      esc(pct(item.confidence)) + sub(item.evidence.length + " signals")]],
    suppliers: [snapshot.third_parties, ["Supplier", "Services", "Business impact", "Dependency risk"], item => [
      nodeButton("vendor", item.id, item.name) + sub(item.category) +
        (item.missing_integrity_count ? pill(item.missing_integrity_count + " without script integrity", "amber") : ""), esc(item.assets.length + " linked assets"),
      esc(item.impacts.join(", ")), riskGrade(item.risk) + sub(pct(item.confidence) + " confidence")]],
  };
  if (section === "changes") {
    const out = state.changes.filter(matches);
    return [out.length, changesTable(out)];
  }
  const base = {shadow: "assets", "api-risk": "apis"}[section] || section;
  const [records, headers, render] = definitions[base];
  const apiRisk = new Set(section === "api-risk" ? snapshot.findings.filter(item => item.advisory === "POSTURE-API-AUTH")
    .map(item => item.id.replace("|POSTURE-API-AUTH|", "|")) : []);
  const out = records.filter(row => matches(row) && (section !== "shadow" || !row.registered) &&
    (section !== "api-risk" || apiRisk.has(row.id)));
  if (section === "suppliers") {
    return [out.length, ["Vendors / SaaS", "Open-source components"].map(group => {
      const rows = out.filter(item => supplierGroup(item) === group);
      return '<section class="supplier-group"><h2>' + esc(group) + " · " + rows.length + "</h2>" + table(headers, rows, render, group) + "</section>";
    }).join("")];
  }
  return [out.length, table(headers, out, render, sections[section][1])];
}

function supplierGroup(item) {
  return item.group || (item.category === "Open-source component" ? "Open-source components" : "Vendors / SaaS");
}

function methodology(snapshot) {
  const model = snapshot.model;
  const evaluation = (test, title, threshold, prefix) => {
    const outcomes = Object.keys(Object.values(test.confusion || {})[0] || {}).filter(label => test.abstention_threshold || label !== "Unclassified");
    return '<section class="panel info"><h2>' + esc(title) + "</h2><p>" + esc(test.algorithm) + ' · ' + test.training_rows +
    ' generated examples · seed ' + test.seed + " · " + esc(threshold) +
    '. Labels and noise are generated for this evaluation. Agreement counts measure this dataset.</p>' +
    table(test.abstention_threshold ? ["Fold", "Examples", "Matched", "Abstained"] : ["Fold", "Examples", "Matched"], test.folds, row =>
      [row.fold, row.rows, row.matched, ...(test.abstention_threshold ? [row.abstained] : [])].map(esc), prefix + " cross-validation") +
    '<h3>Confusion matrix</h3>' + table(["Synthetic label", ...outcomes], Object.entries(test.confusion), ([label, row]) =>
      [label, ...outcomes.map(outcome => row[outcome])].map(esc), prefix + " confusion matrix") +
    '<h3>Calibration</h3>' + table(["Confidence interval", "Examples", "Mean confidence", "Observed agreement"], test.calibration, row =>
      [pct(row.minimum) + "–" + pct(row.maximum), row.rows, pct(row.mean_confidence), row.rows ? pct(row.matched / row.rows) : "—"].map(esc), prefix + " calibration") +
    "</section>";
  };
  return '<div class="stack"><section class="panel info"><h2>Evidence and ownership</h2>' +
    '<p>Scope comes from authorized domains and addresses in the imported batch. Registry entries have explicit ownership. Other assets receive a source-family evidence score from a local logistic regression model and are flagged for review when evidence is weak.</p>' +
    '<p>Supported inputs include DNS, retained certificate records, infrastructure and gateway exports, version observations, a normalized advisory list, and CycloneDX JSON SBOMs.</p>' +
    '<p>' + snapshot.excluded + ' out-of-scope record(s) excluded in the latest batch.</p>' +
    (snapshot.quarantined?.length ? '<h3>Quarantined evidence</h3>' +
      table(["Collection", "Input row", "Reason"], snapshot.quarantined,
        row => [esc(row.collection || "observations"), esc(row.row), esc(row.reason)], "Quarantined evidence") : "") + "</section>" +
    (model.learned ? '<section class="panel info"><h2>Learned models and fixed rules</h2><h3>Learned</h3><p>' +
      esc(model.learned.join(" ")) + "</p><h3>Rules</h3><p>" + esc(model.rules.join(" ")) + "</p></section>" : "") +
    (model.folds ? evaluation(model, "Synthetic environment evaluation", "abstains below " + pct(model.abstention_threshold), "Synthetic") :
      '<section class="panel info"><h2>Environment classifier</h2><p>Import a new snapshot to see cross-validation and calibration for the current synthetic model.</p></section>') +
    (model.attribution?.folds ? evaluation(model.attribution, "Synthetic ownership evaluation", "corroborates at " +
      pct(model.attribution.threshold), "Synthetic ownership") : "") +
    '<section class="panel info"><h2>Applicability and prioritization</h2><p>Product, version range, source confidence, and recorded preconditions determine whether an imported advisory applies. Missing or conflicting evidence stays in Needs review.</p>' +
    '<p>Corroboration uses noisy-OR, 1 − ∏(1 − rᵢ), across distinct source families. Multiple records from the same family count once. Conflicting version evidence caps confidence.</p>' +
    '<p>Priority out of 100 combines severity (28), EPSS or KEV (20), exposure (18), business criticality (24), and confidence (10). ' +
    'The factor list shows review adjustments and the 90-point floor for applicable public KEV findings. Results sort by final score. ' +
    'Missing enrichment is displayed as unavailable.</p></section>' +
    '<section class="panel info"><h2>Monitoring</h2><p>' +
    (hosting ? "The hosted workspace compares consecutive snapshots in this browser tab. The local edition supports folder monitoring." : "The local watcher reads incoming JSON from the evidence folder.") +
    " Consecutive batches show new and changed evidence. A disappearance is flagged only after a complete comparable batch.</p></section></div>";
}

function updateInventory() {
  const [count, markup] = inventory(currentSection, current(), archiveSearch);
  $("results").innerHTML = markup;
  $("filter-count").textContent = count + (count === 1 ? " result" : " results");
}

function coverage() {
  const tasks = [
    ["External asset discovery and attribution", ["assets", "shadow", "infrastructure"], ["engine.py", "attribution.py"],
      "Reconcile approved registry, DNS, certificate and infrastructure records. Follow shared evidence from a registry asset."],
    ["Environment classification and API inventory", ["assets", "apis", "api-risk", "evidence", "method"], ["environment.py", "intake.py"],
      "Compare environment tags and model cues. Review observed routes and imported REST, SOAP and GraphQL contracts."],
    ["Technology detection and vulnerability mapping", ["technology", "findings", "changes"], ["engine.py", "intake.py"],
      "Review versions, affected ranges, advisory enrichment and the evidence deciding applicability."],
    ["Third-party discovery and supply-chain impact", ["suppliers", "overview"], ["engine.py", "web/app.js"],
      "Follow supplier → asset → business service and see risks from explicitly linked components."],
    ["Risk prioritization and continuous monitoring", ["overview", "findings", "changes"], ["engine.py", "atlas.py", "hosting/hosted.js"],
      "Review the KEV queue, posture findings, and changes ranked by impact."],
    ["Centralized dashboard and attack surface graph", ["overview", "assets", "findings"], ["web/app.js", "web/style.css"],
      "Navigate the graph and inspect decisive evidence, confidence, source and time."],
  ];
  const components = [
    ["Working EASM platform", ["overview", "evidence"], ["atlas.py", "build_vercel.py"]],
    ["Asset discovery and attribution engine", ["assets", "infrastructure"], ["engine.py", "attribution.py"]],
    ["Website and API inventory", ["assets", "apis"], ["engine.py", "intake.py"]],
    ["Environment classification engine", ["assets", "method"], ["environment.py"]],
    ["Technology and version detection", ["technology"], ["engine.py", "intake.py"]],
    ["CVE mapping engine", ["findings"], ["engine.py"]],
    ["Third-party discovery and supply-chain analysis", ["suppliers", "overview"], ["engine.py", "attribution.py"]],
    ["Risk prioritization engine", ["overview", "findings"], ["engine.py"]],
    ["Continuous monitoring", ["changes"], ["atlas.py", "engine.py", "hosting/hosted.js"]],
    ["Centralized dashboard and interactive visualization", ["overview"], ["web/index.html", "web/app.js"]],
    ["Evidence-backed findings and confidence scoring", ["findings", "method"], ["engine.py", "web/app.js"]],
  ];
  const screenLinks = names => names.map(name => '<a class="jump" href="#' + name + '">' + esc(sections[name][0]) + "</a>").join(" · ");
  const fileLinks = names => names.map(name => '<a class="jump" href="https://github.com/devyflow/paridhi/blob/main/' +
    name + '"><code>' + esc(name) + "</code></a>").join(" · ");
  return '<div class="stack"><section class="panel info"><h2>Engineering workflows</h2>' +
    table(["Task", "Demo screens", "Implementation"], tasks, ([title, screens, files, detail]) =>
      ["<strong>" + esc(title) + "</strong>" + sub(detail), screenLinks(screens), fileLinks(files)], "Engineering workflows") +
    '</section><section class="panel info"><h2>Platform components</h2>' +
    table(["Component", "Demo screens", "Implementation"], components, ([title, screens, files]) =>
      [esc(title), screenLinks(screens), fileLinks(files)], "Platform components") + "</section></div>";
}

function guide() {
  return '<div class="stack guide">' +
    '<section class="panel info"><h2>Start with the Checkout practice case</h2><p>Northstar is a fictional company. Open its gateway record to find out whether a supplier warning applies, then compare the version after the patch. Everything you need is already loaded.</p>' +
    '<div class="guide-actions"><a class="button primary" href="#overview" data-start-demo>Start demo</a></div></section>' +
    '<section class="panel info"><h2>Using your own files</h2>' +
    '<ol class="guide-steps"><li><h3>Import an approved export</h3><p>Upload an evidence batch or combine API contracts, certificate records and SBOMs in Evidence intake. ' +
    'Paridhi checks scope, reports malformed rows and stores the accepted evidence as a dated snapshot.</p></li>' +
    '<li><h3>Read the deciding evidence</h3><p>Paridhi links observations to assets and compares recorded versions and configuration facts with advisory ranges. ' +
    'Open a finding for its verdict, confidence, source, time and remediation.</p></li>' +
    '<li><h3>Follow the impact and compare</h3><p>Select a business service in the supplier graph to trace its dependency. ' +
    'Import a newer batch with the same organization and scope to see the most important changes first.</p></li></ol>' +
    '<div class="guide-actions"><a class="jump" href="#evidence">Try evidence intake</a></div></section>' +
    '<section class="panel info"><h2>Live discovery proof</h2><div id="live-discovery-proof">' +
    '<p>Public DNS and certificate records for the project hostname were imported into Paridhi.</p>' +
    '</div><a class="jump" href="https://github.com/devyflow/paridhi/blob/main/docs/release-audit.md#live-passive-discovery-verification">Read the verification audit</a></section>' +
    '<section class="panel info"><h2>Follow the checkout case</h2><dl class="guide-walkthrough">' +
    '<dt><a class="jump" href="#overview">Overview</a></dt><dd>Open <strong>Payment gateway update required</strong> and read the version evidence and priority factors.</dd>' +
    '<dt><a class="jump" href="#assets">Assets</a> and <a class="jump" href="#apis">APIs</a></dt><dd>Find <strong>dev-admin</strong> and its undocumented <strong>/api/preview</strong> route.</dd>' +
    '<dt><a class="jump" href="#suppliers">Suppliers</a></dt><dd>Open <strong>PillarPay</strong> and follow the relationship to Checkout.</dd>' +
    '<dt><a class="jump" href="#changes">Changes</a></dt><dd>Choose <strong>Replay next snapshot</strong> to see the checkout patch and new exposure. Choose <strong>Restart demo</strong> to repeat.</dd>' +
    '</dl></section><section class="panel info"><h2>Where the evidence lives</h2>' +
    '<p>The demo uses synthetic snapshots. Hosted uploads are analyzed by Vercel and the resulting history is held in the browser tab. ' +
    'For confidential evidence, run the local edition. It stores snapshots in SQLite and watches the inbox for new evidence batches.</p>' +
    '<p>New findings depend on the evidence you import. API contracts describe routes and authentication schemes. Exposure requires a separate observation.</p></section></div>';
}

let discoveryProofRequest;

async function showDiscoveryProof() {
  const panel = $("live-discovery-proof");
  try {
    discoveryProofRequest ??= fetch("/discovery-proof.json").then(response => {
      if (!response.ok) throw new Error("Discovery proof unavailable");
      return response.json();
    });
    const proof = await discoveryProofRequest;
    if (!panel.isConnected) return;
    const dns = proof.records;
    const validation = proof.validation;
    panel.innerHTML = '<p>' + esc(proof.hostname) + " · " + esc(fmt(proof.captured)) + "</p>" +
      facts({
        "Public DNS": dns.A + " A · " + dns.AAAA + " AAAA · " + dns.CNAME + " CNAME",
        "Public CT issuances": dns.CT + " · " + proof.wildcard_certificates + " wildcard",
        "Evidence import": validation.observations + " accepted · " + validation.excluded + " excluded · " + validation.quarantined + " quarantined",
        "Service exposure": validation.exposure,
        "Hosting provider (hostname)": validation.hosting_provider,
        Ownership: validation.ownership + " · " + validation.owner,
        "Direct requests to the hostname": proof.target_requests,
      });
  } catch {
    discoveryProofRequest = null;
  }
}

function draw() {
  const snapshot = current();
  const [subtitle, label] = intro(snapshot);
  $("page-title").textContent = sections[currentSection][1];
  $("page-subtitle").textContent = currentSection === "evidence" ? "Turn approved exports into a scoped evidence snapshot." : subtitle;
  $("organization").textContent = snapshot?.organization || "Paridhi";
  $("origin-label").textContent = label;
  $("snapshot-storage").textContent = workspace === "demo" ? "Fictional sample records" :
    (hosting ? "Imports saved in this tab" : "SQLite on this computer");
  $("clear-imports").hidden = !(hosting && workspace === "import" && snapshot);
  $("upload-disclosure").hidden = !(hosting && (workspace === "import" || currentSection === "evidence"));
  $("advance").hidden = workspace !== "demo" || !snapshot || ["evidence", "guide", "coverage"].includes(currentSection);
  $("advance").disabled = mutating;
  $("advance").textContent = demoView === "initial" ? "Replay next snapshot" : "Restart demo";
  updateNavigation();
  content.setAttribute("aria-busy", "false");
  if (currentSection === "evidence") {
    intakePage.render();
    return;
  }
  if (currentSection === "guide") {
    $("page-subtitle").textContent = "Run the two-minute demo or follow an approved export through analysis.";
    content.innerHTML = guide();
    showDiscoveryProof();
    return;
  }
  if (currentSection === "coverage") {
    $("page-subtitle").textContent = "Explore the code behind each workflow.";
    content.innerHTML = coverage();
    return;
  }
  if (!state) {
    if (lastFailed) {
      content.innerHTML = '<section class="panel info"><h2>Snapshot unavailable</h2><p>The workspace will retry automatically.</p></section>';
    } else {
      $("origin-label").textContent = workspace === "demo" ? "Synthetic demo" : "Imported records";
      $("page-subtitle").textContent = "Review external exposure, supplier impact, and snapshot changes.";
      content.setAttribute("aria-busy", "true");
      if (currentSection !== "overview" || workspace !== "demo" || !initialSummary?.isConnected) {
        content.innerHTML = snapshotSkeleton;
      }
    }
    return;
  }
  if (!snapshot) {
    content.innerHTML = '<section class="panel info"><h2>Your imported workspace is empty</h2><p>Choose <strong>Import evidence</strong> to load an approved file. To explore without uploading anything, <a class="jump" href="#overview" data-start-demo>try the Checkout practice case</a>.</p></section>';
    return;
  }
  indexDetails(snapshot);
  if (currentSection === "overview") content.innerHTML = overview(snapshot);
  else if (currentSection === "method") content.innerHTML = methodology(snapshot);
  else {
    const inventoryLinks = {assets: ["shadow", "View shadow assets"], shadow: ["assets", "View all assets"],
      apis: ["api-risk", "View API risk"], "api-risk": ["apis", "View all API routes"]};
    const related = inventoryLinks[currentSection];
    content.innerHTML = '<div class="filter"><label for="search">Filter ' + esc(sections[currentSection][0].toLowerCase()) +
      '</label><input id="search" type="search" placeholder="Search records" value="' + esc(archiveSearch) +
      '"><span id="filter-count" class="filter-count" role="status"></span>' +
      (related ? '<a class="jump" href="#' + related[0] + '">' + related[1] + "</a>" : "") + '</div><section class="panel" id="results"></section>';
    updateInventory();
  }
}

function detailSection(title, body) {
  return '<section class="detail-section"><h3>' + esc(title) + "</h3>" + body + "</section>";
}

function facts(values) {
  return '<dl class="detail-factors">' + Object.entries(values).map(([name, value]) =>
    "<dt>" + esc(name) + "</dt><dd>" + esc(value) + "</dd>"
  ).join("") + "</dl>";
}

function evidenceBlock(refs, registry = current().evidence, decisive = []) {
  const records = (refs || []).map(ref => registry[ref]).filter(Boolean);
  return detailSection("Sources and times", records.length ? '<ul class="detail-list">' + records.map(record =>
    "<li><strong>" + esc(record.id + " · " + record.source + " · " + record.time) + "</strong>" +
    (decisive.includes(record.id) ? "" : sub(record.summary)) + "</li>"
  ).join("") + "</ul>" : "<p>No matching evidence in this batch.</p>");
}

function itemLinks(rows, link) {
  return '<ul class="detail-list">' + rows.map(row => "<li>" + link(row) + "</li>").join("") + "</ul>";
}

function presentDetails(kind, id) {
  const item = detailIndex.get(kind + ":" + id);
  if (!item) return;
  const snapshot = current();
  let title = item.name || item.asset || sections[currentSection][0];
  let subtitle = "";
  let body = "";
  let evidenceRegistry = snapshot.evidence;
  let refs = item.evidence;
  const confidence = item.confidence ?? item.attribution?.confidence;
  if (kind === "finding") {
    title = item.title;
    subtitle = item.advisory + " · " + item.asset;
    body = detailSection("Applicability", pill(item.verdict, verdictTone(item.verdict)) + "<p>" + esc(item.reason) + "</p>") +
      detailSection("Observed risk", facts({
        Priority: item.verdict === "Not applicable" ? "Excluded from queue" : item.risk + " / 100",
        "Observed version": item.version || "Unavailable",
        CVSS: numeric(item.cvss), EPSS: pct(item.epss), "In KEV": item.kev == null ? "Unavailable" : item.kev ? "Yes" : "No",
        "Enrichment date": item.score_date || "Unavailable",
      })) + (Object.keys(item.factors).length ? detailSection("Priority factors", facts(item.factors)) : "") +
      detailSection("Remediation", "<p>" + esc(item.action) + "</p>");
  } else if (kind === "asset") {
    title = item.name;
    subtitle = item.type + " · " + item.business;
    body = detailSection("Attribution", facts({
      Ownership: item.attribution.status, Owner: item.owner, Exposure: item.exposure,
      ...(item.hosting_provider && item.hosting_provider !== "Unknown" ? {"Hosting provider (hostname)": item.hosting_provider} : {}),
      "Business criticality": item.criticality + " / 5", "Historical only": item.historical_only ? "Yes" : "No",
    }) + "<p>" + esc(item.attribution.signals.join(", ")) + "</p>" +
      (item.attribution.path ? "<p>" + esc(item.attribution.path.nodes.join(" → ")) + " · " + pct(item.attribution.path.confidence) + "</p>" +
        itemLinks(item.attribution.path.steps, step => esc(step.feature + " · " + step.evidence.join(", "))) : "")) +
      detailSection("Environment", facts({Label: item.environment.label, Confidence: pct(item.environment.confidence), Method: item.environment.model}) +
      "<p>" + esc(item.environment.signals.join(", ")) + "</p>") +
      (item.components.length ? detailSection("Observed technologies", itemLinks(item.components, tech => nodeButton("tech", item.id + "|" + tech.product, tech.product + " · " + (tech.version || "Unknown")))) : "") +
      (item.endpoints.length ? detailSection("API routes", itemLinks(item.endpoints, route => nodeButton("api", item.id + "|" + route.id, route.method + " " + route.path))) : "");
  } else if (kind === "vendor") {
    title = item.name;
    subtitle = item.category;
    body = detailSection("Dependency impact", facts({Risk: item.risk + " / 100", "Linked assets": item.assets.length}) +
      "<p>" + esc(item.impacts.join(", ")) + "</p>") +
      detailSection("Evidence-backed relationships", itemLinks(snapshot.dependencies.filter(row => row.vendor_id === item.id),
        row => nodeButton(snapshot.attack_paths ? "path" : "asset", snapshot.attack_paths ? row.id : row.asset, row.asset) +
          sub(row.relation + " · " + row.business) + (row.subresource_integrity === false ? pill("Missing subresource integrity", "amber") : "")));
  } else if (kind === "organization") {
    subtitle = snapshot.label;
    body = detailSection("Authorized scope", facts({
      Roots: snapshot.scope.roots.join(", ") || "None",
      Addresses: snapshot.scope.addresses.join(", ") || "None",
      Assets: snapshot.assets.length,
    }));
  } else if (kind === "path") {
    title = item.business;
    subtitle = item.vendor + " → " + item.asset;
    body = detailSection("Business impact", "<p>" + esc(item.impact) + "</p>" +
      facts({ Impact: item.risk + " / 100", "Linked component risk": item.component_risk + " / 100", Relationship: item.relation }));
    pathChoice = item.id;
    for (const edge of document.querySelectorAll(".impact-edge")) edge.classList.toggle("selected", edge.dataset.path === pathChoice);
  } else if (kind === "api") {
    title = item.method + " " + item.path;
    subtitle = item.protocol + " · " + item.asset;
    body = detailSection("Route facts", facts({
      Version: item.version, Authentication: item.auth, "Authentication evidence": item.auth_basis || "Unknown", Exposure: item.exposure, Environment: item.environment,
      "Evidence basis": item.basis || "Imported record",
      Documentation: item.documented ? item.documentation || "Documented" : "Undocumented",
    }));
  } else if (kind === "infra") {
    title = item.kind === "dns" ? item.type + " record" : item.kind === "certificate" ? "Certificate observation" : "Infrastructure observation";
    subtitle = item.asset;
    const fields = Object.fromEntries(["value", "ip", "asn", "cloud", "ports", "tls", "cdn", "waf", "provider", "issuer", "expires", "fingerprint", "record_id"].filter(key => item[key]).map(key => [key.toUpperCase(), item[key]]));
    body = detailSection("Imported observation", facts(fields));
  } else if (kind === "tech") {
    title = item.product;
    subtitle = item.category + " · " + item.asset;
    body = detailSection("Version evidence", facts({Version: item.version || "Unverified", Qualifier: item.qualifier || "—", "Conflicting observations": item.conflict ? item.alternatives.join(", ") : "None reported"}));
    const findings = snapshot.findings.filter(row => row.asset === item.asset && row.product === item.product);
    if (findings.length) body += detailSection("Advisory assessments", itemLinks(findings, row => nodeButton("finding", row.id, row.advisory) + sub(row.verdict)));
  } else if (kind === "change") {
    title = item.subject.replaceAll("|", " / ");
    subtitle = item.kind + " · " + item.status;
    body = detailSection("Comparison", "<p>" + esc(item.detail) + "</p>" +
      (item.impact_reason ? facts({Impact: item.impact + " / 100", Reason: item.impact_reason}) : ""));
    if (item.status === "No longer seen" && state.previous) {
      refs = item.previous_evidence;
      evidenceRegistry = state.previous.evidence;
    }
  }
  $("detail-title").textContent = title;
  $("detail-subtitle").textContent = subtitle;
  const decisive = item.decisive_evidence || [];
  const allRefs = [...new Set([...decisive, ...(refs || [])])];
  const decisiveRecords = decisive.map(ref => evidenceRegistry[ref]).filter(Boolean);
  $("detail-body").innerHTML = (kind === "change" ? "" :
    detailSection("Decisive evidence", decisiveRecords.length ? itemLinks(decisiveRecords, record => esc(record.summary) + sub(record.id)) :
      "<p>Decisive references are unavailable in this snapshot.</p>") +
    detailSection("Confidence", '<p class="drawer-confidence">' + pct(confidence) + "</p>")) +
    evidenceBlock(allRefs, evidenceRegistry, decisive) + body;
  if (snapshot.demo && kind === "finding" && item.title === "Payment gateway update required") {
    const version = "<strong>Version " + esc(item.version) + "</strong>";
    const sampleResult = demoView === "initial"
      ? '<p>' + version + ' falls in the range covered by the supplier’s warning. Payments SRE owns the fix.</p><button type="button" class="button primary" data-compare-patch>See the record after the patch</button>'
      : '<p>' + version + ' falls outside the affected range. This warning no longer applies to Checkout.</p>';
    $("detail-body").insertAdjacentHTML("afterbegin", '<section class="case-verdict"><h3>What this means for Checkout</h3>' + sampleResult + '</section>');
  }
  if (!details.open) {
    focusReturn = document.activeElement;
    details.showModal();
  }
  details.scrollTop = 0;
  details.querySelector("button").focus();
}

function activateDetail(event) {
  const control = event.target.closest("[data-kind][data-id]");
  if (control) presentDetails(control.dataset.kind, control.dataset.id);
}

document.addEventListener("click", activateDetail);
document.addEventListener("keydown", event => {
  if (event.target.matches(".graph-node") && (event.key === "Enter" || event.key === " ")) {
    event.preventDefault();
    activateDetail(event);
  }
});
document.addEventListener("input", event => {
  if (event.target.id === "search") {
    archiveSearch = event.target.value;
    updateInventory();
  }
});
document.addEventListener("change", event => {
  if (event.target.id !== "graph-filter") return;
  graphChoice = event.target.value;
  pathChoice = "";
  $("topology").innerHTML = graph(current());
  $("graph-filter").focus();
});
details.addEventListener("close", () => focusReturn?.focus());
details.addEventListener("click", async event => {
  const button = event.target.closest("[data-compare-patch]");
  if (!button || mutating) return;
  button.disabled = true;
  mutating = true;
  try {
    if (await refresh(true, "followup")) {
      const payment = current()?.findings.find(row => row.title === "Payment gateway update required");
      if (payment && details.open) presentDetails("finding", payment.id);
    }
  } finally {
    mutating = false;
    button.disabled = false;
    $("advance").disabled = false;
  }
});

function route() {
  const requested = location.hash.slice(1);
  currentSection = Object.hasOwn(sections, requested) ? requested : "overview";
  archiveSearch = "";
  draw();
  if (lastFocusChange !== null) $("main").focus();
  lastFocusChange = currentSection;
}

window.addEventListener("hashchange", route);
async function switchWorkspace(value, view = demoView) {
  workspace = value;
  $("workspace").value = value;
  graphChoice = "";
  pathChoice = "";
  archiveSearch = "";
  showNotice("");
  state = null;
  draw();
  await refresh(true, view);
}

$("workspace").addEventListener("change", event => switchWorkspace(event.target.value));
content.addEventListener("click", event => {
  if (event.target.closest("[data-start-demo]")) switchWorkspace("demo", "initial");
});

async function postEvidence(url, payload) {
  const init = { method: "POST" };
  if (payload) {
    init.headers = { "Content-Type": "application/json" };
    init.body = payload;
  }
  const response = await apiRequest(url, init);
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "Could not save the evidence.");
  return data;
}

async function showImportedEvidence(result) {
  if (workspace !== "import") state = null;
  workspace = "import";
  $("workspace").value = workspace;
  graphChoice = "";
  if (currentSection === "evidence") location.hash = "assets";
  await refresh(true);
  showNotice(result.created ? (hosting ? "Evidence imported into this browser tab." : "Evidence imported into the local workspace.") : "This evidence batch was already present.");
}

$("import").addEventListener("click", () => $("evidence-file").click());
$("evidence-file").addEventListener("change", async event => {
  const file = event.target.files[0];
  event.target.value = "";
  if (!file) return;
  mutating = true;
  $("import").disabled = true;
  showNotice("Importing evidence…");
  try {
    if (file.size > 2000000) throw new Error("The evidence file exceeds the 2 MB limit.");
    const result = await postEvidence("/api/snapshots", await file.text());
    await showImportedEvidence(result);
  } catch (error) {
    showNotice(error.message, true);
  } finally {
    $("import").disabled = false;
    mutating = false;
  }
});
$("advance").addEventListener("click", async () => {
  const view = demoView === "initial" ? "followup" : "initial";
  mutating = true;
  $("advance").disabled = true;
  try {
    if (await refresh(true, view)) {
      showNotice(view === "followup" ? "Follow-up review ready. Open Changes to see what moved." : "Demo restarted at the morning review.");
    }
  } finally {
    mutating = false;
    $("advance").disabled = false;
  }
});
route();
if (hosting) {
  $("storage-explanation").textContent = "The practice case is fictional and starts before the patch when you reload. The hosted service processes each file you upload. This tab keeps up to 12 analyzed snapshots across refreshes when browser storage is available. Switch to My imported records to review or clear them. Use the local edition for confidential files.";
  $("clear-imports").addEventListener("click", async () => {
    if (!window.confirm("Clear all imported records saved by Paridhi in this tab?")) return;
    try {
      hosting.clearImports();
    } catch {
      showNotice("Your browser blocked access to tab storage. Close this tab to end the session.", true);
      return;
    }
    location.hash = "overview";
    await switchWorkspace("import");
    $("data-help").querySelector("summary").focus();
    showNotice("This tab’s saved imports have been cleared.");
  });
}
refresh(true);
setInterval(() => {
  if (!document.hidden && !details.open && !mutating && (workspace === "import" || lastFailed)) refresh();
}, 8000);
