"use strict";

function createIntakePage({root, esc, post, onSaved}) {
  const types = {openapi: "OpenAPI / Swagger JSON", graphql: "GraphQL introspection JSON", wsdl: "WSDL XML",
    cyclonedx: "CycloneDX SBOM", certificates: "Certificate export"};
  const fileTypes = kind => kind === "wsdl" ? ".wsdl,.xml,application/xml,text/xml" : ".json,application/json";
  const fields = {organization: "", label: "", roots: "", addresses: ""};
  let sequence = 0;
  const blank = () => ({id: ++sequence, kind: "openapi", asset: ""});
  let sources = [blank()];
  let preview = null;
  let active = false;
  let issues = [];
  const find = id => root.querySelector("#" + id);
  const split = value => value.split(/[,\n]/).map(item => item.trim()).filter(Boolean);
  const field = (key, label, help, placeholder = "") => {
    const id = "intake-" + key;
    return '<div class="intake-field"><label for="' + id + '">' + esc(label) + '</label><input id="' + id +
      '" value="' + esc(fields[key]) + '" placeholder="' + esc(placeholder) + '" aria-describedby="' + id + '-help ' + id + '-error">' +
      '<span class="sub" id="' + id + '-help">' + esc(help) + '</span><span class="field-error" id="' + id + '-error" hidden></span></div>';
  };

  function rowHTML(row) {
    const id = row.id;
    const name = row.file?.name || row.name;
    return '<li class="source-row"><div class="source-fields"><label class="intake-field" for="kind-' + id +
      '">Format<select id="kind-' + id + '" data-row="' + id + '">' +
      Object.entries(types).map(([value, title]) => '<option value="' + value + '"' +
        (row.kind === value ? " selected" : "") + ">" + esc(title) + "</option>").join("") + "</select></label>" +
      '<div class="intake-field" id="assignment-' + id + '"' + (row.kind === "certificates" ? " hidden" : "") +
      '><label for="asset-' + id + '">Asset hostname or IP</label><input id="asset-' + id +
      '" data-row="' + id + '" placeholder="api.example.org" value="' + esc(row.asset) + '" aria-describedby="asset-' + id +
      '-error"><span class="field-error" id="asset-' + id + '-error" hidden></span></div>' +
      '<div class="intake-field"><label for="file-' + id + '">Export file</label><input type="file"' +
      (row.document ? ' class="uses-sample"' : "") + ' accept="' + fileTypes(row.kind) + '" id="file-' + id +
      '" data-row="' + id + '" aria-describedby="file-' + id + '-name file-' + id + '-error">' +
      '<span class="sub" id="file-' + id + '-name">' + (name ? esc((row.document ? "Sample attached · " : "") + name) : "Choose or drop a file.") +
      '</span><span class="field-error" id="file-' + id + '-error" hidden></span></div></div>' +
      '<button class="button remove-source" type="button" data-remove="' + id + '" aria-label="Remove ' + esc(name || types[row.kind]) + '">Remove</button></li>';
  }

  function render() {
    if (find("intake-form")) return;
    root.innerHTML = '<div class="intake-grid"><form class="panel intake-form" id="intake-form" novalidate>' +
      '<div class="intake-top"><div><h2>Build an evidence batch</h2><p>Choose which records can enter this workspace.</p></div>' +
      '<button class="button" id="load-intake-sample" type="button">Load sample exports</button></div>' +
      '<div id="intake-problems" class="intake-problems" tabindex="-1" role="alert" hidden></div>' +
      '<fieldset id="intake-fields"><legend class="sr-only">Scope and files</legend><div class="scope-fields">' +
      field("organization", "Organization", "Use the same name as your existing imported workspace.", "Northstar Commerce") +
      field("label", "Snapshot name", "Visible in the change timeline.", "Evidence intake") +
      field("roots", "Authorized domain roots", "Separate approved roots with commas.", "example.org") +
      field("addresses", "Additional authorized IPs", "Optional. Separate exact addresses with commas.") +
      '</div><h3 class="source-title">Evidence files</h3><p class="sub">Assign API contracts and SBOMs to an in-scope asset. Certificate records are matched by name.</p>' +
      '<ol class="source-list" id="intake-sources">' + sources.map(rowHTML).join("") + '</ol>' +
      '<div class="intake-actions"><button class="button" id="add-intake-source" type="button">Add another file</button>' +
      '<button class="button primary" id="preview-intake" type="submit">Preview batch</button></div></fieldset></form>' +
      '<aside class="panel intake-review" aria-labelledby="intake-review-title"><h2 id="intake-review-title">Batch preview</h2>' +
      '<div id="intake-result" aria-live="polite"></div><button class="button primary" id="save-intake" type="button" hidden>Save snapshot</button></aside></div>';
    const form = find("intake-form");
    form.addEventListener("submit", previewBatch);
    form.addEventListener("input", updateInput);
    form.addEventListener("change", updateInput);
    form.addEventListener("click", event => {
      const remove = event.target.closest("[data-remove]");
      if (!remove || active) return;
      sources = sources.filter(row => row.id !== Number(remove.dataset.remove));
      remove.closest(".source-row").remove();
      if (!sources.length) addSource(false);
      resetPreview();
      find("add-intake-source").focus();
    });
    find("add-intake-source").addEventListener("click", () => addSource(true));
    find("load-intake-sample").addEventListener("click", loadSample);
    find("save-intake").addEventListener("click", saveBatch);
    renderFeedback();
  }

  function addSource(focus) {
    if (active || sources.length >= 12) return;
    const row = blank();
    sources.push(row);
    find("intake-sources").insertAdjacentHTML("beforeend", rowHTML(row));
    resetPreview();
    if (focus) find("kind-" + row.id).focus();
  }

  function renderFeedback(focus = false) {
    if (!find("intake-form")) return;
    const problems = find("intake-problems");
    problems.hidden = !issues.length;
    problems.innerHTML = issues.length ? '<h3>Review these fields</h3><ul>' + issues.map(issue =>
      '<li><a href="#' + esc(issue.id) + '" data-focus-field="' + esc(issue.id) + '">' + esc(issue.message) + "</a></li>"
    ).join("") + "</ul>" : "";
    problems.onclick = event => {
      const link = event.target.closest("[data-focus-field]");
      if (!link) return;
      event.preventDefault();
      find(link.dataset.focusField)?.focus();
    };
    for (const error of find("intake-form").querySelectorAll(".field-error")) {
      const id = error.id.slice(0, -6);
      const issue = issues.find(row => row.id === id);
      error.hidden = !issue;
      error.textContent = issue?.message || "";
      if (issue) find(id)?.setAttribute("aria-invalid", "true");
      else find(id)?.removeAttribute("aria-invalid");
    }
    find("intake-fields").disabled = active;
    find("load-intake-sample").disabled = active;
    find("add-intake-source").disabled = active || sources.length >= 12;
    const counts = preview?.counts;
    const records = (counts?.routes || 0) + (counts?.packages || 0) + (counts?.certificates || 0);
    find("save-intake").hidden = !records;
    find("save-intake").disabled = active;
    find("intake-result").innerHTML = active ? '<p class="intake-state">Checking evidence…</p>' : counts ?
      '<dl class="intake-counts">' + [["Documented routes", counts.routes], ["Software components", counts.packages],
        ["Certificate observations", counts.certificates], ["Out-of-scope names", counts.out_of_scope],
        ["Wildcard names omitted", counts.wildcards], ["Other entries skipped", counts.skipped]].map(([label, amount]) =>
        "<dt>" + label + "</dt><dd>" + esc(amount) + "</dd>").join("") + "</dl><p>" +
      (records ? "Saving creates a partial snapshot. Routes from contracts have unverified exposure." : "This preview contains no in-scope records to save.") + "</p>" :
      '<p class="intake-state">Preview shows the evidence Paridhi can keep and any names outside your approved scope.</p>';
    if (focus && issues.length) problems.focus();
  }

  function resetPreview() {
    preview = null;
    issues = [];
    renderFeedback();
  }

  function updateInput(event) {
    if (active) return;
    const target = event.target;
    const key = target.id.replace(/^intake-/, "");
    if (target.id.startsWith("intake-") && Object.hasOwn(fields, key)) fields[key] = target.value;
    else if (target.dataset.row) {
      const row = sources.find(item => item.id === Number(target.dataset.row));
      if (!row) return;
      if (target.id.startsWith("kind-")) {
        row.kind = target.value;
        find("assignment-" + row.id).hidden = row.kind === "certificates";
        find("file-" + row.id).accept = fileTypes(row.kind);
      } else if (target.id.startsWith("asset-")) row.asset = target.value;
      else if (target.id.startsWith("file-") && event.type === "change") {
        row.file = target.files[0];
        delete row.document;
        delete row.name;
        target.classList.remove("uses-sample");
        find("file-" + row.id + "-name").textContent = row.file?.name || "Choose or drop a file.";
      } else return;
    } else return;
    if (preview || issues.length) resetPreview();
  }

  function loadSample() {
    Object.assign(fields, {organization: "Northstar Commerce", label: "Synthetic sample intake", roots: "northstar.test", addresses: ""});
    sources = [
      {kind: "openapi", asset: "api.northstar.test", name: "catalog.openapi.json", document: {
        openapi: "3.1.1", info: {title: "Sample catalog", version: "2.0"}, security: [{fixtureAuth: ["catalog:read"]}],
        paths: {"/v2/catalog": {get: {}}, "/health": {get: {security: []}}},
      }},
      {kind: "cyclonedx", asset: "api.northstar.test", name: "catalog.bom.json", document: {
        bomFormat: "CycloneDX", specVersion: "1.6",
        components: [{name: "atlas-parser-kit", version: "2.1.4", purl: "pkg:npm/atlas-parser-kit@2.1.4"}],
      }},
      {kind: "certificates", asset: "", name: "certificates.json", document: [
        {id: 30, name_value: "api.northstar.test\npreview.northstar.test\n*.northstar.test\noutside.example",
         issuer_name: "Demo issuer", not_after: "2027-03-01T00:00:00"},
      ]},
    ].map(row => ({...row, id: ++sequence}));
    find("intake-form").closest(".intake-grid").remove();
    resetPreview();
    render();
    find("preview-intake").focus();
  }

  async function previewBatch(event) {
    event.preventDefault();
    if (active) return;
    issues = [];
    preview = null;
    if (!fields.organization.trim()) issues.push({id: "intake-organization", message: "Enter the organization name."});
    if (!split(fields.roots).length && !split(fields.addresses).length) {
      issues.push({id: "intake-roots", message: "Enter an authorized domain root or exact IP."});
    }
    for (const row of sources) {
      if (!row.file && !row.document) issues.push({id: "file-" + row.id, message: "Choose a file for " + types[row.kind] + "."});
      if (row.file?.size > 1_000_000) issues.push({id: "file-" + row.id, message: "Use an export no larger than 1 MB."});
      if (row.kind !== "certificates" && !row.asset.trim()) issues.push({id: "asset-" + row.id, message: "Assign the " + types[row.kind] + " to an in-scope asset."});
    }
    if (sources.reduce((size, row) => size + (row.file?.size || 0), 0) >= 2_000_000) {
      issues.push({id: "file-" + sources[0].id, message: "Use fewer files per batch. The combined upload limit is 2 MB."});
    }
    if (issues.length) {
      renderFeedback(true);
      return;
    }
    active = true;
    renderFeedback();
    try {
      const inputs = [];
      for (const row of sources) {
        let document = row.document;
        if (row.file) {
          try {
            const source = (await row.file.text()).replace(/^\uFEFF/, "");
            document = row.kind === "wsdl" ? source : JSON.parse(source);
          }
          catch { issues.push({id: "file-" + row.id, message: "Choose a valid JSON export."}); continue; }
        }
        inputs.push({kind: row.kind, asset: row.asset, document});
      }
      if (!issues.length) preview = await post("/api/intake/preview", JSON.stringify({
        organization: fields.organization, label: fields.label, captured: new Date().toISOString(),
        scope: {roots: split(fields.roots), addresses: split(fields.addresses)}, sources: inputs,
      }));
    } catch (error) {
      const match = error.message.match(/^Source (\d+)/);
      const row = match && sources[Number(match[1]) - 1];
      const id = row ? (/scope/.test(error.message) && row.kind !== "certificates" ? "asset-" : "file-") + row.id : "intake-roots";
      issues.push({id, message: error.message});
    } finally {
      active = false;
      renderFeedback(true);
      if (preview && find("save-intake") && !find("save-intake").hidden) find("save-intake").focus();
    }
  }

  async function saveBatch() {
    if (active || !preview) return;
    active = true;
    issues = [];
    renderFeedback();
    try {
      const result = await post("/api/snapshots", JSON.stringify(preview.batch));
      preview = null;
      await onSaved(result);
    } catch (error) {
      issues.push({id: "intake-organization", message: error.message});
    } finally {
      active = false;
      renderFeedback(true);
    }
  }

  return {render};
}
