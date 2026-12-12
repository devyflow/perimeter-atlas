const assert = require("node:assert/strict");
const {readFileSync} = require("node:fs");
const path = require("node:path");
const {test} = require("node:test");
const {runInNewContext} = require("node:vm");

const script = readFileSync(path.join(__dirname, "../hosting/hosted.js"), "utf8");
const snapshot = {id: "import-1", label: "Approved export", assets: [], findings: []};

function openTab(storage, analyze) {
  const window = {};
  const sessionStorage = {
    getItem: key => storage.get(key),
    setItem: (key, value) => storage.set(key, value),
    removeItem: key => storage.delete(key),
  };
  runInNewContext(script, {window, sessionStorage, Response, fetch: analyze});
  return window.atlasHosting;
}

async function latest(tab) {
  const response = await tab.request("/api/state?workspace=import");
  return (await response.json()).snapshot?.id ?? null;
}

test("clearing tab imports survives reload and preserves unrelated storage", async () => {
  const storage = new Map([["unrelated", "keep"]]);
  const analyze = async () => Response.json({snapshot});
  const first = openTab(storage, analyze);
  await first.request("/api/snapshots", {method: "POST"});
  const restored = openTab(storage, analyze);
  assert.equal(await latest(restored), snapshot.id);
  restored.clearImports();
  assert.equal(await latest(restored), null);
  assert.equal(await latest(openTab(storage, analyze)), null);
  assert.equal(storage.get("unrelated"), "keep");
});

test("an analysis still in flight cannot restore cleared records", async () => {
  let finish;
  const response = new Promise(resolve => { finish = resolve; });
  const tab = openTab(new Map(), () => response);
  const pending = tab.request("/api/snapshots", {method: "POST"});
  tab.clearImports();
  finish(Response.json({snapshot}));
  assert.equal((await pending).status, 409);
  assert.equal(await latest(tab), null);
});
