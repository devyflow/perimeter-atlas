"""Run Paridhi on loopback with persistent, evidence-only snapshots."""

import argparse
import hashlib
import json
import math
import sqlite3
import threading
from contextlib import closing
from functools import lru_cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from engine import EvidenceError, analyze, changes_between, hosting_provider, timestamp
from intake import intake_preview

ROOT = Path(__file__).resolve().parent
MAX_BATCH = 2_000_000
FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/case-study.html": ("case-study.html", "text/html; charset=utf-8"),
    "/case-study.pdf": ("case-study.pdf", "application/pdf"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
    "/discovery-proof.json": ("discovery-proof.json", "application/json; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/intake.js": ("intake.js", "text/javascript; charset=utf-8"),
}


def decode_batch(data):
    if len(data) > MAX_BATCH:
        raise EvidenceError("Evidence files are limited to 2 MB.")
    try:
        return json.loads(data.decode("utf-8-sig"), parse_constant=_invalid_number, parse_float=_finite_number)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise EvidenceError("Cannot read this evidence file as UTF-8 JSON.") from error


def unwrap_batch(payload):
    if not isinstance(payload, dict):
        raise EvidenceError("An evidence batch must be an object.")
    if "schema" not in payload and isinstance(payload.get("batch"), dict):
        return payload["batch"]
    return payload


def _invalid_number(value):
    raise EvidenceError(f"{value} is not a JSON value.")


def _finite_number(value):
    result = float(value)
    if not math.isfinite(result):
        raise EvidenceError("Evidence numbers must be finite.")
    return result


class Snapshots:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        with closing(self.connect()) as db:
            db.execute("CREATE TABLE IF NOT EXISTS snapshots (digest TEXT PRIMARY KEY, origin TEXT NOT NULL, captured TEXT NOT NULL, payload TEXT NOT NULL)")
            db.commit()

    def connect(self):
        return sqlite3.connect(self.path, timeout=15)

    def add(self, raw, demo=False):
        raw = {**unwrap_batch(raw), "demo": demo}
        output = analyze(raw)
        payload = json.dumps(output, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        digest = hashlib.sha256(json.dumps(raw, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()).hexdigest()[:24]
        with self.lock, closing(self.connect()) as db, db:
            recent = self._list(db, "demo" if demo else "import", 1)
            if recent:
                last = recent[0]
                if last["organization"] != output["organization"] or any(last["scope"][key] != output["scope"][key] for key in ("roots", "addresses")):
                    raise EvidenceError("This workspace is already bound to a different organization or scope. Use a separate database for a different workspace.")
            cursor = db.execute(
                "INSERT OR IGNORE INTO snapshots VALUES (?, ?, ?, ?)",
                (digest, "demo" if demo else "import", timestamp(output["captured"]).isoformat(), payload),
            )
            return {"id": digest, "created": cursor.rowcount == 1, "quarantined": len(output["quarantined"])}

    def _list(self, db, origin, limit=80):
        rows = db.execute("SELECT digest, payload FROM snapshots WHERE origin = ? ORDER BY julianday(captured) DESC, rowid DESC LIMIT ?", (origin, limit))
        snapshots = []
        for digest, payload in rows:
            snapshot = {"id": digest, **json.loads(payload)}
            for asset in snapshot["assets"]:
                asset.setdefault("hosting_provider", hosting_provider(asset["name"]))
            for endpoint in snapshot["endpoints"]:
                # Snapshots created before intake contained observed gateway routes.
                if "basis" not in endpoint:
                    endpoint["observed"] = True
                    endpoint["basis"] = "Documented and observed" if endpoint.get("documented") else "Observed only"
            snapshots.append(snapshot)
        return snapshots

    def state(self, origin):
        with closing(self.connect()) as db:
            batches = self._list(db, origin)
        if not batches:
            return {"origin": origin, "snapshot": None, "previous": None, "changes": [], "timeline": []}
        latest = batches[0]
        previous = batches[1] if len(batches) > 1 else None
        timeline = [{
            "id": snapshot["id"], "label": snapshot["label"], "captured": snapshot["captured"],
            "assets": len(snapshot["assets"]), "applicable": sum(row["verdict"] == "Applicable" for row in snapshot["findings"]),
        } for snapshot in reversed(batches)]
        return {"origin": origin, "snapshot": latest, "previous": previous, "changes": changes_between(previous, latest), "timeline": timeline}


def read_evidence(path):
    with path.open("rb") as file:
        return decode_batch(file.read(MAX_BATCH + 1))


def fixture(label):
    return read_evidence(ROOT / "fixtures" / (label + ".json"))


@lru_cache(maxsize=1)
def demo_views():
    snapshots = []
    for label in ("baseline", "current", "next"):
        snapshot = analyze({**fixture(label), "demo": True})
        identifier = hashlib.sha256((snapshot["captured"] + snapshot["label"]).encode()).hexdigest()[:24]
        snapshots.append({"id": identifier, **snapshot})
    result = {}
    for key, index in (("initial", 1), ("followup", 2)):
        current, previous = snapshots[index], snapshots[index - 1]
        result[key] = {
            "origin": "demo", "snapshot": current, "previous": previous,
            "changes": changes_between(previous, current),
            "timeline": [{
                "id": item["id"], "label": item["label"], "captured": item["captured"],
                "assets": len(item["assets"]),
                "applicable": sum(finding["verdict"] == "Applicable" for finding in item["findings"]),
            } for item in snapshots[:index + 1]],
        }
    return result


def watch(folder, store, stop):
    seen = {}
    folder = folder.resolve()
    while not stop.is_set():
        for path in sorted(folder.glob("*.json")):
            try:
                if path.is_symlink() or path.resolve().parent != folder or not path.is_file():
                    continue
                before = path.stat()
                fingerprint = (before.st_mtime_ns, before.st_size)
                if seen.get(path) == fingerprint:
                    continue
                batch = read_evidence(path)
                after = path.stat()
                if fingerprint != (after.st_mtime_ns, after.st_size):
                    continue
                result = store.add(batch)
                seen[path] = fingerprint
                if result["created"]:
                    print(f"Imported {path.name} ({result['quarantined']} quarantined evidence rows)", flush=True)
            except EvidenceError as error:
                seen[path] = fingerprint
                print(f"Skipped {path.name} ({error})", flush=True)
            except OSError:
                continue
        stop.wait(2)


def handler_class(store):
    class Handler(BaseHTTPRequestHandler):
        def _response(self, status, body, mime="application/json; charset=utf-8"):
            if isinstance(body, dict):
                body = json.dumps(body, ensure_ascii=False, allow_nan=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; style-src 'self' 'unsafe-inline'")
            self.end_headers()
            self.wfile.write(body)

        def _local(self):
            expected = f"127.0.0.1:{self.server.server_port}"
            local_alias = f"localhost:{self.server.server_port}"
            actual = self.headers.get("Host")
            if actual not in (expected, local_alias):
                self._response(403, {"error": "Open the local server address printed in the terminal."})
                return False
            origin = self.headers.get("Origin")
            if origin and origin != f"http://{actual}":
                self._response(403, {"error": "Cross-origin requests are blocked."})
                return False
            return True

        def do_GET(self):
            if not self._local():
                return
            target = urlsplit(self.path)
            if target.path in FILES:
                page, mime = FILES[target.path]
                self._response(200, (ROOT / "web" / page).read_bytes(), mime)
            elif target.path == "/api/state":
                params = parse_qs(target.query)
                origin = "import" if params.get("workspace") == ["import"] else "demo"
                view = params.get("view", [""])[0]
                if origin == "demo" and view in ("initial", "followup"):
                    self._response(200, demo_views()[view])
                else:
                    self._response(200, store.state(origin))
            else:
                self._response(404, {"error": "This route does not exist."})

        def do_POST(self):
            if not self._local():
                return
            try:
                if self.path == "/api/demo/advance":
                    self._response(200, store.add(fixture("next"), demo=True))
                    return
                if self.path not in ("/api/snapshots", "/api/intake/preview"):
                    self._response(404, {"error": "This route does not exist."})
                    return
                if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
                    self._response(415, {"error": "Send the evidence file as application/json."})
                    return
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= MAX_BATCH:
                    self._response(413, {"error": "Evidence files must be between 1 byte and 2 MB."})
                    return
                payload = decode_batch(self.rfile.read(length))
                if self.path == "/api/intake/preview":
                    self._response(200, intake_preview(payload))
                    return
                inserted = store.add(payload)
                self._response(201 if inserted["created"] else 200, inserted)
            except (EvidenceError, TypeError, ValueError) as error:
                self._response(422, {"error": str(error) if isinstance(error, EvidenceError) else "Cannot process this evidence batch."})

        def log_message(self, _format, *args):
            pass

    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8741)
    parser.add_argument("--db", type=Path, default=ROOT / "data" / "atlas.sqlite3")
    parser.add_argument("--watch", type=Path, default=ROOT / "inbox")
    args = parser.parse_args()
    args.db.parent.mkdir(parents=True, exist_ok=True)
    args.watch.mkdir(parents=True, exist_ok=True)
    repository = Snapshots(args.db)
    for filename in ("baseline", "current"):
        repository.add(fixture(filename), demo=True)
    stop = threading.Event()
    with ThreadingHTTPServer(("127.0.0.1", args.port), handler_class(repository)) as server:
        threading.Thread(target=watch, args=(args.watch, repository, stop), daemon=True).start()
        print(f"Paridhi  http://127.0.0.1:{server.server_port}/", flush=True)
        print(f"Watching local evidence folder  {args.watch.resolve()}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            stop.set()


if __name__ == "__main__":
    main()
