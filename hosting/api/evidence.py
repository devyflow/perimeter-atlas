"""Stateless Vercel endpoint for processing visitor-authorized evidence."""

import hashlib
import json
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit

from atlas import MAX_BATCH, decode_batch
from engine import EvidenceError, analyze
from intake import intake_preview


class handler(BaseHTTPRequestHandler):
    def _reply(self, status, data):
        body = json.dumps(data, ensure_ascii=False, allow_nan=False).encode("utf-8")
        if len(body) > 3_800_000:
            status = 413
            body = b'{"error":"This batch creates too many result records. Split the evidence into smaller batches."}'
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "private, no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        action = urlsplit(self.path).query
        if action not in ("mode=preview", "mode=analyze"):
            return self._reply(404, {"error": "Unknown evidence operation."})
        if self.headers.get("Sec-Fetch-Site") == "cross-site":
            return self._reply(403, {"error": "Open Perimeter Atlas to import evidence."})
        if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
            return self._reply(415, {"error": "Send a JSON evidence file."})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= MAX_BATCH:
                return self._reply(413, {"error": "Evidence files must be between 1 byte and 2 MB."})
            payload = decode_batch(self.rfile.read(length))
            if action == "mode=preview":
                return self._reply(200, intake_preview(payload))
            if not isinstance(payload, dict):
                raise EvidenceError("An evidence batch must be an object.")
            batch = {**payload, "demo": False}
            advisories = batch.get("advisories", [])
            observations = batch.get("observations", [])
            if isinstance(advisories, list) and isinstance(observations, list) and len(advisories) * len(observations) > 200_000:
                raise EvidenceError("Split evidence into smaller batches for hosted analysis.")
            snapshot = analyze(batch)
            identifier = hashlib.sha256(json.dumps(batch, sort_keys=True, ensure_ascii=False, allow_nan=False).encode("utf-8")).hexdigest()[:24]
            return self._reply(200, {"snapshot": {"id": identifier, **snapshot}})
        except EvidenceError as error:
            return self._reply(422, {"error": str(error)})
        except (KeyError, TypeError, ValueError):
            return self._reply(422, {"error": "Cannot process this evidence batch."})

    def log_message(self, _format, *args):
        pass
