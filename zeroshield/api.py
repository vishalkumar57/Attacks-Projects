"""Tenant-scoped HTTP API for ingesting events and querying incidents."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from typing import Any
from urllib.parse import parse_qs, urlparse

from .engine import CorrelationEngine

DEFAULT_API_KEYS: dict[str, str] = {
    "acme-api-key": "acme",
    "northwind-api-key": "northwind",
}


def load_api_keys(custom_keys: dict[str, str] | None = None) -> dict[str, str]:
    """Load API key -> tenant_id mapping from argument or ZEROSHIELD_API_KEYS env var."""
    if custom_keys is not None:
        return dict(custom_keys)
    env_raw = os.environ.get("ZEROSHIELD_API_KEYS")
    if env_raw:
        parsed = json.loads(env_raw)
        if isinstance(parsed, dict):
            return {str(k): str(v) for k, v in parsed.items()}
    return dict(DEFAULT_API_KEYS)


def create_server(
    engine: CorrelationEngine,
    host: str = "127.0.0.1",
    port: int = 8080,
    api_keys: dict[str, str] | None = None,
) -> ThreadingHTTPServer:
    """Create a ThreadingHTTPServer bound to the given CorrelationEngine."""
    key_map = load_api_keys(api_keys)

    class ZeroShieldHandler(BaseHTTPRequestHandler):
        server_version = "ZeroShield/1.0"

        def log_message(self, format: str, *args: Any) -> None:
            # Keep test output clean; log only if ZEROSHIELD_HTTP_LOG is set.
            if os.environ.get("ZEROSHIELD_HTTP_LOG"):
                super().log_message(format, *args)

        def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _authenticate_tenant(self) -> str | None:
            auth = self.headers.get("Authorization", "")
            token = ""
            if auth.lower().startswith("bearer "):
                token = auth[7:].strip()
            elif self.headers.get("X-API-Key"):
                token = self.headers.get("X-API-Key", "").strip()

            tenant_id = key_map.get(token)
            if not tenant_id:
                self._send_json(401, {"error": "Unauthorized: missing or invalid API key"})
                return None

            claimed_tenant = self.headers.get("X-Tenant-ID")
            if claimed_tenant and claimed_tenant.strip() != tenant_id:
                self._send_json(403, {"error": "Forbidden: X-Tenant-ID does not match API key"})
                return None

            return tenant_id

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"

            if path == "/health":
                self._send_json(200, {"status": "ok"})
                return

            tenant_id = self._authenticate_tenant()
            if tenant_id is None:
                return

            if path == "/incidents":
                qs = parse_qs(parsed.query)
                include_suppressed = qs.get("include_suppressed", ["false"])[0].lower() == "true"
                incidents = engine.list_incidents(tenant_id, include_suppressed=include_suppressed)
                self._send_json(
                    200,
                    {
                        "tenant_id": tenant_id,
                        "count": len(incidents),
                        "incidents": incidents,
                    },
                )
                return

            if path.startswith("/incidents/"):
                inc_id = path[len("/incidents/") :].strip()
                if not inc_id or "/" in inc_id:
                    self._send_json(400, {"error": "Invalid incident_id"})
                    return
                incident = engine.get_incident(tenant_id, inc_id)
                if incident is None:
                    self._send_json(404, {"error": "Incident not found"})
                    return
                self._send_json(200, incident)
                return

            self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            if path != "/events":
                self._send_json(404, {"error": "Not found"})
                return

            tenant_id = self._authenticate_tenant()
            if tenant_id is None:
                return

            try:
                content_length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "Invalid Content-Length"})
                return

            if content_length <= 0 or content_length > 1_048_576:
                self._send_json(400, {"error": "Request body must be between 1 byte and 1 MiB"})
                return

            raw_bytes = self.rfile.read(content_length)
            try:
                payload = json.loads(raw_bytes.decode("utf-8"))
            except Exception as exc:
                self._send_json(400, {"error": f"Malformed JSON: {exc}"})
                return

            if not isinstance(payload, dict):
                self._send_json(400, {"error": "Body must be a JSON object"})
                return

            try:
                result = engine.ingest_event(payload, expected_tenant=tenant_id)
            except PermissionError as exc:
                self._send_json(403, {"error": str(exc)})
                return

            if result["status"] == "quarantined":
                self._send_json(400, result)
                return

            code = 202 if result["status"] == "ingested" else 200
            self._send_json(code, result)

    return ThreadingHTTPServer((host, port), ZeroShieldHandler)
