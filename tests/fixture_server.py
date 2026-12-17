"""Localhost fixture server for tests. No live third-party calls, ever.

Serves:
  /good/.well-known/openid-configuration  - a clean discovery document
  /bad/.well-known/openid-configuration   - a deliberately broken one
  /token-good   - RFC 6749 error JSON, no-store, invalid_client
  /token-bad    - verbose traceback, no cache headers, HTML content type
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

GOOD_DISCOVERY = {
    "issuer": "https://issuer.example",
    "authorization_endpoint": "https://issuer.example/authorize",
    "token_endpoint": "https://issuer.example/token",
    "userinfo_endpoint": "https://issuer.example/userinfo",
    "jwks_uri": "https://issuer.example/jwks.json",
    "response_types_supported": ["code"],
    "grant_types_supported": ["authorization_code", "refresh_token"],
    "code_challenge_methods_supported": ["S256"],
    "id_token_signing_alg_values_supported": ["RS256"],
    "token_endpoint_auth_methods_supported": ["client_secret_basic"],
    "scopes_supported": ["openid", "profile"],
}

BAD_DISCOVERY = {
    "issuer": "http://issuer.example",
    "authorization_endpoint": "http://issuer.example/authorize",
    "token_endpoint": "http://issuer.example/token",
    # jwks_uri deliberately missing
    "response_types_supported": ["code", "token", "id_token token"],
    "grant_types_supported": ["authorization_code", "password", "implicit"],
    "code_challenge_methods_supported": ["plain"],
    "id_token_signing_alg_values_supported": ["none", "HS256"],
    "token_endpoint_auth_methods_supported": ["none"],
}


class _Handler(BaseHTTPRequestHandler):
    # Suppress the default "BaseHTTP/0.6 Python/x.y" Server header so the
    # "good" token endpoint is genuinely clean; /token-bad sets its own.
    server_version = "Fixture"
    sys_version = ""

    # Keep test output clean.
    def log_message(self, *args):  # noqa: D102
        pass

    def _send(self, status, body: bytes, content_type, extra=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/good/.well-known/openid-configuration":
            doc = dict(GOOD_DISCOVERY)
            doc["issuer"] = f"http://127.0.0.1:{self.server.server_port}/good"
            self._send(200, json.dumps(doc).encode(), "application/json")
        elif self.path == "/bad/.well-known/openid-configuration":
            self._send(200, json.dumps(BAD_DISCOVERY).encode(), "application/json")
        else:
            self._send(404, b'{"error": "not_found"}', "application/json")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)  # drain the probe body
        if self.path == "/token-good":
            body = json.dumps({
                "error": "invalid_client",
                "error_description": "client authentication required",
            }).encode()
            self._send(401, body, "application/json",
                       {"Cache-Control": "no-store", "Pragma": "no-cache"})
        elif self.path == "/token-bad":
            body = (
                b"<html>Traceback (most recent call last): "
                b'File "/var/www/app/token.py", line 42, in exchange '
                b"ValueError: bad code</html>"
            )
            self._send(500, body, "text/html", {"Server": "FixtureServer/1.2"})
        else:
            self._send(404, b'{"error": "not_found"}', "application/json")


class FixtureServer:
    """Context manager: start on an ephemeral localhost port, then stop."""

    def __enter__(self) -> str:
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._thread = threading.Thread(target=self._server.serve_forever,
                                        daemon=True)
        self._thread.start()
        return f"http://127.0.0.1:{self._server.server_port}"

    def __exit__(self, *exc):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)
        return False
