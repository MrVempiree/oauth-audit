"""Safe token-endpoint behaviour checks.

The probe sends exactly one deliberately-invalid authorization-code
exchange (no real code, no credentials, nothing to brute-force) and
inspects how the endpoint *fails*: error verbosity, cache headers, and
whether it seems to require client authentication. Analysing a captured
response is a pure function, so it is unit-tested without any network.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request

from ..models import Finding, is_local_host

_VERBOSE_PATTERNS = (
    (re.compile(r"Traceback \(most recent call last\)"), "Python traceback"),
    (re.compile(r"\bat [\w.$]+\([\w.]+\.java:\d+\)"), "Java stack trace"),
    (re.compile(r"\b(?:SQLException|ORA-\d{5}|SQLSTATE\[|syntax error at or near)\b"),
     "database error detail"),
    (re.compile(r"(?:/var/www/|/home/[\w.-]+/|C:\\\\|/usr/lib/python)"),
     "server filesystem path"),
    (re.compile(r"\b(?:NullPointerException|KeyError|ValueError|TypeError):"),
     "raw exception type"),
)
_SERVER_VERSION = re.compile(r"[\w.-]+/\d+\.\d+")


def analyze_token_response(
    status: int,
    headers: dict[str, str],
    body: str,
    location: str = "",
) -> list[Finding]:
    """Inspect one token-endpoint response (usually to an invalid code)."""
    findings: list[Finding] = []
    lower_headers = {k.lower(): v for k, v in headers.items()}

    def add(fid, title, severity, evidence, fix):
        findings.append(Finding(fid, title, severity, evidence, fix, location))

    if status == 200:
        add(
            "OAUTH-TOKEN-001", "Token endpoint returned 200 to an invalid code",
            "high",
            "A deliberately invalid authorization code produced HTTP 200; "
            "if a token was issued, code validation is broken. Verify "
            "manually with an authorised test client before reporting.",
            "Reject unknown/expired/reused codes with 400 invalid_grant "
            "(RFC 6749 section 5.2).",
        )

    # Verbose errors leak internals regardless of status.
    for pattern, label in _VERBOSE_PATTERNS:
        match = pattern.search(body or "")
        if match:
            add(
                "OAUTH-TOKEN-002", "Verbose error from token endpoint",
                "medium",
                f"Response body contains a {label}: {match.group(0)!r}.",
                "Return only the RFC 6749 section 5.2 error JSON "
                "(error / error_description); log details server-side.",
            )
            break

    error_code = None
    try:
        payload = json.loads(body) if body else None
    except (ValueError, TypeError):
        payload = None
    if isinstance(payload, dict):
        error_code = payload.get("error")

    if status >= 400 and error_code is None:
        add(
            "OAUTH-TOKEN-003", "Error response is not RFC 6749 error JSON",
            "low",
            f"HTTP {status} with no JSON 'error' field "
            f"(body starts: {(body or '')[:80]!r}). Non-standard errors "
            "often mean a framework error page is leaking through.",
            "Return JSON {\"error\": \"invalid_grant\", ...} with the "
            "correct status for every token-endpoint failure.",
        )

    if error_code == "invalid_grant":
        # The probe sent no client authentication. Reaching grant
        # validation suggests client auth was not required first.
        add(
            "OAUTH-TOKEN-004", "No client authentication demanded (hint)",
            "low",
            "An unauthenticated request with an invalid code got "
            "'invalid_grant' rather than 'invalid_client', suggesting "
            "client authentication may not be required. This is expected "
            "for public clients with PKCE; confirm the client type.",
            "Require client authentication for confidential clients; "
            "for public clients enforce PKCE (RFC 9700 section 2.1).",
        )

    cache_control = lower_headers.get("cache-control", "")
    if "no-store" not in cache_control.lower():
        add(
            "OAUTH-TOKEN-005", "Token response missing Cache-Control: no-store",
            "low",
            f"Cache-Control header is {cache_control!r}; RFC 6749 "
            "section 5.1 requires no-store so tokens/errors are not cached.",
            "Send 'Cache-Control: no-store' and 'Pragma: no-cache' on "
            "every token-endpoint response.",
        )

    content_type = lower_headers.get("content-type", "")
    if content_type and "json" not in content_type.lower():
        add(
            "OAUTH-TOKEN-006", "Token response is not JSON",
            "low", f"Content-Type is {content_type!r}.",
            "Serve token responses as application/json (RFC 6749 5.1).",
        )

    server = lower_headers.get("server", "")
    if server and _SERVER_VERSION.search(server):
        add(
            "OAUTH-TOKEN-007", "Server header discloses software version",
            "info", f"Server: {server!r}.",
            "Drop version numbers from the Server header to slow down "
            "fingerprinting (defence in depth only).",
        )

    return findings


def probe_token_endpoint(
    url: str, timeout: float = 5.0, opener=None
) -> list[Finding]:
    """Send one invalid-code probe and analyse the response.

    Only call this against systems you are authorised to test. It sends
    no credentials and no real authorization code.
    """
    findings: list[Finding] = []
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme == "http" and not is_local_host(parsed.hostname):
        findings.append(Finding(
            "OAUTH-TOKEN-000", "Token endpoint uses plain HTTP", "high",
            f"Token endpoint {url!r} is http; client secrets and tokens "
            "would cross the network in clear text.",
            "Serve the token endpoint over HTTPS only.",
            url,
        ))

    data = urllib.parse.urlencode({
        "grant_type": "authorization_code",
        "code": "oauth-audit-invalid-probe-code",
        "redirect_uri": "https://oauth-audit.invalid/callback",
        "client_id": "oauth-audit-probe",
    }).encode()
    request = urllib.request.Request(
        url, data=data, method="POST",
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "User-Agent": "oauth-audit/0.1 (authorised security testing)",
        },
    )
    open_fn = opener.open if opener is not None else urllib.request.urlopen
    try:
        with open_fn(request, timeout=timeout) as response:
            status = response.status
            headers = dict(response.headers.items())
            body = response.read(65536).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:  # expected path: invalid code
        status = exc.code
        headers = dict(exc.headers.items()) if exc.headers else {}
        body = exc.read(65536).decode("utf-8", "replace")
    findings.extend(analyze_token_response(status, headers, body, url))
    return findings
