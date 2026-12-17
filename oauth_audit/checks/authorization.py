"""Checks on an OAuth 2.0 / OIDC authorization request URL.

These are offline, parameter-level checks: they inspect the URL a client
would send the user to. They cannot prove how the server validates
``redirect_uri`` (that needs a live, authorised test against a registered
client), so redirect findings are labelled as hints where appropriate.
"""

from __future__ import annotations

from urllib.parse import parse_qs, urlparse

from ..models import Finding, is_local_host

# RFC 7636 section 4.1: code_verifier is 43-128 chars, so a SHA-256
# code_challenge (base64url, no padding) is 43 chars.
_MIN_CHALLENGE_LEN = 43
_MIN_STATE_LEN = 16
_BROAD_SCOPES = {"*", "admin", "full_access", "all"}


def _first(params: dict[str, list[str]], name: str) -> str | None:
    values = params.get(name)
    return values[0] if values else None


def check_authorization_url(url: str) -> list[Finding]:
    findings: list[Finding] = []
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    location = f"{parsed.scheme}://{parsed.netloc}{parsed.path}" if parsed.netloc else url

    def add(fid, title, severity, evidence, fix):
        findings.append(Finding(fid, title, severity, evidence, fix, location))

    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        add(
            "OAUTH-AUTH-000", "Authorization URL is not an absolute http(s) URL",
            "medium", f"URL given: {url!r}",
            "Pass the full authorization endpoint URL, e.g. "
            "https://issuer.example/authorize?response_type=code&...",
        )
        return findings

    if parsed.scheme == "http" and not is_local_host(parsed.hostname):
        add(
            "OAUTH-AUTH-001", "Authorization endpoint uses plain HTTP",
            "high", f"Endpoint scheme is http for host {parsed.hostname!r}.",
            "Serve the authorization endpoint over HTTPS only (RFC 6749 "
            "section 3.1 requires TLS); redirect http to https.",
        )

    response_type = _first(params, "response_type")
    response_types = set(response_type.split()) if response_type else set()
    scope = _first(params, "scope") or ""
    scopes = set(scope.split())

    # --- response_type risks -------------------------------------------------
    if not response_type:
        add(
            "OAUTH-AUTH-002", "Missing response_type",
            "low", "No response_type parameter in the authorization request.",
            "Send response_type=code and use the authorization code flow "
            "with PKCE (OAuth 2.1 / RFC 9700).",
        )
    if "token" in response_types:
        add(
            "OAUTH-AUTH-003", "Implicit flow: access token returned in URL fragment",
            "high",
            f"response_type={response_type!r} returns an access token via the "
            "front channel (URL fragment), where it leaks via browser history, "
            "logs and Referer headers.",
            "Migrate to response_type=code with PKCE; disable the implicit "
            "grant on the authorization server (RFC 9700 section 2.1.2).",
        )
    elif "id_token" in response_types and "code" not in response_types:
        add(
            "OAUTH-AUTH-004", "Implicit flow: ID token returned in URL fragment",
            "medium",
            f"response_type={response_type!r} returns an ID token via the "
            "front channel instead of the token endpoint.",
            "Use response_type=code with PKCE and obtain tokens from the "
            "token endpoint over TLS.",
        )
    elif "id_token" in response_types and "code" in response_types:
        add(
            "OAUTH-AUTH-005", "Hybrid flow returns tokens via the front channel",
            "low",
            f"response_type={response_type!r} mixes code with front-channel tokens.",
            "Prefer plain response_type=code with PKCE unless the hybrid "
            "flow is a deliberate, reviewed requirement.",
        )

    # --- PKCE ----------------------------------------------------------------
    challenge = _first(params, "code_challenge")
    method = _first(params, "code_challenge_method")
    if "code" in response_types and not challenge:
        add(
            "OAUTH-AUTH-006", "Authorization code flow without PKCE",
            "medium",
            "response_type includes 'code' but no code_challenge is present; "
            "an intercepted code can be redeemed by whoever holds it.",
            "Add PKCE: code_challenge (S256 of a random code_verifier) and "
            "code_challenge_method=S256 (RFC 7636). Require it server-side "
            "for all clients.",
        )
    if challenge:
        if not method:
            add(
                "OAUTH-AUTH-007", "code_challenge_method missing (defaults to plain)",
                "medium",
                "code_challenge is present but code_challenge_method is "
                "absent, which RFC 7636 defines as 'plain'.",
                "Send code_challenge_method=S256 explicitly and reject "
                "'plain' on the server.",
            )
        elif method.lower() == "plain":
            add(
                "OAUTH-AUTH-008", "PKCE uses the 'plain' challenge method",
                "medium",
                "code_challenge_method=plain sends the verifier equivalent "
                "in the authorization request, defeating interception "
                "protection.",
                "Use code_challenge_method=S256 (RFC 7636 section 4.2).",
            )
        elif method.upper() != "S256":
            add(
                "OAUTH-AUTH-009", "Unknown PKCE code_challenge_method",
                "low", f"code_challenge_method={method!r} is not S256 or plain.",
                "Use S256; reject unknown methods server-side.",
            )
        if len(challenge) < _MIN_CHALLENGE_LEN:
            add(
                "OAUTH-AUTH-010", "code_challenge looks too short",
                "low",
                f"code_challenge is {len(challenge)} chars; an S256 "
                "challenge is 43 chars (base64url SHA-256).",
                "Generate a 43-128 char random code_verifier and send its "
                "S256 hash as the challenge.",
            )

    # --- state / nonce ---------------------------------------------------------
    state = _first(params, "state")
    if state is None or state == "":
        add(
            "OAUTH-AUTH-011", "Missing state parameter (login CSRF)",
            "medium",
            "No state parameter; the client cannot bind the callback to "
            "the browser session that started the flow.",
            "Send an unpredictable, session-bound state value and verify "
            "it on the callback (RFC 6749 section 10.12, RFC 9700 2.1).",
        )
    elif len(state) < _MIN_STATE_LEN:
        add(
            "OAUTH-AUTH-012", "state value looks short / predictable",
            "low",
            f"state is {len(state)} chars; short or static values are "
            "guessable and weaken login-CSRF protection.",
            "Use at least 128 bits of randomness, unique per request, "
            "stored server-side or in a signed cookie.",
        )

    nonce = _first(params, "nonce")
    if ("openid" in scopes or "id_token" in response_types) and not nonce:
        add(
            "OAUTH-AUTH-013", "Missing nonce for OpenID Connect request",
            "medium",
            "scope includes 'openid' (or an ID token is requested) but no "
            "nonce is present, so ID-token replay cannot be detected.",
            "Send a random nonce and verify it matches the nonce claim in "
            "the ID token (OIDC Core section 3.1.2.1).",
        )

    # --- redirect_uri ------------------------------------------------------------
    redirect_uri = _first(params, "redirect_uri")
    if not redirect_uri:
        add(
            "OAUTH-AUTH-014", "No redirect_uri in authorization request",
            "low",
            "redirect_uri is absent; the server falls back to a registered "
            "default, which is risky if several are registered.",
            "Send an explicit redirect_uri and match it exactly against "
            "the registered value server-side.",
        )
    else:
        r = urlparse(redirect_uri)
        if "*" in redirect_uri:
            add(
                "OAUTH-AUTH-015", "Wildcard in redirect_uri",
                "high", f"redirect_uri={redirect_uri!r} contains '*'.",
                "Register exact redirect URIs only; never allow wildcards "
                "(RFC 9700 section 2.1).",
            )
        if r.scheme == "http" and not is_local_host(r.hostname):
            add(
                "OAUTH-AUTH-016", "redirect_uri uses plain HTTP",
                "high",
                f"redirect_uri={redirect_uri!r} would receive the code/token "
                "over unencrypted HTTP.",
                "Use an https redirect_uri (http only for loopback during "
                "local development).",
            )
        if r.fragment:
            add(
                "OAUTH-AUTH-017", "redirect_uri contains a fragment",
                "medium",
                f"redirect_uri={redirect_uri!r} has fragment "
                f"{r.fragment!r}; RFC 6749 section 3.1.2 forbids fragments.",
                "Remove the fragment from the registered and requested "
                "redirect_uri.",
            )
        if r.username or r.password:
            add(
                "OAUTH-AUTH-018", "redirect_uri contains userinfo (@)",
                "medium",
                f"redirect_uri={redirect_uri!r} embeds userinfo, a classic "
                "host-confusion / open-redirect trick.",
                "Reject redirect URIs containing userinfo; compare the "
                "parsed host exactly with the registered host.",
            )
        if r.scheme not in {"http", "https"} and r.scheme:
            # Custom schemes are legitimate for native apps, so: hint only.
            add(
                "OAUTH-AUTH-019", "redirect_uri uses a custom scheme",
                "info",
                f"redirect_uri={redirect_uri!r} uses scheme {r.scheme!r}. "
                "Custom schemes can be claimed by other apps on the device.",
                "Prefer https app links / universal links; if a custom "
                "scheme is required, use PKCE and a reverse-domain scheme "
                "(RFC 8252 section 7.1).",
            )

    # --- client / scope ------------------------------------------------------------
    if not _first(params, "client_id"):
        add(
            "OAUTH-AUTH-020", "Missing client_id",
            "low", "No client_id parameter in the authorization request.",
            "Send the registered client_id; reject unknown clients server-side.",
        )
    broad = scopes & _BROAD_SCOPES
    if broad:
        add(
            "OAUTH-AUTH-021", "Overly broad scope requested",
            "medium",
            f"scope includes {sorted(broad)} (full scope: {scope!r}).",
            "Request least-privilege scopes; never grant wildcard/admin "
            "scopes to a general-purpose client.",
        )
    if "offline_access" in scopes:
        add(
            "OAUTH-AUTH-022", "offline_access requested (refresh tokens)",
            "info",
            "scope includes offline_access, so long-lived refresh tokens "
            "will be issued.",
            "Confirm refresh tokens are needed; rotate them and use "
            "reuse detection (RFC 9700 section 2.2.2).",
        )

    return findings
