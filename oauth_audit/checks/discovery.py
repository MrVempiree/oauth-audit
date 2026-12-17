"""Checks on an OIDC discovery document (/.well-known/openid-configuration)."""

from __future__ import annotations

from urllib.parse import urlparse

from ..models import Finding, is_local_host

_ENDPOINT_FIELDS = (
    "issuer",
    "authorization_endpoint",
    "token_endpoint",
    "userinfo_endpoint",
    "jwks_uri",
    "registration_endpoint",
    "revocation_endpoint",
    "introspection_endpoint",
    "end_session_endpoint",
)
_REQUIRED_FIELDS = ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri")


def _as_list(value) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value]
    if isinstance(value, str):
        return [value]
    return []


def check_discovery(doc: dict, source: str = "") -> list[Finding]:
    findings: list[Finding] = []
    location = source or (
        str(doc.get("issuer", "discovery document"))
        if isinstance(doc, dict) else "discovery document"
    )

    def add(fid, title, severity, evidence, fix):
        findings.append(Finding(fid, title, severity, evidence, fix, location))

    if not isinstance(doc, dict):
        add(
            "OAUTH-DISC-000", "Discovery document is not a JSON object",
            "medium", f"Parsed document type: {type(doc).__name__}.",
            "Serve a JSON object at /.well-known/openid-configuration "
            "(OIDC Discovery section 4).",
        )
        return findings

    for field in _REQUIRED_FIELDS:
        if not doc.get(field):
            add(
                "OAUTH-DISC-001", f"Discovery document missing {field}",
                "medium", f"{field!r} is absent or empty in the document.",
                f"Publish {field} in the discovery document so clients do "
                "not hard-code or guess endpoints.",
            )

    # --- transport security of every advertised endpoint ----------------------
    for field in _ENDPOINT_FIELDS:
        value = doc.get(field)
        if not isinstance(value, str) or not value:
            continue
        parsed = urlparse(value)
        if parsed.scheme == "http" and not is_local_host(parsed.hostname):
            add(
                "OAUTH-DISC-002", f"{field} uses plain HTTP",
                "high",
                f"{field}={value!r} is advertised over http; codes, tokens "
                "or keys fetched from it can be intercepted/modified.",
                f"Advertise an https URL for {field} and enforce TLS on "
                "that endpoint.",
            )
        elif parsed.scheme not in {"http", "https"}:
            add(
                "OAUTH-DISC-003", f"{field} is not an http(s) URL",
                "medium", f"{field}={value!r}.",
                f"Publish an absolute https URL for {field}.",
            )

    # --- PKCE support -----------------------------------------------------------
    methods = _as_list(doc.get("code_challenge_methods_supported"))
    if not methods:
        add(
            "OAUTH-DISC-004", "PKCE not advertised (no code_challenge_methods_supported)",
            "medium",
            "code_challenge_methods_supported is absent; clients cannot "
            "tell PKCE is supported and the server may not enforce it.",
            "Support and require PKCE with S256, and advertise "
            "code_challenge_methods_supported: [\"S256\"].",
        )
    elif "S256" not in methods:
        add(
            "OAUTH-DISC-005", "PKCE S256 not supported",
            "medium",
            f"code_challenge_methods_supported={methods!r} has no S256"
            + (" (only 'plain', which gives no interception protection)."
               if methods == ["plain"] else "."),
            "Implement S256 and drop 'plain' (RFC 7636 section 4.2).",
        )
    elif "plain" in methods:
        add(
            "OAUTH-DISC-006", "PKCE 'plain' method still allowed",
            "low",
            f"code_challenge_methods_supported={methods!r} includes 'plain'.",
            "Remove 'plain' so clients cannot downgrade PKCE.",
        )

    # --- ID-token signing algorithms ---------------------------------------------
    algs = _as_list(doc.get("id_token_signing_alg_values_supported"))
    if not algs:
        add(
            "OAUTH-DISC-007", "id_token_signing_alg_values_supported missing",
            "low",
            "Clients cannot pin which ID-token signing algorithms to accept.",
            "Advertise the supported algorithms (RS256/ES256 preferred) "
            "and reject anything else during validation.",
        )
    if any(a.lower() == "none" for a in algs):
        add(
            "OAUTH-DISC-008", "ID tokens may be unsigned (alg=none advertised)",
            "critical",
            f"id_token_signing_alg_values_supported={algs!r} includes 'none'.",
            "Remove 'none'; always sign ID tokens and verify the signature "
            "against jwks_uri (OIDC Core section 3.1.3.7).",
        )
    symmetric = [a for a in algs if a.upper().startswith("HS")]
    if symmetric and len(symmetric) == len(algs):
        add(
            "OAUTH-DISC-009", "Only symmetric ID-token signing algorithms (HS*)",
            "low",
            f"id_token_signing_alg_values_supported={algs!r}; HS* uses the "
            "client secret as the signing key, so any holder can forge tokens.",
            "Prefer asymmetric RS256/ES256 with keys published at jwks_uri.",
        )

    # --- response / grant types -----------------------------------------------------
    response_types = _as_list(doc.get("response_types_supported"))
    implicit = [rt for rt in response_types if "token" in rt.split()]
    if implicit:
        add(
            "OAUTH-DISC-010", "Implicit flow advertised in response_types_supported",
            "medium",
            f"response_types_supported includes {implicit!r}, returning "
            "access tokens via the URL fragment.",
            "Disable implicit response types; keep 'code' with PKCE "
            "(RFC 9700 section 2.1.2).",
        )
    if response_types and "code" not in response_types:
        add(
            "OAUTH-DISC-011", "Authorization code flow not advertised",
            "low",
            f"response_types_supported={response_types!r} has no plain 'code'.",
            "Enable response_type=code with PKCE as the default flow.",
        )

    grants = _as_list(doc.get("grant_types_supported"))
    if "password" in grants:
        add(
            "OAUTH-DISC-012", "Resource owner password grant advertised",
            "medium",
            "grant_types_supported includes 'password' (ROPC), which "
            "trains users to hand credentials to clients and bypasses MFA.",
            "Disable the password grant; use authorization code + PKCE "
            "(RFC 9700 section 2.4).",
        )
    if "implicit" in grants:
        add(
            "OAUTH-DISC-013", "Implicit grant advertised",
            "medium",
            "grant_types_supported includes 'implicit'.",
            "Disable the implicit grant in favour of code + PKCE.",
        )

    # --- token endpoint client authentication ----------------------------------------
    auth_methods = _as_list(doc.get("token_endpoint_auth_methods_supported"))
    if not auth_methods:
        add(
            "OAUTH-DISC-014", "token_endpoint_auth_methods_supported missing",
            "low",
            "Clients cannot tell how to authenticate at the token endpoint; "
            "OIDC defaults this to client_secret_basic.",
            "Advertise the supported methods explicitly, preferring "
            "private_key_jwt or client_secret_basic over 'none'.",
        )
    if "none" in auth_methods:
        add(
            "OAUTH-DISC-015", "Token endpoint allows unauthenticated clients ('none')",
            "low",
            "token_endpoint_auth_methods_supported includes 'none' (public "
            "clients). That is legitimate for SPAs/native apps only when "
            "PKCE is enforced.",
            "Keep 'none' only for public clients with mandatory PKCE; "
            "confidential clients must authenticate.",
        )

    return findings
