"""Fetching the OIDC discovery document (stdlib urllib only)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request

WELL_KNOWN = "/.well-known/openid-configuration"


class AuditError(Exception):
    """A fetch/parse problem the CLI should report cleanly (exit 2)."""


def discovery_url(issuer_or_url: str) -> str:
    """Turn an issuer (or a full discovery URL) into the discovery URL."""
    url = issuer_or_url.strip().rstrip("/")
    if not url:
        raise AuditError("empty issuer / discovery URL")
    if url.endswith(WELL_KNOWN):
        return url
    return url + WELL_KNOWN


def fetch_discovery(issuer_or_url: str, timeout: float = 5.0, opener=None) -> tuple[str, dict]:
    """GET the discovery document. Returns (url_fetched, parsed_json)."""
    url = discovery_url(issuer_or_url)
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": "oauth-audit/0.1 (authorised security testing)",
        },
    )
    open_fn = opener.open if opener is not None else urllib.request.urlopen
    try:
        with open_fn(request, timeout=timeout) as response:
            raw = response.read(1_048_576)
    except (urllib.error.URLError, OSError) as exc:
        raise AuditError(f"could not fetch {url}: {exc}") from exc
    try:
        doc = json.loads(raw.decode("utf-8", "replace"))
    except ValueError as exc:
        raise AuditError(f"{url} did not return valid JSON: {exc}") from exc
    if not isinstance(doc, dict):
        raise AuditError(f"{url} did not return a JSON object")
    return url, doc
