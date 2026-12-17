"""Edge cases: malformed inputs, boundary values, offline example files.

These complement the per-check suites: they pin behaviour for inputs a
real deployment (or a typo on the command line) actually produces, so a
refactor cannot silently turn a finding into a crash or a false clean.
"""
import json
import unittest
import urllib.error
from pathlib import Path

from oauth_audit.checks.authorization import check_authorization_url
from oauth_audit.checks.discovery import check_discovery
from oauth_audit.checks.token_endpoint import analyze_token_response
from oauth_audit.fetch import AuditError, discovery_url, fetch_discovery
from oauth_audit.models import Finding, is_local_host, should_fail, sort_findings, summary
from oauth_audit.report import render_json, render_text

GOOD = (
    "https://issuer.example/authorize?response_type=code&client_id=web-app"
    "&redirect_uri=https://app.example/callback&scope=openid"
    "&state=0123456789abcdef0123&nonce=nonce-value-123"
    "&code_challenge=" + "a" * 43 + "&code_challenge_method=S256"
)
EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def ids(findings):
    return [f.id for f in findings]


class AuthorizationEdgeTests(unittest.TestCase):
    def test_relative_url_is_single_medium_not_crash(self):
        findings = check_authorization_url("/authorize?response_type=token")
        self.assertEqual(ids(findings), ["OAUTH-AUTH-000"])

    def test_hybrid_code_id_token_is_low_and_offline_access_is_info(self):
        url = GOOD.replace("response_type=code", "response_type=code%20id_token")
        url = url.replace("scope=openid", "scope=openid%20offline_access")
        found = {f.id: f.severity for f in check_authorization_url(url)}
        self.assertEqual(found.get("OAUTH-AUTH-005"), "low")
        self.assertEqual(found.get("OAUTH-AUTH-022"), "info")

    def test_custom_scheme_redirect_is_info_hint_only(self):
        url = GOOD.replace("https://app.example/callback", "com.example.app://callback")
        found = {f.id: f.severity for f in check_authorization_url(url)}
        self.assertEqual(found, {"OAUTH-AUTH-019": "info"})

    def test_duplicate_parameters_first_value_wins(self):
        # parse_qs keeps both; the checker documents first-wins via _first.
        url = GOOD + "&state=short"
        self.assertNotIn("OAUTH-AUTH-012", ids(check_authorization_url(url)))

    def test_unknown_pkce_method_and_missing_client_id(self):
        url = GOOD.replace("S256", "S512").replace("client_id=web-app&", "")
        self.assertEqual(
            set(ids(check_authorization_url(url))),
            {"OAUTH-AUTH-009", "OAUTH-AUTH-020"},
        )


class DiscoveryEdgeTests(unittest.TestCase):
    def test_string_instead_of_list_fields_are_tolerated(self):
        doc = json.loads((EXAMPLES / "discovery-good.json").read_text())
        doc["code_challenge_methods_supported"] = "S256"
        doc["id_token_signing_alg_values_supported"] = "RS256"
        self.assertEqual(check_discovery(doc), [])

    def test_relative_endpoint_and_mixed_symmetric_algs(self):
        doc = json.loads((EXAMPLES / "discovery-good.json").read_text())
        doc["jwks_uri"] = "/keys"
        doc["id_token_signing_alg_values_supported"] = ["RS256", "HS256"]
        found = ids(check_discovery(doc))
        self.assertIn("OAUTH-DISC-003", found)
        # HS* alongside an asymmetric alg is not "symmetric-only".
        self.assertNotIn("OAUTH-DISC-009", found)

    def test_example_files_behave_as_documented(self):
        good = json.loads((EXAMPLES / "discovery-good.json").read_text())
        bad = json.loads((EXAMPLES / "discovery-bad.json").read_text())
        self.assertEqual(check_discovery(good), [])
        bad_ids = set(ids(check_discovery(bad)))
        self.assertIn("OAUTH-DISC-008", bad_ids)  # alg=none, critical
        self.assertIn("OAUTH-DISC-012", bad_ids)  # password grant


class ModelAndFetchEdgeTests(unittest.TestCase):
    def test_is_local_host_boundaries(self):
        for host in ("localhost", "LOCALHOST.", "dev.localhost", "127.0.0.1", "::1"):
            self.assertTrue(is_local_host(host), host)
        for host in (None, "", "evil-localhost.example", "localhost.evil.example"):
            self.assertFalse(is_local_host(host), host)

    def test_sort_summary_and_gate_boundaries(self):
        findings = [
            Finding("B", "t", "low", "e", "f"),
            Finding("A", "t", "critical", "e", "f"),
            Finding("C", "t", "low", "e", "f"),
        ]
        self.assertEqual([f.id for f in sort_findings(findings)], ["A", "B", "C"])
        self.assertEqual(summary(findings)["total"], 3)
        self.assertFalse(should_fail(findings, "never"))
        with self.assertRaises(ValueError):
            should_fail(findings, "bogus")
        with self.assertRaises(ValueError):
            Finding("X", "t", "severe", "e", "f")

    def test_discovery_url_normalisation_and_empty(self):
        self.assertEqual(
            discovery_url(" https://issuer.example/ "),
            "https://issuer.example/.well-known/openid-configuration",
        )
        with self.assertRaises(AuditError):
            discovery_url("   ")

    def test_fetch_discovery_rejects_non_json_and_non_object(self):
        class FakeResponse:
            def __init__(self, body):
                self.body = body

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self, _limit):
                return self.body

        class FakeOpener:
            def __init__(self, body):
                self.body = body

            def open(self, request, timeout=None):
                return FakeResponse(self.body)

        for body in (b"not json", b'["a", "list"]'):
            with self.assertRaises(AuditError):
                fetch_discovery("https://issuer.example", opener=FakeOpener(body))

        class BrokenOpener:
            def open(self, request, timeout=None):
                raise urllib.error.URLError("no route")

        with self.assertRaises(AuditError):
            fetch_discovery("https://issuer.example", opener=BrokenOpener())

    def test_empty_report_renders_clean_in_text_and_json(self):
        self.assertIn("No findings", render_text([], ["https://issuer.example"]))
        payload = json.loads(render_json([], []))
        self.assertEqual(payload["summary"]["total"], 0)
        self.assertEqual(payload["findings"], [])

    def test_token_response_header_case_and_no_store_variants(self):
        clean = analyze_token_response(
            400,
            {"CACHE-CONTROL": "No-Store", "Content-Type": "application/json"},
            '{"error": "invalid_client"}',
        )
        self.assertEqual(clean, [])
        # A bare product name without a version is not version disclosure.
        no_version = analyze_token_response(
            400,
            {"Cache-Control": "no-store", "Server": "nginx"},
            '{"error": "invalid_client"}',
        )
        self.assertEqual(no_version, [])


if __name__ == "__main__":
    unittest.main()
