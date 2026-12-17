import json
import unittest

from oauth_audit.checks.token_endpoint import (
    analyze_token_response,
    probe_token_endpoint,
)
from tests.fixture_server import FixtureServer


def ids(findings):
    return {f.id for f in findings}


GOOD_HEADERS = {"Content-Type": "application/json", "Cache-Control": "no-store"}


class AnalyzeTokenResponseTests(unittest.TestCase):
    def test_clean_invalid_client_response_has_no_findings(self):
        body = json.dumps({"error": "invalid_client"})
        self.assertEqual(analyze_token_response(401, GOOD_HEADERS, body), [])

    def test_200_to_invalid_code_is_high(self):
        findings = analyze_token_response(200, GOOD_HEADERS, '{"access_token": "x"}')
        sev = {f.id: f.severity for f in findings}
        self.assertEqual(sev.get("OAUTH-TOKEN-001"), "high")

    def test_verbose_traceback_flagged(self):
        body = "Traceback (most recent call last): ValueError: boom"
        findings = analyze_token_response(500, GOOD_HEADERS, body)
        self.assertIn("OAUTH-TOKEN-002", ids(findings))

    def test_non_json_error_flagged(self):
        findings = analyze_token_response(500, GOOD_HEADERS, "<html>oops</html>")
        self.assertIn("OAUTH-TOKEN-003", ids(findings))

    def test_invalid_grant_without_client_auth_is_hint(self):
        body = json.dumps({"error": "invalid_grant"})
        findings = analyze_token_response(400, GOOD_HEADERS, body)
        self.assertIn("OAUTH-TOKEN-004", ids(findings))

    def test_missing_no_store_flagged(self):
        body = json.dumps({"error": "invalid_client"})
        findings = analyze_token_response(
            401, {"Content-Type": "application/json"}, body)
        self.assertIn("OAUTH-TOKEN-005", ids(findings))

    def test_server_version_disclosure_is_info(self):
        body = json.dumps({"error": "invalid_client"})
        headers = dict(GOOD_HEADERS, Server="Apache/2.4.58")
        sev = {f.id: f.severity
               for f in analyze_token_response(401, headers, body)}
        self.assertEqual(sev.get("OAUTH-TOKEN-007"), "info")


class ProbeAgainstFixtureTests(unittest.TestCase):
    """Probes run against the localhost fixture only - never third parties."""

    def test_probe_good_token_endpoint(self):
        with FixtureServer() as base:
            findings = probe_token_endpoint(f"{base}/token-good")
        self.assertEqual(findings, [])

    def test_probe_bad_token_endpoint(self):
        with FixtureServer() as base:
            found = ids(probe_token_endpoint(f"{base}/token-bad"))
        self.assertIn("OAUTH-TOKEN-002", found)  # verbose traceback
        self.assertIn("OAUTH-TOKEN-005", found)  # no Cache-Control: no-store
        self.assertIn("OAUTH-TOKEN-006", found)  # not JSON


if __name__ == "__main__":
    unittest.main()
