import unittest
from urllib.parse import urlencode

from oauth_audit.checks.authorization import check_authorization_url

BASE = "https://issuer.example/authorize"
GOOD = {
    "response_type": "code",
    "client_id": "web-app",
    "redirect_uri": "https://app.example/callback",
    "scope": "openid profile",
    "state": "a1b2c3d4e5f6a7b8c9d0e1f2",          # 24 chars
    "nonce": "n-0S6_WzA2Mj",
    "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",  # 43
    "code_challenge_method": "S256",
}


def url(**overrides):
    params = dict(GOOD)
    for key, value in overrides.items():
        if value is None:
            params.pop(key, None)
        else:
            params[key] = value
    return f"{BASE}?{urlencode(params)}"


def ids(findings):
    return {f.id for f in findings}


class AuthorizationUrlTests(unittest.TestCase):
    def test_good_url_has_no_findings(self):
        self.assertEqual(check_authorization_url(url()), [])

    def test_missing_state_is_medium(self):
        findings = check_authorization_url(url(state=None))
        self.assertIn("OAUTH-AUTH-011", ids(findings))
        sev = {f.id: f.severity for f in findings}
        self.assertEqual(sev["OAUTH-AUTH-011"], "medium")

    def test_short_state_flagged(self):
        self.assertIn("OAUTH-AUTH-012", ids(check_authorization_url(url(state="abc"))))

    def test_missing_nonce_for_openid(self):
        self.assertIn("OAUTH-AUTH-013", ids(check_authorization_url(url(nonce=None))))

    def test_no_nonce_needed_without_openid(self):
        findings = check_authorization_url(url(nonce=None, scope="profile"))
        self.assertNotIn("OAUTH-AUTH-013", ids(findings))

    def test_missing_pkce_for_code_flow(self):
        findings = check_authorization_url(
            url(code_challenge=None, code_challenge_method=None))
        self.assertIn("OAUTH-AUTH-006", ids(findings))

    def test_plain_pkce_flagged(self):
        findings = check_authorization_url(url(code_challenge_method="plain"))
        self.assertIn("OAUTH-AUTH-008", ids(findings))

    def test_missing_pkce_method_defaults_to_plain(self):
        findings = check_authorization_url(url(code_challenge_method=None))
        self.assertIn("OAUTH-AUTH-007", ids(findings))

    def test_short_challenge_flagged(self):
        findings = check_authorization_url(url(code_challenge="short"))
        self.assertIn("OAUTH-AUTH-010", ids(findings))

    def test_implicit_token_is_high(self):
        findings = check_authorization_url(url(response_type="token"))
        sev = {f.id: f.severity for f in findings}
        self.assertEqual(sev.get("OAUTH-AUTH-003"), "high")

    def test_implicit_id_token_is_medium(self):
        findings = check_authorization_url(url(response_type="id_token"))
        self.assertIn("OAUTH-AUTH-004", ids(findings))

    def test_http_authorization_endpoint_is_high(self):
        findings = check_authorization_url(
            url().replace("https://issuer.example", "http://issuer.example"))
        self.assertIn("OAUTH-AUTH-001", ids(findings))

    def test_http_localhost_endpoint_allowed(self):
        findings = check_authorization_url(
            url().replace("https://issuer.example", "http://localhost:8080"))
        self.assertNotIn("OAUTH-AUTH-001", ids(findings))

    def test_http_redirect_uri_is_high(self):
        findings = check_authorization_url(
            url(redirect_uri="http://app.example/callback"))
        sev = {f.id: f.severity for f in findings}
        self.assertEqual(sev.get("OAUTH-AUTH-016"), "high")

    def test_http_localhost_redirect_allowed(self):
        findings = check_authorization_url(
            url(redirect_uri="http://localhost:3000/callback"))
        self.assertNotIn("OAUTH-AUTH-016", ids(findings))

    def test_wildcard_redirect_uri_is_high(self):
        findings = check_authorization_url(
            url(redirect_uri="https://*.example/callback"))
        self.assertIn("OAUTH-AUTH-015", ids(findings))

    def test_fragment_in_redirect_uri(self):
        findings = check_authorization_url(
            url(redirect_uri="https://app.example/callback#frag"))
        self.assertIn("OAUTH-AUTH-017", ids(findings))

    def test_userinfo_in_redirect_uri(self):
        findings = check_authorization_url(
            url(redirect_uri="https://app.example@evil.example/callback"))
        self.assertIn("OAUTH-AUTH-018", ids(findings))

    def test_broad_scope_flagged(self):
        findings = check_authorization_url(url(scope="openid admin"))
        self.assertIn("OAUTH-AUTH-021", ids(findings))

    def test_every_finding_has_evidence_and_fix(self):
        findings = check_authorization_url(f"{BASE}?response_type=token")
        self.assertTrue(findings)
        for finding in findings:
            self.assertTrue(finding.evidence)
            self.assertTrue(finding.fix)


if __name__ == "__main__":
    unittest.main()
