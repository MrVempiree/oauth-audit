import copy
import unittest

from oauth_audit.checks.discovery import check_discovery
from tests.fixture_server import BAD_DISCOVERY, GOOD_DISCOVERY


def ids(findings):
    return {f.id for f in findings}


class DiscoveryTests(unittest.TestCase):
    def test_good_document_has_no_findings(self):
        self.assertEqual(check_discovery(copy.deepcopy(GOOD_DISCOVERY)), [])

    def test_bad_document_flags_the_expected_set(self):
        found = ids(check_discovery(copy.deepcopy(BAD_DISCOVERY)))
        expected = {
            "OAUTH-DISC-001",  # missing jwks_uri
            "OAUTH-DISC-002",  # http endpoints
            "OAUTH-DISC-005",  # PKCE plain only, no S256
            "OAUTH-DISC-008",  # alg none
            "OAUTH-DISC-010",  # implicit response types
            "OAUTH-DISC-012",  # password grant
            "OAUTH-DISC-013",  # implicit grant
            "OAUTH-DISC-015",  # token auth 'none'
        }
        self.assertTrue(expected.issubset(found), f"missing: {expected - found}")

    def test_alg_none_is_critical(self):
        doc = copy.deepcopy(GOOD_DISCOVERY)
        doc["id_token_signing_alg_values_supported"] = ["RS256", "none"]
        sev = {f.id: f.severity for f in check_discovery(doc)}
        self.assertEqual(sev.get("OAUTH-DISC-008"), "critical")

    def test_missing_pkce_advertisement(self):
        doc = copy.deepcopy(GOOD_DISCOVERY)
        del doc["code_challenge_methods_supported"]
        self.assertIn("OAUTH-DISC-004", ids(check_discovery(doc)))

    def test_plain_alongside_s256_is_low(self):
        doc = copy.deepcopy(GOOD_DISCOVERY)
        doc["code_challenge_methods_supported"] = ["S256", "plain"]
        sev = {f.id: f.severity for f in check_discovery(doc)}
        self.assertEqual(sev.get("OAUTH-DISC-006"), "low")

    def test_http_jwks_uri_is_high(self):
        doc = copy.deepcopy(GOOD_DISCOVERY)
        doc["jwks_uri"] = "http://issuer.example/jwks.json"
        findings = [f for f in check_discovery(doc) if f.id == "OAUTH-DISC-002"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")

    def test_http_localhost_issuer_allowed(self):
        doc = copy.deepcopy(GOOD_DISCOVERY)
        doc["issuer"] = "http://localhost:8080"
        self.assertNotIn("OAUTH-DISC-002", ids(check_discovery(doc)))

    def test_non_object_document(self):
        self.assertIn("OAUTH-DISC-000", ids(check_discovery(["not", "a", "dict"])))

    def test_missing_required_fields(self):
        found = ids(check_discovery({}))
        self.assertIn("OAUTH-DISC-001", found)


if __name__ == "__main__":
    unittest.main()
