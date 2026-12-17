import contextlib
import io
import json
import os
import tempfile
import unittest

from oauth_audit.cli import main
from oauth_audit.fetch import discovery_url
from oauth_audit.models import Finding, should_fail
from tests.fixture_server import BAD_DISCOVERY, FixtureServer
from tests.test_authorization import url as authorize_url


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_good_authorize_url_exits_zero(self):
        code, out, _ = run_cli(["--authorize-url", authorize_url()])
        self.assertEqual(code, 0)
        self.assertIn("No findings", out)

    def test_implicit_flow_trips_default_high_gate(self):
        code, out, _ = run_cli(
            ["--authorize-url", authorize_url(response_type="token")])
        self.assertEqual(code, 1)
        self.assertIn("OAUTH-AUTH-003", out)

    def test_fail_on_never_always_exits_zero(self):
        code, _, _ = run_cli([
            "--authorize-url", authorize_url(response_type="token"),
            "--fail-on", "never",
        ])
        self.assertEqual(code, 0)

    def test_fail_on_medium_catches_missing_state(self):
        code, _, _ = run_cli([
            "--authorize-url", authorize_url(state=None),
            "--fail-on", "medium",
        ])
        self.assertEqual(code, 1)

    def test_json_output_shape(self):
        code, out, _ = run_cli([
            "--authorize-url", authorize_url(state=None), "--json",
        ])
        self.assertEqual(code, 0)  # medium < default fail-on high
        payload = json.loads(out)
        self.assertEqual(payload["tool"], "oauth-audit")
        self.assertGreaterEqual(payload["summary"]["total"], 1)
        first = payload["findings"][0]
        for key in ("id", "title", "severity", "evidence", "fix"):
            self.assertIn(key, first)

    def test_nothing_to_check_is_usage_error(self):
        code, _, err = run_cli([])
        self.assertEqual(code, 2)
        self.assertIn("nothing to check", err)

    def test_discovery_file_offline(self):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".json", delete=False) as handle:
            json.dump(BAD_DISCOVERY, handle)
            path = handle.name
        try:
            code, out, _ = run_cli(["--discovery-file", path, "--json"])
        finally:
            os.unlink(path)
        self.assertEqual(code, 1)  # alg=none is critical
        payload = json.loads(out)
        self.assertGreaterEqual(payload["summary"]["critical"], 1)

    def test_issuer_fetch_against_fixture(self):
        with FixtureServer() as base:
            code, out, _ = run_cli(["--issuer", f"{base}/bad", "--json"])
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertTrue(any(f["id"] == "OAUTH-DISC-008"
                            for f in payload["findings"]))

    def test_token_endpoint_without_probe_sends_nothing(self):
        # Unroutable address proves no request is attempted without the flag.
        code, out, _ = run_cli(
            ["--token-endpoint", "http://127.0.0.1:9/token"])
        self.assertEqual(code, 0)
        self.assertIn("OAUTH-TOKEN-SKIP", out)

    def test_probe_token_against_fixture(self):
        with FixtureServer() as base:
            code, out, _ = run_cli([
                "--token-endpoint", f"{base}/token-bad",
                "--probe-token", "--fail-on", "medium",
            ])
        self.assertEqual(code, 1)
        self.assertIn("OAUTH-TOKEN-002", out)


class HelperTests(unittest.TestCase):
    def test_discovery_url_appends_well_known(self):
        self.assertEqual(
            discovery_url("https://issuer.example/"),
            "https://issuer.example/.well-known/openid-configuration",
        )

    def test_discovery_url_keeps_full_url(self):
        full = "https://issuer.example/.well-known/openid-configuration"
        self.assertEqual(discovery_url(full), full)

    def test_should_fail_thresholds(self):
        finding = Finding("X-1", "t", "medium", "e", "f")
        self.assertTrue(should_fail([finding], "medium"))
        self.assertTrue(should_fail([finding], "low"))
        self.assertFalse(should_fail([finding], "high"))
        self.assertFalse(should_fail([finding], "never"))
        self.assertFalse(should_fail([], "info"))


if __name__ == "__main__":
    unittest.main()
