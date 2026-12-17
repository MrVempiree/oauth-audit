# oauth-audit

> **Badges:** placeholder only — CI/license badges will be added once
> this repository is published and CI has actually run; no badge or CI
> status is claimed yet. License: MIT (see [LICENSE](LICENSE)).
> Python 3.10+, zero runtime dependencies (standard library only).

A lightweight, stdlib-only Python CLI that audits **OAuth 2.0 / OpenID
Connect** configuration for common misconfigurations: implicit flow, missing
PKCE, missing `state`/`nonce`, unsafe `redirect_uri` values, plain-HTTP
endpoints, weak signing algorithms in the discovery document, and verbose
token-endpoint errors.

Every finding carries a severity, the concrete evidence that triggered it,
and a fix that points at the relevant RFC. Test, verify, report.

## Features

- **Authorization-request checks** (offline): inspect the authorize URL a
  client would send users to — `response_type`, PKCE, `state`, `nonce`,
  `redirect_uri`, scope.
- **Discovery-document checks**: fetch
  `/.well-known/openid-configuration` (or read a saved copy) and flag
  non-TLS endpoints, missing/`plain`-only PKCE, `alg=none`, implicit and
  password grants, and unauthenticated token-endpoint clients.
- **Token-endpoint probe** (opt-in, safe): sends exactly one request with a
  deliberately invalid authorization code — no credentials, no real code,
  nothing to brute-force — and analyses how the endpoint fails (verbose
  errors, missing `Cache-Control: no-store`, non-JSON errors, whether
  client authentication is demanded).
- **Terminal report + JSON output**, and a `--fail-on` CI gate.
- **Zero runtime dependencies** — Python 3.10+ standard library only.
- **Offline test suite**: all tests run against a localhost fixture server
  (`http.server`) or pure functions. No live third-party calls in tests.

## Setup

No installation is required to run it from a checkout:

```bash
git clone <this-repo>
cd oauth-audit
python3 -m oauth_audit --help
```

Or install the `oauth-audit` console script:

```bash
pip install .
oauth-audit --help
```

## Usage

Check an authorization request URL (fully offline):

```bash
python3 -m oauth_audit --authorize-url \
  "https://issuer.example/authorize?response_type=code&client_id=web-app&redirect_uri=https://app.example/callback&scope=openid&state=<random>&nonce=<random>&code_challenge=<s256>&code_challenge_method=S256"
```

Audit an issuer's discovery document:

```bash
python3 -m oauth_audit --issuer https://issuer.example
# or, offline, from a saved copy:
python3 -m oauth_audit --discovery-file openid-configuration.json
```

Probe the token endpoint (only against systems you are authorised to test):

```bash
python3 -m oauth_audit --token-endpoint https://issuer.example/token --probe-token
```

JSON output and CI gate:

```bash
python3 -m oauth_audit --issuer https://issuer.example --json --fail-on medium
echo $?   # 0 = clean at that level, 1 = gate tripped, 2 = usage/fetch error
```

Options can be combined in one run (authorize URL + issuer + token probe).
`--fail-on` accepts `critical|high|medium|low|info|never` and defaults to
`high`. `--timeout` sets the network timeout in seconds (default 5).

## Demo

*Illustrative example — a real transcript from the command below, run
against the reserved `issuer.example` domain (no live system involved).*

```console
$ python3 -m oauth_audit --authorize-url "https://issuer.example/authorize?response_type=token&client_id=web-app&redirect_uri=http://app.example/callback&scope=openid"
oauth-audit report
============================================================
Target: https://issuer.example/authorize?response_type=token&client_id=web-app&redirect_uri=http://app.example/callback&scope=openid

[HIGH] OAUTH-AUTH-003 Implicit flow: access token returned in URL fragment
  Where:    https://issuer.example/authorize
  Evidence: response_type='token' returns an access token via the front channel (URL fragment), where it leaks via browser history, logs and Referer headers.
  Fix:      Migrate to response_type=code with PKCE; disable the implicit grant on the authorization server (RFC 9700 section 2.1.2).

[HIGH] OAUTH-AUTH-016 redirect_uri uses plain HTTP
  Where:    https://issuer.example/authorize
  Evidence: redirect_uri='http://app.example/callback' would receive the code/token over unencrypted HTTP.
  Fix:      Use an https redirect_uri (http only for loopback during local development).

[MEDIUM] OAUTH-AUTH-011 Missing state parameter (login CSRF)
  Where:    https://issuer.example/authorize
  Evidence: No state parameter; the client cannot bind the callback to the browser session that started the flow.
  Fix:      Send an unpredictable, session-bound state value and verify it on the callback (RFC 6749 section 10.12, RFC 9700 2.1).

[MEDIUM] OAUTH-AUTH-013 Missing nonce for OpenID Connect request
  Where:    https://issuer.example/authorize
  Evidence: scope includes 'openid' (or an ID token is requested) but no nonce is present, so ID-token replay cannot be detected.
  Fix:      Send a random nonce and verify it matches the nonce claim in the ID token (OIDC Core section 3.1.2.1).

------------------------------------------------------------
Summary: 4 finding(s) - 0 critical, 2 high, 2 medium, 0 low, 0 info
$ echo $?
1
```

## Checks

| Area | IDs | What is checked |
| --- | --- | --- |
| Authorization URL | `OAUTH-AUTH-000`–`022` | Non-TLS endpoint; implicit/hybrid `response_type`; missing PKCE, `plain` or missing `code_challenge_method`, short challenge; missing/short `state`; missing `nonce` for OIDC; `redirect_uri` missing, wildcard, plain HTTP, fragment, userinfo (`@`), custom scheme; missing `client_id`; overly broad scope; `offline_access` |
| Discovery document | `OAUTH-DISC-000`–`015` | Missing required fields (`issuer`, endpoints, `jwks_uri`); any advertised endpoint on plain HTTP; PKCE not advertised / no `S256` / `plain` allowed; `id_token_signing_alg_values_supported` missing, containing `none` (critical), or symmetric-only; implicit response types; password/implicit grants; token-endpoint auth methods missing or including `none` |
| Token endpoint | `OAUTH-TOKEN-000`–`007` | Plain-HTTP endpoint; HTTP 200 to an invalid code; verbose errors (tracebacks, SQL errors, filesystem paths); non-RFC-6749 error JSON; no client authentication demanded (hint); missing `Cache-Control: no-store`; non-JSON responses; `Server` version disclosure |

Severities run `info < low < medium < high < critical`. Loopback hosts
(`localhost`, `127.0.0.1`, `::1`) are exempt from the plain-HTTP checks so
local development setups are not flagged.

## Tests

```bash
python3 -m unittest discover -s tests -t . -v
```

65 tests, all offline: unit tests per check (good and bad configurations)
plus integration tests against a localhost fixture server that serves clean
and deliberately broken discovery documents and token endpoints.

## Examples

Runnable offline examples live in [examples/](examples/README.md): a
clean and a deliberately broken discovery document (asserted by the
test suite so they cannot drift from the checker) plus good/bad
authorization URLs.

## FAQ / troubleshooting

- **Exit 2 with "nothing to check"** — pass at least one of
  `--authorize-url`, `--issuer`, `--discovery-url`,
  `--discovery-file`, or `--token-endpoint`.
- **`--token-endpoint` alone sends nothing** — by design; add
  `--probe-token` to opt in to the single invalid-code probe, and only
  against systems you are authorised to test.
- **Clean report but the flow still feels wrong** — this tool checks
  advertised/requested configuration. It cannot prove server-side
  `redirect_uri` matching, code reuse handling, or PKCE enforcement;
  those need an authorised test with a registered client.
- **Loopback HTTP is not flagged** — `localhost`, `127.0.0.1`, `::1`
  and `*.localhost` are exempt from the plain-HTTP checks for local
  development; every other host is flagged.
- **Discovery fetch fails** — check the issuer URL has no path suffix
  beyond the issuer path; the tool appends
  `/.well-known/openid-configuration` unless you pass the full
  discovery URL. `--discovery-file` works fully offline.

## How it compares

Manual review of a discovery document plus the authorize URL catches
the same classes of issue, but is easy to do inconsistently across
environments. Full DAST scanners and OAuth conformance suites go much
deeper (live flows, token validation, interoperability) at the cost of
setup, registered clients, and runtime. oauth-audit sits in between:
a fast, offline-first configuration check with RFC-referenced fixes
and a CI gate — a first pass, not a conformance certification.

## Limitations

- Parameter and discovery checks see *advertised/requested* configuration.
  They cannot prove how the server actually validates `redirect_uri`, codes,
  or PKCE — that needs an authorised test with a registered client. Findings
  that are hints rather than proof say so in their evidence text.
- The token probe sends one invalid code. A `200` response is flagged for
  manual verification; the tool does not attempt to use any token.
- No authenticated flows, no credential testing, no fuzzing, no JWT
  signature verification — deliberately out of scope.
- A clean report means "no findings for the checks performed", not "secure".

## Authorised use only

Only run oauth-audit against OAuth/OIDC deployments you own or have explicit
written permission to test. See [SECURITY.md](SECURITY.md).

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Lavish Gangwar.
