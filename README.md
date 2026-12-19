# oauth-audit

> License: MIT · 14 tests passing (verified locally with `cargo test`).

A zero-dependency, single-binary CLI that audits **OAuth 2.0 / OpenID Connect**
configuration offline — authorization-request URLs and discovery documents —
for implicit flow, missing PKCE, missing `state`/`nonce`, unsafe
`redirect_uri` values, plain-HTTP endpoints, and weak signing algorithms.

Every finding carries a severity, the concrete evidence that triggered it,
and a fix that points at the relevant RFC. By Lavish Gangwar
([MrVempiree](https://github.com/MrVempiree)).

## Features

- **Authorization-request checks** (`OAUTH-AUTH-*`): `response_type`
  (implicit/hybrid), PKCE presence/`plain`/short challenge, missing or short
  `state`, missing `nonce` for OIDC, `redirect_uri` missing/wildcard/plain
  HTTP/fragment/userinfo/custom scheme, missing `client_id`, overly broad
  scope, `offline_access`. Loopback hosts are exempt from plain-HTTP checks.
- **Discovery-document checks** (`OAUTH-DISC-*`): missing required fields,
  plain-HTTP endpoints, PKCE not advertised / no `S256` / `plain` allowed,
  `alg=none` (critical), symmetric-only signing, implicit response types,
  password/implicit grants, unauthenticated token-endpoint clients.
- **Text or JSON report**, severity-ranked, `--fail-on` CI gate
  (`critical|high|medium|low|info|never`, default `high`).
- **Zero dependencies** — no crates at all; includes a small built-in JSON
  parser. Builds to one static-feeling binary, fast in CI.
- **Fully offline** — no network calls. (The previous edition also fetches
  discovery documents and probes token endpoints; this edition checks saved
  documents and URLs. Fetch the document with your usual tooling first.)

## Usage

```bash
cargo build --release
./target/release/oauth-audit --help

# Check an authorization request URL
./target/release/oauth-audit --authorize-url \
  "https://issuer.example/authorize?response_type=code&client_id=web-app&redirect_uri=https://app.example/callback&scope=openid&state=<random>&nonce=<random>&code_challenge=<s256>&code_challenge_method=S256"

# Check a saved discovery document
curl -s https://issuer.example/.well-known/openid-configuration -o openid-configuration.json
./target/release/oauth-audit --discovery-file openid-configuration.json --json --fail-on medium
echo $?   # 0 = clean at that level, 1 = gate tripped, 2 = usage/IO/parse error
```

Both inputs can be combined in one run.

## Demo (illustrative)

*Illustrative example — real output from the command below, run against the
reserved `issuer.example` domain (no live system involved), trimmed.*

```console
$ oauth-audit --authorize-url "https://issuer.example/authorize?response_type=token&client_id=web-app&redirect_uri=http://app.example/callback&scope=openid"
oauth-audit report
============================================================
Target: https://issuer.example/authorize?response_type=token&client_id=web-app&redirect_uri=http://app.example/callback&scope=openid

[HIGH] OAUTH-AUTH-003 Implicit flow: access token returned in URL fragment
  Where:    https://issuer.example/authorize
  Evidence: response_type='token' returns token material via the front channel (URL fragment), where it leaks via browser history, logs and Referer headers.
  Fix:      Migrate to response_type=code with PKCE; disable the implicit grant on the authorization server (RFC 9700 section 2.1.2).

[HIGH] OAUTH-AUTH-016 redirect_uri uses plain HTTP
  ...

Summary: 4 finding(s) - 0 critical, 2 high, 2 medium, 0 low, 0 info
(exit 1)
```

Runnable offline examples live in [examples/](examples/README.md).

## Tests

```bash
cargo test
```

14 tests, all offline: good/bad authorization URLs, good/bad discovery
documents, loopback exemption, JSON parser, and the `--fail-on` gate.

## Limitations

- Checks see *advertised/requested* configuration. They cannot prove how the
  server actually validates `redirect_uri`, codes, or PKCE — that needs an
  authorised test with a registered client.
- No network fetching, token-endpoint probing, authenticated flows, or JWT
  signature verification in this edition — deliberately out of scope.
- A clean report means "no findings for the checks performed", not "secure".

## Authorised use only

Only run oauth-audit against OAuth/OIDC deployments you own or have
explicit written permission to test. See [SECURITY.md](SECURITY.md).

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Lavish Gangwar.
