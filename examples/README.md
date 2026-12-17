# oauth-audit examples

All examples use the reserved `issuer.example` / `app.example` domains.
Nothing here contacts a live system; the discovery examples are read
from disk.

## Discovery documents (offline)

```bash
# Clean configuration: no findings, exit 0
python3 -m oauth_audit --discovery-file examples/discovery-good.json
echo $?

# Deliberately broken configuration (plain HTTP, alg=none, implicit and
# password grants, plain-only PKCE): findings, exit 1 at the default
# --fail-on high gate
python3 -m oauth_audit --discovery-file examples/discovery-bad.json
echo $?

# Machine-readable output for CI
python3 -m oauth_audit --discovery-file examples/discovery-bad.json --json
```

`tests/test_edge_cases.py` asserts both files behave exactly as above,
so the examples cannot silently drift from the checker.

## Authorization URLs (offline)

A well-formed code-flow request (exit 0):

```bash
python3 -m oauth_audit --authorize-url "https://issuer.example/authorize?response_type=code&client_id=web-app&redirect_uri=https://app.example/callback&scope=openid&state=0123456789abcdef0123&nonce=nonce-value-123&code_challenge=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&code_challenge_method=S256"
```

An implicit-flow request with an HTTP redirect and no `state`/`nonce`
(exit 1; see the Demo section of the main README for the full report):

```bash
python3 -m oauth_audit --authorize-url "https://issuer.example/authorize?response_type=token&client_id=web-app&redirect_uri=http://app.example/callback&scope=openid"
```

The `code_challenge` above is a placeholder of the right length, not a
real PKCE challenge — generate a fresh verifier/challenge pair per
request in real clients.
