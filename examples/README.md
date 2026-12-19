# Examples

- `discovery-good.json` — clean OIDC discovery document (exit 0).
- `discovery-bad.json` — deliberately broken discovery document (exit 1).

```bash
cargo run -- --discovery-file examples/discovery-good.json
cargo run -- --discovery-file examples/discovery-bad.json
cargo run -- --authorize-url "https://issuer.example/authorize?response_type=token&client_id=web-app&redirect_uri=http://app.example/callback&scope=openid"
```

All examples use the reserved `issuer.example` domain; no live system involved.
