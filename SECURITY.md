# Security Policy

## Authorised use only

oauth-audit-rust is a defensive auditing tool. Only run it against OAuth 2.0 /
OpenID Connect deployments that you own or that you have explicit written
permission to test. It makes no network calls; it checks authorization URLs
and saved discovery documents offline.

## Reporting a vulnerability in oauth-audit-rust

If you find a security issue in this tool itself, please report it privately
to the maintainer via GitHub (https://github.com/MrVempiree) instead of
opening a public issue. Include steps to reproduce and the version you
tested. Please allow a reasonable time for a fix before disclosing publicly.

## Scope notes

- Zero dependencies; no network access; no credentials are sent anywhere.
- Findings are configuration hints with evidence, not proof of
  exploitability; verify manually with an authorised test client before
  reporting to a vendor.
