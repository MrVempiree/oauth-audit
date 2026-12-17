# Security Policy

## Authorised use only

oauth-audit is a defensive auditing tool. Only run it against OAuth 2.0 /
OpenID Connect deployments that you own or that you have explicit written
permission to test. The `--probe-token` option sends a single request with a
deliberately invalid authorization code; even that should only be sent to
systems you are authorised to test.

## Reporting a vulnerability in oauth-audit

If you find a security issue in this tool itself (for example, a way it could
leak credentials passed on the command line, or follow a malicious redirect
to an internal address), please report it privately to the maintainer via
GitHub (https://github.com/MrVempiree) instead of opening a public issue.
Include steps to reproduce and the version you tested. Please allow a
reasonable time for a fix before disclosing publicly.

## Scope notes

- The tool has zero runtime dependencies (Python standard library only).
- It never sends real credentials or real authorization codes.
- Findings are configuration hints with evidence, not proof of exploitability;
  verify manually with an authorised test client before reporting to a vendor.
