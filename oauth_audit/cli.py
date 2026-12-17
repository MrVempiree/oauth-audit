"""Command-line entry point.

Exit codes: 0 = no finding at/above --fail-on, 1 = gate tripped,
2 = usage or fetch error.
"""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .checks.authorization import check_authorization_url
from .checks.discovery import check_discovery
from .checks.token_endpoint import probe_token_endpoint
from .fetch import AuditError, fetch_discovery
from .models import SEVERITIES, Finding, should_fail
from .report import render_json, render_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="oauth-audit",
        description=(
            "Audit OAuth 2.0 / OpenID Connect configuration for common "
            "misconfigurations. Only test systems you own or are "
            "authorised to test."
        ),
    )
    parser.add_argument("--version", action="version",
                        version=f"oauth-audit {__version__}")
    parser.add_argument(
        "--authorize-url", metavar="URL",
        help="full authorization request URL to inspect (offline check)",
    )
    parser.add_argument(
        "--issuer", metavar="URL",
        help="OIDC issuer URL; fetches <issuer>/.well-known/openid-configuration",
    )
    parser.add_argument(
        "--discovery-url", metavar="URL",
        help="full discovery document URL (alternative to --issuer)",
    )
    parser.add_argument(
        "--discovery-file", metavar="PATH",
        help="read a saved discovery JSON file instead of fetching (offline)",
    )
    parser.add_argument(
        "--token-endpoint", metavar="URL",
        help="token endpoint URL (only probed together with --probe-token)",
    )
    parser.add_argument(
        "--probe-token", action="store_true",
        help="send ONE invalid-code probe to --token-endpoint and analyse "
             "how it fails (no credentials, no real code)",
    )
    parser.add_argument("--json", action="store_true",
                        help="emit JSON instead of the terminal report")
    parser.add_argument(
        "--fail-on", choices=[*SEVERITIES, "never"], default="high",
        help="exit 1 if any finding is at/above this severity "
             "(default: high; use 'never' to always exit 0)",
    )
    parser.add_argument("--timeout", type=float, default=5.0,
                        help="network timeout in seconds (default: 5)")
    return parser


def run(args: argparse.Namespace) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    targets: list[str] = []

    if args.authorize_url:
        targets.append(args.authorize_url)
        findings.extend(check_authorization_url(args.authorize_url))

    discovery_source = args.issuer or args.discovery_url
    if discovery_source:
        url, doc = fetch_discovery(discovery_source, timeout=args.timeout)
        targets.append(url)
        findings.extend(check_discovery(doc, source=url))
    elif args.discovery_file:
        try:
            with open(args.discovery_file, encoding="utf-8") as handle:
                doc = json.load(handle)
        except (OSError, ValueError) as exc:
            raise AuditError(
                f"could not read discovery file {args.discovery_file}: {exc}"
            ) from exc
        targets.append(args.discovery_file)
        findings.extend(check_discovery(doc, source=args.discovery_file))

    if args.token_endpoint:
        targets.append(args.token_endpoint)
        if args.probe_token:
            try:
                findings.extend(
                    probe_token_endpoint(args.token_endpoint, timeout=args.timeout)
                )
            except (OSError,) as exc:
                raise AuditError(
                    f"could not probe {args.token_endpoint}: {exc}"
                ) from exc
        else:
            # No silent network traffic: explain how to opt in.
            findings.append(Finding(
                "OAUTH-TOKEN-SKIP", "Token endpoint not probed", "info",
                "--token-endpoint was given without --probe-token, so no "
                "request was sent.",
                "Re-run with --probe-token against a system you are "
                "authorised to test.",
                args.token_endpoint,
            ))

    if not targets:
        raise AuditError(
            "nothing to check: pass --authorize-url, --issuer, "
            "--discovery-url/--discovery-file, and/or --token-endpoint"
        )
    return findings, targets


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        findings, targets = run(args)
    except AuditError as exc:
        print(f"oauth-audit: error: {exc}", file=sys.stderr)
        return 2
    print(render_json(findings, targets) if args.json
          else render_text(findings, targets))
    return 1 if should_fail(findings, args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
