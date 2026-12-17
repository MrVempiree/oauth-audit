"""Terminal and JSON rendering of findings."""

from __future__ import annotations

import json

from .models import Finding, sort_findings, summary


def render_text(findings: list[Finding], targets: list[str]) -> str:
    ordered = sort_findings(findings)
    lines = ["oauth-audit report", "=" * 60]
    for target in targets:
        lines.append(f"Target: {target}")
    lines.append("")
    if not ordered:
        lines.append("No findings. The checked configuration looks clean "
                     "for the checks performed (see README limitations).")
    for finding in ordered:
        lines.append(f"[{finding.severity.upper()}] {finding.id} {finding.title}")
        if finding.location:
            lines.append(f"  Where:    {finding.location}")
        lines.append(f"  Evidence: {finding.evidence}")
        lines.append(f"  Fix:      {finding.fix}")
        lines.append("")
    counts = summary(ordered)
    lines.append("-" * 60)
    lines.append(
        "Summary: {total} finding(s) - {critical} critical, {high} high, "
        "{medium} medium, {low} low, {info} info".format(**counts)
    )
    return "\n".join(lines)


def render_json(findings: list[Finding], targets: list[str]) -> str:
    ordered = sort_findings(findings)
    payload = {
        "tool": "oauth-audit",
        "targets": targets,
        "summary": summary(ordered),
        "findings": [f.to_dict() for f in ordered],
    }
    return json.dumps(payload, indent=2)
