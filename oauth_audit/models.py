"""Core data model for oauth-audit findings."""

from __future__ import annotations

from dataclasses import asdict, dataclass

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}


def is_local_host(hostname: str | None) -> bool:
    """Return True for loopback / localhost names (http is OK there in dev)."""
    if not hostname:
        return False
    host = hostname.strip().lower().rstrip(".")
    return host in {"localhost", "127.0.0.1", "::1"} or host.endswith(".localhost")


@dataclass(frozen=True)
class Finding:
    """One confirmed observation, with evidence and a concrete fix."""

    id: str
    title: str
    severity: str
    evidence: str
    fix: str
    location: str = ""

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_RANK:
            raise ValueError(f"unknown severity: {self.severity!r}")

    @property
    def rank(self) -> int:
        return SEVERITY_RANK[self.severity]

    def to_dict(self) -> dict:
        return asdict(self)


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Most severe first, then by id for stable output."""
    return sorted(findings, key=lambda f: (-f.rank, f.id, f.location))


def summary(findings: list[Finding]) -> dict[str, int]:
    counts = {name: 0 for name in SEVERITIES}
    for finding in findings:
        counts[finding.severity] += 1
    counts["total"] = len(findings)
    return counts


def should_fail(findings: list[Finding], fail_on: str) -> bool:
    """CI gate: True if any finding is at or above the ``fail_on`` level."""
    if fail_on == "never":
        return False
    if fail_on not in SEVERITY_RANK:
        raise ValueError(f"unknown fail-on level: {fail_on!r}")
    threshold = SEVERITY_RANK[fail_on]
    return any(f.rank >= threshold for f in findings)
