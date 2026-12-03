"""Data model shared by the engine, the checks and the reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum

from .resolver import Resolution


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _RANK[self]

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls(value.strip().lower())
        except ValueError:
            raise ValueError(f"severity must be one of {', '.join(s.value for s in cls)}") from None


_RANK = {Severity.CRITICAL: 4, Severity.HIGH: 3, Severity.MEDIUM: 2, Severity.LOW: 1, Severity.INFO: 0}


@dataclass
class CertSummary:
    """What CT says about one host name."""

    count: int = 0
    first_seen: datetime | None = None  # earliest not_before
    latest_expiry: datetime | None = None  # latest not_after
    issuers: set[str] = field(default_factory=set)
    wildcard_only: bool = True  # only ever covered by a *. certificate, never named itself

    def add(self, not_before: datetime | None, not_after: datetime | None, issuer: str, *, wildcard: bool) -> None:
        if not_before is None and not_after is None:
            return
        self.count += 1
        if not_before and (self.first_seen is None or not_before < self.first_seen):
            self.first_seen = not_before
        if not_after and (self.latest_expiry is None or not_after > self.latest_expiry):
            self.latest_expiry = not_after
        if issuer:
            self.issuers.add(issuer)
        if not wildcard:
            self.wildcard_only = False

    def merge(self, other: CertSummary) -> None:
        """Fold in certificates that cover this name through a wildcard."""
        if not other.count:
            return
        named = self.count > 0 and not self.wildcard_only
        self.count += other.count
        if other.first_seen and (self.first_seen is None or other.first_seen < self.first_seen):
            self.first_seen = other.first_seen
        if other.latest_expiry and (self.latest_expiry is None or other.latest_expiry > self.latest_expiry):
            self.latest_expiry = other.latest_expiry
        self.issuers |= other.issuers
        self.wildcard_only = not named and other.wildcard_only


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    host: str
    title: str
    detail: str

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "host": self.host,
            "title": self.title,
            "detail": self.detail,
        }


@dataclass
class Host:
    name: str
    sources: set[str] = field(default_factory=set)
    certs: CertSummary = field(default_factory=CertSummary)
    resolution: Resolution = field(default_factory=lambda: Resolution("not-resolved"))
    wildcard_dns: bool = False  # the answer matches its zone's wildcard record
    service: str | None = None  # third-party service it CNAMEs to
    findings: list[Finding] = field(default_factory=list)
    new: bool = False  # not in the baseline scan

    @property
    def status(self) -> str:
        return self.resolution.status

    @property
    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)


@dataclass
class ScanResult:
    domain: str
    generated_at: datetime
    as_of: datetime
    hosts: list[Host]
    sources: list[str]
    source_errors: dict[str, str] = field(default_factory=dict)
    resolvers: list[str] = field(default_factory=list)
    wildcard_zones: dict[str, list[str]] = field(default_factory=dict)  # zone -> wildcard answer
    wildcard_certs: list[str] = field(default_factory=list)  # *.zone names seen on certificates
    related_names: list[str] = field(default_factory=list)  # out-of-scope names on the same certificates
    certificates: int = 0
    dns_queries: int = 0
    baseline: str | None = None
    removed: list[str] = field(default_factory=list)  # in the baseline, not found now

    @property
    def findings(self) -> list[Finding]:
        out = [f for h in self.hosts for f in h.findings]
        out.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.host))
        return out

    def count(self, status: str) -> int:
        return sum(1 for h in self.hosts if h.status == status)
