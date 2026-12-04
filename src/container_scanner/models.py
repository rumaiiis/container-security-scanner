"""Data models for scan findings and results."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional


class Severity(enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def weight(self) -> int:
        return {
            Severity.CRITICAL: 10,
            Severity.HIGH: 7,
            Severity.MEDIUM: 4,
            Severity.LOW: 2,
            Severity.INFO: 0,
        }[self]


class CheckCategory(enum.Enum):
    PRIVILEGE = "privilege-escalation"
    SECRET = "secret-exposure"
    IMAGE = "image-hygiene"
    RESOURCE = "resource-limits"
    NETWORK = "network"
    RUNTIME = "runtime-security"


@dataclass
class Finding:
    check_id: str
    title: str
    severity: Severity
    category: CheckCategory
    description: str
    file_path: str
    line: Optional[int] = None
    remediation: str = ""

    @property
    def risk_score(self) -> int:
        return self.severity.weight


@dataclass
class ScanResult:
    target: str
    scan_type: str
    findings: list[Finding] = field(default_factory=list)
    scanned_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    @property
    def risk_score(self) -> int:
        return sum(f.risk_score for f in self.findings)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)

    @property
    def summary(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for sev in Severity:
            counts[sev.value] = sum(
                1 for f in self.findings if f.severity == sev
            )
        return counts
