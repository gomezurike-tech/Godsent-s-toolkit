"""
Shared Finding/score primitives, used by any module that produces a list
of "here's what's wrong and how severe" results (phishing checker, OSINT
lookups, ...). Centralized so every module's scoring behaves the same way
and a change to severity weights doesn't need to be made in three places.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITY_WEIGHTS = {"low": 5, "medium": 15, "high": 30}


@dataclass
class Finding:
    check: str
    severity: str  # low | medium | high
    detail: str


@dataclass
class AnalysisResult:
    subject: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def score(self) -> int:
        return min(100, sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in self.findings))

    @property
    def verdict(self) -> str:
        if self.score >= 60:
            return "LIKELY PHISHING"
        if self.score >= 25:
            return "SUSPICIOUS"
        return "NO STRONG INDICATORS"

    def to_rows(self) -> list[dict[str, Any]]:
        if not self.findings:
            return [{"check": "-", "severity": "-", "detail": "No indicators found"}]
        return [
            {"check": f.check, "severity": f.severity, "detail": f.detail}
            for f in sorted(
                self.findings,
                key=lambda f: SEVERITY_WEIGHTS.get(f.severity, 0),
                reverse=True,
            )
        ]
