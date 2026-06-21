"""Normalized data schema shared by all parsers, enrichment and reporting.

Every scanner-specific parser (Nmap, Trivy, generic JSON, ...) converts its
native output into a list of :class:`Finding` objects. Everything downstream
(RAG, LLM enrichment, report rendering) only ever deals with this normalized
shape, which keeps the rest of the system scanner-agnostic.
"""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Severity(str, Enum):
    """Normalized severity levels, ordered from most to least severe."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"

    @property
    def rank(self) -> int:
        """Lower value = more severe. Useful for sorting findings."""
        order = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFO: 4,
            Severity.UNKNOWN: 5,
        }
        return order[self]

    @classmethod
    def from_string(cls, value: str | None) -> "Severity":
        """Best-effort mapping from a scanner's free-text severity string."""
        if not value:
            return cls.UNKNOWN
        normalized = value.strip().lower()
        mapping = {
            "critical": cls.CRITICAL,
            "high": cls.HIGH,
            "important": cls.HIGH,
            "medium": cls.MEDIUM,
            "moderate": cls.MEDIUM,
            "low": cls.LOW,
            "negligible": cls.LOW,
            "informational": cls.INFO,
            "info": cls.INFO,
            "unknown": cls.UNKNOWN,
        }
        return mapping.get(normalized, cls.UNKNOWN)

    @classmethod
    def from_cvss(cls, score: float | None) -> "Severity":
        """Map a CVSS v3 base score onto a normalized severity bucket."""
        if score is None:
            return cls.UNKNOWN
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        if score > 0.0:
            return cls.LOW
        return cls.INFO


class BusinessPriority(str, Enum):
    """Business-risk prioritization assigned by the AI enrichment step."""

    P0_IMMEDIATE = "P0 - Immediate"
    P1_URGENT = "P1 - Urgent"
    P2_PLANNED = "P2 - Planned"
    P3_BACKLOG = "P3 - Backlog"


class Finding(BaseModel):
    """A single, normalized vulnerability/finding from any scanner."""

    finding_id: str = Field(
        description="Stable identifier for this finding, unique within a report."
    )
    asset: str = Field(
        description="The affected asset: hostname, IP, container image, or file path."
    )
    title: str = Field(description="Short, human-readable title of the finding.")
    description: str = Field(
        default="", description="Raw description/detail as reported by the scanner."
    )
    severity: Severity = Field(
        default=Severity.UNKNOWN, description="Normalized severity level."
    )
    cve_ids: list[str] = Field(
        default_factory=list, description="Associated CVE identifiers, if any."
    )
    cvss_score: float | None = Field(
        default=None, description="CVSS v3 base score, if reported."
    )
    package: str | None = Field(
        default=None, description="Affected package/component name (e.g. for Trivy)."
    )
    installed_version: str | None = Field(
        default=None, description="Currently installed/vulnerable version."
    )
    fixed_version: str | None = Field(
        default=None, description="Version that resolves the finding, if known."
    )
    port: int | None = Field(default=None, description="Affected network port (e.g. for Nmap).")
    protocol: str | None = Field(default=None, description="Network protocol, e.g. tcp/udp.")
    service: str | None = Field(default=None, description="Service name/banner, e.g. for Nmap.")
    source_scanner: str = Field(description="Name of the scanner that produced this finding.")
    references: list[str] = Field(
        default_factory=list, description="Reference URLs (advisories, vendor pages, etc.)."
    )
    raw: dict[str, Any] = Field(
        default_factory=dict,
        description="Original scanner-specific fragment, kept for traceability/debugging.",
    )


class Enrichment(BaseModel):
    """AI-generated context attached to a :class:`Finding`."""

    risk_explanation: str = Field(
        description="Plain-English explanation of the risk this finding represents."
    )
    remediation_steps: list[str] = Field(
        default_factory=list,
        description="Concrete, actionable remediation steps (patching, config changes, etc.).",
    )
    business_priority: BusinessPriority = Field(
        default=BusinessPriority.P2_PLANNED,
        description="AI-assigned business-risk priority bucket.",
    )
    priority_rationale: str = Field(
        default="", description="Short rationale for the assigned business priority."
    )
    grounding_context: list[str] = Field(
        default_factory=list,
        description="Snippets retrieved from the local CVE knowledge base used to ground "
        "the explanation (empty if RAG was not used or found nothing relevant).",
    )
    source: str = Field(
        default="llm",
        description="How this enrichment was produced: 'llm' or 'heuristic' (offline fallback).",
    )


class EnrichedFinding(BaseModel):
    """A :class:`Finding` paired with its AI :class:`Enrichment`."""

    finding: Finding
    enrichment: Enrichment

    @property
    def severity(self) -> Severity:
        return self.finding.severity

    @property
    def business_priority(self) -> BusinessPriority:
        return self.enrichment.business_priority


class ScanMetadata(BaseModel):
    """Metadata about the source scan(s) ingested into a report."""

    source_files: list[str] = Field(default_factory=list)
    scanners: list[str] = Field(default_factory=list)
    total_findings: int = 0
    generated_at: str = Field(description="ISO-8601 timestamp when the report was generated.")


class Report(BaseModel):
    """The complete, AI-enriched remediation report."""

    metadata: ScanMetadata
    findings: list[EnrichedFinding]

    def grouped_by_severity(self) -> dict[Severity, list[EnrichedFinding]]:
        """Group findings by severity, preserving most-to-least-severe order."""
        groups: dict[Severity, list[EnrichedFinding]] = {s: [] for s in Severity}
        for item in sorted(self.findings, key=lambda f: (f.severity.rank, f.finding.asset)):
            groups[item.severity].append(item)
        return {sev: items for sev, items in groups.items() if items}

    def summary_counts(self) -> dict[str, int]:
        """Counts of findings per severity, for the JSON summary output."""
        counts = {s.value: 0 for s in Severity}
        for item in self.findings:
            counts[item.severity.value] += 1
        return counts

    def priority_counts(self) -> dict[str, int]:
        """Counts of findings per business-priority bucket."""
        counts = {p.value: 0 for p in BusinessPriority}
        for item in self.findings:
            counts[item.business_priority.value] += 1
        return counts
