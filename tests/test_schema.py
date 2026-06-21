"""Tests for the normalized schema (severity mapping, report grouping)."""

from __future__ import annotations

from security_copilot.schema import (
    BusinessPriority,
    EnrichedFinding,
    Enrichment,
    Finding,
    Report,
    ScanMetadata,
    Severity,
)


def _enriched(asset: str, severity: Severity, priority: BusinessPriority) -> EnrichedFinding:
    finding = Finding(
        finding_id=f"{asset}-{severity.value}",
        asset=asset,
        title=f"Finding on {asset}",
        severity=severity,
        source_scanner="generic",
    )
    enrichment = Enrichment(risk_explanation="explanation", business_priority=priority)
    return EnrichedFinding(finding=finding, enrichment=enrichment)


class TestSeverity:
    def test_from_cvss_buckets(self):
        assert Severity.from_cvss(9.5) == Severity.CRITICAL
        assert Severity.from_cvss(7.0) == Severity.HIGH
        assert Severity.from_cvss(4.0) == Severity.MEDIUM
        assert Severity.from_cvss(1.0) == Severity.LOW
        assert Severity.from_cvss(0.0) == Severity.INFO
        assert Severity.from_cvss(None) == Severity.UNKNOWN

    def test_from_string_mapping(self):
        assert Severity.from_string("Critical") == Severity.CRITICAL
        assert Severity.from_string("IMPORTANT") == Severity.HIGH
        assert Severity.from_string("moderate") == Severity.MEDIUM
        assert Severity.from_string(None) == Severity.UNKNOWN
        assert Severity.from_string("totally-bogus") == Severity.UNKNOWN

    def test_rank_orders_most_to_least_severe(self):
        ordered = sorted(Severity, key=lambda s: s.rank)
        assert ordered[0] == Severity.CRITICAL
        assert ordered[-1] == Severity.UNKNOWN


class TestReport:
    def test_grouped_by_severity_orders_groups(self):
        items = [
            _enriched("a", Severity.LOW, BusinessPriority.P3_BACKLOG),
            _enriched("b", Severity.CRITICAL, BusinessPriority.P0_IMMEDIATE),
            _enriched("c", Severity.HIGH, BusinessPriority.P1_URGENT),
        ]
        report = Report(
            metadata=ScanMetadata(generated_at="2024-01-01T00:00:00Z", total_findings=3),
            findings=items,
        )
        grouped = report.grouped_by_severity()
        assert list(grouped.keys()) == [Severity.CRITICAL, Severity.HIGH, Severity.LOW]
        assert Severity.MEDIUM not in grouped

    def test_summary_and_priority_counts(self):
        items = [
            _enriched("a", Severity.CRITICAL, BusinessPriority.P0_IMMEDIATE),
            _enriched("b", Severity.CRITICAL, BusinessPriority.P0_IMMEDIATE),
            _enriched("c", Severity.LOW, BusinessPriority.P3_BACKLOG),
        ]
        report = Report(
            metadata=ScanMetadata(generated_at="2024-01-01T00:00:00Z", total_findings=3),
            findings=items,
        )
        counts = report.summary_counts()
        assert counts["critical"] == 2
        assert counts["low"] == 1
        assert counts["medium"] == 0

        priorities = report.priority_counts()
        assert priorities["P0 - Immediate"] == 2
        assert priorities["P3 - Backlog"] == 1
