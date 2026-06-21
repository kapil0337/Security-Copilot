"""Tests for the end-to-end pipeline (parse -> enrich -> report).

These tests run fully offline: with no GROQ_API_KEY configured (see
conftest.py), enrichment falls back to the deterministic heuristic
enricher, and RAG grounding falls back to keyword search.
"""

from __future__ import annotations

from pathlib import Path

from security_copilot.pipeline import build_report, parse_scan
from security_copilot.schema import BusinessPriority, Severity

SAMPLES = Path(__file__).resolve().parents[1] / "samples"


def test_build_report_from_trivy_sample():
    content = (SAMPLES / "trivy_scan.json").read_text(encoding="utf-8")
    findings = parse_scan(content, "trivy")

    report = build_report({"trivy_scan.json": findings})

    assert report.metadata.total_findings == len(findings)
    assert report.metadata.scanners == ["trivy"]
    assert report.metadata.source_files == ["trivy_scan.json"]

    for item in report.findings:
        assert item.enrichment.source == "heuristic"
        assert item.enrichment.risk_explanation
        assert item.enrichment.remediation_steps
        assert isinstance(item.enrichment.business_priority, BusinessPriority)


def test_critical_findings_get_p0_priority():
    content = (SAMPLES / "nmap_scan.xml").read_text(encoding="utf-8")
    findings = parse_scan(content, "nmap")
    report = build_report({"nmap_scan.xml": findings})

    critical_items = [i for i in report.findings if i.severity == Severity.CRITICAL]
    assert critical_items, "expected at least one critical finding in the sample"
    for item in critical_items:
        assert item.enrichment.business_priority == BusinessPriority.P0_IMMEDIATE


def test_remediation_step_mentions_fixed_version_for_trivy_findings():
    content = (SAMPLES / "trivy_scan.json").read_text(encoding="utf-8")
    findings = parse_scan(content, "trivy")
    report = build_report({"trivy_scan.json": findings})

    openssl_item = next(i for i in report.findings if i.finding.package == "openssl")
    joined_steps = " ".join(openssl_item.enrichment.remediation_steps)
    assert openssl_item.finding.fixed_version in joined_steps


def test_multiple_sources_merge_into_one_report():
    trivy_findings = parse_scan((SAMPLES / "trivy_scan.json").read_text(encoding="utf-8"), "trivy")
    generic_findings = parse_scan(
        (SAMPLES / "generic_scan.json").read_text(encoding="utf-8"), "generic"
    )

    report = build_report(
        {"trivy_scan.json": trivy_findings, "generic_scan.json": generic_findings}
    )

    assert report.metadata.total_findings == len(trivy_findings) + len(generic_findings)
    assert set(report.metadata.scanners) == {"trivy", "generic-web-audit"}
