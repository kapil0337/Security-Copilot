"""Tests for Markdown, HTML and JSON report rendering."""

from __future__ import annotations

from pathlib import Path

from security_copilot.pipeline import build_report, parse_scan
from security_copilot.reporting import build_json_summary, render_html, render_markdown
from security_copilot.schema import Report, ScanMetadata

SAMPLES = Path(__file__).resolve().parents[1] / "samples"


def _sample_report() -> Report:
    content = (SAMPLES / "trivy_scan.json").read_text(encoding="utf-8")
    findings = parse_scan(content, "trivy")
    return build_report({"trivy_scan.json": findings})


def test_render_markdown_contains_summary_and_findings():
    report = _sample_report()
    markdown = render_markdown(report)

    assert "# Security Remediation Report" in markdown
    assert "## Summary" in markdown
    assert "## Findings" in markdown
    for item in report.findings:
        assert item.finding.title in markdown
        assert item.enrichment.risk_explanation in markdown


def test_render_markdown_groups_by_severity_order():
    report = _sample_report()
    markdown = render_markdown(report)

    high_pos = markdown.find("### HIGH severity")
    medium_pos = markdown.find("### MEDIUM severity")
    low_pos = markdown.find("### LOW severity")

    present = [p for p in (high_pos, medium_pos, low_pos) if p != -1]
    assert present == sorted(present)


def test_render_html_wraps_markdown_content():
    report = _sample_report()
    html = render_html(report)

    assert html.startswith("<!DOCTYPE html>")
    assert "Security Remediation Report" in html
    assert "<table>" in html


def test_empty_report_renders_without_findings_section():
    report = Report(
        metadata=ScanMetadata(generated_at="2024-01-01T00:00:00Z", total_findings=0),
        findings=[],
    )
    markdown = render_markdown(report)
    assert "No findings to report." in markdown

    html = render_html(report)
    assert "No findings to report." in html


def test_json_summary_structure_and_counts():
    report = _sample_report()
    summary = build_json_summary(report)

    assert summary["metadata"]["total_findings"] == report.metadata.total_findings
    assert "by_severity" in summary["summary"]
    assert "by_business_priority" in summary["summary"]
    assert len(summary["findings"]) == report.metadata.total_findings

    total_by_severity = sum(summary["summary"]["by_severity"].values())
    assert total_by_severity == report.metadata.total_findings

    first = summary["findings"][0]
    assert {"finding_id", "asset", "severity", "business_priority", "risk_explanation"} <= set(
        first.keys()
    )
