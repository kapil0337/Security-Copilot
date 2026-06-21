"""JSON summary output for the remediation report."""

from __future__ import annotations

from typing import Any

from security_copilot.schema import Report


def build_json_summary(report: Report) -> dict[str, Any]:
    """Build a JSON-serializable summary of ``report``.

    Includes aggregate counts (by severity and business priority) plus a
    flat list of per-finding enrichment results, suitable for dashboards,
    ticketing-system integrations, or storage.
    """
    return {
        "metadata": report.metadata.model_dump(),
        "summary": {
            "by_severity": report.summary_counts(),
            "by_business_priority": report.priority_counts(),
        },
        "findings": [
            {
                "finding_id": item.finding.finding_id,
                "asset": item.finding.asset,
                "title": item.finding.title,
                "severity": item.finding.severity.value,
                "cve_ids": item.finding.cve_ids,
                "cvss_score": item.finding.cvss_score,
                "package": item.finding.package,
                "installed_version": item.finding.installed_version,
                "fixed_version": item.finding.fixed_version,
                "source_scanner": item.finding.source_scanner,
                "business_priority": item.enrichment.business_priority.value,
                "priority_rationale": item.enrichment.priority_rationale,
                "risk_explanation": item.enrichment.risk_explanation,
                "remediation_steps": item.enrichment.remediation_steps,
                "enrichment_source": item.enrichment.source,
                "references": item.finding.references,
            }
            for item in report.findings
        ],
    }
