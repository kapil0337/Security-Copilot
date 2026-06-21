"""Markdown remediation report generation."""

from __future__ import annotations

from security_copilot.schema import EnrichedFinding, Report


def render_markdown(report: Report) -> str:
    """Render a :class:`Report` as a Markdown document, grouped by severity."""
    lines: list[str] = ["# Security Remediation Report", ""]
    lines.append(f"- **Generated:** {report.metadata.generated_at}")
    lines.append(f"- **Source file(s):** {', '.join(report.metadata.source_files) or 'n/a'}")
    lines.append(f"- **Scanner(s):** {', '.join(report.metadata.scanners) or 'n/a'}")
    lines.append(f"- **Total findings:** {report.metadata.total_findings}")
    lines.append("")

    lines.append("## Summary")
    lines.append("")
    lines.append("### By severity")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("| --- | --- |")
    for severity, count in report.summary_counts().items():
        if count:
            lines.append(f"| {severity.upper()} | {count} |")
    lines.append("")

    lines.append("### By business priority")
    lines.append("")
    lines.append("| Priority | Count |")
    lines.append("| --- | --- |")
    for priority, count in report.priority_counts().items():
        if count:
            lines.append(f"| {priority} | {count} |")
    lines.append("")

    grouped = report.grouped_by_severity()
    if not grouped:
        lines.append("No findings to report.")
        return "\n".join(lines) + "\n"

    lines.append("## Findings")
    lines.append("")
    for severity, items in grouped.items():
        lines.append(f"### {severity.value.upper()} severity ({len(items)})")
        lines.append("")
        for item in items:
            lines.extend(_render_finding(item))

    return "\n".join(lines) + "\n"


def _render_finding(item: EnrichedFinding) -> list[str]:
    finding = item.finding
    enrichment = item.enrichment

    lines = [f"#### {finding.title}", ""]
    lines.append(f"- **Asset:** {finding.asset}")
    lines.append(f"- **Severity:** {finding.severity.value.upper()}")
    if finding.cvss_score is not None:
        lines.append(f"- **CVSS score:** {finding.cvss_score}")
    if finding.cve_ids:
        lines.append(f"- **CVE IDs:** {', '.join(finding.cve_ids)}")
    if finding.package:
        lines.append(
            f"- **Package:** {finding.package} "
            f"(installed: {finding.installed_version or 'n/a'}, "
            f"fixed in: {finding.fixed_version or 'n/a'})"
        )
    if finding.port is not None:
        lines.append(f"- **Network exposure:** port {finding.port}/{finding.protocol} ({finding.service})")
    lines.append(f"- **Business priority:** {enrichment.business_priority.value}")
    if enrichment.priority_rationale:
        lines.append(f"  - _Rationale: {enrichment.priority_rationale}_")
    lines.append(f"- **Source scanner:** {finding.source_scanner}")
    lines.append("")

    lines.append("**Risk explanation**")
    lines.append("")
    lines.append(enrichment.risk_explanation or "n/a")
    lines.append("")

    lines.append("**Remediation steps**")
    lines.append("")
    if enrichment.remediation_steps:
        for step in enrichment.remediation_steps:
            lines.append(f"1. {step}")
    else:
        lines.append("_No remediation steps available._")
    lines.append("")

    if enrichment.grounding_context:
        lines.append("<details>")
        lines.append("<summary>CVE knowledge-base context used for grounding</summary>")
        lines.append("")
        for snippet in enrichment.grounding_context:
            lines.append(f"- {snippet}")
        lines.append("")
        lines.append("</details>")
        lines.append("")

    if finding.references:
        lines.append("**References**")
        lines.append("")
        for ref in finding.references:
            lines.append(f"- {ref}")
        lines.append("")

    lines.append("---")
    lines.append("")
    return lines
