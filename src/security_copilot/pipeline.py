"""End-to-end orchestration: parse scanner output, enrich, assemble a report."""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from security_copilot.config import Settings
from security_copilot.config import settings as default_settings
from security_copilot.enrichment import CVEKnowledgeBase, EnrichmentClient
from security_copilot.parsers import get_parser
from security_copilot.schema import EnrichedFinding, Finding, Report, ScanMetadata

logger = logging.getLogger(__name__)


def parse_scan(content: str, scanner: str) -> list[Finding]:
    """Parse raw scanner output into normalized findings.

    Args:
        content: Raw scan output text (XML/JSON).
        scanner: Scanner name, e.g. "nmap", "trivy", or "generic".
    """
    parser = get_parser(scanner)
    return parser.parse(content)


def build_report(
    findings_by_source: dict[str, list[Finding]],
    settings: Settings | None = None,
    enrichment_client: EnrichmentClient | None = None,
) -> Report:
    """Enrich findings and assemble the final :class:`Report`.

    Args:
        findings_by_source: Mapping from a source label (e.g. a filename)
            to the findings parsed from that source. Findings from all
            sources are merged into a single report.
        settings: Optional settings override (defaults to global settings).
        enrichment_client: Optional pre-built enrichment client (useful for
            tests / dependency injection). If omitted, one is constructed
            using the local CVE knowledge base for RAG grounding.
    """
    settings = settings or default_settings
    all_findings: list[Finding] = [
        finding for findings in findings_by_source.values() for finding in findings
    ]

    if enrichment_client is None:
        kb = CVEKnowledgeBase(settings=settings)
        enrichment_client = EnrichmentClient(settings=settings, knowledge_base=kb)

    capped_findings = all_findings[: settings.max_findings_for_llm]
    if len(capped_findings) < len(all_findings):
        logger.warning(
            "Capping enrichment to %d of %d findings (MAX_FINDINGS_FOR_LLM=%d)",
            len(capped_findings),
            len(all_findings),
            settings.max_findings_for_llm,
        )

    enriched_findings = [
        EnrichedFinding(finding=finding, enrichment=enrichment_client.enrich(finding))
        for finding in capped_findings
    ]

    metadata = ScanMetadata(
        source_files=list(findings_by_source.keys()),
        scanners=sorted({finding.source_scanner for finding in all_findings}),
        total_findings=len(enriched_findings),
        generated_at=datetime.now(timezone.utc).isoformat(),
    )
    return Report(metadata=metadata, findings=enriched_findings)
