"""Parser for Trivy JSON output (``trivy image -f json`` and similar).

Reads the ``Results[].Vulnerabilities[]`` array produced by Trivy for
container images, filesystems, and repositories. Misconfiguration and secret
findings are intentionally out of scope for v1 (documented in the README).
"""

from __future__ import annotations

import json

from security_copilot.schema import Finding, Severity

from .base import ScannerParser


class TrivyJSONParser(ScannerParser):
    """Parses Trivy JSON output into normalized :class:`Finding` objects."""

    name = "trivy"

    def parse(self, content: str) -> list[Finding]:
        try:
            data = json.loads(content)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid Trivy JSON: {exc}") from exc

        if not isinstance(data, dict) or "Results" not in data:
            raise ValueError("Expected a Trivy report object with a 'Results' array")

        artifact_name = data.get("ArtifactName", "unknown-artifact")
        findings: list[Finding] = []

        for result in data.get("Results") or []:
            target = result.get("Target", artifact_name)
            asset = f"{artifact_name} :: {target}" if target != artifact_name else artifact_name

            for vuln in result.get("Vulnerabilities") or []:
                findings.append(self._build_finding(asset, vuln))

        return findings

    def _build_finding(self, asset: str, vuln: dict) -> Finding:
        cve_id = vuln.get("VulnerabilityID", "UNKNOWN")
        pkg_name = vuln.get("PkgName")
        cvss_score = self._best_cvss_score(vuln.get("CVSS") or {})

        severity = Severity.from_string(vuln.get("Severity"))
        if severity is Severity.UNKNOWN and cvss_score is not None:
            severity = Severity.from_cvss(cvss_score)

        title = vuln.get("Title") or f"{cve_id} in {pkg_name}"
        description = vuln.get("Description") or title

        return Finding(
            finding_id=f"trivy-{asset}-{pkg_name}-{cve_id}",
            asset=asset,
            title=title,
            description=description,
            severity=severity,
            cve_ids=[cve_id] if cve_id.upper().startswith("CVE") else [],
            cvss_score=cvss_score,
            package=pkg_name,
            installed_version=vuln.get("InstalledVersion"),
            fixed_version=vuln.get("FixedVersion"),
            source_scanner=self.name,
            references=list(vuln.get("References") or [])[:5],
            raw=vuln,
        )

    @staticmethod
    def _best_cvss_score(cvss: dict) -> float | None:
        """Pick the best available CVSS v3 base score across vendors.

        Trivy reports CVSS scores per source (nvd, redhat, ghsa, ...). We
        prefer NVD's V3 score, then fall back to any other vendor's V3 score.
        """
        if "nvd" in cvss and "V3Score" in cvss["nvd"]:
            return float(cvss["nvd"]["V3Score"])
        for vendor_scores in cvss.values():
            if "V3Score" in vendor_scores:
                return float(vendor_scores["V3Score"])
        return None
