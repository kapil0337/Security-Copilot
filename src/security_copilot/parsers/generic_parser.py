"""Parser for the project's documented generic JSON finding format.

This format is a convenient integration point for scanners that aren't
natively supported (or for hand-written/sample findings). See
``samples/generic_scan.json`` for a worked example.

Schema::

    # either a single object, or a list of objects with this shape:
    {
      "scanner": "my-scanner",        # optional, defaults to "generic"
      "asset": "web-app-prod-01",     # required: hostname / IP / image / path
      "findings": [
        {
          "id": "FND-001",                       # optional, auto-generated if absent
          "title": "Outdated TLS configuration", # required
          "description": "...",                  # optional
          "severity": "high",                     # optional: critical|high|medium|low|info
          "cve_ids": ["CVE-2023-12345"],          # optional
          "cvss_score": 8.1,                      # optional
          "package": "openssl",                   # optional
          "installed_version": "1.1.1",           # optional
          "fixed_version": "1.1.1n",              # optional
          "references": ["https://..."]           # optional
        }
      ]
    }
"""

from __future__ import annotations

import json

from security_copilot.schema import Finding, Severity

from .base import ScannerParser


class GenericJSONParser(ScannerParser):
    """Parses the documented generic JSON finding format."""

    name = "generic"

    def parse(self, content: str) -> list[Finding]:
        try:
            data = json.loads(content)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid generic JSON: {exc}") from exc

        documents = data if isinstance(data, list) else [data]

        findings: list[Finding] = []
        for doc_index, doc in enumerate(documents):
            if not isinstance(doc, dict):
                raise ValueError("Each generic scan document must be a JSON object")
            asset = doc.get("asset")
            if not asset:
                raise ValueError(f"Document {doc_index} is missing required field 'asset'")
            scanner = doc.get("scanner", "generic")

            for finding_index, raw_finding in enumerate(doc.get("findings") or []):
                findings.append(
                    self._build_finding(asset, scanner, doc_index, finding_index, raw_finding)
                )
        return findings

    def _build_finding(
        self, asset: str, scanner: str, doc_index: int, finding_index: int, raw: dict
    ) -> Finding:
        title = raw.get("title")
        if not title:
            raise ValueError(
                f"Finding {doc_index}.{finding_index} for asset '{asset}' is missing 'title'"
            )

        finding_id = raw.get("id") or f"generic-{asset}-{doc_index}-{finding_index}"
        cvss_score = raw.get("cvss_score")
        severity = Severity.from_string(raw.get("severity"))
        if severity is Severity.UNKNOWN and cvss_score is not None:
            severity = Severity.from_cvss(float(cvss_score))

        return Finding(
            finding_id=str(finding_id),
            asset=asset,
            title=title,
            description=raw.get("description", ""),
            severity=severity,
            cve_ids=list(raw.get("cve_ids") or []),
            cvss_score=float(cvss_score) if cvss_score is not None else None,
            package=raw.get("package"),
            installed_version=raw.get("installed_version"),
            fixed_version=raw.get("fixed_version"),
            port=raw.get("port"),
            protocol=raw.get("protocol"),
            service=raw.get("service"),
            source_scanner=scanner,
            references=list(raw.get("references") or []),
            raw=raw,
        )
