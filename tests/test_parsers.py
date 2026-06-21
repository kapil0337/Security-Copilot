"""Tests for scanner output parsers (Nmap XML, Trivy JSON, generic JSON)."""

from __future__ import annotations

from pathlib import Path

import pytest

from security_copilot.parsers import get_parser
from security_copilot.schema import Severity

SAMPLES = Path(__file__).resolve().parents[1] / "samples"


def test_get_parser_unknown_scanner_raises():
    with pytest.raises(ValueError):
        get_parser("nessus")


class TestNmapParser:
    def test_extracts_cves_with_severity_and_cvss(self):
        parser = get_parser("nmap")
        content = (SAMPLES / "nmap_scan.xml").read_text(encoding="utf-8")
        findings = parser.parse(content)

        cve_findings = {f.cve_ids[0]: f for f in findings if f.cve_ids}
        assert "CVE-2021-41773" in cve_findings
        assert "CVE-2018-15473" in cve_findings

        apache = cve_findings["CVE-2021-41773"]
        assert apache.severity == Severity.CRITICAL
        assert apache.cvss_score == 9.8
        assert apache.asset == "web01.internal (10.0.0.5)"
        assert apache.port == 80
        assert apache.source_scanner == "nmap"

    def test_open_port_without_vulns_is_informational(self):
        parser = get_parser("nmap")
        content = (SAMPLES / "nmap_scan.xml").read_text(encoding="utf-8")
        findings = parser.parse(content)

        port_443 = [f for f in findings if f.port == 443]
        assert len(port_443) == 1
        assert port_443[0].severity == Severity.INFO
        assert port_443[0].cve_ids == []

    def test_rejects_non_nmap_xml(self):
        parser = get_parser("nmap")
        with pytest.raises(ValueError):
            parser.parse("<not-nmap></not-nmap>")

    def test_rejects_invalid_xml(self):
        parser = get_parser("nmap")
        with pytest.raises(ValueError):
            parser.parse("<nmaprun><host>")


class TestTrivyParser:
    def test_extracts_package_vulnerabilities(self):
        parser = get_parser("trivy")
        content = (SAMPLES / "trivy_scan.json").read_text(encoding="utf-8")
        findings = parser.parse(content)

        assert len(findings) == 4
        by_id = {f.cve_ids[0]: f for f in findings}

        openssl = by_id["CVE-2023-5363"]
        assert openssl.package == "openssl"
        assert openssl.severity == Severity.HIGH
        assert openssl.cvss_score == 7.5
        assert openssl.fixed_version == "3.1.4-r0"
        assert openssl.source_scanner == "trivy"

    def test_rejects_invalid_json(self):
        parser = get_parser("trivy")
        with pytest.raises(ValueError):
            parser.parse("not json")

    def test_rejects_missing_results(self):
        parser = get_parser("trivy")
        with pytest.raises(ValueError):
            parser.parse('{"ArtifactName": "x"}')


class TestGenericParser:
    def test_extracts_findings(self):
        parser = get_parser("generic")
        content = (SAMPLES / "generic_scan.json").read_text(encoding="utf-8")
        findings = parser.parse(content)

        assert len(findings) == 3
        jquery = next(f for f in findings if f.package == "jquery")
        assert "CVE-2019-11358" in jquery.cve_ids
        assert jquery.severity == Severity.HIGH
        assert jquery.asset == "checkout.example.com"
        assert jquery.source_scanner == "generic-web-audit"

    def test_requires_asset(self):
        parser = get_parser("generic")
        with pytest.raises(ValueError):
            parser.parse('{"findings": []}')

    def test_requires_title(self):
        parser = get_parser("generic")
        bad = '{"asset": "host1", "findings": [{"description": "no title"}]}'
        with pytest.raises(ValueError):
            parser.parse(bad)

    def test_accepts_list_of_documents(self):
        parser = get_parser("generic")
        content = (
            '[{"asset": "host1", "findings": [{"title": "A", "severity": "low"}]},'
            ' {"asset": "host2", "findings": [{"title": "B", "severity": "high"}]}]'
        )
        findings = parser.parse(content)
        assert {f.asset for f in findings} == {"host1", "host2"}
