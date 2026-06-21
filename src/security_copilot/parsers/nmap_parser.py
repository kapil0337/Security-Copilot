"""Parser for Nmap XML output (``nmap -oX``).

Supports plain port/service enumeration as well as vulnerability-detection
scripts such as ``vulners`` and ``vulscan``, from which CVE IDs and CVSS
scores are extracted via regex matching on the script's text output.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from security_copilot.schema import Finding, Severity

from .base import ScannerParser

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
# Matches a CVE id followed (on the same line) by an optional CVSS-like score,
# e.g. "CVE-2018-15473    7.5    https://vulners.com/cve/CVE-2018-15473"
_CVE_LINE_RE = re.compile(
    r"(?P<cve>CVE-\d{4}-\d{4,7})\s+(?:(?P<score>\d{1,2}\.\d)\s+)?", re.IGNORECASE
)

# Script ids that are known to report vulnerability information.
_VULN_SCRIPT_IDS = {"vulners", "vulscan", "vulnersDB", "vuln"}


class NmapXMLParser(ScannerParser):
    """Parses Nmap XML output into normalized :class:`Finding` objects."""

    name = "nmap"

    def parse(self, content: str) -> list[Finding]:
        try:
            root = ET.fromstring(content)
        except ET.ParseError as exc:
            raise ValueError(f"Invalid Nmap XML: {exc}") from exc

        if root.tag != "nmaprun":
            raise ValueError(f"Expected <nmaprun> root element, got <{root.tag}>")

        findings: list[Finding] = []
        for host in root.findall("host"):
            asset = self._asset_name(host)
            ports_el = host.find("ports")
            if ports_el is None:
                continue
            for port in ports_el.findall("port"):
                findings.extend(self._parse_port(asset, port))
        return findings

    @staticmethod
    def _asset_name(host: ET.Element) -> str:
        ip = None
        for addr in host.findall("address"):
            addr_type = addr.get("addrtype", "")
            if addr_type in ("ipv4", "ipv6") and ip is None:
                ip = addr.get("addr")
        hostname_el = host.find("hostnames/hostname")
        hostname = hostname_el.get("name") if hostname_el is not None else None
        if hostname and ip:
            return f"{hostname} ({ip})"
        return hostname or ip or "unknown-host"

    def _parse_port(self, asset: str, port: ET.Element) -> list[Finding]:
        state_el = port.find("state")
        if state_el is not None and state_el.get("state") != "open":
            return []

        protocol = port.get("protocol", "tcp")
        port_id = int(port.get("portid", "0"))

        service_el = port.find("service")
        service_name = service_el.get("name") if service_el is not None else None
        product = service_el.get("product") if service_el is not None else None
        version = service_el.get("version") if service_el is not None else None
        service_desc = " ".join(filter(None, [product, version])) or service_name or "unknown"

        cve_findings = self._parse_vuln_scripts(asset, protocol, port_id, service_desc, port)
        if cve_findings:
            return cve_findings

        # No vulnerability data: report the open port/service for
        # attack-surface visibility, at INFO severity.
        return [
            Finding(
                finding_id=f"nmap-{asset}-{protocol}-{port_id}-open",
                asset=asset,
                title=f"Open {protocol.upper()} port {port_id} ({service_desc})",
                description=(
                    f"Port {port_id}/{protocol} is open and running "
                    f"'{service_desc}'. No known CVEs were reported by the scanner "
                    f"for this service."
                ),
                severity=Severity.INFO,
                port=port_id,
                protocol=protocol,
                service=service_desc,
                source_scanner=self.name,
                raw=_element_to_dict(port),
            )
        ]

    def _parse_vuln_scripts(
        self, asset: str, protocol: str, port_id: int, service_desc: str, port: ET.Element
    ) -> list[Finding]:
        findings: list[Finding] = []
        for script in port.findall("script"):
            if script.get("id") not in _VULN_SCRIPT_IDS:
                continue
            output = script.get("output", "")
            seen_cves: set[str] = set()
            for line in output.splitlines():
                match = _CVE_LINE_RE.search(line)
                if not match:
                    continue
                cve_id = match.group("cve").upper()
                if cve_id in seen_cves:
                    continue
                seen_cves.add(cve_id)
                score_str = match.group("score")
                cvss_score = float(score_str) if score_str else None
                findings.append(
                    Finding(
                        finding_id=f"nmap-{asset}-{protocol}-{port_id}-{cve_id}",
                        asset=asset,
                        title=f"{cve_id} in {service_desc} (port {port_id}/{protocol})",
                        description=line.strip(),
                        severity=Severity.from_cvss(cvss_score),
                        cve_ids=[cve_id],
                        cvss_score=cvss_score,
                        port=port_id,
                        protocol=protocol,
                        service=service_desc,
                        source_scanner=self.name,
                        references=[
                            f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                        ],
                        raw=_element_to_dict(port),
                    )
                )
        return findings


def _element_to_dict(element: ET.Element) -> dict:
    """Flatten an XML element's attributes (and its children's) for `raw`."""
    data: dict = {"tag": element.tag, **element.attrib}
    children = []
    for child in element:
        children.append(_element_to_dict(child))
    if children:
        data["children"] = children
    return data
