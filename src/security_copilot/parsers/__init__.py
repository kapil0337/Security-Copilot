"""Scanner-specific parsers that normalize raw scan output into
:class:`security_copilot.schema.Finding` objects.

Add new scanners by implementing :class:`base.ScannerParser` and
registering it in :data:`PARSERS`.
"""

from __future__ import annotations

from .base import ScannerParser
from .generic_parser import GenericJSONParser
from .nmap_parser import NmapXMLParser
from .trivy_parser import TrivyJSONParser

PARSERS: dict[str, ScannerParser] = {
    "nmap": NmapXMLParser(),
    "trivy": TrivyJSONParser(),
    "generic": GenericJSONParser(),
}


def get_parser(name: str) -> ScannerParser:
    """Look up a registered parser by name (case-insensitive).

    Raises:
        ValueError: if no parser is registered under ``name``.
    """
    try:
        return PARSERS[name.strip().lower()]
    except KeyError as exc:
        available = ", ".join(sorted(PARSERS))
        raise ValueError(f"Unknown scanner '{name}'. Available: {available}") from exc


__all__ = [
    "PARSERS",
    "ScannerParser",
    "NmapXMLParser",
    "TrivyJSONParser",
    "GenericJSONParser",
    "get_parser",
]
