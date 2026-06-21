"""Base interface for scanner output parsers."""

from __future__ import annotations

from abc import ABC, abstractmethod

from security_copilot.schema import Finding


class ScannerParser(ABC):
    """Common interface implemented by every scanner-specific parser."""

    #: Short, lowercase name used to select this parser (e.g. "nmap").
    name: str = "base"

    @abstractmethod
    def parse(self, content: str) -> list[Finding]:
        """Parse raw scanner output into a list of normalized findings.

        Args:
            content: The raw scan output (XML, JSON, ...) as text.

        Returns:
            A list of normalized :class:`Finding` objects. Returns an empty
            list if the input contains no actionable findings.

        Raises:
            ValueError: if ``content`` cannot be parsed as the expected
                format for this scanner.
        """
        raise NotImplementedError
