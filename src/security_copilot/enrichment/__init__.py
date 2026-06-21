"""AI enrichment: risk explanations, remediation guidance and prioritization."""

from __future__ import annotations

from .llm import EnrichmentClient
from .rag import CVEKnowledgeBase

__all__ = ["EnrichmentClient", "CVEKnowledgeBase"]
