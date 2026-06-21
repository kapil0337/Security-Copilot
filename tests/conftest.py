"""Shared pytest configuration.

Ensures tests run fully offline and deterministically: no Groq API calls
(falls back to heuristic enrichment) and no embedding-model downloads
(falls back to keyword-based CVE knowledge-base retrieval).
"""

from __future__ import annotations

import os

os.environ.setdefault("GROQ_API_KEY", "")
os.environ.setdefault("ENABLE_RAG", "false")
