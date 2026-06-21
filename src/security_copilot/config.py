"""Application configuration.

All configuration is sourced from environment variables (optionally loaded
from a ``.env`` file via ``python-dotenv``). Nothing here is hardcoded.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

try:  # pragma: no cover - optional convenience for local dev
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # pragma: no cover
    pass

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CVE_KB_PATH = PROJECT_ROOT / "data" / "cve_kb.json"


@dataclass(frozen=True)
class Settings:
    """Runtime settings, read once at import time.

    Attributes:
        groq_api_key: API key for Groq (https://console.groq.com). Required
            for AI enrichment; if absent the pipeline falls back to a
            deterministic, template-based explanation (see
            ``enrichment.llm.HeuristicEnricher``) so the tool remains usable
            offline / in CI.
        groq_model: The Groq-hosted model id used for enrichment.
        enable_rag: Whether to retrieve grounding context from the local
            CVE knowledge base before calling the LLM.
        embedding_model: sentence-transformers model used for RAG retrieval.
        embedding_dim: Expected embedding dimensionality (must match the
            pgvector column definition).
        pgvector_dsn: Postgres connection string for the pgvector-backed
            CVE knowledge base. If empty, an in-memory / keyword-based
            fallback store is used instead.
        cve_kb_path: Path to the local CVE knowledge base JSON file.
        max_findings_for_llm: Safety valve to cap the number of LLM calls
            performed for a single report (cost / rate-limit control).
        database_url: SQLAlchemy URL used to persist generated reports.
            Defaults to a local SQLite file so report history works with no
            setup; set to a Postgres DSN (e.g. the same one used for
            ``pgvector_dsn``) to share the docker-compose database.
    """

    groq_api_key: str | None = os.getenv("GROQ_API_KEY") or None
    groq_model: str = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")
    groq_temperature: float = float(os.getenv("GROQ_TEMPERATURE", "0.2"))

    enable_rag: bool = os.getenv("ENABLE_RAG", "true").lower() in {"1", "true", "yes"}
    embedding_model: str = os.getenv("EMBEDDING_MODEL", "BAAI/bge-small-en-v1.5")
    embedding_dim: int = int(os.getenv("EMBEDDING_DIM", "384"))
    pgvector_dsn: str | None = os.getenv("PGVECTOR_DSN") or None

    cve_kb_path: Path = Path(os.getenv("CVE_KB_PATH", str(DEFAULT_CVE_KB_PATH)))

    max_findings_for_llm: int = int(os.getenv("MAX_FINDINGS_FOR_LLM", "200"))

    database_url: str = os.getenv(
        "DATABASE_URL", f"sqlite:///{PROJECT_ROOT / 'data' / 'security_copilot.db'}"
    )


settings = Settings()
