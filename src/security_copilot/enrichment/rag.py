"""Local CVE knowledge-base retrieval (RAG) used to ground LLM explanations.

Retrieval backends, in order of preference:

1. **Exact CVE ID match** against the local knowledge base
   (``data/cve_kb.json``) -- always available, zero dependencies.
2. **Semantic search** using ``sentence-transformers``
   (``BAAI/bge-small-en-v1.5``, 384-dim embeddings), with vectors stored in
   Postgres via ``pgvector`` when ``PGVECTOR_DSN`` is configured, or an
   in-memory cosine-similarity index otherwise. Enabled when
   ``ENABLE_RAG=true`` *and* the optional dependencies are importable.
3. **Keyword token-overlap** -- a dependency-free fallback used if (2) is
   disabled or its dependencies are unavailable.

This module is designed to degrade gracefully: if ``sentence-transformers``
or ``psycopg2`` are not installed, or no CVE knowledge base file is present,
RAG grounding simply returns an empty context list and the rest of the
pipeline continues unaffected.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any

from security_copilot.config import Settings
from security_copilot.config import settings as default_settings
from security_copilot.schema import Finding

logger = logging.getLogger(__name__)


def _tokenize(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", text.lower()))


class CVEKnowledgeBase:
    """Retrieves grounding context for a finding from the local CVE KB."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or default_settings
        self.records: list[dict[str, Any]] = self._load_records()
        self._embedder: Any = None
        self._record_embeddings: Any = None
        self._pg_store: "_PgVectorStore | None" = None

    def _load_records(self) -> list[dict[str, Any]]:
        path = self.settings.cve_kb_path
        if not path.exists():
            logger.info("No CVE knowledge base found at %s; RAG grounding disabled", path)
            return []
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)

    def retrieve(self, finding: Finding, top_k: int = 2) -> list[str]:
        """Return up to ``top_k`` short context snippets relevant to ``finding``."""
        if not self.records:
            return []

        by_id = {record["id"]: record for record in self.records}
        exact = [by_id[cve] for cve in finding.cve_ids if cve in by_id]

        remaining = top_k - len(exact)
        related: list[dict[str, Any]] = []
        if remaining > 0:
            related = self._search(finding, top_k=remaining, exclude_ids={r["id"] for r in exact})

        return [self._format_context(record) for record in (exact + related)[:top_k]]

    def _search(
        self, finding: Finding, top_k: int, exclude_ids: set[str]
    ) -> list[dict[str, Any]]:
        candidates = [r for r in self.records if r["id"] not in exclude_ids]
        if self.settings.enable_rag:
            try:
                return self._semantic_search(finding, candidates, top_k)
            except Exception as exc:  # pragma: no cover - exercised when deps missing
                logger.debug("Semantic RAG search unavailable (%s); using keyword search", exc)
        return self._keyword_search(finding, candidates, top_k)

    def _keyword_search(
        self, finding: Finding, candidates: list[dict[str, Any]], top_k: int
    ) -> list[dict[str, Any]]:
        query_tokens = _tokenize(f"{finding.title} {finding.description}")
        scored = []
        for record in candidates:
            record_tokens = _tokenize(f"{record['title']} {record['description']}")
            overlap = len(query_tokens & record_tokens)
            if overlap:
                scored.append((overlap, record))
        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [record for _, record in scored[:top_k]]

    def _semantic_search(
        self, finding: Finding, candidates: list[dict[str, Any]], top_k: int
    ) -> list[dict[str, Any]]:
        import numpy as np

        embedder = self._get_embedder()
        query_vec = np.asarray(embedder.encode([f"{finding.title}. {finding.description}"])[0])

        if self.settings.pgvector_dsn:
            store = self._get_pg_store(embedder)
            return store.query(query_vec, candidates, top_k)

        if self._record_embeddings is None:
            texts = [f"{r['title']}. {r['description']}" for r in self.records]
            self._record_embeddings = np.asarray(embedder.encode(texts))

        candidate_ids = {r["id"] for r in candidates}
        candidate_indices = [
            i for i, r in enumerate(self.records) if r["id"] in candidate_ids
        ]
        if not candidate_indices:
            return []

        vectors = self._record_embeddings[candidate_indices]
        norms = np.linalg.norm(vectors, axis=1) * np.linalg.norm(query_vec) + 1e-9
        similarities = (vectors @ query_vec) / norms
        ranked = sorted(zip(candidate_indices, similarities), key=lambda pair: pair[1], reverse=True)
        return [self.records[i] for i, _ in ranked[:top_k]]

    def _get_embedder(self) -> Any:
        if self._embedder is None:
            from sentence_transformers import SentenceTransformer

            self._embedder = SentenceTransformer(self.settings.embedding_model)
        return self._embedder

    def _get_pg_store(self, embedder: Any) -> "_PgVectorStore":
        if self._pg_store is None:
            self._pg_store = _PgVectorStore(self.settings, embedder, self.records)
            self._pg_store.ensure_populated()
        return self._pg_store

    @staticmethod
    def _format_context(record: dict[str, Any]) -> str:
        hint = record.get("remediation_hint", "")
        return (
            f"{record['id']}: {record['title']}. {record['description']} "
            f"Remediation hint: {hint}"
        ).strip()


class _PgVectorStore:
    """pgvector-backed similarity index for the CVE knowledge base.

    The table is created (if absent) and populated lazily on first use.
    Requires the ``vector`` Postgres extension (provided by the ``pgvector``
    Postgres image / package) and ``psycopg2``.
    """

    TABLE = "cve_kb_embeddings"

    def __init__(self, settings: Settings, embedder: Any, records: list[dict[str, Any]]) -> None:
        import psycopg2  # noqa: F401 - imported for its side effect of failing fast if absent

        self._psycopg2 = psycopg2
        self.settings = settings
        self.embedder = embedder
        self.records_by_id = {r["id"]: r for r in records}
        self.conn = psycopg2.connect(settings.pgvector_dsn)

    def ensure_populated(self) -> None:
        with self.conn.cursor() as cur:
            cur.execute("CREATE EXTENSION IF NOT EXISTS vector")
            cur.execute(
                f"CREATE TABLE IF NOT EXISTS {self.TABLE} ("
                f"cve_id TEXT PRIMARY KEY, "
                f"embedding vector({self.settings.embedding_dim}))"
            )
            cur.execute(f"SELECT COUNT(*) FROM {self.TABLE}")
            (existing,) = cur.fetchone()
            if existing < len(self.records_by_id):
                self._populate(cur)
        self.conn.commit()

    def _populate(self, cur: Any) -> None:
        ids = list(self.records_by_id.keys())
        texts = [
            f"{r['title']}. {r['description']}" for r in self.records_by_id.values()
        ]
        vectors = self.embedder.encode(texts)
        for cve_id, vector in zip(ids, vectors):
            cur.execute(
                f"INSERT INTO {self.TABLE} (cve_id, embedding) VALUES (%s, %s) "
                f"ON CONFLICT (cve_id) DO UPDATE SET embedding = EXCLUDED.embedding",
                (cve_id, list(map(float, vector))),
            )

    def query(
        self, query_vector: Any, candidates: list[dict[str, Any]], top_k: int
    ) -> list[dict[str, Any]]:
        candidate_ids = tuple(r["id"] for r in candidates)
        if not candidate_ids:
            return []
        with self.conn.cursor() as cur:
            cur.execute(
                f"SELECT cve_id FROM {self.TABLE} WHERE cve_id = ANY(%s) "
                f"ORDER BY embedding <-> %s LIMIT %s",
                (list(candidate_ids), list(map(float, query_vector)), top_k),
            )
            ids = [row[0] for row in cur.fetchall()]
        return [self.records_by_id[i] for i in ids if i in self.records_by_id]
