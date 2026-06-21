# Security Copilot

AI-assisted vulnerability remediation. Security Copilot ingests output from
common vulnerability scanners (Nmap, Trivy, or a documented generic JSON
format), normalizes the findings, enriches each one with a plain-English
risk explanation, concrete remediation steps and a business-risk priority
using an LLM hosted on [Groq](https://groq.com/), and produces a
prioritized Markdown/HTML report plus a JSON summary.

> ## Scope & Ethics
>
> **This tool only explains, contextualizes, and prioritizes vulnerabilities
> that have already been identified by a scanner.** It is a remediation and
> triage aid for defenders.
>
> - It does **not** generate exploit code, proof-of-concept payloads, or
>   step-by-step attack/intrusion instructions.
> - The LLM system prompt
>   ([`src/security_copilot/enrichment/llm.py`](src/security_copilot/enrichment/llm.py))
>   explicitly forbids this, and the offline heuristic fallback
>   (`heuristic_enrichment`) is purely template-based and cannot produce such
>   content either.
> - Use this tool only on systems and scan data you are authorized to assess.

---

## Architecture

```
                    ┌────────────────────────────────────────────────┐
                    │                Input scan files                  │
                    │   Nmap XML  |  Trivy JSON  |  generic JSON       │
                    └───────────────────────┬────────────────────────┘
                                              │
                                              ▼
                              ┌───────────────────────────┐
                              │  Parsers (parsers/*.py)     │
                              │  -> normalized Finding[]    │
                              │  (schema.py)                │
                              └──────────────┬─────────────┘
                                              │
                                              ▼
                  ┌────────────────────────────────────────────────────┐
                  │             AI Enrichment (enrichment/)              │
                  │                                                      │
                  │  CVEKnowledgeBase (rag.py)                           │
                  │    - exact CVE-ID match in data/cve_kb.json          │
                  │    - optional semantic search:                       │
                  │      sentence-transformers (bge-small-en-v1.5,       │
                  │      384-dim) + pgvector                              │
                  │    - falls back to keyword overlap                   │
                  │              │                                       │
                  │              ▼                                       │
                  │  EnrichmentClient (llm.py)                           │
                  │    - ChatGroq("openai/gpt-oss-120b") via             │
                  │      langchain-groq, grounded with CVE KB context     │
                  │    - falls back to heuristic_enrichment() if no      │
                  │      GROQ_API_KEY or on LLM error                    │
                  │              │                                       │
                  │              ▼                                       │
                  │  EnrichedFinding (risk explanation, remediation      │
                  │  steps, business priority P0-P3)                     │
                  └──────────────────────┬───────────────────────────────┘
                                          │
                                          ▼
                          ┌───────────────────────────────┐
                          │   Reporting (reporting/)        │
                          │   - Markdown (grouped by         │
                          │     severity)                    │
                          │   - HTML (styled, from Markdown) │
                          │   - JSON summary                 │
                          └───────────────┬─────────────────┘
                                           │
                       ┌───────────────────┴────────────────────┐
                       ▼                                          ▼
              CLI (`security-copilot analyze`)          FastAPI (`POST /reports`)
```

## Project layout

```
security-copilot/
├── src/security_copilot/
│   ├── schema.py            # Normalized data model (Finding, Enrichment, Report, ...)
│   ├── config.py             # Settings from environment / .env
│   ├── pipeline.py            # parse -> enrich -> build_report orchestration
│   ├── parsers/                # Nmap XML, Trivy JSON, generic JSON -> Finding[]
│   ├── enrichment/
│   │   ├── rag.py              # Local CVE knowledge-base retrieval (RAG)
│   │   └── llm.py               # ChatGroq enrichment + offline heuristic fallback
│   ├── reporting/               # Markdown, HTML, JSON summary renderers
│   ├── api.py                    # FastAPI app
│   └── cli.py                     # Typer CLI
├── data/cve_kb.json          # Small local CVE knowledge base used for RAG grounding
├── samples/                   # Sample scanner outputs (Nmap, Trivy, generic)
├── tests/                       # pytest unit tests
├── Dockerfile, docker-compose.yml, Makefile, .env.example
```

## Installation

### Local (Python)

```bash
python -m venv .venv
source .venv/bin/activate   # on Windows: .venv\Scripts\activate
pip install -r requirements.txt
pip install -e .
cp .env.example .env         # then set GROQ_API_KEY
```

Without the RAG extras (`sentence-transformers`, `psycopg2-binary`, `numpy`),
the tool still runs fully: CVE knowledge-base grounding falls back to simple
keyword matching, and `ENABLE_RAG=false` skips embedding-based retrieval
entirely.

### Docker

```bash
cp .env.example .env   # then set GROQ_API_KEY
docker compose up --build
```

This starts the API on `http://localhost:8000` and a `pgvector/pgvector`
Postgres instance used for the CVE knowledge-base embeddings.

## Configuration

All configuration is via environment variables / `.env` (see
[`.env.example`](.env.example)):

| Variable | Default | Purpose |
| --- | --- | --- |
| `GROQ_API_KEY` | _(unset)_ | Required for AI enrichment. Without it, the deterministic heuristic enricher is used. |
| `GROQ_MODEL` | `openai/gpt-oss-120b` | Groq-hosted model used via `langchain-groq`'s `ChatGroq`. |
| `GROQ_TEMPERATURE` | `0.2` | Sampling temperature for enrichment. |
| `MAX_FINDINGS_FOR_LLM` | `200` | Safety/cost cap on LLM calls per report. |
| `ENABLE_RAG` | `true` | Enable semantic CVE knowledge-base retrieval. |
| `EMBEDDING_MODEL` | `BAAI/bge-small-en-v1.5` | sentence-transformers model (384-dim) for RAG. |
| `EMBEDDING_DIM` | `384` | Must match the pgvector column dimension. |
| `CVE_KB_PATH` | `data/cve_kb.json` | Local CVE knowledge base. |
| `PGVECTOR_DSN` | _(unset)_ | Postgres+pgvector DSN; if unset, an in-memory/keyword fallback is used. |

## Usage

### CLI

```bash
# List supported scanner formats
security-copilot scanners

# Analyze a Trivy scan and write Markdown + JSON reports to reports/
security-copilot analyze samples/trivy_scan.json --scanner trivy -o reports/

# Analyze an Nmap XML export, generating all three formats
security-copilot analyze samples/nmap_scan.xml --scanner nmap -o reports/ -f markdown -f html -f json

# Multiple input files of the same scanner type are merged into one report
security-copilot analyze samples/trivy_scan.json samples/generic_scan.json --scanner generic -o reports/
```

### API

```bash
security-copilot serve   # or: uvicorn security_copilot.api:app --reload
```

| Endpoint | Description |
| --- | --- |
| `GET /health` | Health check. |
| `GET /scanners` | List supported scanner formats. |
| `POST /reports?scanner=trivy&format=json` | Upload a scan file, get back a report. `format` is `json`, `markdown`, or `html`. |

Example:

```bash
curl -X POST "http://localhost:8000/reports?scanner=trivy&format=markdown" \
  -F "file=@samples/trivy_scan.json"
```

### Web frontend

`security-copilot serve` (or `docker compose up`) also serves a small static
web UI at `http://localhost:8000/`, built on top of the same `/reports` API
(see [`frontend/`](frontend/)). No separate build step or Node.js is required
-- it's plain HTML/CSS/JS served by FastAPI's `StaticFiles`.

From the UI you can:

- Pick a scanner format (Trivy, Nmap, or generic JSON) and upload a scan file,
  or click one of the **sample** buttons to analyze
  [`samples/trivy_scan.json`](samples/trivy_scan.json),
  [`samples/nmap_scan.xml`](samples/nmap_scan.xml), or
  [`samples/generic_scan.json`](samples/generic_scan.json) directly.
- View the resulting report: summary badges by severity and business
  priority, and a collapsible list of findings grouped by severity, each with
  its risk explanation, remediation steps, and references.
- Download the same report as Markdown, HTML, or JSON.

The frontend calls the same `/reports` endpoint described above, so it
inherits the same scope guarantees -- it only displays explanations and
remediation steps for findings the scanner already reported.

## Sample input → sample report walkthrough

Input: [`samples/trivy_scan.json`](samples/trivy_scan.json), a Trivy container-image
scan with 4 vulnerabilities (1 HIGH, 2 MEDIUM, 1 LOW).

```bash
security-copilot analyze samples/trivy_scan.json --scanner trivy -o reports/
```

This parses the 4 vulnerabilities into normalized `Finding` objects, retrieves
grounding context from `data/cve_kb.json` for CVEs present in the local KB
(e.g. `CVE-2023-5363`, `CVE-2024-22195`), enriches each finding (via Groq if
`GROQ_API_KEY` is set, otherwise via the offline heuristic), and writes
`reports/report.md`, `reports/report.html` and `reports/summary.json`.

Excerpt of `reports/report.md` (offline/heuristic mode, no `GROQ_API_KEY`):

```markdown
# Security Remediation Report

- **Generated:** 2026-06-14T10:01:43+00:00
- **Source file(s):** samples/trivy_scan.json
- **Scanner(s):** trivy
- **Total findings:** 4

## Summary

### By severity

| Severity | Count |
| --- | --- |
| HIGH | 1 |
| MEDIUM | 2 |
| LOW | 1 |

### By business priority

| Priority | Count |
| --- | --- |
| P1 - Urgent | 1 |
| P2 - Planned | 2 |
| P3 - Backlog | 1 |

## Findings

### HIGH severity (1)

#### openssl: Incorrect cipher and key length processing for PBKDF2

- **Asset:** registry.example.com/payments-api:1.4.2 :: ... (alpine 3.18.4)
- **Severity:** HIGH
- **CVSS score:** 7.5
- **CVE IDs:** CVE-2023-5363
- **Package:** openssl (installed: 3.1.3-r0, fixed in: 3.1.4-r0)
- **Business priority:** P1 - Urgent
  - _Rationale: Priority derived from HIGH severity (offline heuristic; LLM enrichment unavailable)._

**Risk explanation**

'openssl: Incorrect cipher and key length processing for PBKDF2' was detected on
... and is rated HIGH severity (CVSS 7.5). It is tracked under CVE-2023-5363.
CVE-2023-5363: OpenSSL incorrect cipher and IV length processing for PBKDF2. ...

**Remediation steps**

1. Upgrade 'openssl' from 3.1.3-r0 to 3.1.4-r0 or later.
2. Upgrade OpenSSL to 3.1.4 / 3.0.12 / 1.1.1w or later (depending on branch). ...
3. Re-scan the asset after remediation to confirm the finding is resolved.
```

`reports/summary.json` contains the same data in machine-readable form:

```json
{
  "metadata": {"total_findings": 4, "scanners": ["trivy"], "...": "..."},
  "summary": {
    "by_severity": {"critical": 0, "high": 1, "medium": 2, "low": 1, "info": 0, "unknown": 0},
    "by_business_priority": {"P0 - Immediate": 0, "P1 - Urgent": 1, "P2 - Planned": 2, "P3 - Backlog": 1}
  },
  "findings": [ { "finding_id": "...", "severity": "high", "business_priority": "P1 - Urgent", "risk_explanation": "...", "remediation_steps": ["..."] } ]
}
```

With `GROQ_API_KEY` set, the same pipeline instead calls
`ChatGroq(model="openai/gpt-oss-120b")` for each finding (capped by
`MAX_FINDINGS_FOR_LLM`), producing richer, LLM-written explanations and
priority rationales while keeping the exact same report structure.

## Input formats

- **Nmap** (`--scanner nmap`): standard `nmap -oX` XML. Open ports are
  reported at INFO severity; CVEs found via `vulners`/`vulscan` scripts are
  extracted with their CVSS scores. See [`samples/nmap_scan.xml`](samples/nmap_scan.xml).
- **Trivy** (`--scanner trivy`): standard `trivy ... -f json` output.
  `Results[].Vulnerabilities[]` are parsed; misconfiguration/secret results
  are out of scope for v1. See [`samples/trivy_scan.json`](samples/trivy_scan.json).
- **Generic** (`--scanner generic`): a documented JSON format for
  hand-written findings or unsupported scanners. See
  [`samples/generic_scan.json`](samples/generic_scan.json) and the docstring
  in [`src/security_copilot/parsers/generic_parser.py`](src/security_copilot/parsers/generic_parser.py).

Add a new scanner by implementing `ScannerParser` in `parsers/` and
registering it in `parsers/__init__.py`'s `PARSERS` dict.

## Testing

```bash
pip install -r requirements-dev.txt
pytest -v
```

Tests run fully offline: `tests/conftest.py` disables RAG embeddings and
unsets `GROQ_API_KEY`, so enrichment uses the deterministic heuristic path
and CVE-KB grounding uses keyword search -- no network access or model
downloads required.

## License

[MIT](LICENSE)
