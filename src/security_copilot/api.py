"""FastAPI application exposing the Security Copilot pipeline over HTTP.

Scope & safety: every endpoint here only parses, contextualizes and
prioritizes vulnerability-scanner findings that were already produced by an
external scanner. No endpoint generates exploit code or attack guidance.
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from security_copilot import __version__
from security_copilot.parsers import PARSERS
from security_copilot.pipeline import build_report, parse_scan
from security_copilot.reporting import build_json_summary, render_html, render_markdown

PROJECT_ROOT = Path(__file__).resolve().parents[2]
FRONTEND_DIR = PROJECT_ROOT / "frontend"
SAMPLES_DIR = PROJECT_ROOT / "samples"

app = FastAPI(
    title="Security Copilot",
    version=__version__,
    description=(
        "Ingests vulnerability-scanner output (Nmap, Trivy, generic JSON) and "
        "produces a prioritized, human-readable remediation report.\n\n"
        "Scope: this API only explains and prioritizes EXISTING scanner "
        "findings. It does not generate exploit code or attack instructions."
    ),
)

# Permissive CORS so the bundled frontend (or a separately hosted one) can
# call this API from any origin. Fine for a local/demo tool; tighten via
# `allow_origins` if deploying this behind a public hostname.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health", summary="Health check")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/scanners", summary="List supported scanner input formats")
def list_scanners() -> dict[str, list[str]]:
    return {"scanners": sorted(PARSERS)}


@app.post(
    "/reports",
    summary="Analyze a scan file and generate a remediation report",
    response_description="JSON summary, Markdown, or HTML report depending on `format`.",
)
async def create_report(
    scanner: str = Query(..., description=f"Scanner format: one of {', '.join(sorted(PARSERS))}"),
    format: Literal["json", "markdown", "html"] = Query(
        "json", description="Output format for the response body."
    ),
    file: UploadFile = File(..., description="Raw scanner output file (XML or JSON)."),
):
    try:
        raw_bytes = await file.read()
        content = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(status_code=400, detail=f"Could not decode file as UTF-8: {exc}") from exc

    try:
        findings = parse_scan(content, scanner)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    report = build_report({file.filename or scanner: findings})

    if format == "markdown":
        return PlainTextResponse(render_markdown(report), media_type="text/markdown")
    if format == "html":
        return HTMLResponse(render_html(report))
    return JSONResponse(build_json_summary(report))


# --- Static assets ----------------------------------------------------------
# Sample scan files, served so the frontend's "try a sample" buttons can
# fetch them without the user needing local copies. Mounted before the
# frontend catch-all so /samples/* resolves here first.
if SAMPLES_DIR.is_dir():
    app.mount("/samples", StaticFiles(directory=SAMPLES_DIR), name="samples")

# Bundled static frontend (see frontend/). Mounted last (and at "/") so it
# acts as a catch-all for the SPA's static files without shadowing the API
# routes registered above.
if FRONTEND_DIR.is_dir():
    app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
