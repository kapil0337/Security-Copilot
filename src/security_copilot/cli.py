"""Command-line interface for Security Copilot.

Example:
    security-copilot analyze samples/trivy_scan.json --scanner trivy -o reports/
"""

from __future__ import annotations

import json
from pathlib import Path

import typer

from security_copilot.parsers import PARSERS
from security_copilot.pipeline import build_report, parse_scan
from security_copilot.reporting import build_json_summary, render_html, render_markdown
from security_copilot.schema import Finding

app = typer.Typer(
    name="security-copilot",
    help=(
        "AI Security Copilot: turn vulnerability-scanner output into a prioritized, "
        "human-readable remediation report.\n\n"
        "Scope: this tool only explains and prioritizes EXISTING scanner findings. "
        "It never generates exploit code or attack instructions."
    ),
    add_completion=False,
)

_VALID_FORMATS = {"markdown", "html", "json"}


@app.command()
def scanners() -> None:
    """List supported scanner input formats."""
    for name in sorted(PARSERS):
        typer.echo(name)


@app.command()
def analyze(
    input_files: list[Path] = typer.Argument(
        ..., exists=True, readable=True, help="One or more scan output files to analyze."
    ),
    scanner: str = typer.Option(
        ..., "--scanner", "-s", help=f"Input format: one of {', '.join(sorted(PARSERS))}."
    ),
    output_dir: Path = typer.Option(
        Path("reports"), "--output-dir", "-o", help="Directory to write report files into."
    ),
    formats: list[str] = typer.Option(
        ["markdown", "json"],
        "--format",
        "-f",
        help="Output format(s) to generate: markdown, html, json. May be repeated.",
    ),
) -> None:
    """Parse scan file(s), enrich findings with AI, and write report(s)."""
    for fmt in formats:
        if fmt not in _VALID_FORMATS:
            typer.echo(f"Unknown format '{fmt}'. Valid formats: {', '.join(sorted(_VALID_FORMATS))}", err=True)
            raise typer.Exit(code=1)

    findings_by_source: dict[str, list[Finding]] = {}
    for path in input_files:
        content = path.read_text(encoding="utf-8")
        try:
            findings_by_source[str(path)] = parse_scan(content, scanner)
        except ValueError as exc:
            typer.echo(f"Error parsing {path}: {exc}", err=True)
            raise typer.Exit(code=1) from exc

    total_findings = sum(len(f) for f in findings_by_source.values())
    typer.echo(
        f"Parsed {total_findings} finding(s) from {len(input_files)} file(s). "
        f"Running AI enrichment..."
    )

    report = build_report(findings_by_source)
    output_dir.mkdir(parents=True, exist_ok=True)

    if "markdown" in formats:
        md_path = output_dir / "report.md"
        md_path.write_text(render_markdown(report), encoding="utf-8")
        typer.echo(f"Wrote {md_path}")
    if "html" in formats:
        html_path = output_dir / "report.html"
        html_path.write_text(render_html(report), encoding="utf-8")
        typer.echo(f"Wrote {html_path}")
    if "json" in formats:
        json_path = output_dir / "summary.json"
        json_path.write_text(json.dumps(build_json_summary(report), indent=2), encoding="utf-8")
        typer.echo(f"Wrote {json_path}")

    typer.echo(f"Done. {report.metadata.total_findings} finding(s) enriched.")


@app.command()
def serve(
    host: str = typer.Option("0.0.0.0", help="Host to bind the API server to."),
    port: int = typer.Option(8000, help="Port to bind the API server to."),
    reload: bool = typer.Option(False, help="Enable auto-reload for development."),
) -> None:
    """Run the FastAPI server (equivalent to `uvicorn security_copilot.api:app`)."""
    import uvicorn

    uvicorn.run("security_copilot.api:app", host=host, port=port, reload=reload)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
