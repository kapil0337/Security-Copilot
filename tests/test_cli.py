"""Tests for the CLI."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from security_copilot.cli import app

SAMPLES = Path(__file__).resolve().parents[1] / "samples"

runner = CliRunner()


def test_scanners_command_lists_supported_formats():
    result = runner.invoke(app, ["scanners"])
    assert result.exit_code == 0
    assert "nmap" in result.stdout
    assert "trivy" in result.stdout
    assert "generic" in result.stdout


def test_analyze_writes_markdown_and_json_reports(tmp_path):
    sample = SAMPLES / "generic_scan.json"
    result = runner.invoke(
        app,
        ["analyze", str(sample), "--scanner", "generic", "-o", str(tmp_path)],
    )
    assert result.exit_code == 0, result.stdout

    report_md = tmp_path / "report.md"
    summary_json = tmp_path / "summary.json"
    assert report_md.exists()
    assert summary_json.exists()

    summary = json.loads(summary_json.read_text(encoding="utf-8"))
    assert summary["metadata"]["total_findings"] == 3


def test_analyze_html_format(tmp_path):
    sample = SAMPLES / "trivy_scan.json"
    result = runner.invoke(
        app,
        ["analyze", str(sample), "--scanner", "trivy", "-o", str(tmp_path), "-f", "html"],
    )
    assert result.exit_code == 0, result.stdout
    assert (tmp_path / "report.html").exists()
    assert not (tmp_path / "report.md").exists()


def test_analyze_rejects_invalid_format(tmp_path):
    sample = SAMPLES / "generic_scan.json"
    result = runner.invoke(
        app,
        ["analyze", str(sample), "--scanner", "generic", "-o", str(tmp_path), "-f", "bogus"],
    )
    assert result.exit_code == 1


def test_analyze_rejects_unknown_scanner(tmp_path):
    sample = SAMPLES / "generic_scan.json"
    result = runner.invoke(
        app,
        ["analyze", str(sample), "--scanner", "nessus", "-o", str(tmp_path)],
    )
    assert result.exit_code == 1
