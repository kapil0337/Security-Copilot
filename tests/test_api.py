"""Tests for the FastAPI application."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from security_copilot.api import app

SAMPLES = Path(__file__).resolve().parents[1] / "samples"

client = TestClient(app)


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_list_scanners():
    response = client.get("/scanners")
    assert response.status_code == 200
    scanners = response.json()["scanners"]
    assert {"nmap", "trivy", "generic"} <= set(scanners)


def test_create_report_json():
    with open(SAMPLES / "generic_scan.json", "rb") as fh:
        response = client.post(
            "/reports",
            params={"scanner": "generic", "format": "json"},
            files={"file": ("generic_scan.json", fh, "application/json")},
        )
    assert response.status_code == 200
    body = response.json()
    assert body["metadata"]["total_findings"] == 3
    assert "by_severity" in body["summary"]


def test_create_report_markdown():
    with open(SAMPLES / "trivy_scan.json", "rb") as fh:
        response = client.post(
            "/reports",
            params={"scanner": "trivy", "format": "markdown"},
            files={"file": ("trivy_scan.json", fh, "application/json")},
        )
    assert response.status_code == 200
    assert "# Security Remediation Report" in response.text


def test_create_report_html():
    with open(SAMPLES / "nmap_scan.xml", "rb") as fh:
        response = client.post(
            "/reports",
            params={"scanner": "nmap", "format": "html"},
            files={"file": ("nmap_scan.xml", fh, "application/xml")},
        )
    assert response.status_code == 200
    assert response.text.startswith("<!DOCTYPE html>")


def test_create_report_invalid_scanner_returns_400():
    with open(SAMPLES / "generic_scan.json", "rb") as fh:
        response = client.post(
            "/reports",
            params={"scanner": "nessus", "format": "json"},
            files={"file": ("generic_scan.json", fh, "application/json")},
        )
    assert response.status_code == 400


def test_create_report_invalid_content_returns_400():
    response = client.post(
        "/reports",
        params={"scanner": "trivy", "format": "json"},
        files={"file": ("bad.json", b"not json", "application/json")},
    )
    assert response.status_code == 400


def test_frontend_index_served_at_root():
    response = client.get("/")
    assert response.status_code == 200
    assert "Security Copilot" in response.text


def test_frontend_static_assets_served():
    response = client.get("/styles.css")
    assert response.status_code == 200

    response = client.get("/app.js")
    assert response.status_code == 200


def test_samples_served():
    response = client.get("/samples/trivy_scan.json")
    assert response.status_code == 200
    assert response.json()
