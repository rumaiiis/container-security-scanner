"""Tests for report generation."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from container_scanner.models import (
    CheckCategory,
    Finding,
    ScanResult,
    Severity,
)
from container_scanner.reporter import render_html, render_json, render_text, write_report


def _make_result(n_findings: int = 2) -> ScanResult:
    findings = []
    for i in range(n_findings):
        findings.append(
            Finding(
                check_id=f"TEST-{i:03d}",
                title=f"Test finding {i}",
                severity=Severity.HIGH if i % 2 == 0 else Severity.LOW,
                category=CheckCategory.PRIVILEGE,
                description=f"Description for finding {i}",
                file_path="test-target",
                line=i + 1,
                remediation=f"Fix finding {i}",
            )
        )
    return ScanResult(target="test-target", scan_type="test", findings=findings)


class TestRenderText:
    def test_includes_header(self):
        text = render_text([_make_result()])
        assert "Container Security Scan Report" in text

    def test_includes_findings(self):
        text = render_text([_make_result(3)])
        assert "Test finding 0" in text
        assert "Test finding 2" in text

    def test_empty_findings(self):
        result = ScanResult(target="clean", scan_type="test", findings=[])
        text = render_text([result])
        assert "No issues found" in text


class TestRenderHtml:
    def test_produces_html(self):
        html = render_html([_make_result()])
        assert "<html" in html
        assert "Container Security Scan Report" in html

    def test_severity_badges(self):
        html = render_html([_make_result()])
        assert "HIGH" in html


class TestRenderJson:
    def test_valid_json(self):
        output = render_json([_make_result()])
        data = json.loads(output)
        assert isinstance(data, list)
        assert len(data) == 1
        assert data[0]["target"] == "test-target"

    def test_findings_included(self):
        output = render_json([_make_result(3)])
        data = json.loads(output)
        assert len(data[0]["findings"]) == 3


class TestWriteReport:
    def test_writes_all_formats(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            paths = write_report([_make_result()], tmpdir, fmt="all")
            assert len(paths) == 3
            for p in paths:
                assert Path(p).exists()

    def test_writes_html_only(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            paths = write_report([_make_result()], tmpdir, fmt="html")
            assert len(paths) == 1
            assert paths[0].endswith(".html")
