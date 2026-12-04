"""Tests for Dockerfile scanner."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from container_scanner.dockerfile_scanner import scan_dockerfile, scan_dockerfile_content
from container_scanner.models import Severity


class TestScanDockerfileContent:
    def test_insecure_finds_issues(self, insecure_dockerfile):
        result = scan_dockerfile_content(insecure_dockerfile)
        assert len(result.findings) > 0
        assert result.scan_type == "dockerfile"

    def test_secure_has_fewer_issues(self, secure_dockerfile):
        result = scan_dockerfile_content(secure_dockerfile)
        critical = [f for f in result.findings if f.severity == Severity.CRITICAL]
        assert len(critical) == 0

    def test_root_detection(self):
        result = scan_dockerfile_content("FROM ubuntu\nRUN echo hi\n")
        ids = [f.check_id for f in result.findings]
        assert "DF-001" in ids

    def test_user_directive_clears_root(self):
        result = scan_dockerfile_content("FROM ubuntu\nUSER appuser\n")
        ids = [f.check_id for f in result.findings]
        assert "DF-001" not in ids

    def test_latest_tag_detection(self):
        result = scan_dockerfile_content("FROM nginx\n")
        ids = [f.check_id for f in result.findings]
        assert "DF-002" in ids

    def test_pinned_tag_ok(self):
        result = scan_dockerfile_content("FROM nginx:1.25\nUSER nginx\n")
        ids = [f.check_id for f in result.findings]
        assert "DF-002" not in ids

    def test_secret_detection(self):
        result = scan_dockerfile_content("FROM ubuntu\nENV DB_PASSWORD=secret\n")
        ids = [f.check_id for f in result.findings]
        assert "DF-003" in ids

    def test_sensitive_copy(self):
        result = scan_dockerfile_content("FROM ubuntu\nCOPY .env /app/\n")
        ids = [f.check_id for f in result.findings]
        assert "DF-004" in ids


class TestScanDockerfile:
    def test_file_not_found(self):
        with pytest.raises(FileNotFoundError):
            scan_dockerfile("/nonexistent/Dockerfile")

    def test_scan_real_file(self, insecure_dockerfile):
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".dockerfile", delete=False
        ) as f:
            f.write(insecure_dockerfile)
            f.flush()
            result = scan_dockerfile(f.name)
            assert len(result.findings) > 0
            Path(f.name).unlink()

    def test_findings_sorted_by_severity(self, insecure_dockerfile):
        result = scan_dockerfile_content(insecure_dockerfile)
        weights = [f.severity.weight for f in result.findings]
        assert weights == sorted(weights, reverse=True)
