"""Dockerfile security scanner."""

from __future__ import annotations

from pathlib import Path

from container_scanner.checks.dockerfile_checks import run_all_dockerfile_checks
from container_scanner.models import ScanResult


def scan_dockerfile(path: str) -> ScanResult:
    """Scan a Dockerfile for security issues."""
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"Dockerfile not found: {path}")

    lines = file_path.read_text().splitlines()
    findings = run_all_dockerfile_checks(lines, str(file_path))

    findings.sort(key=lambda f: f.severity.weight, reverse=True)

    return ScanResult(
        target=str(file_path),
        scan_type="dockerfile",
        findings=findings,
    )


def scan_dockerfile_content(content: str, path: str = "<stdin>") -> ScanResult:
    """Scan Dockerfile content from a string."""
    lines = content.splitlines()
    findings = run_all_dockerfile_checks(lines, path)
    findings.sort(key=lambda f: f.severity.weight, reverse=True)
    return ScanResult(target=path, scan_type="dockerfile", findings=findings)
