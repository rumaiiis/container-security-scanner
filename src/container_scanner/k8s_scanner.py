"""Kubernetes manifest security scanner."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from container_scanner.checks.k8s_checks import run_all_k8s_checks
from container_scanner.models import ScanResult


def scan_manifest(path: str) -> list[ScanResult]:
    """Scan a Kubernetes YAML manifest for security issues.

    Handles multi-document YAML files (separated by ---).
    """
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"Manifest not found: {path}")

    content = file_path.read_text()
    return scan_manifest_content(content, str(file_path))


def scan_manifest_content(
    content: str, path: str = "<stdin>"
) -> list[ScanResult]:
    """Scan Kubernetes manifest content from a string."""
    results: list[ScanResult] = []

    for doc in yaml.safe_load_all(content):
        if not doc or not isinstance(doc, dict):
            continue

        kind = doc.get("kind", "Unknown")
        name = doc.get("metadata", {}).get("name", "unnamed")
        target = f"{path} ({kind}/{name})"

        findings = run_all_k8s_checks(doc, path)
        findings.sort(key=lambda f: f.severity.weight, reverse=True)

        results.append(
            ScanResult(target=target, scan_type="kubernetes", findings=findings)
        )

    return results
