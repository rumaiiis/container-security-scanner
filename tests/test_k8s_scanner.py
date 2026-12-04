"""Tests for Kubernetes manifest scanner."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest
import yaml

from container_scanner.k8s_scanner import scan_manifest, scan_manifest_content
from container_scanner.models import Severity


class TestScanManifestContent:
    def test_insecure_finds_issues(self, insecure_manifest):
        content = yaml.dump(insecure_manifest)
        results = scan_manifest_content(content)
        assert len(results) == 1
        assert len(results[0].findings) > 0

    def test_secure_fewer_issues(self, secure_manifest):
        content = yaml.dump(secure_manifest)
        results = scan_manifest_content(content)
        critical = [f for r in results for f in r.findings if f.severity == Severity.CRITICAL]
        assert len(critical) == 0

    def test_multi_document(self, insecure_manifest, secure_manifest):
        content = yaml.dump(insecure_manifest) + "\n---\n" + yaml.dump(secure_manifest)
        results = scan_manifest_content(content)
        assert len(results) == 2

    def test_empty_document_skipped(self):
        results = scan_manifest_content("---\n---\n")
        assert len(results) == 0

    def test_pod_kind(self):
        pod = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "test-pod"},
            "spec": {
                "containers": [
                    {"name": "app", "image": "app:1.0"}
                ]
            },
        }
        results = scan_manifest_content(yaml.dump(pod))
        assert len(results) == 1


class TestScanManifest:
    def test_file_not_found(self):
        with pytest.raises(FileNotFoundError):
            scan_manifest("/nonexistent/deploy.yaml")

    def test_scan_real_file(self, insecure_manifest):
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".yaml", delete=False
        ) as f:
            yaml.dump(insecure_manifest, f)
            f.flush()
            results = scan_manifest(f.name)
            assert len(results) > 0
            Path(f.name).unlink()
