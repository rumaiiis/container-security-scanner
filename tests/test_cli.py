"""Tests for CLI module."""

from __future__ import annotations

import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

from container_scanner.cli import main


class TestCLI:
    def test_no_args_prints_help(self, capsys):
        with patch("sys.argv", ["container-scanner"]):
            main()
        captured = capsys.readouterr()
        assert "usage" in captured.out.lower() or "container" in captured.out.lower()

    def test_scan_dockerfile(self, capsys, insecure_dockerfile):
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".dockerfile", delete=False, prefix="Dockerfile"
        ) as f:
            f.write(insecure_dockerfile)
            f.flush()
            with patch("sys.argv", ["container-scanner", "scan", f.name]):
                with pytest.raises(SystemExit) as exc_info:
                    main()
                assert exc_info.value.code in (1, 2)
            Path(f.name).unlink()

    def test_scan_missing_file(self, capsys):
        with patch("sys.argv", ["container-scanner", "scan", "/nonexistent/Dockerfile"]):
            main()
        captured = capsys.readouterr()
        assert "not found" in captured.out.lower() or "No targets" in captured.out

    def test_image_mock(self, capsys):
        with patch("sys.argv", ["container-scanner", "image", "--mock", "vulnerable-app:latest"]):
            with pytest.raises(SystemExit):
                main()
