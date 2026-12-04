"""Dockerfile auto-fixer -- generates a corrected Dockerfile from scan findings."""

from __future__ import annotations

import re
from pathlib import Path

from container_scanner.checks.dockerfile_checks import (
    _SECRET_PATTERNS,
    _SENSITIVE_FILES,
)


def fix_dockerfile(path: str) -> str:
    content = Path(path).read_text()
    lines = content.splitlines()
    result = _apply_fixes(lines)
    return "\n".join(result) + "\n"


def fix_dockerfile_content(content: str) -> str:
    lines = content.splitlines()
    result = _apply_fixes(lines)
    return "\n".join(result) + "\n"


def _apply_fixes(lines: list[str]) -> list[str]:
    result: list[str] = []
    has_user = False
    has_healthcheck = False
    last_from_idx = -1

    for i, line in enumerate(lines):
        stripped = line.strip()
        upper = stripped.upper()

        if upper.startswith("USER "):
            has_user = True
        if upper.startswith("HEALTHCHECK "):
            has_healthcheck = True
        if upper.startswith("FROM "):
            last_from_idx = i

    for i, line in enumerate(lines):
        stripped = line.strip()
        upper = stripped.upper()

        # Fix: pin latest tags
        if upper.startswith("FROM "):
            parts = stripped.split()
            if len(parts) >= 2:
                image = parts[1]
                if image.endswith(":latest"):
                    parts[1] = image.replace(":latest", ":stable")
                    result.append(" ".join(parts))
                    continue
                elif ":" not in image and image.lower() != "scratch":
                    parts[1] = image + ":stable"
                    result.append(" ".join(parts))
                    continue

        # Fix: remove secrets from ENV/ARG
        if upper.startswith(("ENV ", "ARG ")):
            if _SECRET_PATTERNS.search(stripped):
                key = stripped.split("=")[0].split()[-1] if "=" in stripped else ""
                result.append(f"# REMOVED: secret value in {key} -- use runtime injection instead")
                continue

        # Fix: skip sensitive file copies
        if upper.startswith(("COPY ", "ADD ")):
            lower = stripped.lower()
            is_sensitive = False
            for sf in _SENSITIVE_FILES:
                if sf.lower() in lower:
                    is_sensitive = True
                    break
            if is_sensitive:
                result.append(f"# REMOVED: sensitive file copy -- mount at runtime instead")
                continue

        # Fix: chmod 777 -> 755
        if upper.startswith("RUN ") and "chmod 777" in stripped.lower():
            result.append(stripped.replace("777", "755"))
            continue

        # Fix: clean package cache in same layer
        if upper.startswith("RUN "):
            lower = stripped.lower()
            if "apt-get install" in lower and "apt-get clean" not in lower and "rm -rf" not in lower:
                result.append(stripped.rstrip("\\").rstrip() + " && \\\n    apt-get clean && rm -rf /var/lib/apt/lists/*")
                continue
            if "yum install" in lower and "yum clean" not in lower:
                result.append(stripped.rstrip("\\").rstrip() + " && \\\n    yum clean all")
                continue

        result.append(line)

    # Add USER directive if missing
    if not has_user and last_from_idx >= 0:
        insert_at = len(result)
        for j in range(len(result) - 1, -1, -1):
            s = result[j].strip().upper()
            if s.startswith(("CMD ", "ENTRYPOINT ", "EXPOSE ")):
                insert_at = j
        result.insert(insert_at, "")
        result.insert(insert_at + 1, "# Run as non-root user")
        result.insert(insert_at + 2, "RUN groupadd -r appuser && useradd -r -g appuser appuser")
        result.insert(insert_at + 3, "USER appuser")

    # Add HEALTHCHECK if missing
    if not has_healthcheck:
        insert_at = len(result)
        for j in range(len(result) - 1, -1, -1):
            s = result[j].strip().upper()
            if s.startswith("CMD ") or s.startswith("ENTRYPOINT "):
                insert_at = j
                break
        result.insert(insert_at, "")
        result.insert(insert_at + 1, "HEALTHCHECK --interval=30s --timeout=5s --retries=3 \\")
        result.insert(insert_at + 2, "    CMD curl -f http://localhost:8080/health || exit 1")

    return result
