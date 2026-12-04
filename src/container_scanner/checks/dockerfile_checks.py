"""Individual security checks for Dockerfiles."""

from __future__ import annotations

import re
from typing import Optional

from container_scanner.models import (
    CheckCategory,
    Finding,
    Severity,
)

_SECRET_PATTERNS = re.compile(
    r"(password|secret|api_key|apikey|token|private_key|aws_secret|db_pass)"
    r"\s*=",
    re.IGNORECASE,
)

_SENSITIVE_FILES = [
    ".env",
    "id_rsa",
    "id_ed25519",
    "credentials",
    ".aws/credentials",
    ".kube/config",
    "kubeconfig",
    ".npmrc",
    ".pypirc",
]


def check_running_as_root(
    lines: list[str], path: str
) -> Optional[Finding]:
    for _i, line in enumerate(lines):
        stripped = line.strip().upper()
        if stripped.startswith("USER "):
            return None
    return Finding(
        check_id="DF-001",
        title="Container runs as root",
        severity=Severity.HIGH,
        category=CheckCategory.PRIVILEGE,
        description="No USER directive found. Container will run as root by default.",
        file_path=path,
        remediation="Add a USER directive to run as a non-root user.",
    )


def check_latest_tag(
    lines: list[str], path: str
) -> list[Finding]:
    findings: list[Finding] = []
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.upper().startswith("FROM "):
            image = stripped.split()[1] if len(stripped.split()) > 1 else ""
            if image and (":" not in image or image.endswith(":latest")):
                if image.lower() != "scratch":
                    findings.append(
                        Finding(
                            check_id="DF-002",
                            title="Base image uses latest or untagged version",
                            severity=Severity.MEDIUM,
                            category=CheckCategory.IMAGE,
                            description=f"Image '{image}' has no pinned version tag.",
                            file_path=path,
                            line=i + 1,
                            remediation="Pin the base image to a specific version tag.",
                        )
                    )
    return findings


def check_secrets_in_env(
    lines: list[str], path: str
) -> list[Finding]:
    findings: list[Finding] = []
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.upper().startswith(("ENV ", "ARG ")):
            if _SECRET_PATTERNS.search(stripped):
                findings.append(
                    Finding(
                        check_id="DF-003",
                        title="Potential secret in ENV or ARG",
                        severity=Severity.CRITICAL,
                        category=CheckCategory.SECRET,
                        description="Sensitive value detected in a build directive.",
                        file_path=path,
                        line=i + 1,
                        remediation="Use build secrets or runtime environment variables instead of hardcoding.",
                    )
                )
    return findings


def check_sensitive_copy(
    lines: list[str], path: str
) -> list[Finding]:
    findings: list[Finding] = []
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.upper().startswith(("COPY ", "ADD ")):
            lower = stripped.lower()
            for sf in _SENSITIVE_FILES:
                if sf.lower() in lower:
                    findings.append(
                        Finding(
                            check_id="DF-004",
                            title=f"Sensitive file copied into image: {sf}",
                            severity=Severity.HIGH,
                            category=CheckCategory.SECRET,
                            description=f"COPY/ADD includes '{sf}' which may contain secrets.",
                            file_path=path,
                            line=i + 1,
                            remediation="Use .dockerignore to exclude sensitive files or mount them at runtime.",
                        )
                    )
    return findings


def check_missing_healthcheck(
    lines: list[str], path: str
) -> Optional[Finding]:
    for line in lines:
        if line.strip().upper().startswith("HEALTHCHECK "):
            return None
    return Finding(
        check_id="DF-005",
        title="Missing HEALTHCHECK directive",
        severity=Severity.LOW,
        category=CheckCategory.RUNTIME,
        description="No HEALTHCHECK defined. Orchestrators cannot detect unhealthy containers.",
        file_path=path,
        remediation="Add a HEALTHCHECK directive for container health monitoring.",
    )


def check_privileged_instructions(
    lines: list[str], path: str
) -> list[Finding]:
    findings: list[Finding] = []
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.upper().startswith("RUN "):
            lower = stripped.lower()
            if "chmod 777" in lower:
                findings.append(
                    Finding(
                        check_id="DF-006",
                        title="World-writable permission set",
                        severity=Severity.MEDIUM,
                        category=CheckCategory.PRIVILEGE,
                        description="chmod 777 sets world-writable permissions inside the image.",
                        file_path=path,
                        line=i + 1,
                        remediation="Use more restrictive permissions (e.g. 755 or 644).",
                    )
                )
            if "--privileged" in lower:
                findings.append(
                    Finding(
                        check_id="DF-006",
                        title="Privileged flag in RUN instruction",
                        severity=Severity.HIGH,
                        category=CheckCategory.PRIVILEGE,
                        description="RUN instruction uses --privileged flag.",
                        file_path=path,
                        line=i + 1,
                        remediation="Remove --privileged and use specific capabilities instead.",
                    )
                )
    return findings


def check_package_cache(
    lines: list[str], path: str
) -> list[Finding]:
    findings: list[Finding] = []
    has_apt_install = False
    has_yum_install = False
    has_apk_add = False
    cache_cleaned = False

    for line in lines:
        stripped = line.strip().lower()
        if "apt-get install" in stripped or "apt install" in stripped:
            has_apt_install = True
        if "yum install" in stripped:
            has_yum_install = True
        if "apk add" in stripped:
            has_apk_add = True
        if "rm -rf /var/lib/apt" in stripped or "apt-get clean" in stripped:
            cache_cleaned = True
        if "yum clean all" in stripped:
            cache_cleaned = True
        if "--no-cache" in stripped and "apk" in stripped:
            cache_cleaned = True

    if (has_apt_install or has_yum_install or has_apk_add) and not cache_cleaned:
        findings.append(
            Finding(
                check_id="DF-007",
                title="Package manager cache not cleaned",
                severity=Severity.LOW,
                category=CheckCategory.IMAGE,
                description="Package manager cache left in image, increasing image size.",
                file_path=path,
                remediation="Clean package cache in the same RUN layer (apt-get clean, yum clean all, apk --no-cache).",
            )
        )
    return findings


def run_all_dockerfile_checks(
    lines: list[str], path: str
) -> list[Finding]:
    findings: list[Finding] = []

    root_check = check_running_as_root(lines, path)
    if root_check:
        findings.append(root_check)

    findings.extend(check_latest_tag(lines, path))
    findings.extend(check_secrets_in_env(lines, path))
    findings.extend(check_sensitive_copy(lines, path))

    health_check = check_missing_healthcheck(lines, path)
    if health_check:
        findings.append(health_check)

    findings.extend(check_privileged_instructions(lines, path))
    findings.extend(check_package_cache(lines, path))

    return findings
