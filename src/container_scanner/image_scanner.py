"""Docker image metadata scanner (mock mode)."""

from __future__ import annotations

from container_scanner.models import (
    CheckCategory,
    Finding,
    ScanResult,
    Severity,
)


_MOCK_IMAGES: dict[str, dict] = {
    "vulnerable-app:latest": {
        "user": "root",
        "exposed_ports": ["22/tcp", "80/tcp", "3306/tcp"],
        "env_secrets": ["DB_PASSWORD=changeme123"],
        "layers": 15,
        "size_mb": 892,
    },
    "secure-app:1.2.3": {
        "user": "appuser",
        "exposed_ports": ["8080/tcp"],
        "env_secrets": [],
        "layers": 7,
        "size_mb": 45,
    },
}


def scan_image(image_ref: str, mock: bool = True) -> ScanResult:
    """Scan a Docker image for security issues.

    In mock mode, uses synthetic image data for demonstration.
    """
    if not mock:
        return ScanResult(
            target=image_ref,
            scan_type="image",
            findings=[
                Finding(
                    check_id="IMG-000",
                    title="Live image scanning not implemented",
                    severity=Severity.INFO,
                    category=CheckCategory.IMAGE,
                    description="Use --mock flag for demonstration with synthetic data.",
                    file_path=image_ref,
                )
            ],
        )

    image_data = _MOCK_IMAGES.get(image_ref)
    if not image_data:
        image_data = _MOCK_IMAGES["vulnerable-app:latest"]

    findings: list[Finding] = []

    if image_data["user"] == "root":
        findings.append(
            Finding(
                check_id="IMG-001",
                title="Image runs as root",
                severity=Severity.HIGH,
                category=CheckCategory.PRIVILEGE,
                description="Image USER is set to root.",
                file_path=image_ref,
                remediation="Rebuild image with a non-root USER directive.",
            )
        )

    if "22/tcp" in image_data["exposed_ports"]:
        findings.append(
            Finding(
                check_id="IMG-002",
                title="SSH port exposed",
                severity=Severity.MEDIUM,
                category=CheckCategory.NETWORK,
                description="Port 22 (SSH) is exposed. Containers should not run SSH.",
                file_path=image_ref,
                remediation="Remove SSH from the image. Use kubectl exec for debugging.",
            )
        )

    if "3306/tcp" in image_data["exposed_ports"]:
        findings.append(
            Finding(
                check_id="IMG-003",
                title="Database port exposed directly",
                severity=Severity.MEDIUM,
                category=CheckCategory.NETWORK,
                description="Database port 3306 is exposed directly.",
                file_path=image_ref,
                remediation="Use internal service networking instead of exposing database ports.",
            )
        )

    for env in image_data["env_secrets"]:
        findings.append(
            Finding(
                check_id="IMG-004",
                title="Hardcoded secret in image environment",
                severity=Severity.CRITICAL,
                category=CheckCategory.SECRET,
                description=f"Secret detected in image ENV: {env.split('=')[0]}=***",
                file_path=image_ref,
                remediation="Use Kubernetes secrets or external secret managers.",
            )
        )

    if image_data["size_mb"] > 500:
        findings.append(
            Finding(
                check_id="IMG-005",
                title="Large image size",
                severity=Severity.LOW,
                category=CheckCategory.IMAGE,
                description=f"Image is {image_data['size_mb']}MB. Large images increase attack surface and pull times.",
                file_path=image_ref,
                remediation="Use multi-stage builds and slim base images.",
            )
        )

    if image_data["layers"] > 10:
        findings.append(
            Finding(
                check_id="IMG-006",
                title="Excessive image layers",
                severity=Severity.INFO,
                category=CheckCategory.IMAGE,
                description=f"Image has {image_data['layers']} layers. Consolidate RUN instructions.",
                file_path=image_ref,
            )
        )

    findings.sort(key=lambda f: f.severity.weight, reverse=True)
    return ScanResult(target=image_ref, scan_type="image", findings=findings)
