"""Individual security checks for Kubernetes manifests."""

from __future__ import annotations

from typing import Any

from container_scanner.models import (
    CheckCategory,
    Finding,
    Severity,
)

_DANGEROUS_CAPS = {"SYS_ADMIN", "NET_RAW", "SYS_PTRACE", "NET_ADMIN", "ALL"}


def _get_containers(spec: dict) -> list[tuple[str, dict]]:
    containers = []
    for c in spec.get("containers", []):
        containers.append((c.get("name", "unnamed"), c))
    for c in spec.get("initContainers", []):
        containers.append((c.get("name", "unnamed-init"), c))
    return containers


def _get_pod_spec(manifest: dict) -> dict | None:
    kind = manifest.get("kind", "")
    if kind == "Pod":
        return manifest.get("spec", {})
    if kind in ("Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job"):
        return (
            manifest.get("spec", {})
            .get("template", {})
            .get("spec", {})
        )
    if kind == "CronJob":
        return (
            manifest.get("spec", {})
            .get("jobTemplate", {})
            .get("spec", {})
            .get("template", {})
            .get("spec", {})
        )
    return None


def check_privileged(
    manifest: dict, path: str
) -> list[Finding]:
    findings: list[Finding] = []
    pod_spec = _get_pod_spec(manifest)
    if not pod_spec:
        return findings

    for name, container in _get_containers(pod_spec):
        sc = container.get("securityContext", {})
        if sc.get("privileged") is True:
            findings.append(
                Finding(
                    check_id="K8S-001",
                    title=f"Privileged container: {name}",
                    severity=Severity.CRITICAL,
                    category=CheckCategory.PRIVILEGE,
                    description=f"Container '{name}' runs in privileged mode with full host access.",
                    file_path=path,
                    remediation="Set privileged: false and use specific capabilities instead.",
                )
            )
    return findings


def check_run_as_non_root(
    manifest: dict, path: str
) -> list[Finding]:
    findings: list[Finding] = []
    pod_spec = _get_pod_spec(manifest)
    if not pod_spec:
        return findings

    pod_sc = pod_spec.get("securityContext", {})
    pod_non_root = pod_sc.get("runAsNonRoot")

    for name, container in _get_containers(pod_spec):
        sc = container.get("securityContext", {})
        container_non_root = sc.get("runAsNonRoot")

        if container_non_root is True or pod_non_root is True:
            continue

        run_as_user = sc.get("runAsUser") or pod_sc.get("runAsUser")
        if run_as_user and run_as_user > 0:
            continue

        findings.append(
            Finding(
                check_id="K8S-002",
                title=f"Container may run as root: {name}",
                severity=Severity.HIGH,
                category=CheckCategory.PRIVILEGE,
                description=f"Container '{name}' has no runAsNonRoot constraint.",
                file_path=path,
                remediation="Set securityContext.runAsNonRoot: true.",
            )
        )
    return findings


def check_host_namespaces(
    manifest: dict, path: str
) -> list[Finding]:
    findings: list[Finding] = []
    pod_spec = _get_pod_spec(manifest)
    if not pod_spec:
        return findings

    checks = [
        ("hostNetwork", "K8S-003", "Host network namespace shared"),
        ("hostPID", "K8S-003", "Host PID namespace shared"),
        ("hostIPC", "K8S-003", "Host IPC namespace shared"),
    ]

    for field, check_id, title in checks:
        if pod_spec.get(field) is True:
            findings.append(
                Finding(
                    check_id=check_id,
                    title=title,
                    severity=Severity.HIGH,
                    category=CheckCategory.NETWORK,
                    description=f"Pod uses {field}: true, sharing the host namespace.",
                    file_path=path,
                    remediation=f"Remove {field}: true unless absolutely required.",
                )
            )
    return findings


def check_resource_limits(
    manifest: dict, path: str
) -> list[Finding]:
    findings: list[Finding] = []
    pod_spec = _get_pod_spec(manifest)
    if not pod_spec:
        return findings

    for name, container in _get_containers(pod_spec):
        resources = container.get("resources", {})
        if not resources.get("limits"):
            findings.append(
                Finding(
                    check_id="K8S-004",
                    title=f"Missing resource limits: {name}",
                    severity=Severity.MEDIUM,
                    category=CheckCategory.RESOURCE,
                    description=f"Container '{name}' has no resource limits defined.",
                    file_path=path,
                    remediation="Set resources.limits for cpu and memory.",
                )
            )
        if not resources.get("requests"):
            findings.append(
                Finding(
                    check_id="K8S-004",
                    title=f"Missing resource requests: {name}",
                    severity=Severity.LOW,
                    category=CheckCategory.RESOURCE,
                    description=f"Container '{name}' has no resource requests defined.",
                    file_path=path,
                    remediation="Set resources.requests for cpu and memory.",
                )
            )
    return findings


def check_dangerous_capabilities(
    manifest: dict, path: str
) -> list[Finding]:
    findings: list[Finding] = []
    pod_spec = _get_pod_spec(manifest)
    if not pod_spec:
        return findings

    for name, container in _get_containers(pod_spec):
        sc = container.get("securityContext", {})
        caps = sc.get("capabilities", {})
        add_caps = set(c.upper() for c in caps.get("add", []))

        dangerous = add_caps & _DANGEROUS_CAPS
        if dangerous:
            findings.append(
                Finding(
                    check_id="K8S-005",
                    title=f"Dangerous capabilities on {name}: {', '.join(sorted(dangerous))}",
                    severity=Severity.HIGH,
                    category=CheckCategory.PRIVILEGE,
                    description=f"Container '{name}' adds dangerous capabilities: {', '.join(sorted(dangerous))}.",
                    file_path=path,
                    remediation="Remove dangerous capabilities and use the minimum required set.",
                )
            )
    return findings


def check_missing_security_context(
    manifest: dict, path: str
) -> list[Finding]:
    findings: list[Finding] = []
    pod_spec = _get_pod_spec(manifest)
    if not pod_spec:
        return findings

    for name, container in _get_containers(pod_spec):
        if "securityContext" not in container:
            findings.append(
                Finding(
                    check_id="K8S-006",
                    title=f"Missing securityContext: {name}",
                    severity=Severity.MEDIUM,
                    category=CheckCategory.RUNTIME,
                    description=f"Container '{name}' has no securityContext defined.",
                    file_path=path,
                    remediation="Add securityContext with runAsNonRoot, readOnlyRootFilesystem, and drop ALL capabilities.",
                )
            )
    return findings


def check_writable_root_filesystem(
    manifest: dict, path: str
) -> list[Finding]:
    findings: list[Finding] = []
    pod_spec = _get_pod_spec(manifest)
    if not pod_spec:
        return findings

    for name, container in _get_containers(pod_spec):
        sc = container.get("securityContext", {})
        if not sc.get("readOnlyRootFilesystem"):
            findings.append(
                Finding(
                    check_id="K8S-007",
                    title=f"Writable root filesystem: {name}",
                    severity=Severity.MEDIUM,
                    category=CheckCategory.RUNTIME,
                    description=f"Container '{name}' has a writable root filesystem.",
                    file_path=path,
                    remediation="Set readOnlyRootFilesystem: true and use emptyDir volumes for writable paths.",
                )
            )
    return findings


def run_all_k8s_checks(
    manifest: dict, path: str
) -> list[Finding]:
    findings: list[Finding] = []
    findings.extend(check_privileged(manifest, path))
    findings.extend(check_run_as_non_root(manifest, path))
    findings.extend(check_host_namespaces(manifest, path))
    findings.extend(check_resource_limits(manifest, path))
    findings.extend(check_dangerous_capabilities(manifest, path))
    findings.extend(check_missing_security_context(manifest, path))
    findings.extend(check_writable_root_filesystem(manifest, path))
    return findings
