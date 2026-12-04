"""Kubernetes admission policy generator from scan findings.

Generates OPA/Gatekeeper ConstraintTemplate and Constraint resources
based on discovered security misconfigurations.
"""

from __future__ import annotations

import json
from typing import Any

import yaml

from container_scanner.models import CheckCategory, Finding, ScanResult, Severity


POLICY_TEMPLATES: dict[str, dict[str, Any]] = {
    "privilege-escalation": {
        "name": "deny-privileged-containers",
        "rego": """
package k8s.security.privileged

violation[{"msg": msg}] {
    container := input.review.object.spec.containers[_]
    container.securityContext.privileged == true
    msg := sprintf("Container '%v' must not run in privileged mode", [container.name])
}

violation[{"msg": msg}] {
    container := input.review.object.spec.containers[_]
    container.securityContext.capabilities.add[_] == "SYS_ADMIN"
    msg := sprintf("Container '%v' must not add SYS_ADMIN capability", [container.name])
}
""",
        "enforcement": "deny",
        "match_kinds": [{"apiGroups": [""], "kinds": ["Pod"]}, {"apiGroups": ["apps"], "kinds": ["Deployment", "StatefulSet", "DaemonSet"]}],
    },
    "secret-exposure": {
        "name": "deny-env-secrets",
        "rego": """
package k8s.security.secrets

secret_patterns := ["PASSWORD", "SECRET", "API_KEY", "TOKEN", "PRIVATE_KEY"]

violation[{"msg": msg}] {
    container := input.review.object.spec.containers[_]
    env := container.env[_]
    env.value != ""
    pattern := secret_patterns[_]
    contains(upper(env.name), pattern)
    msg := sprintf("Container '%v' has potential secret in env var '%v' -- use a Secret resource", [container.name, env.name])
}
""",
        "enforcement": "deny",
        "match_kinds": [{"apiGroups": [""], "kinds": ["Pod"]}, {"apiGroups": ["apps"], "kinds": ["Deployment"]}],
    },
    "resource-limits": {
        "name": "require-resource-limits",
        "rego": """
package k8s.security.resources

violation[{"msg": msg}] {
    container := input.review.object.spec.containers[_]
    not container.resources.limits.memory
    msg := sprintf("Container '%v' must define memory limits", [container.name])
}

violation[{"msg": msg}] {
    container := input.review.object.spec.containers[_]
    not container.resources.limits.cpu
    msg := sprintf("Container '%v' must define CPU limits", [container.name])
}

violation[{"msg": msg}] {
    container := input.review.object.spec.containers[_]
    not container.resources.requests.memory
    msg := sprintf("Container '%v' must define memory requests", [container.name])
}
""",
        "enforcement": "warn",
        "match_kinds": [{"apiGroups": [""], "kinds": ["Pod"]}, {"apiGroups": ["apps"], "kinds": ["Deployment", "StatefulSet"]}],
    },
    "network": {
        "name": "deny-host-network",
        "rego": """
package k8s.security.network

violation[{"msg": msg}] {
    input.review.object.spec.hostNetwork == true
    msg := "Pods must not use hostNetwork"
}

violation[{"msg": msg}] {
    input.review.object.spec.hostPID == true
    msg := "Pods must not use hostPID"
}

violation[{"msg": msg}] {
    input.review.object.spec.hostIPC == true
    msg := "Pods must not use hostIPC"
}
""",
        "enforcement": "deny",
        "match_kinds": [{"apiGroups": [""], "kinds": ["Pod"]}, {"apiGroups": ["apps"], "kinds": ["Deployment"]}],
    },
    "runtime-security": {
        "name": "require-readonly-root",
        "rego": """
package k8s.security.runtime

violation[{"msg": msg}] {
    container := input.review.object.spec.containers[_]
    not container.securityContext.readOnlyRootFilesystem
    msg := sprintf("Container '%v' must set readOnlyRootFilesystem: true", [container.name])
}

violation[{"msg": msg}] {
    container := input.review.object.spec.containers[_]
    container.securityContext.readOnlyRootFilesystem == false
    msg := sprintf("Container '%v' must set readOnlyRootFilesystem: true", [container.name])
}
""",
        "enforcement": "warn",
        "match_kinds": [{"apiGroups": [""], "kinds": ["Pod"]}, {"apiGroups": ["apps"], "kinds": ["Deployment"]}],
    },
    "image-hygiene": {
        "name": "deny-latest-tag",
        "rego": """
package k8s.security.images

violation[{"msg": msg}] {
    container := input.review.object.spec.containers[_]
    endswith(container.image, ":latest")
    msg := sprintf("Container '%v' must not use :latest tag -- pin to a specific version", [container.name])
}

violation[{"msg": msg}] {
    container := input.review.object.spec.containers[_]
    not contains(container.image, ":")
    msg := sprintf("Container '%v' image must have a version tag", [container.name])
}
""",
        "enforcement": "deny",
        "match_kinds": [{"apiGroups": [""], "kinds": ["Pod"]}, {"apiGroups": ["apps"], "kinds": ["Deployment", "StatefulSet"]}],
    },
}


def _build_constraint_template(policy: dict[str, Any]) -> dict:
    return {
        "apiVersion": "templates.gatekeeper.sh/v1",
        "kind": "ConstraintTemplate",
        "metadata": {
            "name": policy["name"],
        },
        "spec": {
            "crd": {
                "spec": {
                    "names": {"kind": policy["name"].replace("-", "").title()},
                },
            },
            "targets": [{
                "target": "admission.k8s.gatekeeper.sh",
                "rego": policy["rego"].strip(),
            }],
        },
    }


def _build_constraint(policy: dict[str, Any]) -> dict:
    kind_name = policy["name"].replace("-", "").title()
    return {
        "apiVersion": f"constraints.gatekeeper.sh/v1beta1",
        "kind": kind_name,
        "metadata": {
            "name": f"{policy['name']}-constraint",
        },
        "spec": {
            "enforcementAction": policy["enforcement"],
            "match": {
                "kinds": policy["match_kinds"],
            },
        },
    }


def generate_policies(results: list[ScanResult]) -> list[dict]:
    triggered_categories: set[str] = set()
    for result in results:
        for finding in result.findings:
            triggered_categories.add(finding.category.value)

    policies = []
    for cat_value, template in POLICY_TEMPLATES.items():
        if cat_value in triggered_categories:
            policies.append({
                "template": _build_constraint_template(template),
                "constraint": _build_constraint(template),
                "category": cat_value,
                "name": template["name"],
            })

    return policies


def export_policies_yaml(results: list[ScanResult]) -> str:
    policies = generate_policies(results)
    if not policies:
        return "# No policies generated -- no applicable findings\n"

    parts = [
        "# Auto-generated Gatekeeper policies from container-security-scanner findings",
        "# Apply with: kubectl apply -f policies.yaml",
        "",
    ]

    for pol in policies:
        parts.append(f"# Policy: {pol['name']} (from {pol['category']} findings)")
        parts.append("---")
        parts.append(yaml.dump(pol["template"], default_flow_style=False).rstrip())
        parts.append("---")
        parts.append(yaml.dump(pol["constraint"], default_flow_style=False).rstrip())
        parts.append("")

    return "\n".join(parts)
