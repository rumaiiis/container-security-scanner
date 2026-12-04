"""Generate container runtime threat models based on scan findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from container_scanner.models import Finding, Severity, CheckCategory


@dataclass
class ThreatScenario:
    name: str = ""
    description: str = ""
    mitre_technique: str = ""
    severity: str = "medium"
    attack_vector: str = ""
    preconditions: list[str] = field(default_factory=list)
    impact: str = ""
    related_findings: list[str] = field(default_factory=list)
    mitigation: str = ""


@dataclass
class ThreatModel:
    image_name: str = ""
    total_scenarios: int = 0
    critical_scenarios: int = 0
    scenarios: list[ThreatScenario] = field(default_factory=list)
    risk_score: float = 0.0
    risk_level: str = "low"


THREAT_MAPPING: dict[str, dict[str, Any]] = {
    CheckCategory.PRIVILEGE.value: {
        "name": "Container Escape via Privilege Escalation",
        "mitre": "T1611",
        "attack_vector": "Privileged container or excessive capabilities allow escape to host",
        "impact": "Full host compromise, lateral movement to other containers",
    },
    CheckCategory.SECRET.value: {
        "name": "Credential Theft from Container",
        "mitre": "T1552.001",
        "attack_vector": "Secrets exposed in environment variables, files, or image layers",
        "impact": "Access to external services, cloud accounts, or databases",
    },
    CheckCategory.IMAGE.value: {
        "name": "Supply Chain Compromise",
        "mitre": "T1195.002",
        "attack_vector": "Outdated or unverified base images with known vulnerabilities",
        "impact": "Pre-existing backdoors or exploitable CVEs in deployed containers",
    },
    CheckCategory.RESOURCE.value: {
        "name": "Resource Exhaustion / Denial of Service",
        "mitre": "T1499",
        "attack_vector": "Missing resource limits allow container to consume host resources",
        "impact": "Node instability, impact on co-located workloads",
    },
    CheckCategory.NETWORK.value: {
        "name": "Network-Based Lateral Movement",
        "mitre": "T1021",
        "attack_vector": "Excessive network access allows communication with other pods/services",
        "impact": "East-west movement, access to internal APIs and databases",
    },
    CheckCategory.RUNTIME.value: {
        "name": "Runtime Exploitation",
        "mitre": "T1203",
        "attack_vector": "Writable filesystem, missing seccomp/AppArmor allows exploit execution",
        "impact": "Arbitrary code execution, persistence within container",
    },
}


def generate_threat_model(
    image_name: str,
    findings: list[Finding],
) -> ThreatModel:
    """Generate threat model from scan findings."""
    category_findings: dict[str, list[Finding]] = {}
    for f in findings:
        cat = f.category.value if hasattr(f.category, "value") else str(f.category)
        category_findings.setdefault(cat, []).append(f)

    scenarios: list[ThreatScenario] = []

    for category, cat_findings in category_findings.items():
        threat_info = THREAT_MAPPING.get(category)
        if not threat_info:
            continue

        max_severity = max(
            (f.severity for f in cat_findings),
            key=lambda s: s.weight if hasattr(s, "weight") else 0,
            default=Severity.LOW,
        )
        sev_str = max_severity.value if hasattr(max_severity, "value") else str(max_severity)

        preconditions = []
        for f in cat_findings[:5]:
            preconditions.append(f"{f.check_id}: {f.title}")

        mitigations = []
        for f in cat_findings[:3]:
            if hasattr(f, "remediation") and f.remediation:
                mitigations.append(f.remediation)

        scenarios.append(ThreatScenario(
            name=threat_info["name"],
            description=f"Based on {len(cat_findings)} findings in {category}",
            mitre_technique=threat_info["mitre"],
            severity=sev_str,
            attack_vector=threat_info["attack_vector"],
            preconditions=preconditions,
            impact=threat_info["impact"],
            related_findings=[f.check_id for f in cat_findings],
            mitigation="; ".join(mitigations[:3]) if mitigations else "Review and remediate related findings",
        ))

    scenarios.sort(
        key=lambda s: ["critical", "high", "medium", "low", "info"].index(s.severity)
    )

    sev_weights = {"critical": 10, "high": 7, "medium": 4, "low": 2, "info": 0}
    risk_score = sum(sev_weights.get(s.severity, 0) for s in scenarios)
    max_possible = len(scenarios) * 10 if scenarios else 1
    normalized = min((risk_score / max_possible) * 100, 100) if max_possible > 0 else 0

    if normalized >= 70:
        risk_level = "critical"
    elif normalized >= 50:
        risk_level = "high"
    elif normalized >= 25:
        risk_level = "medium"
    else:
        risk_level = "low"

    return ThreatModel(
        image_name=image_name,
        total_scenarios=len(scenarios),
        critical_scenarios=sum(1 for s in scenarios if s.severity == "critical"),
        scenarios=scenarios,
        risk_score=round(normalized, 1),
        risk_level=risk_level,
    )


def format_threat_model(model: ThreatModel) -> str:
    """Format threat model as terminal text."""
    lines = [
        "Container Threat Model",
        "=" * 60,
        f"Image: {model.image_name}",
        f"Risk score: {model.risk_score}/100 ({model.risk_level})",
        f"Threat scenarios: {model.total_scenarios} ({model.critical_scenarios} critical)",
        "",
    ]

    for s in model.scenarios:
        lines.append(f"[{s.severity.upper()}] {s.name} ({s.mitre_technique})")
        lines.append(f"  Vector: {s.attack_vector}")
        lines.append(f"  Impact: {s.impact}")
        if s.preconditions:
            lines.append(f"  Preconditions:")
            for p in s.preconditions[:3]:
                lines.append(f"    - {p}")
        lines.append(f"  Mitigation: {s.mitigation}")
        lines.append("")

    return "\n".join(lines)
