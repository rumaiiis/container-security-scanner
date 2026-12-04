"""Image layer analysis -- identifies which Dockerfile layer introduced each finding."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from container_scanner.models import Finding


@dataclass
class Layer:
    index: int
    instruction: str
    line_start: int
    line_end: int
    size_estimate: str = "unknown"
    findings: list[Finding] = field(default_factory=list)

    @property
    def is_cacheable(self) -> bool:
        upper = self.instruction.upper()
        return not upper.startswith(("ADD ", "COPY ")) or "." not in self.instruction

    @property
    def instruction_type(self) -> str:
        return self.instruction.split()[0].upper() if self.instruction.strip() else "UNKNOWN"


@dataclass
class LayerAnalysis:
    target: str
    layers: list[Layer] = field(default_factory=list)
    total_findings: int = 0

    @property
    def worst_layer(self) -> Optional[Layer]:
        if not self.layers:
            return None
        return max(self.layers, key=lambda l: len(l.findings), default=None)

    @property
    def clean_layers(self) -> int:
        return sum(1 for l in self.layers if not l.findings)


SIZE_ESTIMATES = {
    "FROM": "base",
    "RUN": "variable",
    "COPY": "variable",
    "ADD": "variable",
    "ENV": "0 B",
    "ARG": "0 B",
    "EXPOSE": "0 B",
    "WORKDIR": "0 B",
    "USER": "0 B",
    "CMD": "0 B",
    "ENTRYPOINT": "0 B",
    "HEALTHCHECK": "0 B",
    "LABEL": "0 B",
    "VOLUME": "0 B",
}


def analyze_layers(
    dockerfile_path: str,
    findings: list[Finding],
) -> LayerAnalysis:
    path = Path(dockerfile_path)
    content = path.read_text()
    lines = content.splitlines()

    analysis = LayerAnalysis(target=str(path))

    layers: list[Layer] = []
    current_instruction = ""
    current_start = 0
    layer_idx = 0

    for i, line in enumerate(lines):
        stripped = line.strip()

        if not stripped or stripped.startswith("#"):
            continue

        is_continuation = stripped.endswith("\\")

        if _is_instruction_start(stripped):
            if current_instruction:
                layers.append(Layer(
                    index=layer_idx,
                    instruction=current_instruction,
                    line_start=current_start + 1,
                    line_end=i,
                    size_estimate=_estimate_size(current_instruction),
                ))
                layer_idx += 1

            current_instruction = stripped.rstrip("\\").rstrip()
            current_start = i
        elif is_continuation or current_instruction:
            current_instruction += " " + stripped.rstrip("\\").rstrip()

    if current_instruction:
        layers.append(Layer(
            index=layer_idx,
            instruction=current_instruction,
            line_start=current_start + 1,
            line_end=len(lines),
            size_estimate=_estimate_size(current_instruction),
        ))

    for finding in findings:
        if finding.line:
            for layer in layers:
                if layer.line_start <= finding.line <= layer.line_end:
                    layer.findings.append(finding)
                    break
        else:
            if layers:
                layers[-1].findings.append(finding)

    analysis.layers = layers
    analysis.total_findings = len(findings)
    return analysis


def _is_instruction_start(line: str) -> bool:
    instructions = {
        "FROM", "RUN", "CMD", "LABEL", "EXPOSE", "ENV", "ADD", "COPY",
        "ENTRYPOINT", "VOLUME", "USER", "WORKDIR", "ARG", "ONBUILD",
        "STOPSIGNAL", "HEALTHCHECK", "SHELL",
    }
    first_word = line.split()[0].upper() if line.split() else ""
    return first_word in instructions


def _estimate_size(instruction: str) -> str:
    inst_type = instruction.split()[0].upper() if instruction.split() else ""
    estimate = SIZE_ESTIMATES.get(inst_type, "unknown")

    if inst_type == "RUN":
        lower = instruction.lower()
        if "apt-get install" in lower or "yum install" in lower or "apk add" in lower:
            pkg_count = len(re.findall(r'\b[a-z][a-z0-9._-]+\b', lower.split("install")[-1]))
            estimate = f"~{pkg_count * 15}MB (est. {pkg_count} packages)"
        elif "pip install" in lower:
            estimate = "~50MB (est. pip packages)"
        elif "npm install" in lower:
            estimate = "~100MB (est. node_modules)"
        else:
            estimate = "< 1MB"

    return estimate


def render_layer_svg(analysis: LayerAnalysis, width: int = 600) -> str:
    if not analysis.layers:
        return ""

    layer_h = 48
    gap = 4
    margin = 20
    total_h = len(analysis.layers) * (layer_h + gap) + 2 * margin + 30

    lines = [
        f'<svg width="{width}" height="{total_h}" xmlns="http://www.w3.org/2000/svg">',
        f'<rect width="{width}" height="{total_h}" fill="#0d1117" rx="8" />',
        f'<text x="{width/2}" y="20" text-anchor="middle" fill="#58a6ff" '
        f'font-size="13" font-family="monospace">Layer Security Analysis</text>',
    ]

    colors = {
        0: "#161b22",
        1: "#3d2211",
        2: "#3d1111",
    }

    y = margin + 20
    for layer in analysis.layers:
        finding_count = len(layer.findings)
        bg = colors.get(min(finding_count, 2), "#3d1111")
        border = "#30363d" if finding_count == 0 else "#ff8800" if finding_count == 1 else "#ff4444"

        lines.append(
            f'<rect x="10" y="{y}" width="{width - 20}" height="{layer_h}" '
            f'rx="4" fill="{bg}" stroke="{border}" stroke-width="1" />'
        )

        inst_display = layer.instruction[:60] + "..." if len(layer.instruction) > 60 else layer.instruction
        lines.append(
            f'<text x="20" y="{y + 18}" fill="#e6edf3" font-size="11" '
            f'font-family="monospace">{_svg_escape(inst_display)}</text>'
        )
        lines.append(
            f'<text x="20" y="{y + 34}" fill="#8b949e" font-size="9" '
            f'font-family="monospace">Layer {layer.index} | Lines {layer.line_start}-{layer.line_end} | '
            f'Size: {layer.size_estimate}</text>'
        )

        if finding_count > 0:
            badge_color = "#ff4444" if finding_count >= 2 else "#ff8800"
            badge_x = width - 60
            lines.append(
                f'<rect x="{badge_x}" y="{y + 10}" width="40" height="20" rx="10" '
                f'fill="{badge_color}" />'
                f'<text x="{badge_x + 20}" y="{y + 24}" text-anchor="middle" '
                f'fill="#fff" font-size="11" font-weight="bold">{finding_count}</text>'
            )

        y += layer_h + gap

    lines.append("</svg>")
    return "\n".join(lines)


def _svg_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
