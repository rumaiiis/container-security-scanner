"""Software Bill of Materials (SBOM) generator from Dockerfile analysis."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional


@dataclass
class SBOMComponent:
    name: str
    version: str
    pkg_type: str
    source: str
    layer: int = 0
    license: str = ""

    def to_cyclonedx(self) -> dict:
        comp = {
            "type": "library",
            "name": self.name,
            "version": self.version,
            "purl": f"pkg:{self.pkg_type}/{self.name}@{self.version}",
        }
        if self.license:
            comp["licenses"] = [{"license": {"id": self.license}}]
        return comp


@dataclass
class SBOM:
    target: str
    components: list[SBOMComponent] = field(default_factory=list)
    base_image: str = ""
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_cyclonedx(self) -> dict:
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "metadata": {
                "timestamp": self.generated_at,
                "component": {
                    "type": "container",
                    "name": self.target,
                },
                "tools": [{"name": "container-security-scanner", "version": "1.0.0"}],
            },
            "components": [c.to_cyclonedx() for c in self.components],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_cyclonedx(), indent=indent)


APT_INSTALL_RE = re.compile(
    r"(?:apt-get\s+install|apt\s+install)\s+(?:-\S+\s+)*(.+?)(?:\s*&&|\s*\\|\s*$)",
    re.IGNORECASE,
)
YUM_INSTALL_RE = re.compile(
    r"yum\s+install\s+(?:-\S+\s+)*(.+?)(?:\s*&&|\s*\\|\s*$)",
    re.IGNORECASE,
)
APK_ADD_RE = re.compile(
    r"apk\s+add\s+(?:-\S+\s+)*(.+?)(?:\s*&&|\s*\\|\s*$)",
    re.IGNORECASE,
)
PIP_INSTALL_RE = re.compile(
    r"pip3?\s+install\s+(?:-\S+\s+)*(.+?)(?:\s*&&|\s*\\|\s*$)",
    re.IGNORECASE,
)
NPM_INSTALL_RE = re.compile(
    r"npm\s+install\s+(?:-[gSD]+\s+)*(.+?)(?:\s*&&|\s*\\|\s*$)",
    re.IGNORECASE,
)
GEM_INSTALL_RE = re.compile(
    r"gem\s+install\s+(.+?)(?:\s*&&|\s*\\|\s*$)",
    re.IGNORECASE,
)


def _split_packages(raw: str) -> list[tuple[str, str]]:
    pkgs = []
    for token in raw.split():
        token = token.strip().rstrip("\\")
        if not token or token.startswith("-") or token.startswith("#"):
            continue
        if "==" in token:
            name, ver = token.split("==", 1)
            pkgs.append((name, ver))
        elif "=" in token:
            name, ver = token.split("=", 1)
            pkgs.append((name, ver.lstrip("=")))
        elif ">=" in token:
            name, ver = token.split(">=", 1)
            pkgs.append((name, ver))
        else:
            pkgs.append((token, "latest"))
    return pkgs


def generate_sbom(dockerfile_path: str) -> SBOM:
    path = Path(dockerfile_path)
    content = path.read_text()
    lines = content.splitlines()

    sbom = SBOM(target=str(path))
    layer_idx = 0

    full_command = ""
    for line in lines:
        stripped = line.strip()

        if stripped.upper().startswith("FROM "):
            parts = stripped.split()
            if len(parts) >= 2:
                sbom.base_image = parts[1]
                sbom.components.append(SBOMComponent(
                    name=parts[1].split(":")[0],
                    version=parts[1].split(":")[-1] if ":" in parts[1] else "latest",
                    pkg_type="docker",
                    source="FROM directive",
                    layer=layer_idx,
                ))
            layer_idx += 1
            continue

        if stripped.upper().startswith("RUN "):
            full_command = stripped[4:]
        elif stripped.endswith("\\"):
            full_command += " " + stripped.rstrip("\\")
            continue
        elif full_command:
            full_command += " " + stripped

        if not full_command:
            continue

        for match in APT_INSTALL_RE.finditer(full_command):
            for name, ver in _split_packages(match.group(1)):
                sbom.components.append(SBOMComponent(
                    name=name, version=ver, pkg_type="deb",
                    source="apt-get install", layer=layer_idx,
                ))

        for match in YUM_INSTALL_RE.finditer(full_command):
            for name, ver in _split_packages(match.group(1)):
                sbom.components.append(SBOMComponent(
                    name=name, version=ver, pkg_type="rpm",
                    source="yum install", layer=layer_idx,
                ))

        for match in APK_ADD_RE.finditer(full_command):
            for name, ver in _split_packages(match.group(1)):
                sbom.components.append(SBOMComponent(
                    name=name, version=ver, pkg_type="apk",
                    source="apk add", layer=layer_idx,
                ))

        for match in PIP_INSTALL_RE.finditer(full_command):
            for name, ver in _split_packages(match.group(1)):
                if name in (".", "-r", "-e", "--requirement", "--editable"):
                    continue
                sbom.components.append(SBOMComponent(
                    name=name, version=ver, pkg_type="pypi",
                    source="pip install", layer=layer_idx,
                ))

        for match in NPM_INSTALL_RE.finditer(full_command):
            for name, ver in _split_packages(match.group(1)):
                sbom.components.append(SBOMComponent(
                    name=name, version=ver, pkg_type="npm",
                    source="npm install", layer=layer_idx,
                ))

        for match in GEM_INSTALL_RE.finditer(full_command):
            for name, ver in _split_packages(match.group(1)):
                sbom.components.append(SBOMComponent(
                    name=name, version=ver, pkg_type="gem",
                    source="gem install", layer=layer_idx,
                ))

        if not stripped.endswith("\\"):
            full_command = ""
            layer_idx += 1

    return sbom


def generate_sbom_from_content(content: str, target: str = "<stdin>") -> SBOM:
    import tempfile
    with tempfile.NamedTemporaryFile(mode="w", suffix=".Dockerfile", delete=False) as f:
        f.write(content)
        f.flush()
        sbom = generate_sbom(f.name)
        sbom.target = target
    return sbom
