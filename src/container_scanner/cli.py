"""Command-line interface for the container security scanner."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from container_scanner.dockerfile_scanner import scan_dockerfile
from container_scanner.fixer import fix_dockerfile
from container_scanner.image_scanner import scan_image
from container_scanner.k8s_scanner import scan_manifest
from container_scanner.layer_analysis import analyze_layers, render_layer_svg
from container_scanner.models import CheckCategory, Finding, ScanResult, Severity
from container_scanner.policy_gen import export_policies_yaml
from container_scanner.reporter import render_html, render_text, write_report
from container_scanner.sbom import generate_sbom


def _build_demo_data() -> list[ScanResult]:
    """Return synthetic scan results for demonstrating HTML report output."""
    findings_app_server = [
        Finding(
            check_id="CSC-001",
            title="Container running as root",
            severity=Severity.CRITICAL,
            category=CheckCategory.PRIVILEGE,
            description="The container is configured to run as the root user. "
            "This grants unnecessary privileges and widens the attack surface.",
            file_path="Dockerfile.app-server",
            line=14,
            remediation="Add a USER directive to switch to a non-root user.",
        ),
        Finding(
            check_id="CSC-002",
            title="Hardcoded database password in environment variable",
            severity=Severity.CRITICAL,
            category=CheckCategory.SECRET,
            description="A plaintext database password was found in an ENV directive. "
            "Secrets must not be baked into image layers.",
            file_path="Dockerfile.app-server",
            line=22,
            remediation="Use runtime secrets injection or a secrets manager.",
        ),
        Finding(
            check_id="CSC-003",
            title="Base image uses mutable latest tag",
            severity=Severity.HIGH,
            category=CheckCategory.IMAGE,
            description="The FROM directive references a mutable tag. "
            "Builds are not reproducible when the tag is overwritten.",
            file_path="Dockerfile.app-server",
            line=1,
            remediation="Pin the base image to a specific digest or immutable tag.",
        ),
        Finding(
            check_id="CSC-004",
            title="No memory limit set",
            severity=Severity.MEDIUM,
            category=CheckCategory.RESOURCE,
            description="The deployment does not define a memory limit. "
            "A runaway process could exhaust node resources.",
            file_path="deploy/app-server.yaml",
            line=38,
            remediation="Set resources.limits.memory in the pod spec.",
        ),
        Finding(
            check_id="CSC-005",
            title="Privileged security context enabled",
            severity=Severity.HIGH,
            category=CheckCategory.PRIVILEGE,
            description="The pod spec sets privileged: true, granting full host access. "
            "This bypasses most kernel-level isolation.",
            file_path="deploy/app-server.yaml",
            line=45,
            remediation="Remove privileged: true and grant only required capabilities.",
        ),
    ]

    findings_api_gateway = [
        Finding(
            check_id="CSC-006",
            title="Host network namespace shared",
            severity=Severity.HIGH,
            category=CheckCategory.NETWORK,
            description="The pod uses hostNetwork: true, sharing the node network stack. "
            "This exposes every listening service on the host.",
            file_path="deploy/api-gateway.yaml",
            line=19,
            remediation="Remove hostNetwork and use a Service or Ingress resource.",
        ),
        Finding(
            check_id="CSC-007",
            title="Writable root filesystem",
            severity=Severity.MEDIUM,
            category=CheckCategory.RUNTIME,
            description="The container root filesystem is not set to read-only. "
            "An attacker could modify binaries or plant malware on disk.",
            file_path="deploy/api-gateway.yaml",
            line=31,
            remediation="Set readOnlyRootFilesystem: true in the security context.",
        ),
        Finding(
            check_id="CSC-008",
            title="No CPU request defined",
            severity=Severity.LOW,
            category=CheckCategory.RESOURCE,
            description="Missing CPU request may cause unpredictable scheduling. "
            "The pod could be evicted during resource pressure.",
            file_path="deploy/api-gateway.yaml",
            line=36,
            remediation="Add resources.requests.cpu to the container spec.",
        ),
        Finding(
            check_id="CSC-009",
            title="Image pull policy set to IfNotPresent",
            severity=Severity.LOW,
            category=CheckCategory.IMAGE,
            description="When the tag is mutable, IfNotPresent can run a stale image. "
            "An updated tag will not be pulled if the old image is cached.",
            file_path="deploy/api-gateway.yaml",
            line=12,
            remediation="Use Always pull policy or pin images by digest.",
        ),
    ]

    findings_worker = [
        Finding(
            check_id="CSC-010",
            title="CAP_SYS_ADMIN capability added",
            severity=Severity.CRITICAL,
            category=CheckCategory.PRIVILEGE,
            description="Adding CAP_SYS_ADMIN is nearly equivalent to full root. "
            "It permits mount operations, BPF programs, and namespace manipulation.",
            file_path="deploy/worker.yaml",
            line=27,
            remediation="Drop all capabilities and add back only what is required.",
        ),
        Finding(
            check_id="CSC-011",
            title="Package manager cache left in image",
            severity=Severity.INFO,
            category=CheckCategory.IMAGE,
            description="Apt cache directories remain in the final image layer. "
            "This increases image size without providing runtime value.",
            file_path="Dockerfile.worker",
            line=8,
            remediation="Run apt-get clean and rm -rf /var/lib/apt/lists/* in the same layer.",
        ),
        Finding(
            check_id="CSC-012",
            title="Seccomp profile not set",
            severity=Severity.MEDIUM,
            category=CheckCategory.RUNTIME,
            description="No seccomp profile is configured for the container. "
            "The default Docker profile blocks some syscalls, but a stricter profile is safer.",
            file_path="deploy/worker.yaml",
            line=42,
            remediation="Apply RuntimeDefault or a custom seccomp profile in the pod annotation.",
        ),
    ]

    return [
        ScanResult(
            target="registry.test/app-server:v2.1.0",
            scan_type="dockerfile + kubernetes",
            findings=findings_app_server,
        ),
        ScanResult(
            target="registry.test/api-gateway:latest",
            scan_type="kubernetes",
            findings=findings_api_gateway,
        ),
        ScanResult(
            target="registry.test/worker:v1.4.3",
            scan_type="dockerfile + kubernetes",
            findings=findings_worker,
        ),
    ]


def _print_summary(results: list[ScanResult]) -> None:
    total = sum(len(r.findings) for r in results)
    all_findings = [f for r in results for f in r.findings]

    crit = sum(1 for f in all_findings if f.severity == Severity.CRITICAL)
    high = sum(1 for f in all_findings if f.severity == Severity.HIGH)

    print(f"\nScanned {len(results)} target(s), {total} finding(s)")
    if crit:
        print(f"  CRITICAL: {crit}")
    if high:
        print(f"  HIGH: {high}")

    if crit > 0:
        sys.exit(2)
    elif high > 0:
        sys.exit(1)


def cmd_scan(args: argparse.Namespace) -> None:
    """Scan files for security issues."""
    results: list[ScanResult] = []

    for target in args.targets:
        path = Path(target)
        if not path.exists():
            print(f"File not found: {target}")
            continue

        name = path.name.lower()

        if name.startswith("dockerfile") or name.endswith(".dockerfile"):
            result = scan_dockerfile(str(path))
            results.append(result)
        elif name.endswith((".yaml", ".yml")):
            manifest_results = scan_manifest(str(path))
            results.extend(manifest_results)
        else:
            print(f"Unknown file type: {target} (expected Dockerfile or YAML)")

    if not results:
        print("No targets scanned.")
        return

    if args.output:
        paths = write_report(results, args.output, fmt=args.format or "all")
        for p in paths:
            print(f"Report: {p}")
    else:
        print(render_text(results))

    _print_summary(results)


def cmd_image(args: argparse.Namespace) -> None:
    """Scan a Docker image."""
    result = scan_image(args.image, mock=args.mock)
    results = [result]

    if args.output:
        paths = write_report(results, args.output, fmt=args.format or "all")
        for p in paths:
            print(f"Report: {p}")
    else:
        print(render_text(results))

    _print_summary(results)


def cmd_fix(args: argparse.Namespace) -> None:
    """Generate a corrected Dockerfile."""
    path = Path(args.dockerfile)
    if not path.exists():
        print(f"File not found: {args.dockerfile}")
        return

    fixed = fix_dockerfile(str(path))
    out_path = path.parent / f"{path.name}.fixed"
    out_path.write_text(fixed)
    print(f"Fixed Dockerfile written to: {out_path}")
    print("Review the changes before using in production.")


def cmd_sbom(args: argparse.Namespace) -> None:
    """Generate SBOM from Dockerfile."""
    path = Path(args.dockerfile)
    if not path.exists():
        print(f"File not found: {args.dockerfile}")
        return

    sbom = generate_sbom(str(path))
    out_path = path.parent / "sbom.json"
    out_path.write_text(sbom.to_json())
    print(f"SBOM (CycloneDX 1.4): {out_path}")
    print(f"  Base image: {sbom.base_image}")
    print(f"  Components: {len(sbom.components)}")

    by_type: dict[str, int] = {}
    for c in sbom.components:
        by_type[c.pkg_type] = by_type.get(c.pkg_type, 0) + 1
    for t, count in sorted(by_type.items()):
        print(f"    {t}: {count}")


def cmd_policy(args: argparse.Namespace) -> None:
    """Generate OPA/Gatekeeper policies from scan findings."""
    results: list[ScanResult] = []

    for target in args.targets:
        path = Path(target)
        if not path.exists():
            print(f"File not found: {target}")
            continue

        name = path.name.lower()
        if name.startswith("dockerfile") or name.endswith(".dockerfile"):
            result = scan_dockerfile(str(path))
            results.append(result)
        elif name.endswith((".yaml", ".yml")):
            manifest_results = scan_manifest(str(path))
            results.extend(manifest_results)

    if not results:
        print("No targets scanned.")
        return

    yaml_output = export_policies_yaml(results)
    out_path = Path(args.output) / "policies.yaml" if args.output else Path("policies.yaml")
    if args.output:
        out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(yaml_output)
    print(f"Gatekeeper policies: {out_path}")

    all_findings = [f for r in results for f in r.findings]
    categories = {f.category.value for f in all_findings}
    print(f"  Generated policies for: {', '.join(sorted(categories))}")


def cmd_layers(args: argparse.Namespace) -> None:
    """Analyze Dockerfile layers and map findings."""
    path = Path(args.dockerfile)
    if not path.exists():
        print(f"File not found: {args.dockerfile}")
        return

    result = scan_dockerfile(str(path))
    analysis = analyze_layers(str(path), result.findings)

    print(f"\nLayer Analysis: {analysis.target}")
    print(f"  Total layers: {len(analysis.layers)}")
    print(f"  Clean layers: {analysis.clean_layers}")
    print(f"  Total findings: {analysis.total_findings}")
    print()

    for layer in analysis.layers:
        status = "CLEAN" if not layer.findings else f"{len(layer.findings)} FINDING(S)"
        inst_display = layer.instruction[:70] + "..." if len(layer.instruction) > 70 else layer.instruction
        print(f"  Layer {layer.index}: [{status}] {inst_display}")
        print(f"         Lines {layer.line_start}-{layer.line_end} | Size: {layer.size_estimate}")
        for f in layer.findings:
            print(f"         [{f.severity.value}] {f.title}")
        print()

    if args.output:
        svg = render_layer_svg(analysis)
        svg_path = Path(args.output) / "layer-analysis.svg"
        svg_path.parent.mkdir(parents=True, exist_ok=True)
        svg_path.write_text(svg)
        print(f"  Layer visualization: {svg_path}")

    worst = analysis.worst_layer
    if worst and worst.findings:
        print(f"  Worst layer: #{worst.index} with {len(worst.findings)} finding(s)")


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="container-scanner",
        description="Scan containers and Kubernetes manifests for security misconfigurations",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
examples:
  # Scan a single Dockerfile for security issues
  container-scanner scan Dockerfile

  # Scan a Kubernetes deployment manifest
  container-scanner scan deploy/app-server.yaml

  # Scan multiple files at once (Dockerfiles and K8s manifests)
  container-scanner scan Dockerfile.web deploy/web.yaml deploy/worker.yaml

  # Scan and write reports to a directory in all formats
  container-scanner -o ./reports scan Dockerfile deploy/api.yaml

  # Scan and output only JSON for CI pipeline integration
  container-scanner --format json -o ./reports scan Dockerfile

  # Scan a Docker image for misconfigurations
  container-scanner image registry.test/app-server:v2.1.0

  # Scan an image and save HTML report
  container-scanner -o ./reports image registry.test/api-gateway:latest

  # Generate a demo report with synthetic findings
  container-scanner --demo
""",
    )
    parser.add_argument(
        "-o", "--output", default=None, help="Output directory for reports"
    )
    parser.add_argument(
        "--format",
        choices=["text", "html", "json", "all"],
        default="all",
        help="Report format (default: all)",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        default=False,
        help="Generate a demo HTML report using synthetic data and exit",
    )

    subparsers = parser.add_subparsers(dest="command", help="Command to run")

    scan_parser = subparsers.add_parser(
        "scan", help="Scan Dockerfiles and K8s manifests"
    )
    scan_parser.add_argument(
        "targets", nargs="+", help="Dockerfile or YAML manifest paths"
    )

    image_parser = subparsers.add_parser(
        "image", help="Scan a Docker image"
    )
    image_parser.add_argument("image", help="Image reference (e.g. myapp:1.0)")
    image_parser.add_argument(
        "--mock", action="store_true", default=True,
        help="Use mock image data (default: true)",
    )

    # fix -- auto-fix Dockerfile
    fix_parser = subparsers.add_parser(
        "fix", help="Generate a corrected Dockerfile from scan findings"
    )
    fix_parser.add_argument("dockerfile", help="Dockerfile to fix")

    # sbom -- software bill of materials
    sbom_parser = subparsers.add_parser(
        "sbom", help="Generate SBOM (CycloneDX) from Dockerfile"
    )
    sbom_parser.add_argument("dockerfile", help="Dockerfile to analyze")

    # policy -- generate K8s admission policies
    policy_parser = subparsers.add_parser(
        "policy", help="Generate OPA/Gatekeeper policies from scan findings"
    )
    policy_parser.add_argument(
        "targets", nargs="+", help="Dockerfile or YAML manifest paths"
    )

    # layers -- layer analysis
    layers_parser = subparsers.add_parser(
        "layers", help="Analyze Dockerfile layers and map findings to layers"
    )
    layers_parser.add_argument("dockerfile", help="Dockerfile to analyze")

    args = parser.parse_args()

    if args.demo:
        results = _build_demo_data()
        out_path = Path("demo-report.html")
        out_path.write_text(render_html(results))
        print(f"Demo report written to {out_path}")
        return

    if args.command:
        commands = {
            "scan": cmd_scan,
            "image": cmd_image,
            "fix": cmd_fix,
            "sbom": cmd_sbom,
            "policy": cmd_policy,
            "layers": cmd_layers,
        }
        commands[args.command](args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
