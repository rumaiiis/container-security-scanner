"""Command-line interface for the container security scanner."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from container_scanner.dockerfile_scanner import scan_dockerfile
from container_scanner.image_scanner import scan_image
from container_scanner.k8s_scanner import scan_manifest
from container_scanner.models import ScanResult, Severity
from container_scanner.reporter import render_text, write_report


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


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="container-scanner",
        description="Scan containers and Kubernetes manifests for security misconfigurations",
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

    args = parser.parse_args()

    if args.command:
        {"scan": cmd_scan, "image": cmd_image}[args.command](args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
