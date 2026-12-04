"""Inline SVG chart generators for container scan reports."""

from __future__ import annotations

import math


def severity_donut_svg(
    counts: list[tuple[str, int, str]],
    size: int = 160,
    thickness: int = 24,
) -> str:
    """Donut chart for findings by severity.

    counts: list of (label, count, color)
    """
    total = sum(v for _, v, _ in counts)
    if total == 0:
        return ""

    cx = cy = size / 2
    r = (size - thickness) / 2 - 4
    circumference = 2 * math.pi * r

    lines = [f'<svg width="{size}" height="{size}" xmlns="http://www.w3.org/2000/svg">']

    offset = 0
    for label, value, color in counts:
        if value == 0:
            continue
        pct = value / total
        dash = pct * circumference
        gap = circumference - dash
        lines.append(
            f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" '
            f'stroke="{color}" stroke-width="{thickness}" '
            f'stroke-dasharray="{dash:.2f} {gap:.2f}" '
            f'stroke-dashoffset="{-offset:.2f}" '
            f'transform="rotate(-90 {cx} {cy})">'
            f"<title>{label}: {value} ({pct:.0%})</title></circle>"
        )
        offset += dash

    lines.append(
        f'<text x="{cx}" y="{cy - 4}" text-anchor="middle" fill="#c9d1d9" '
        f'font-size="22" font-weight="bold">{total}</text>'
    )
    lines.append(
        f'<text x="{cx}" y="{cy + 14}" text-anchor="middle" fill="#8b949e" '
        f'font-size="10">findings</text>'
    )
    lines.append("</svg>")
    return "\n".join(lines)


def category_bar_svg(
    data: list[tuple[str, int, str]],
    width: int = 380,
    bar_height: int = 28,
    gap: int = 8,
) -> str:
    """Horizontal bar chart for check categories.

    data: list of (category, count, color)
    """
    if not data:
        return ""

    max_val = max(v for _, v, _ in data) or 1
    label_w = 120
    value_w = 50
    chart_w = width - label_w - value_w
    total_h = len(data) * (bar_height + gap) + gap

    lines = [f'<svg width="{width}" height="{total_h}" xmlns="http://www.w3.org/2000/svg">']

    y = gap
    for label, value, color in data:
        bar_w = max((value / max_val) * chart_w, 3)
        lines.append(
            f'<text x="{label_w - 8}" y="{y + bar_height / 2 + 5}" '
            f'text-anchor="end" fill="#c9d1d9" font-size="12">{label}</text>'
        )
        lines.append(
            f'<rect x="{label_w}" y="{y}" width="{bar_w:.1f}" height="{bar_height}" '
            f'rx="4" fill="{color}" opacity="0.85" />'
        )
        lines.append(
            f'<text x="{label_w + bar_w + 8}" y="{y + bar_height / 2 + 5}" '
            f'fill="#8b949e" font-size="12">{value}</text>'
        )
        y += bar_height + gap

    lines.append("</svg>")
    return "\n".join(lines)


def compliance_gauge_svg(
    passed: int,
    total: int,
    size: int = 150,
) -> str:
    """Semi-circular compliance gauge."""
    pct = (passed / total * 100) if total > 0 else 0
    cx = size / 2
    cy = size * 0.6
    r = size * 0.38

    if pct >= 90:
        color = "#3fb950"
    elif pct >= 70:
        color = "#d29922"
    elif pct >= 50:
        color = "#ff8800"
    else:
        color = "#f85149"

    arc_length = math.pi * r
    filled = (pct / 100) * arc_length
    empty = arc_length - filled

    h = int(size * 0.72)
    lines = [
        f'<svg width="{size}" height="{h}" xmlns="http://www.w3.org/2000/svg">',
        f'<path d="M {cx - r} {cy} A {r} {r} 0 1 1 {cx + r} {cy}" '
        f'fill="none" stroke="#21262d" stroke-width="14" stroke-linecap="round" />',
        f'<path d="M {cx - r} {cy} A {r} {r} 0 1 1 {cx + r} {cy}" '
        f'fill="none" stroke="{color}" stroke-width="14" stroke-linecap="round" '
        f'stroke-dasharray="{filled:.1f} {empty:.1f}" />',
        f'<text x="{cx}" y="{cy - 8}" text-anchor="middle" fill="{color}" '
        f'font-size="24" font-weight="bold">{pct:.0f}%</text>',
        f'<text x="{cx}" y="{cy + 10}" text-anchor="middle" fill="#8b949e" '
        f'font-size="10">{passed}/{total} passed</text>',
        "</svg>",
    ]
    return "\n".join(lines)
