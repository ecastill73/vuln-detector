import json
from datetime import datetime, timezone

from utils.platform_utils import Vulnerability


def export_json(
    vulns: list[Vulnerability],
    os_info: dict,
    output_path: str,
) -> str:
    """Export scan results to a JSON file. Returns the path written."""
    report = {
        "metadata": {
            "tool": "Vulnerability Detector PoC v1.0",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "system": os_info,
        },
        "summary": _build_summary(vulns),
        "findings": _categorize_findings(vulns),
    }

    with open(output_path, "w") as f:
        json.dump(report, f, indent=2, default=str)

    return output_path


def _build_summary(vulns: list[Vulnerability]) -> dict:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for v in vulns:
        counts[v.severity] = counts.get(v.severity, 0) + 1
    return {
        "total": len(vulns),
        "by_severity": counts,
    }


def _categorize_findings(vulns: list[Vulnerability]) -> dict:
    categories = {}
    for v in vulns:
        cat = v.category or "other"
        if cat not in categories:
            categories[cat] = []
        categories[cat].append({
            "severity": v.severity,
            "title": v.title,
            "description": v.description,
            "remediation": v.remediation,
            "references": v.references,
        })
    return categories
