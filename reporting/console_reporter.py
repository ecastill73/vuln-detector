import sys

from utils.platform_utils import Vulnerability

# ANSI color codes
_COLORS = {
    "CRITICAL": "\033[1;91m",  # Bold bright red
    "HIGH": "\033[1;33m",      # Bold yellow (orange-ish)
    "MEDIUM": "\033[0;33m",    # Yellow
    "LOW": "\033[0;32m",       # Green
    "INFO": "\033[0;36m",      # Cyan
    "RESET": "\033[0m",
    "BOLD": "\033[1m",
    "DIM": "\033[2m",
    "HEADER": "\033[1;34m",    # Bold blue
}


def _color(name: str) -> str:
    if not sys.stdout.isatty():
        return ""
    return _COLORS.get(name, "")


def print_banner():
    c = _color
    print(f"""
{c("HEADER")}╔══════════════════════════════════════════════════════╗
║          Vulnerability Detector PoC v1.0             ║
║          Defensive Security Audit Tool               ║
╚══════════════════════════════════════════════════════╝{c("RESET")}
""")


def print_system_info(os_info: dict):
    c = _color
    print(f"{c('BOLD')}System Information:{c('RESET')}")
    print(f"  OS:           {os_info.get('system', 'Unknown')} {os_info.get('release', '')}")
    print(f"  Distribution: {os_info.get('distribution', 'N/A')}")
    print(f"  Hostname:     {os_info.get('hostname', 'Unknown')}")
    print(f"  Architecture: {os_info.get('machine', 'Unknown')}")
    print()


def print_scanner_header(scanner_name: str):
    c = _color
    print(f"{c('HEADER')}{'─' * 56}")
    print(f"  Scanning: {scanner_name}")
    print(f"{'─' * 56}{c('RESET')}")


def print_vulnerabilities(vulns: list[Vulnerability]):
    c = _color
    if not vulns:
        print(f"  {c('DIM')}No issues found.{c('RESET')}")
        print()
        return

    for v in vulns:
        sev_color = c(v.severity)
        tag = f"[{v.severity}]"
        print(f"  {sev_color}{tag:12s}{c('RESET')} {c('BOLD')}{v.title}{c('RESET')}")
        print(f"  {' ' * 12} {c('DIM')}{v.description}{c('RESET')}")
        if v.remediation:
            print(f"  {' ' * 12} Remediation: {v.remediation}")
        if v.references:
            for ref in v.references:
                print(f"  {' ' * 12} Ref: {ref}")
        print()


def print_summary(all_vulns: list[Vulnerability]):
    c = _color
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for v in all_vulns:
        counts[v.severity] = counts.get(v.severity, 0) + 1

    total = len(all_vulns)
    print(f"{c('HEADER')}{'═' * 56}")
    print(f"  EXECUTIVE SUMMARY")
    print(f"{'═' * 56}{c('RESET')}")
    print(f"  Total findings: {c('BOLD')}{total}{c('RESET')}")
    print()
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        count = counts[sev]
        bar = "█" * count + "░" * max(0, 20 - count)
        print(f"  {c(sev)}{sev:10s}{c('RESET')} {bar} {count}")
    print()

    if counts["CRITICAL"] > 0:
        print(f"  {c('CRITICAL')}⚠  CRITICAL issues require immediate attention!{c('RESET')}")
    elif counts["HIGH"] > 0:
        print(f"  {c('HIGH')}⚠  HIGH severity issues should be addressed promptly.{c('RESET')}")
    else:
        print(f"  {c('LOW')}✓  No critical or high severity issues found.{c('RESET')}")
    print()
