#!/usr/bin/env python3
"""
Vulnerability Detector PoC - Defensive Security Audit Tool

Scans the local system for known CVEs, insecure configurations,
open ports, and weak file permissions. Generates colored terminal
reports and optional JSON export.
"""
import argparse
import sys
import os

# Allow running from the project directory
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from utils.platform_utils import get_os_info, is_linux, is_windows, Vulnerability
from reporting import console_reporter, json_reporter


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Vulnerability Detector PoC - Defensive Security Audit Tool",
    )
    parser.add_argument(
        "--scan-type",
        choices=["all", "cve", "config", "network", "permissions"],
        default="all",
        help="Type of scan to run (default: all)",
    )
    parser.add_argument(
        "--output",
        metavar="FILE",
        help="Export results to a JSON file",
    )
    parser.add_argument(
        "--top-ports",
        type=int,
        default=100,
        help="Number of top ports to scan (default: 100)",
    )
    parser.add_argument(
        "--no-api",
        action="store_true",
        help="Skip NVD API queries (use local CVE database only)",
    )
    return parser.parse_args()


def run_scan(scan_type: str, top_ports: int, use_api: bool) -> list[Vulnerability]:
    all_vulns = []

    # CVE Scanner
    if scan_type in ("all", "cve"):
        from scanners.cve_scanner import CVEScanner
        console_reporter.print_scanner_header("CVE Scanner")
        packages = _collect_packages()
        print(f"  Collected {len(packages)} installed packages.")
        scanner = CVEScanner(packages, use_api=use_api)
        vulns = scanner.scan()
        console_reporter.print_vulnerabilities(vulns)
        all_vulns.extend(vulns)

    # Configuration Scanner
    if scan_type in ("all", "config"):
        from scanners.config_scanner import ConfigScanner
        console_reporter.print_scanner_header("Configuration Scanner")
        scanner = ConfigScanner()
        vulns = scanner.scan()
        console_reporter.print_vulnerabilities(vulns)
        all_vulns.extend(vulns)

    # Network Scanner
    if scan_type in ("all", "network"):
        from scanners.network_scanner import NetworkScanner
        console_reporter.print_scanner_header("Network Scanner")
        print(f"  Scanning top {top_ports} ports on localhost...")
        scanner = NetworkScanner(top_ports=top_ports)
        vulns = scanner.scan()
        console_reporter.print_vulnerabilities(vulns)
        all_vulns.extend(vulns)

    # Permissions Scanner
    if scan_type in ("all", "permissions"):
        from scanners.permissions_scanner import PermissionsScanner
        console_reporter.print_scanner_header("Permissions Scanner")
        scanner = PermissionsScanner()
        vulns = scanner.scan()
        console_reporter.print_vulnerabilities(vulns)
        all_vulns.extend(vulns)

    return all_vulns


def _collect_packages():
    """Collect packages from the appropriate OS collector."""
    if is_linux():
        from collectors.linux_collector import collect_packages
        return collect_packages()
    elif is_windows():
        from collectors.windows_collector import collect_packages
        return collect_packages()
    return []


def main():
    args = parse_args()
    os_info = get_os_info()

    console_reporter.print_banner()
    console_reporter.print_system_info(os_info)

    all_vulns = run_scan(args.scan_type, args.top_ports, use_api=not args.no_api)

    console_reporter.print_summary(all_vulns)

    if args.output:
        path = json_reporter.export_json(all_vulns, os_info, args.output)
        print(f"Report exported to: {path}")


if __name__ == "__main__":
    main()
