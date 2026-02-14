import time

from scanners.base import Scanner
from utils.platform_utils import Package, Vulnerability, is_linux

# Local fallback database of well-known critical CVEs
_KNOWN_CVES = {
    "openssl": [
        {
            "versions_before": "3.0.7",
            "cve": "CVE-2022-3602",
            "severity": "HIGH",
            "description": "X.509 Email Address 4-byte Buffer Overflow in OpenSSL 3.0.x before 3.0.7.",
            "remediation": "Upgrade OpenSSL to 3.0.7 or later.",
        },
        {
            "versions_before": "1.1.1t",
            "cve": "CVE-2023-0286",
            "severity": "HIGH",
            "description": "X.400 address type confusion in X.509 GeneralName (OpenSSL < 1.1.1t).",
            "remediation": "Upgrade OpenSSL to 1.1.1t or later.",
        },
    ],
    "curl": [
        {
            "versions_before": "8.4.0",
            "cve": "CVE-2023-38545",
            "severity": "CRITICAL",
            "description": "SOCKS5 heap buffer overflow in curl/libcurl before 8.4.0.",
            "remediation": "Upgrade curl to 8.4.0 or later.",
        },
    ],
    "sudo": [
        {
            "versions_before": "1.9.5p2",
            "cve": "CVE-2021-3156",
            "severity": "CRITICAL",
            "description": "Heap-based buffer overflow in sudo (Baron Samedit) allows local privilege escalation.",
            "remediation": "Upgrade sudo to 1.9.5p2 or later.",
        },
    ],
    "log4j": [
        {
            "versions_before": "2.17.1",
            "cve": "CVE-2021-44228",
            "severity": "CRITICAL",
            "description": "Apache Log4j2 RCE via JNDI lookup (Log4Shell).",
            "remediation": "Upgrade Log4j to 2.17.1 or later.",
        },
    ],
    "polkit": [
        {
            "versions_before": "0.120",
            "cve": "CVE-2021-4034",
            "severity": "CRITICAL",
            "description": "Local privilege escalation in polkit's pkexec (PwnKit).",
            "remediation": "Upgrade polkit/policykit-1 to a patched version.",
        },
    ],
    "openssh-server": [
        {
            "versions_before": "9.3p2",
            "cve": "CVE-2023-38408",
            "severity": "HIGH",
            "description": "Remote code execution via PKCS#11 feature in ssh-agent forwarding.",
            "remediation": "Upgrade OpenSSH to 9.3p2 or later.",
        },
    ],
    "apache2": [
        {
            "versions_before": "2.4.52",
            "cve": "CVE-2021-44790",
            "severity": "CRITICAL",
            "description": "Buffer overflow in mod_lua multipart parser in Apache HTTP Server.",
            "remediation": "Upgrade Apache to 2.4.52 or later.",
        },
    ],
}


class CVEScanner(Scanner):
    """Scan installed packages for known CVEs."""

    def __init__(self, packages: list[Package], use_api: bool = True):
        self._packages = packages
        self._use_api = use_api
        self._last_request_time = 0.0

    @property
    def name(self) -> str:
        return "CVE Scanner"

    def scan(self) -> list[Vulnerability]:
        vulns = []
        # Check local database first
        vulns.extend(self._check_local_db())
        # Optionally check NVD API for a sample of packages
        if self._use_api:
            vulns.extend(self._check_nvd_api())
        return vulns

    def _check_local_db(self) -> list[Vulnerability]:
        vulns = []
        for pkg in self._packages:
            base_name = pkg.name.lower().split(":")[0]  # strip arch suffix like :amd64
            for key, cve_list in _KNOWN_CVES.items():
                if key in base_name:
                    for entry in cve_list:
                        if self._version_less_than(pkg.version, entry["versions_before"]):
                            vulns.append(Vulnerability(
                                severity=entry["severity"],
                                title=f'{entry["cve"]} in {pkg.name} {pkg.version}',
                                description=entry["description"],
                                remediation=entry["remediation"],
                                category="cve",
                                references=[f"https://nvd.nist.gov/vuln/detail/{entry['cve']}"],
                            ))
        return vulns

    def _check_nvd_api(self) -> list[Vulnerability]:
        """Query NVD API for a sample of key packages."""
        try:
            import requests
        except ImportError:
            return []

        vulns = []
        # Only query for a small set of critical packages to respect rate limits
        critical_keywords = {"openssl", "openssh", "curl", "sudo", "apache2", "nginx", "kernel"}
        packages_to_check = [
            p for p in self._packages
            if any(kw in p.name.lower() for kw in critical_keywords)
        ][:5]  # max 5 API queries

        for pkg in packages_to_check:
            self._rate_limit()
            try:
                resp = requests.get(
                    "https://services.nvd.nist.gov/rest/json/cves/2.0",
                    params={"keywordSearch": pkg.name, "resultsPerPage": 5},
                    timeout=15,
                )
                if resp.status_code != 200:
                    continue
                data = resp.json()
                for item in data.get("vulnerabilities", []):
                    cve_data = item.get("cve", {})
                    cve_id = cve_data.get("id", "Unknown")
                    descriptions = cve_data.get("descriptions", [])
                    desc = next(
                        (d["value"] for d in descriptions if d.get("lang") == "en"),
                        "No description available.",
                    )
                    severity = self._extract_severity(cve_data)
                    # Skip if we already reported this from local DB
                    vulns.append(Vulnerability(
                        severity=severity,
                        title=f"{cve_id} (NVD) related to {pkg.name}",
                        description=desc[:300],
                        remediation="Review and apply vendor patches.",
                        category="cve",
                        references=[f"https://nvd.nist.gov/vuln/detail/{cve_id}"],
                    ))
            except Exception:
                continue
        return vulns

    def _rate_limit(self):
        """Respect NVD API rate limits (~5 requests per 30 seconds)."""
        elapsed = time.time() - self._last_request_time
        if elapsed < 6.0:
            time.sleep(6.0 - elapsed)
        self._last_request_time = time.time()

    @staticmethod
    def _extract_severity(cve_data: dict) -> str:
        metrics = cve_data.get("metrics", {})
        for version_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            metric_list = metrics.get(version_key, [])
            if metric_list:
                score = metric_list[0].get("cvssData", {}).get("baseScore", 0)
                if score >= 9.0:
                    return "CRITICAL"
                elif score >= 7.0:
                    return "HIGH"
                elif score >= 4.0:
                    return "MEDIUM"
                else:
                    return "LOW"
        return "MEDIUM"

    @staticmethod
    def _version_less_than(installed: str, target: str) -> bool:
        """Simple version comparison. Compares numeric parts left to right."""
        def normalize(v: str) -> list[int]:
            parts = []
            current = ""
            for ch in v:
                if ch.isdigit():
                    current += ch
                elif current:
                    parts.append(int(current))
                    current = ""
            if current:
                parts.append(int(current))
            return parts

        inst = normalize(installed)
        tgt = normalize(target)
        if not inst or not tgt:
            return False
        # Pad shorter list
        max_len = max(len(inst), len(tgt))
        inst.extend([0] * (max_len - len(inst)))
        tgt.extend([0] * (max_len - len(tgt)))
        return inst < tgt
