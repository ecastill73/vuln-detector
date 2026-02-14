import os

from scanners.base import Scanner
from utils.platform_utils import Vulnerability, is_linux, is_windows, run_command


class ConfigScanner(Scanner):
    """Audit system configurations for security issues."""

    @property
    def name(self) -> str:
        return "Configuration Scanner"

    def scan(self) -> list[Vulnerability]:
        if is_linux():
            return self._scan_linux()
        elif is_windows():
            return self._scan_windows()
        return []

    def _scan_linux(self) -> list[Vulnerability]:
        vulns = []
        vulns.extend(self._check_shadow_permissions())
        vulns.extend(self._check_passwd_permissions())
        vulns.extend(self._check_ssh_config())
        vulns.extend(self._check_firewall())
        return vulns

    def _check_shadow_permissions(self) -> list[Vulnerability]:
        path = "/etc/shadow"
        if not os.path.exists(path):
            return []
        try:
            stat = os.stat(path)
            mode = oct(stat.st_mode)[-3:]
            # shadow should be 000 or 640 at most
            if int(mode[2]) > 0:  # world-readable
                return [Vulnerability(
                    severity="CRITICAL",
                    title="/etc/shadow is world-readable",
                    description=f"/etc/shadow has permissions {mode}. Other users can read password hashes.",
                    remediation="Run: chmod 640 /etc/shadow",
                    category="config",
                )]
            if int(mode[1]) > 4:  # group-writable
                return [Vulnerability(
                    severity="HIGH",
                    title="/etc/shadow has excessive group permissions",
                    description=f"/etc/shadow has permissions {mode}. Group can modify password hashes.",
                    remediation="Run: chmod 640 /etc/shadow",
                    category="config",
                )]
        except PermissionError:
            pass
        return []

    def _check_passwd_permissions(self) -> list[Vulnerability]:
        path = "/etc/passwd"
        if not os.path.exists(path):
            return []
        try:
            stat = os.stat(path)
            mode = oct(stat.st_mode)[-3:]
            if int(mode[2]) > 4:  # world-writable
                return [Vulnerability(
                    severity="CRITICAL",
                    title="/etc/passwd is world-writable",
                    description=f"/etc/passwd has permissions {mode}. Any user can modify system accounts.",
                    remediation="Run: chmod 644 /etc/passwd",
                    category="config",
                )]
        except PermissionError:
            pass
        return []

    def _check_ssh_config(self) -> list[Vulnerability]:
        vulns = []
        config_path = "/etc/ssh/sshd_config"
        if not os.path.exists(config_path):
            return vulns

        try:
            with open(config_path) as f:
                content = f.read()
        except PermissionError:
            return vulns

        lines = content.splitlines()
        config = {}
        for line in lines:
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                parts = stripped.split(None, 1)
                if len(parts) == 2:
                    config[parts[0].lower()] = parts[1]

        if config.get("permitrootlogin", "").lower() in ("yes", "without-password", "prohibit-password"):
            severity = "CRITICAL" if config.get("permitrootlogin", "").lower() == "yes" else "MEDIUM"
            vulns.append(Vulnerability(
                severity=severity,
                title="SSH PermitRootLogin is enabled",
                description=f'PermitRootLogin is set to "{config.get("permitrootlogin")}". Direct root login via SSH is a security risk.',
                remediation="Set 'PermitRootLogin no' in /etc/ssh/sshd_config and restart sshd.",
                category="config",
            ))

        if config.get("passwordauthentication", "yes").lower() == "yes":
            vulns.append(Vulnerability(
                severity="MEDIUM",
                title="SSH Password Authentication is enabled",
                description="Password-based SSH authentication is enabled, making the system susceptible to brute-force attacks.",
                remediation="Set 'PasswordAuthentication no' in /etc/ssh/sshd_config and use key-based authentication.",
                category="config",
            ))

        if config.get("protocol", "") == "1":
            vulns.append(Vulnerability(
                severity="CRITICAL",
                title="SSH Protocol 1 is enabled",
                description="SSH Protocol 1 has known cryptographic weaknesses.",
                remediation="Set 'Protocol 2' in /etc/ssh/sshd_config.",
                category="config",
            ))

        if config.get("permitemptypasswords", "no").lower() == "yes":
            vulns.append(Vulnerability(
                severity="CRITICAL",
                title="SSH allows empty passwords",
                description="SSH is configured to allow login with empty passwords.",
                remediation="Set 'PermitEmptyPasswords no' in /etc/ssh/sshd_config.",
                category="config",
            ))

        return vulns

    def _check_firewall(self) -> list[Vulnerability]:
        vulns = []

        # Check ufw
        ufw_output = run_command(["ufw", "status"])
        if ufw_output:
            if "inactive" in ufw_output.lower():
                vulns.append(Vulnerability(
                    severity="HIGH",
                    title="UFW firewall is inactive",
                    description="The UFW firewall is installed but not active. The system has no host-based firewall protection.",
                    remediation="Enable the firewall: sudo ufw enable",
                    category="config",
                ))
            return vulns

        # Check iptables if ufw not available
        iptables_output = run_command(["iptables", "-L", "-n"])
        if iptables_output:
            # If only default ACCEPT policies and no rules, effectively no firewall
            lines = [l for l in iptables_output.splitlines() if l.strip() and not l.startswith("Chain") and not l.startswith("target")]
            if not lines:
                vulns.append(Vulnerability(
                    severity="MEDIUM",
                    title="No iptables firewall rules configured",
                    description="iptables has no filtering rules. All traffic is accepted by default.",
                    remediation="Configure iptables rules or install and enable ufw.",
                    category="config",
                ))

        return vulns

    def _scan_windows(self) -> list[Vulnerability]:
        vulns = []

        # Check Windows Firewall
        fw_output = run_command(["netsh", "advfirewall", "show", "allprofiles", "state"])
        if fw_output and "OFF" in fw_output.upper():
            vulns.append(Vulnerability(
                severity="HIGH",
                title="Windows Firewall is disabled",
                description="One or more Windows Firewall profiles are disabled.",
                remediation="Enable Windows Firewall via: netsh advfirewall set allprofiles state on",
                category="config",
            ))

        # Check Guest account
        guest_output = run_command(["net", "user", "Guest"])
        if guest_output and "Account active               Yes" in guest_output:
            vulns.append(Vulnerability(
                severity="MEDIUM",
                title="Guest account is enabled",
                description="The built-in Guest account is active, allowing unauthenticated access.",
                remediation="Disable Guest account: net user Guest /active:no",
                category="config",
            ))

        # Check password policy
        policy_output = run_command(["net", "accounts"])
        if policy_output:
            for line in policy_output.splitlines():
                if "Minimum password length" in line:
                    try:
                        length = int(line.split(":")[-1].strip())
                        if length < 8:
                            vulns.append(Vulnerability(
                                severity="MEDIUM",
                                title=f"Weak minimum password length ({length})",
                                description=f"Minimum password length is set to {length} characters.",
                                remediation="Set minimum password length to at least 12: net accounts /minpwlen:12",
                                category="config",
                            ))
                    except ValueError:
                        pass

        return vulns
