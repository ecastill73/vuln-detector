import os
import stat

from scanners.base import Scanner
from utils.platform_utils import Vulnerability, is_linux, is_windows, run_command


class PermissionsScanner(Scanner):
    """Check for weak file/directory permissions."""

    @property
    def name(self) -> str:
        return "Permissions Scanner"

    def scan(self) -> list[Vulnerability]:
        if is_linux():
            return self._scan_linux()
        elif is_windows():
            return self._scan_windows()
        return []

    def _scan_linux(self) -> list[Vulnerability]:
        vulns = []
        vulns.extend(self._check_suid_sgid())
        vulns.extend(self._check_world_writable())
        vulns.extend(self._check_home_permissions())
        vulns.extend(self._check_crontab_permissions())
        return vulns

    def _check_suid_sgid(self) -> list[Vulnerability]:
        """Find SUID/SGID binaries in common paths."""
        vulns = []
        # Known-suspicious SUID binaries (beyond standard system ones)
        suspicious_suid = {
            "nmap", "vim", "vi", "nano", "less", "more", "man", "ftp",
            "socat", "nc", "netcat", "wget", "curl", "python", "python3",
            "perl", "ruby", "lua", "php", "node", "gcc", "gdb", "strace",
            "ltrace", "docker", "find", "bash", "sh", "dash", "zsh",
            "env", "awk", "ed", "tee",
        }
        # Standard SUID binaries that are expected
        standard_suid = {
            "su", "sudo", "passwd", "mount", "umount", "ping", "chsh",
            "chfn", "newgrp", "gpasswd", "pkexec", "crontab", "ssh-agent",
            "fusermount", "fusermount3",
        }

        search_paths = ["/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin"]
        suid_files = []

        for search_path in search_paths:
            if not os.path.isdir(search_path):
                continue
            try:
                for entry in os.scandir(search_path):
                    try:
                        st = entry.stat()
                        if st.st_mode & (stat.S_ISUID | stat.S_ISGID):
                            suid_files.append(entry.path)
                    except (PermissionError, OSError):
                        continue
            except PermissionError:
                continue

        suspicious_found = []
        for filepath in suid_files:
            basename = os.path.basename(filepath).lower()
            # Strip version suffixes like python3.11
            base = basename.split(".")[0] if "python" in basename else basename
            if base in suspicious_suid:
                suspicious_found.append(filepath)

        if suspicious_found:
            vulns.append(Vulnerability(
                severity="HIGH",
                title=f"{len(suspicious_found)} suspicious SUID/SGID binary(ies) found",
                description="The following binaries have SUID/SGID bits set and could be used for privilege escalation: "
                            + ", ".join(suspicious_found[:10]),
                remediation="Remove SUID/SGID bits from unnecessary binaries: chmod u-s,g-s <file>",
                category="permissions",
            ))

        return vulns

    def _check_world_writable(self) -> list[Vulnerability]:
        """Check for world-writable directories outside /tmp."""
        vulns = []
        check_dirs = ["/etc", "/var", "/opt", "/usr/local"]
        world_writable = []

        for check_dir in check_dirs:
            if not os.path.isdir(check_dir):
                continue
            # Use find command for efficiency, limit results
            output = run_command([
                "find", check_dir, "-maxdepth", "3", "-type", "d",
                "-perm", "-0002", "-not", "-path", "*/tmp/*",
                "-not", "-path", "*/cache/*",
            ], timeout=10)
            if output:
                world_writable.extend(output.strip().splitlines()[:20])

        if world_writable:
            vulns.append(Vulnerability(
                severity="MEDIUM",
                title=f"{len(world_writable)} world-writable directory(ies) found",
                description="World-writable directories can be used for privilege escalation or data tampering: "
                            + ", ".join(world_writable[:5]),
                remediation="Remove world-writable permissions: chmod o-w <directory> or set the sticky bit: chmod +t <directory>",
                category="permissions",
            ))

        return vulns

    def _check_home_permissions(self) -> list[Vulnerability]:
        """Check that home directories are not world-readable."""
        vulns = []
        home_base = "/home"
        if not os.path.isdir(home_base):
            return vulns

        try:
            for entry in os.scandir(home_base):
                if not entry.is_dir():
                    continue
                try:
                    st = entry.stat()
                    mode = stat.S_IMODE(st.st_mode)
                    if mode & stat.S_IROTH or mode & stat.S_IWOTH:
                        vulns.append(Vulnerability(
                            severity="MEDIUM",
                            title=f"Home directory {entry.path} is world-accessible",
                            description=f"{entry.path} has permissions {oct(mode)[-3:]}. Other users may read or modify files.",
                            remediation=f"Run: chmod 750 {entry.path}",
                            category="permissions",
                        ))
                except (PermissionError, OSError):
                    continue
        except PermissionError:
            pass

        return vulns

    def _check_crontab_permissions(self) -> list[Vulnerability]:
        """Check cron-related file permissions."""
        vulns = []
        cron_paths = [
            "/etc/crontab",
            "/etc/cron.d",
            "/var/spool/cron",
            "/var/spool/cron/crontabs",
        ]

        for path in cron_paths:
            if not os.path.exists(path):
                continue
            try:
                st = os.stat(path)
                mode = stat.S_IMODE(st.st_mode)
                if mode & stat.S_IWOTH:
                    vulns.append(Vulnerability(
                        severity="HIGH",
                        title=f"Cron path {path} is world-writable",
                        description=f"{path} has permissions {oct(mode)[-3:]}. Any user can inject scheduled tasks.",
                        remediation=f"Run: chmod o-w {path}",
                        category="permissions",
                    ))
            except (PermissionError, OSError):
                continue

        return vulns

    def _scan_windows(self) -> list[Vulnerability]:
        vulns = []

        # Check common directories for excessive permissions
        check_paths = [
            r"C:\Program Files",
            r"C:\Program Files (x86)",
            r"C:\Windows\Temp",
        ]

        for path in check_paths:
            if not os.path.isdir(path):
                continue
            output = run_command(["icacls", path])
            if output and "Everyone:(OI)(CI)(F)" in output:
                vulns.append(Vulnerability(
                    severity="HIGH",
                    title=f"Excessive permissions on {path}",
                    description=f"'{path}' grants Full Control to Everyone.",
                    remediation=f"Review and restrict permissions: icacls \"{path}\" /remove Everyone",
                    category="permissions",
                ))

        # Check for services running as SYSTEM that shouldn't be
        output = run_command(["wmic", "service", "where", "StartMode='Auto'", "get",
                              "Name,StartName", "/format:csv"])
        if output:
            lines = output.strip().splitlines()
            system_services = []
            for line in lines[1:]:
                parts = line.split(",")
                if len(parts) >= 3 and "LocalSystem" in parts[-1]:
                    system_services.append(parts[-2])
            if len(system_services) > 20:
                vulns.append(Vulnerability(
                    severity="LOW",
                    title=f"{len(system_services)} services running as LocalSystem",
                    description="A large number of services run as LocalSystem. Review if all need elevated privileges.",
                    remediation="Audit services and use least-privilege service accounts where possible.",
                    category="permissions",
                ))

        return vulns
